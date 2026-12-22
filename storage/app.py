"""
storage/app.py — SecureExam storage service (loopback, port 5002).

Stores published PUBLIC keys and sealed records. It has NO plaintext file
endpoint and never sees the AES key, the unlock phrase, or any private key.

Security:
  * binds to loopback; Host + Origin allowlist on every request
  * opaque bearer session tokens, server-side, invalidated on logout
  * Argon2id verification of the per-account storage secret (a random credential
    minted at registration and kept in the client's encrypted bundle; the raw
    login passphrase is never sent here)
  * object-level authorization: a controller can read only its own records
  * the Attacker feed is a DEDICATED server-side allowlist — only the public
    transmission values leave this service for an attacker, enforced here, not in
    a template
  * parameterized SQL, no-store responses, restrictive headers, debug off
  * simple in-memory rate limiting on /auth
"""

from __future__ import annotations

import json
import os
import re
import secrets
import time
from functools import wraps

from flask import Flask, request, jsonify, g
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from . import db

STORAGE_PORT = int(os.environ.get("SECUREEXAM_STORAGE_PORT", "5002"))
CLIENT_PORT = int(os.environ.get("SECUREEXAM_CLIENT_PORT", "5001"))
ALLOWED_HOSTS = {f"127.0.0.1:{STORAGE_PORT}", f"localhost:{STORAGE_PORT}"}
# The trusted local client is the only legitimate caller of state-changing
# endpoints; allow its loopback origin (and storage's own) and reject the rest.
ALLOWED_ORIGINS = {
    f"http://127.0.0.1:{STORAGE_PORT}", f"http://localhost:{STORAGE_PORT}",
    f"http://127.0.0.1:{CLIENT_PORT}", f"http://localhost:{CLIENT_PORT}",
}

_ph = PasswordHasher()                 # Argon2id with sane defaults
_SESSIONS: dict[str, dict] = {}        # token -> {login, role, created}
_AUTH_HITS: dict[str, list] = {}       # login -> [timestamps] (rate limit)
_RATE_WINDOW = 60.0
_RATE_MAX = 10
_SESSION_TTL = float(os.environ.get("SECUREEXAM_SESSION_TTL", str(8 * 3600)))

# Login identifiers: 3-32 chars, letters/digits/._- , must start alphanumeric.
# Rejects path separators, "..", whitespace and control characters outright.
LOGIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$")
ROLES = ("teacher", "exam_controller", "test_controller", "attacker")
CONTROLLER_ROLES = ("exam_controller", "test_controller")
ALLOWED_ALGS = ("rsa-oaep-sha256+aesgcm", "rsa-4block-textbook+aesgcm")
_RECORD_ID_RE = re.compile(r"^rec-[0-9a-f]{12}$")
_HEX_RE = re.compile(r"^(?:[0-9a-f]{2})+$")
_KEYID_RE = re.compile(r"^(?:eg|rsa)-[0-9a-f]{16}$")
_DEC_RE = re.compile(r"^[0-9]{1,700}$")


def valid_login(login) -> bool:
    return isinstance(login, str) and bool(LOGIN_RE.match(login))


def validate_sealed(sealed) -> str | None:
    """Schema check for a sealed record before it is accepted. Returns an error
    string, or None when the record is well-formed. Storage cannot verify the
    cryptography (it has no keys) but it refuses malformed or oversized input."""
    if not isinstance(sealed, dict):
        return "sealed must be an object"
    def _s(k):
        v = sealed.get(k)
        return v if isinstance(v, str) else None
    if not _RECORD_ID_RE.match(_s("record_id") or ""):
        return "bad record_id"
    if _s("version") != "1":
        return "unsupported version"
    alg = _s("alg")
    if alg not in ALLOWED_ALGS:
        return "unsupported alg"
    for k in ("sender_key_id", "recipient_key_id"):
        if not _KEYID_RE.match(_s(k) or ""):
            return f"bad {k}"
    if not _HEX_RE.match(_s("nonce_hex") or "") or len(sealed["nonce_hex"]) != 24:
        return "bad nonce"
    if not _HEX_RE.match(_s("tag_hex") or "") or len(sealed["tag_hex"]) != 32:
        return "bad tag"
    ct = _s("ciphertext_hex") or ""
    if not _HEX_RE.match(ct) or len(ct) > 2 * (8 * 1024 * 1024):
        return "bad ciphertext"
    if not _HEX_RE.match(_s("dispatch_digest_hex") or "") or len(sealed["dispatch_digest_hex"]) != 64:
        return "bad dispatch digest"
    for k in ("dispatch_sig_r", "dispatch_sig_s"):
        if not _DEC_RE.match(_s(k) or ""):
            return f"bad {k}"
    if alg == ALLOWED_ALGS[0]:
        wk = _s("wrapped_key_hex") or ""
        if not _HEX_RE.match(wk) or len(wk) > 2 * 1024 or sealed.get("key_blocks"):
            return "bad wrapped key"
    else:
        kb = sealed.get("key_blocks")
        if (not isinstance(kb, list) or len(kb) != 4
                or not all(isinstance(b, str) and _DEC_RE.match(b) and len(b) <= 40 for b in kb)
                or sealed.get("wrapped_key_hex")):
            return "bad key blocks"
    allowed = {"record_id", "version", "alg", "sender_key_id", "recipient_key_id",
               "nonce_hex", "ciphertext_hex", "tag_hex", "wrapped_key_hex", "key_blocks",
               "dispatch_sig_r", "dispatch_sig_s", "dispatch_digest_hex"}
    if set(sealed) - allowed:
        return "unexpected fields"
    return None


def create_app(db_path: str | None = None) -> Flask:
    app = Flask(__name__)
    app.config["DB_PATH"] = db_path or db.DEFAULT_DB
    db.init_db(app.config["DB_PATH"])

    # ---- security headers + Host/Origin allowlist ----
    @app.before_request
    def _guard():
        host = request.headers.get("Host", "")
        if host not in ALLOWED_HOSTS:
            return jsonify(error="bad host"), 400
        # Origin check only for state-changing methods (GET feeds are same-process).
        if request.method in ("POST", "PUT", "DELETE"):
            origin = request.headers.get("Origin")
            if origin is not None and origin != "null" and origin not in ALLOWED_ORIGINS:
                return jsonify(error="bad origin"), 403

    @app.after_request
    def _headers(resp):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Content-Security-Policy"] = "default-src 'none'"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    def _dbp():
        return app.config["DB_PATH"]

    # ---- auth helpers ----
    def require_token(roles=None):
        def deco(fn):
            @wraps(fn)
            def inner(*a, **kw):
                authz = request.headers.get("Authorization", "")
                token = authz[7:] if authz.startswith("Bearer ") else ""
                sess = _SESSIONS.get(token) if token else None
                if sess and time.time() - sess["created"] > _SESSION_TTL:
                    _SESSIONS.pop(token, None)   # expired: fail closed
                    sess = None
                if not sess:
                    return jsonify(error="unauthorized"), 401
                if roles and sess["role"] not in roles:
                    return jsonify(error="forbidden"), 403
                g.login = sess["login"]
                g.role = sess["role"]
                return fn(*a, **kw)
            return inner
        return deco

    # ---- registration: publish public keys only ----
    @app.post("/register")
    def register():
        data = request.get_json(force=True, silent=True) or {}
        login = (data.get("login") or "").strip()
        role = (data.get("role") or "").strip()
        storage_secret = data.get("storage_secret") or ""
        rsa_pub = data.get("rsa_pub") or {}
        eg_pub = data.get("eg_pub")
        rsa_fpr = data.get("rsa_fpr") or ""
        eg_fpr = data.get("eg_fpr")
        if not valid_login(login) or role not in ROLES:
            return jsonify(error="invalid login or role"), 400
        if db.get_account(_dbp(), login) is not None:
            return jsonify(error="login already exists"), 409
        if role != "attacker":
            if (not storage_secret or not isinstance(rsa_pub, dict)
                    or not _DEC_RE.match(str(rsa_pub.get("n", "")))
                    or not _DEC_RE.match(str(rsa_pub.get("e", "")))):
                return jsonify(error="missing key material"), 400
            if role == "teacher" and not (isinstance(eg_pub, dict)
                                          and all(_DEC_RE.match(str(eg_pub.get(k, ""))) for k in ("p", "g", "y"))):
                return jsonify(error="teacher needs an ElGamal public key"), 400
        elif rsa_pub or eg_pub:
            return jsonify(error="attacker accounts publish no keys"), 400
        # attacker still needs a storage secret to authenticate
        if not storage_secret:
            return jsonify(error="missing storage secret"), 400
        db.create_account(_dbp(), login, role, _ph.hash(storage_secret))
        if role != "attacker":
            db.upsert_pubkey(
                _dbp(), login, 1,
                rsa_pub["n"], rsa_pub["e"],
                {"p": eg_pub["p"], "g": eg_pub["g"], "y": eg_pub["y"]} if eg_pub else None,
                rsa_fpr, eg_fpr,
            )
        return jsonify(status="registered", login=login, role=role), 201

    @app.post("/auth")
    def auth():
        data = request.get_json(force=True, silent=True) or {}
        login = (data.get("login") or "").strip()
        storage_secret = data.get("storage_secret") or ""
        if not valid_login(login) or not isinstance(storage_secret, str):
            return jsonify(error="invalid credentials"), 401
        # rate limit per login
        now = time.time()
        hits = [t for t in _AUTH_HITS.get(login, []) if now - t < _RATE_WINDOW]
        if len(hits) >= _RATE_MAX:
            return jsonify(error="rate limited"), 429
        hits.append(now)
        _AUTH_HITS[login] = hits

        acct = db.get_account(_dbp(), login)
        if acct is None:
            return jsonify(error="invalid credentials"), 401
        try:
            _ph.verify(acct["secret_hash"], storage_secret)
        except VerifyMismatchError:
            return jsonify(error="invalid credentials"), 401
        token = secrets.token_urlsafe(32)
        _SESSIONS[token] = {"login": login, "role": acct["role"], "created": now}
        return jsonify(token=token, role=acct["role"], login=login)

    @app.post("/logout")
    @require_token()
    def logout():
        authz = request.headers.get("Authorization", "")
        token = authz[7:] if authz.startswith("Bearer ") else ""
        _SESSIONS.pop(token, None)
        return jsonify(status="logged out")

    # ---- public-key directory + pinning ----
    @app.get("/directory")
    @require_token()
    def directory():
        rows = db.list_directory(_dbp())
        return jsonify(entries=[
            {"login": r["login"], "role": r["role"],
             "rsa_fpr": r["rsa_fpr"], "eg_fpr": r["eg_fpr"],
             "key_version": r["key_version"]}
            for r in rows
        ])

    @app.get("/pubkey/<login>")
    @require_token()
    def pubkey(login):
        if not valid_login(login):
            return jsonify(error="not found"), 404
        r = db.get_pubkey(_dbp(), login)
        acct = db.get_account(_dbp(), login)
        if r is None or acct is None:
            return jsonify(error="not found"), 404
        out = {
            "login": r["login"], "role": acct["role"], "key_version": r["key_version"],
            "rsa": {"n": r["rsa_n"], "e": r["rsa_e"]},
            "rsa_fpr": r["rsa_fpr"],
        }
        if r["eg_p"]:
            out["eg"] = {"p": r["eg_p"], "g": r["eg_g"], "y": r["eg_y"]}
            out["eg_fpr"] = r["eg_fpr"]
        return jsonify(out)

    # ---- records ----
    @app.post("/records")
    @require_token(roles=("teacher",))
    def put_record():
        data = request.get_json(force=True, silent=True) or {}
        sealed = data.get("sealed") or {}
        recipient = data.get("recipient_login")
        if not valid_login(recipient):
            return jsonify(error="missing or invalid recipient"), 400
        problem = validate_sealed(sealed)
        if problem:
            return jsonify(error=f"malformed sealed record: {problem}"), 400
        record_id = sealed["record_id"]
        acct = db.get_account(_dbp(), recipient)
        if acct is None or db.get_pubkey(_dbp(), recipient) is None:
            return jsonify(error="unknown recipient"), 400
        # only controllers may receive papers (never a teacher or the attacker)
        if acct["role"] not in CONTROLLER_ROLES:
            return jsonify(error="recipient is not a controller"), 400
        status = db.insert_record(_dbp(), record_id, g.login, recipient, json.dumps(sealed))
        return jsonify(status=status, record_id=record_id, receipt_id=f"RCPT-{record_id}")

    @app.get("/records")
    @require_token(roles=("exam_controller", "test_controller"))
    def my_records():
        rows = db.list_records_for_recipient(_dbp(), g.login)
        out = []
        for r in rows:
            try:
                sealed = json.loads(r["sealed_json"])
            except ValueError:
                sealed = {}
            out.append({
                "record_id": r["record_id"],
                "sender_login": r["sender_login"],
                "alg": sealed.get("alg"),
                "created_at": r["created_at"],
            })
        return jsonify(records=out)

    @app.get("/record/<record_id>")
    @require_token(roles=("exam_controller", "test_controller"))
    def one_record(record_id):
        if not _RECORD_ID_RE.match(record_id):
            return jsonify(error="not found"), 404
        r = db.get_record(_dbp(), record_id)
        if r is None:
            return jsonify(error="not found"), 404
        # object-level authorization: only the recipient may read it
        if r["recipient_login"] != g.login:
            return jsonify(error="forbidden"), 403
        try:
            sealed = json.loads(r["sealed_json"])
        except ValueError:
            sealed = {"corrupt": True}   # client reports Tampered, releases nothing
        return jsonify(sealed=sealed, sender_login=r["sender_login"])

    # ---- Attacker feed: DEDICATED server-side allowlist ----
    def _attacker_row(idx, r):
        """Build the allowlisted view of ONE record for the attacker.

        Includes only PUBLIC transmission values: the encrypted-paper framing
        (nonce+ciphertext+tag), the encrypted AES key (OAEP bytes or the four
        blocks), and the recipient's PUBLIC key (n, e, bit size). It deliberately
        omits names, filenames, signatures, digests, passwords, storage paths and
        any link to a privileged endpoint. Row numbers are locally generated.
        """
        sealed = json.loads(r["sealed_json"])
        recip = db.get_pubkey(_dbp(), r["recipient_login"])
        n = int(recip["rsa_n"]); e = int(recip["rsa_e"])
        # encrypted paper framing: nonce || ciphertext || tag (all public on the wire)
        paper_framed = (sealed["nonce_hex"] + sealed["ciphertext_hex"] + sealed["tag_hex"])
        view = {
            "row": idx,
            "alg": sealed["alg"],
            # Public encryption framing that genuinely crosses the wire as part of
            # the envelope header and is bound as AES-GCM associated data. These
            # are opaque ids / format tags (no names, filenames, digests or
            # signatures), so exposing them matches "exactly as intercepted".
            "framing": {
                "record_id": sealed["record_id"],
                "version": sealed["version"],
                "alg": sealed["alg"],
                "sender_key_id": sealed["sender_key_id"],
                "recipient_key_id": sealed["recipient_key_id"],
            },
            "recipient_public_key": {"n": str(n), "e": str(e), "n_bits": n.bit_length()},
            "encrypted_paper": {
                "nonce_hex": sealed["nonce_hex"],
                "ciphertext_hex": sealed["ciphertext_hex"],
                "tag_hex": sealed["tag_hex"],
                "framed_hex": paper_framed,
            },
        }
        if sealed["alg"] == ALLOWED_ALGS[1]:
            blocks = sealed.get("key_blocks")
            if not isinstance(blocks, list) or len(blocks) != 4:
                raise ValueError("four-block record without four key blocks")
            view["encrypted_key_blocks"] = [str(b) for b in blocks]   # c1..c4 (strings)
            view["is_weak_test_key"] = True
        elif sealed["alg"] == ALLOWED_ALGS[0] and isinstance(sealed.get("wrapped_key_hex"), str):
            view["encrypted_aes_key_hex"] = sealed["wrapped_key_hex"]  # OAEP bytes
            view["is_weak_test_key"] = False
        else:
            raise ValueError("record without a recognisable wrapped key")
        return view

    @app.get("/attacker/feed")
    @require_token(roles=("attacker",))
    def attacker_feed():
        rows = db.list_all_records(_dbp())
        feed = []
        for i, r in enumerate(rows):
            try:
                feed.append(_attacker_row(i + 1, r))
            except (ValueError, KeyError, TypeError):
                continue   # skip a corrupt row rather than leak or crash
        return jsonify(intercepted=feed)

    @app.get("/attacker/record/<int:row>")
    @require_token(roles=("attacker",))
    def attacker_record(row):
        rows = db.list_all_records(_dbp())
        if row < 1 or row > len(rows):
            return jsonify(error="not found"), 404
        try:
            return jsonify(record=_attacker_row(row, rows[row - 1]))
        except (ValueError, KeyError, TypeError):
            return jsonify(error="not found"), 404

    @app.get("/health")
    def health():
        return jsonify(status="ok", service="storage")

    return app


def _reset_state_for_tests():
    _SESSIONS.clear()
    _AUTH_HITS.clear()


if __name__ == "__main__":
    # Python's HTTP server looks up this machine's network name before it starts
    # listening, which can take many seconds on macOS. Loopback needs no name.
    import socket
    socket.getfqdn = lambda name="": name or "localhost"
    if os.environ.get("SECUREEXAM_QUIET"):   # the launcher hides per-request lines
        import logging
        logging.getLogger("werkzeug").setLevel(logging.ERROR)
    app = create_app()
    app.run(host="127.0.0.1", port=STORAGE_PORT, debug=False)
