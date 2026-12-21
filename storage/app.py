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

import os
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
                sess = _SESSIONS.get(token)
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
        if not login or role not in ("teacher", "exam_controller", "test_controller", "attacker"):
            return jsonify(error="invalid login or role"), 400
        if db.get_account(_dbp(), login) is not None:
            return jsonify(error="login already exists"), 409
        if role != "attacker":
            if not storage_secret or "n" not in rsa_pub or "e" not in rsa_pub:
                return jsonify(error="missing key material"), 400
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
    def directory():
        rows = db.list_directory(_dbp())
        return jsonify(entries=[
            {"login": r["login"], "role": r["role"],
             "rsa_fpr": r["rsa_fpr"], "eg_fpr": r["eg_fpr"],
             "key_version": r["key_version"]}
            for r in rows
        ])

    @app.get("/pubkey/<login>")
    def pubkey(login):
        r = db.get_pubkey(_dbp(), login)
        if r is None:
            return jsonify(error="not found"), 404
        out = {
            "login": r["login"], "key_version": r["key_version"],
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
        record_id = sealed.get("record_id")
        recipient = data.get("recipient_login")
        if not record_id or not recipient:
            return jsonify(error="missing record_id or recipient"), 400
        if db.get_pubkey(_dbp(), recipient) is None:
            return jsonify(error="unknown recipient"), 400
        import json as _json
        status = db.insert_record(_dbp(), record_id, g.login, recipient, _json.dumps(sealed))
        return jsonify(status=status, record_id=record_id, receipt_id=f"RCPT-{record_id}")

    @app.get("/records")
    @require_token(roles=("exam_controller", "test_controller"))
    def my_records():
        rows = db.list_records_for_recipient(_dbp(), g.login)
        import json as _json
        out = []
        for r in rows:
            sealed = _json.loads(r["sealed_json"])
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
        r = db.get_record(_dbp(), record_id)
        if r is None:
            return jsonify(error="not found"), 404
        # object-level authorization: only the recipient may read it
        if r["recipient_login"] != g.login:
            return jsonify(error="forbidden"), 403
        import json as _json
        return jsonify(sealed=_json.loads(r["sealed_json"]),
                       sender_login=r["sender_login"])

    # ---- Attacker feed: DEDICATED server-side allowlist ----
    def _attacker_row(idx, r):
        """Build the allowlisted view of ONE record for the attacker.

        Includes only PUBLIC transmission values: the encrypted-paper framing
        (nonce+ciphertext+tag), the encrypted AES key (OAEP bytes or the four
        blocks), and the recipient's PUBLIC key (n, e, bit size). It deliberately
        omits names, filenames, signatures, digests, passwords, storage paths and
        any link to a privileged endpoint. Row numbers are locally generated.
        """
        import json as _json
        sealed = _json.loads(r["sealed_json"])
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
        if sealed.get("key_blocks"):
            view["encrypted_key_blocks"] = sealed["key_blocks"]       # c1..c4 (strings)
            view["is_weak_test_key"] = True
        else:
            view["encrypted_aes_key_hex"] = sealed["wrapped_key_hex"]  # OAEP bytes
            view["is_weak_test_key"] = False
        return view

    @app.get("/attacker/feed")
    @require_token(roles=("attacker",))
    def attacker_feed():
        rows = db.list_all_records(_dbp())
        feed = [_attacker_row(i + 1, r) for i, r in enumerate(rows)]
        return jsonify(intercepted=feed)

    @app.get("/attacker/record/<int:row>")
    @require_token(roles=("attacker",))
    def attacker_record(row):
        rows = db.list_all_records(_dbp())
        if row < 1 or row > len(rows):
            return jsonify(error="not found"), 404
        return jsonify(record=_attacker_row(row, rows[row - 1]))

    @app.get("/health")
    def health():
        return jsonify(status="ok", service="storage")

    return app


def _reset_state_for_tests():
    _SESSIONS.clear()
    _AUTH_HITS.clear()


if __name__ == "__main__":
    app = create_app()
    app.run(host="127.0.0.1", port=STORAGE_PORT, debug=False)
