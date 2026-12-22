"""
client/app.py — SecureExam local client (loopback, port 5001).

The only place plaintext PDFs and unlocked private keys live. Implements the four
screens: Register, Teacher dispatch, Controller inbox/verify, Attacker view.

Security posture: loopback bind; Host/Origin allowlist; opaque server-side
sessions (random id cookie -> in-memory store) with logout invalidation; CSRF
token on every state-changing form; restrictive CSP; Cache-Control: no-store;
debug off. Plaintext is held in memory only; no temp files, no plaintext previews
written to disk, no logging of secrets.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import secrets as pysecrets
import threading
import time
import uuid

import requests
from flask import (
    Flask, request, session, redirect, url_for, render_template,
    abort, jsonify, Response, g, flash,
)

from werkzeug.exceptions import HTTPException

from .crypto.rsa import generate_rsa_keypair
from .crypto.elgamal import generate_elgamal_keypair
from .crypto.aesgcm import new_aes_key
from .crypto.keybundle import (
    create_bundle, open_bundle, bundle_exists, BundleError, write_private_file,
)
from .crypto.fingerprint import rsa_fingerprint, elgamal_fingerprint, key_id
from .envelope import seal_paper, open_record, SealedRecord, TamperError, VerifyError
from .keys import (
    rsa_priv_to_dict, rsa_priv_from_dict, rsa_pub_from_dict,
    eg_priv_to_dict, eg_priv_from_dict, eg_pub_from_dict,
)
from .rsa_complexity_benchmark import factor_toy_semiprime, benchmark_2048_semiprime
from .pdfpreview import pdf_text_preview
from .samplepdf import build_text_pdf
from . import demo

CLIENT_PORT = int(os.environ.get("SECUREEXAM_CLIENT_PORT", "5001"))
STORAGE_PORT = int(os.environ.get("SECUREEXAM_STORAGE_PORT", "5002"))
STORAGE_URL = os.environ.get("SECUREEXAM_STORAGE_URL", f"http://127.0.0.1:{STORAGE_PORT}")
PROFILES_DIR = os.environ.get(
    "SECUREEXAM_PROFILES", os.path.join(os.path.dirname(__file__), "profiles")
)
MAX_PDF_BYTES = int(os.environ.get("SECUREEXAM_MAX_PDF", str(5 * 1024 * 1024)))  # 5 MiB cap
# Demo uses the assignment's 60 s bound; tests/evidence may shorten it via env.
REAL_BENCH_SECONDS = float(os.environ.get("SECUREEXAM_REAL_BENCH_SECONDS", "60"))

ALLOWED_HOSTS = {f"127.0.0.1:{CLIENT_PORT}", f"localhost:{CLIENT_PORT}"}
ALLOWED_ORIGINS = {f"http://127.0.0.1:{CLIENT_PORT}", f"http://localhost:{CLIENT_PORT}"}

ROLE_LABELS = {
    "teacher": "Teacher",
    "exam_controller": "Exam Controller",
    "test_controller": "Test Controller (weak 48-bit)",
    "attacker": "Attacker",
}
CONTROLLER_ROLES = ("exam_controller", "test_controller")

# Same rule as storage: 3-32 chars, [A-Za-z0-9_.-], must start alphanumeric.
# No separators, no "..", so a login can never escape PROFILES_DIR.
LOGIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$")
RECORD_ID_RE = re.compile(r"^rec-[0-9a-f]{12}$")
JOB_ID_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_JOBS_PER_ATTACKER = 2

# ---- in-memory server-side session store (opaque id in cookie) ----
_STORE: dict[str, dict] = {}
# ---- attacker job registry: job_id -> dict(status, result,...) ----
_JOBS: dict[str, dict] = {}
_JOBS_LOCK = threading.Lock()


def valid_login(login) -> bool:
    return isinstance(login, str) and bool(LOGIN_RE.match(login))


def _profile_dir(login: str) -> str:
    # Defence in depth: callers validate first, but never build a path from an
    # invalid identifier, and confirm the result stays inside PROFILES_DIR.
    if not valid_login(login):
        raise ValueError("invalid login identifier")
    root = os.path.realpath(PROFILES_DIR)
    path = os.path.realpath(os.path.join(root, login))
    if os.path.dirname(path) != root:
        raise ValueError("profile path escapes the profiles directory")
    return path


def _safe_filename(name: str) -> str:
    """Filename safe for display and a Content-Disposition header."""
    base = os.path.basename((name or "").replace("\\", "/"))
    base = "".join(ch for ch in base if ch.isalnum() or ch in " ._-()")[:100].strip(" .")
    if not base:
        base = "paper"
    if not base.lower().endswith(".pdf"):
        base += ".pdf"
    return base


# ---- sender-key pins, persisted per login and integrity-protected ----
def _pins_path(login: str) -> str:
    return os.path.join(_profile_dir(login), "pins.json")


def _pins_mac_key(storage_secret: str) -> bytes:
    return hashlib.sha256(b"secureexam-pins-v1:" + storage_secret.encode("utf-8")).digest()


def _load_pins(login: str, storage_secret: str):
    """Return (pins, ok). ok=False means the pin file exists but fails its MAC:
    the client then refuses to trust ANY sender key (fail closed -> Locked)."""
    path = _pins_path(login)
    if not os.path.exists(path):
        return {}, True
    try:
        with open(path, "r", encoding="utf-8") as f:
            doc = json.load(f)
        body = json.dumps(doc["pins"], sort_keys=True).encode("utf-8")
        mac = hmac.new(_pins_mac_key(storage_secret), body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, doc["mac"]):
            return {}, False
        return {k: tuple(v) for k, v in doc["pins"].items()}, True
    except (OSError, ValueError, KeyError, TypeError):
        return {}, False


def _save_pins(login: str, storage_secret: str, pins: dict) -> None:
    plain = {k: list(v) for k, v in pins.items()}
    body = json.dumps(plain, sort_keys=True).encode("utf-8")
    mac = hmac.new(_pins_mac_key(storage_secret), body, hashlib.sha256).hexdigest()
    write_private_file(_pins_path(login), json.dumps({"pins": plain, "mac": mac}).encode("utf-8"))


def _bundle_path(login: str) -> str:
    return os.path.join(_profile_dir(login), "bundle.json")


class SessionExpired(Exception):
    """Storage rejected the session token of a signed-in user."""


def _storage(method: str, path: str, token: str | None = None, **kw):
    headers = kw.pop("headers", {})
    if token:
        headers["Authorization"] = f"Bearer {token}"
    headers["Origin"] = f"http://127.0.0.1:{CLIENT_PORT}"
    # Storage is always on loopback: ignore any system/HTTP_PROXY setting, which
    # on a campus or office machine would otherwise swallow these requests.
    with requests.Session() as http:
        http.trust_env = False
        resp = http.request(method, STORAGE_URL + path, headers=headers, timeout=10, **kw)
    # A token storage no longer knows (it restarted, or the session timed out)
    # must not look like "no papers": send the user back to sign in.
    if token and resp.status_code == 401:
        raise SessionExpired()
    return resp


ERROR_PAGES = {
    400: ("That request was not accepted", "Go back, check the form and try again."),
    401: ("Please sign in first", "Your session has ended or you have not signed in yet."),
    403: ("Not available to this role", "This account is not allowed to use that page. "
          "Sign out and sign in with the right role."),
    404: ("Page not found", "The address does not exist, or the item is no longer available."),
    405: ("Page not found", "That address cannot be opened directly."),
    413: ("File too large", "Choose a PDF of at most 5 MiB."),
    500: ("Something went wrong", "The step could not be completed. Go back and try again."),
    503: ("Storage service unreachable", "Make sure both services are running, then try again."),
}


def create_app() -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.secret_key = os.environ.get("SECUREEXAM_CLIENT_KEY") or pysecrets.token_hex(32)
    os.makedirs(PROFILES_DIR, exist_ok=True)

    # ---------- request guards + headers ----------
    @app.before_request
    def _guard():
        host = request.headers.get("Host", "")
        if host not in ALLOWED_HOSTS:   # exact allowlist (DNS-rebinding defence)
            abort(400, "bad host")
        if request.method == "POST":
            origin = request.headers.get("Origin")
            # Browsers send Origin: null for some same-document form posts (notably
            # headless). Treat null/absent as same-origin and rely on the CSRF
            # token; reject only a KNOWN different origin.
            if origin is not None and origin != "null" and origin not in ALLOWED_ORIGINS:
                abort(403, "bad origin")
            # CSRF: double-submit token
            form_tok = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            expected = session.get("csrf_token") or ""
            if not form_tok or not expected or not hmac.compare_digest(str(form_tok), expected):
                abort(400, "bad csrf token")
        # bind current server-side session
        sid = session.get("sid")
        g.sess = _STORE.get(sid) if sid else None

    @app.after_request
    def _headers(resp):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; img-src 'self' data:; style-src 'self'; "
            "script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'"
        )
        return resp

    @app.context_processor
    def _inject():
        if "csrf_token" not in session:
            session["csrf_token"] = pysecrets.token_hex(16)
        return {
            "csrf_token": session["csrf_token"],
            "sess": g.get("sess"),
            "role_labels": ROLE_LABELS,
            "tour": _tour(),          # every page that shows a hint needs it
            "demo_box": _demo_box if request.endpoint in ("login", "login_post") else lambda: None,
        }

    def _login_session(login, role, full_name, token, payload):
        # rotate: drop any server-side session this browser already had
        old = session.get("sid")
        if old:
            _STORE.pop(old, None)
        sid = pysecrets.token_urlsafe(24)
        pins, pins_ok = _load_pins(login, payload["storage_secret"])
        _STORE[sid] = {
            "login": login, "role": role, "full_name": full_name,
            "token": token, "payload": payload, "pins": pins, "pins_ok": pins_ok,
            "created": time.time(),
        }
        session["sid"] = sid
        session["csrf_token"] = pysecrets.token_hex(16)

    def _require(role=None):
        s = g.get("sess")
        if not s:
            abort(401)
        if role and s["role"] != role:
            abort(403)
        return s

    @app.errorhandler(SessionExpired)
    def _expired(_exc):
        _STORE.pop(session.get("sid"), None)
        _clear_session()
        if request.endpoint in ("attacker_break", "attacker_job"):
            return jsonify(error="Your session ended. Sign in again."), 401
        flash("Your session ended because the storage service restarted or it timed out. "
              "Sign in again.", "warn")
        return redirect(url_for("login"))

    def _demo_box():
        """The demo accounts, shown only while the ready-made ones are installed."""
        if not (os.path.exists(os.path.join(PROFILES_DIR, demo.MARKER)) and
                all(bundle_exists(_bundle_path(login)) for login, _, _ in demo.DEMO_ACCOUNTS)):
            return None
        return {"passphrase": demo.DEMO_PASSPHRASE,
                "accounts": [(ROLE_LABELS[role], login) for login, role, _ in demo.DEMO_ACCOUNTS]}

    # ---------- guided tour ----------
    # "tour" remembers, for this browser only, which demo steps were done so the
    # screens can suggest the next one. It holds login names, never keys, and is
    # only advice: no permission or verification result depends on it.
    def _clear_session():
        tour = session.get("tour")
        session.clear()
        if tour:
            session["tour"] = tour

    def _tour() -> dict:
        t = session.get("tour")
        return dict(t) if isinstance(t, dict) else {}

    def _tour_set(key, login):
        t = _tour()
        t[key] = login
        session["tour"] = t

    def _tamper_command(login):
        cmd = (r".venv\Scripts\python scripts\tamper_record.py" if os.name == "nt"
               else ".venv/bin/python scripts/tamper_record.py")
        return cmd if login == "exam_controller" else f"{cmd} --to {login}"

    # ---------- readable errors ----------
    @app.errorhandler(HTTPException)
    def _http_error(exc):
        code = exc.code or 500
        detail = exc.description if exc.description else ""
        # the attack screen's background calls expect JSON
        if request.endpoint in ("attacker_break", "attacker_job"):
            return jsonify(error=ERROR_PAGES.get(code, (exc.name, ""))[0]), code
        if exc.description == type(exc).description:
            detail = ""   # skip the framework's generic wording
        title, hint = ERROR_PAGES.get(code, (exc.name, "Go back and try again."))
        if code == 400 and detail == "bad csrf token":
            title, hint = "This page has expired", (
                "The page was opened before the last restart or sign-in. Open it again "
                "from the button below and repeat the step.")
        return render_template("error.html", code=code, title=title, hint=hint,
                               detail=detail), code

    # ---------- home ----------
    @app.get("/")
    def home():
        s = g.get("sess")
        if not s:
            return redirect(url_for("login"))
        return redirect(url_for("role_home"))

    @app.get("/home")
    def role_home():
        s = _require()
        role = s["role"]
        if role == "teacher":
            return redirect(url_for("teacher_dispatch"))
        if role in ("exam_controller", "test_controller"):
            return redirect(url_for("inbox"))
        if role == "attacker":
            return redirect(url_for("attacker"))
        abort(403)

    # ---------- registration ----------
    @app.get("/register")
    def register_form():
        return render_template("register.html", error=None)

    @app.post("/register")
    def register():
        full_name = (request.form.get("full_name") or "").strip()
        login = (request.form.get("login") or "").strip()
        role = (request.form.get("role") or "").strip()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm") or ""
        err = None
        if not full_name or not login or role not in ROLE_LABELS:
            err = "Please provide a full name, a login, and a valid role."
        elif len(full_name) > 80 or any(not ch.isprintable() for ch in full_name):
            err = "Full name must be at most 80 printable characters."
        elif not valid_login(login):
            err = ("Login must be 3–32 characters: letters, digits, dot, dash or "
                   "underscore, starting with a letter or digit.")
        elif len(password) < 8:
            err = "Passphrase must be at least 8 characters."
        elif password != confirm:
            err = "The two passphrases do not match."
        elif bundle_exists(_bundle_path(login)):
            err = "That login is already registered on this machine. Sign in with it, or choose another login."
        if err:
            return render_template("register.html", error=err), 400

        # Generate keys locally (real work; sizes per role).
        steps = []
        rsa_priv = eg_priv = None
        if role in ("teacher", "exam_controller"):
            rsa_priv = generate_rsa_keypair(2048)
            steps.append(("RSA key pair generated (2048-bit, primes checked with Miller-Rabin)", True))
        elif role == "test_controller":
            rsa_priv = generate_rsa_keypair(48, prime_bits=24)
            steps.append(("WEAK RSA key pair generated (48-bit, for the security evaluation only)", True))
        if role == "teacher":
            eg_priv = generate_elgamal_keypair()
            steps.append(("ElGamal signing key pair generated", True))
        if role == "attacker":
            steps.append(("Attacker account (no keys needed; read-only interception view)", True))

        storage_secret = pysecrets.token_urlsafe(32)
        payload = {"full_name": full_name, "login": login, "role": role,
                   "storage_secret": storage_secret}
        rsa_pub = eg_pub = None
        rsa_fpr = eg_fpr = None
        if rsa_priv is not None:
            payload["rsa_priv"] = rsa_priv_to_dict(rsa_priv)
            rsa_pub = rsa_priv.public()
            rsa_fpr = rsa_fingerprint(rsa_pub)
        if eg_priv is not None:
            payload["eg_priv"] = eg_priv_to_dict(eg_priv)
            eg_pub = eg_priv.public()
            eg_fpr = elgamal_fingerprint(eg_pub)

        # The bundle is written before the public keys are published. If enrolment
        # with storage then fails, the bundle is removed again: storage never
        # learned its secret, so keeping it would block this login for good.
        try:
            create_bundle(_bundle_path(login), password, payload)
        except BundleError as exc:
            return render_template("register.html", error=f"Could not create key bundle: {exc}"), 500

        reg_body = {"login": login, "role": role, "storage_secret": storage_secret,
                    "rsa_fpr": rsa_fpr, "eg_fpr": eg_fpr}
        if rsa_pub is not None:
            reg_body["rsa_pub"] = {"n": str(rsa_pub.n), "e": str(rsa_pub.e)}
        if eg_pub is not None:
            reg_body["eg_pub"] = {"p": str(eg_pub.params.p), "g": str(eg_pub.params.g), "y": str(eg_pub.y)}
        try:
            r = _storage("POST", "/register", json=reg_body)
            status = r.status_code
        except requests.RequestException:
            status = None
        if status is None or status >= 400:
            try:
                os.unlink(_bundle_path(login))
            except OSError:
                pass
            if status is None:
                return render_template("register.html", error=(
                    "Storage service unreachable, so nothing was registered. Make sure "
                    "both services are running, then try again.")), 503
            if status == 409:
                return render_template("register.html", error=(
                    "That login is already registered on the server. Choose another login, "
                    "or reset the demo data (delete storage/data AND client/profiles).")), 409
            return render_template("register.html", error=(
                f"Storage refused the registration ({status}); nothing was saved. "
                "Please try again.")), 502
        _tour_set(role, login)
        done = _tour()
        checklist = [(r_, ROLE_LABELS[r_], done.get(r_)) for r_ in ROLE_LABELS]
        return render_template("register_done.html", login=login, role=role, steps=steps,
                               rsa_fpr=rsa_fpr, eg_fpr=eg_fpr, checklist=checklist,
                               next_role=next((c for c in checklist if not c[2]), None))

    # ---------- login / logout ----------
    @app.get("/login")
    def login():
        if "csrf_token" not in session:
            session["csrf_token"] = pysecrets.token_hex(16)
        try:
            first_time = not os.listdir(PROFILES_DIR)
        except OSError:
            first_time = True
        return render_template("login.html", error=None, first_time=first_time)

    @app.post("/login")
    def login_post():
        login_id = (request.form.get("login") or "").strip()
        password = request.form.get("password") or ""
        if not valid_login(login_id) or not bundle_exists(_bundle_path(login_id)):
            return render_template("login.html", error="No account with that login on this machine. Check the spelling or register first."), 400
        try:
            payload = open_bundle(_bundle_path(login_id), password)
        except BundleError:
            return render_template("login.html", error="Wrong passphrase (or a corrupted key bundle)."), 401
        role = payload["role"]
        # Authenticate to storage with the bundle-held storage secret (NOT the passphrase).
        try:
            r = _storage("POST", "/auth", json={"login": login_id, "storage_secret": payload["storage_secret"]})
        except requests.RequestException:
            return render_template("login.html", error="Storage service unreachable. Make sure both services are running."), 503
        if r.status_code == 429:
            return render_template("login.html", error="Too many attempts. Please wait a minute."), 429
        if r.status_code >= 400:
            return render_template("login.html", error=(
                "Storage does not know this account. If only one data folder was deleted, "
                "reset the demo data: delete storage/data AND client/profiles.")), 401
        token = r.json()["token"]
        _login_session(login_id, role, payload.get("full_name", login_id), token, payload)
        return redirect(url_for("role_home"))

    @app.post("/logout")
    def logout():
        s = g.get("sess")
        if s:
            try:
                _storage("POST", "/logout", token=s["token"])
            except (requests.RequestException, SessionExpired):
                pass
            sid = session.get("sid")
            _STORE.pop(sid, None)
        _clear_session()
        return redirect(url_for("login"))

    # ---------- pinning helper ----------
    def _pinned_pubkey(s, login):
        """Fetch a sender's public key, pinning it on first sight; stop on change."""
        if not s.get("pins_ok", True):
            raise VerifyError("local pin store failed its integrity check")
        if not valid_login(login):
            raise VerifyError("invalid login")
        r = _storage("GET", f"/pubkey/{login}", token=s["token"])
        if r.status_code != 200:
            raise VerifyError("public key unavailable")
        data = r.json()
        fpr = (data.get("rsa_fpr"), data.get("eg_fpr"), data.get("key_version"))
        pinned = s["pins"].get(login)
        if pinned is None:
            s["pins"][login] = fpr
            try:
                _save_pins(s["login"], s["payload"]["storage_secret"], s["pins"])
            except OSError:
                pass  # pin still enforced for this session
        elif tuple(pinned) != fpr:
            raise VerifyError("pinned key changed unexpectedly for " + login +
                              " (fingerprint or key version differs)")
        return data

    # ---------- teacher dispatch ----------
    @app.get("/teacher/dispatch")
    def teacher_dispatch():
        s = _require("teacher")
        try:
            dr = _storage("GET", "/directory", token=s["token"]).json()
        except requests.RequestException:
            dr = {"entries": []}
        controllers = [e for e in dr.get("entries", [])
                       if e["role"] in CONTROLLER_ROLES]
        # fresh idempotency token to prevent double-send
        session["dispatch_nonce"] = pysecrets.token_hex(8)
        return render_template("teacher.html", controllers=controllers,
                               dispatch_nonce=session["dispatch_nonce"], receipt=None)

    @app.post("/teacher/dispatch")
    def teacher_dispatch_post():
        s = _require("teacher")
        recipient = (request.form.get("recipient") or "").strip()
        nonce = request.form.get("dispatch_nonce") or ""
        expected_nonce = session.get("dispatch_nonce") or ""
        if not nonce or not expected_nonce or not hmac.compare_digest(nonce, expected_nonce):
            abort(400, "stale or duplicate submission")
        if not valid_login(recipient):
            session.pop("dispatch_nonce", None)
            abort(400, "invalid recipient")
        session.pop("dispatch_nonce", None)  # consume: idempotent, no double send

        # Read the PDF bytes (uploaded, or a built-in synthetic sample).
        up = request.files.get("pdf")
        if up and up.filename:
            pdf_bytes = up.read(MAX_PDF_BYTES + 1)
            filename = _safe_filename(up.filename)
        else:
            filename = "SYNTHETIC_sample.pdf"
            pdf_bytes = _synthetic_pdf(s["full_name"], recipient)
        if len(pdf_bytes) == 0:
            abort(400, "empty file")
        if len(pdf_bytes) > MAX_PDF_BYTES:
            abort(413, f"file exceeds {MAX_PDF_BYTES} byte cap")
        if pdf_bytes[:5] != b"%PDF-":
            # content validation: accept only PDF framing (synthetic ones qualify)
            abort(400, "not a PDF (must start with %PDF-)")

        # fetch + pin recipient key
        try:
            recip = _pinned_pubkey(s, recipient)
        except VerifyError as exc:
            abort(400, str(exc))
        except (requests.RequestException, ValueError):
            abort(503, "storage unreachable")
        if recip.get("role") not in CONTROLLER_ROLES:
            abort(400, "recipient is not a controller")
        rsa_pub = rsa_pub_from_dict(recip["rsa"])

        teacher_eg = eg_priv_from_dict(s["payload"]["eg_priv"])
        teacher_rsa_pub = rsa_pub_from_dict({"n": rsa_priv_from_dict(s["payload"]["rsa_priv"]).n,
                                             "e": rsa_priv_from_dict(s["payload"]["rsa_priv"]).e})
        sender_key_id = key_id("eg", teacher_eg.public().params.p, teacher_eg.public().y)
        recipient_key_id = key_id("rsa", rsa_pub.n, rsa_pub.e)
        record_id = "rec-" + uuid.uuid4().hex[:12]
        aes_key = new_aes_key()

        from .crypto.digest import sha256_hex
        receipt = {"record_id": record_id, "recipient": recipient,
                   "recipient_label": ROLE_LABELS[recip["role"]] if "role" in recip else recipient,
                   "recipient_fpr": recip.get("rsa_fpr"), "filename": filename,
                   "steps": []}
        receipt["steps"].append(("SHA-256 digest computed", sha256_hex(pdf_bytes)[:12] + "…"))

        sealed = seal_paper(
            record_id=record_id, filename=filename, pdf_bytes=pdf_bytes, aes_key=aes_key,
            teacher_eg_priv=teacher_eg, sender_key_id=sender_key_id,
            recipient_rsa_pub=rsa_pub, recipient_key_id=recipient_key_id,
        )
        receipt["alg"] = sealed.alg
        ps = sealed.paper_sig
        receipt["steps"].append(("Digest signed with ElGamal",
                                 f"r={str(ps.r)[:10]}… s={str(ps.s)[:10]}…"))
        receipt["steps"].append(("Paper encrypted with AES-128-GCM",
                                 f"fresh 128-bit key, 96-bit nonce {sealed.nonce.hex()[:8]}…, header bound as AAD"))
        wrap_desc = ("RSA-OAEP SHA-256/MGF1 (2048-bit)" if sealed.wrapped_key
                     else "four textbook RSA blocks (WEAK 48-bit key)")
        receipt["steps"].append(("AES key wrapped with recipient RSA", wrap_desc))

        try:
            r = _storage("POST", "/records", token=s["token"],
                         json={"sealed": sealed.to_storage_json(), "recipient_login": recipient})
        except requests.RequestException:
            abort(503, "storage unreachable")
        if r.status_code >= 400:
            abort(r.status_code, r.json().get("error", "store failed"))
        body = r.json()
        receipt["steps"].append(("Stored on server (encrypted only)", body.get("status")))
        receipt["receipt_id"] = body.get("receipt_id")

        # refresh controllers list + a new nonce for the next dispatch
        try:
            dr = _storage("GET", "/directory", token=s["token"]).json()
        except (requests.RequestException, ValueError):
            dr = {"entries": []}
        controllers = [e for e in dr.get("entries", []) if e["role"] in CONTROLLER_ROLES]
        session["dispatch_nonce"] = pysecrets.token_hex(8)
        _tour_set("sent_" + recip["role"], recipient)
        return render_template("teacher.html", controllers=controllers,
                               dispatch_nonce=session["dispatch_nonce"], receipt=receipt)

    # ---------- controller inbox / verify ----------
    def _verify_record(s, record_id):
        """Return (status, open_result_or_None, detail). Revalidates on each call.

        Tampered  -> the stored envelope was modified (ciphertext, AAD/header,
                     wrapped key, signature or structure); nothing is released.
        Locked    -> not authorized, or the sender key is missing / changed.
        Unable to verify -> storage unreachable/erroring or unsupported version.
        """
        if not RECORD_ID_RE.match(record_id or ""):
            return "Locked", None, "unknown record"
        try:
            r = _storage("GET", f"/record/{record_id}", token=s["token"])
        except requests.RequestException:
            return "Unable to verify", None, "storage unreachable"
        if r.status_code == 403:
            return "Locked", None, "not authorized for this record"
        if r.status_code != 200:
            return "Unable to verify", None, f"server error {r.status_code}"
        try:
            body = r.json()
            sender = body["sender_login"]
        except (ValueError, KeyError, TypeError):
            return "Unable to verify", None, "malformed server response"
        try:
            sealed = SealedRecord.from_storage_json(body["sealed"])
        except (ValueError, KeyError, TypeError, AttributeError):
            return "Tampered", None, "stored envelope is malformed (modified at rest)"
        if sealed.record_id != record_id:
            return "Tampered", None, "envelope record id does not match the requested record"
        try:
            sender_pub = _pinned_pubkey(s, sender)
        except VerifyError as exc:
            return "Locked", None, str(exc)
        except (requests.RequestException, ValueError):
            return "Unable to verify", None, "storage unreachable while fetching the sender key"
        if "eg" not in sender_pub:
            return "Locked", None, "sender has no signing key"
        try:
            teacher_eg_pub = eg_pub_from_dict(sender_pub["eg"])
        except (ValueError, KeyError, TypeError):
            return "Locked", None, "sender signing key unusable"
        rsa_priv = rsa_priv_from_dict(s["payload"]["rsa_priv"])
        try:
            res = open_record(sealed, recipient_rsa_priv=rsa_priv, teacher_eg_pub=teacher_eg_pub)
            return "Verified", res, sender
        except TamperError as exc:
            return "Tampered", None, str(exc)
        except VerifyError as exc:
            return "Unable to verify", None, str(exc)
        except Exception:   # any unexpected failure: fail closed, never release
            return "Unable to verify", None, "verification could not complete"

    @app.get("/inbox")
    def inbox():
        s = _require()
        if s["role"] not in CONTROLLER_ROLES:
            abort(403)
        storage_error = None
        try:
            rr = _storage("GET", "/records", token=s["token"])
            records = rr.json().get("records", []) if rr.status_code == 200 else []
            if rr.status_code != 200:
                storage_error = f"Storage returned {rr.status_code}; papers cannot be verified right now."
        except (requests.RequestException, ValueError):
            records = []
            storage_error = "Storage service unreachable; papers cannot be verified right now."
        rows = []
        for rec in records:
            status, res, detail = _verify_record(s, rec["record_id"])
            rows.append({"record_id": rec["record_id"], "sender": rec["sender_login"],
                         "alg": rec.get("alg"), "status": status,
                         "filename": res.filename if res else None})
        return render_template("inbox.html", rows=rows, storage_error=storage_error,
                               tamper_command=_tamper_command(s["login"]),
                               statuses={r_["status"] for r_ in rows},
                               weak=(s["role"] == "test_controller"))

    @app.get("/paper/<record_id>")
    def open_paper(record_id):
        s = _require()
        if s["role"] not in CONTROLLER_ROLES:
            abort(403)
        status, res, detail = _verify_record(s, record_id)  # revalidate on open
        if status != "Verified" or res is None:
            # block preview/download on any non-verified status (0 bytes released)
            return render_template("blocked.html", record_id=record_id, status=status, detail=detail), 403
        alg = "four-block" if s["role"] == "test_controller" else "oaep"
        checks = [
            ("Pinned sender key", "fingerprint and key version match the pin"),
            ("AES key decrypted with RSA (using CRT)",
             "four textbook blocks, WEAK 48-bit key" if alg == "four-block" else "RSA-OAEP SHA-256, 2048-bit"),
            ("Paper decrypted with AES-128-GCM", "tag and header AAD authenticated"),
            ("SHA-256 recomputed", "matches the signed digest"),
            ("ElGamal signature valid", "over the paper hash and the dispatch context"),
        ]
        return render_template("paper.html", record_id=record_id,
                               filename=_safe_filename(res.filename),
                               size=len(res.pdf_bytes), digest=res.paper_digest.hex(),
                               checks=checks, preview=pdf_text_preview(res.pdf_bytes))

    @app.get("/paper/<record_id>/download")
    def download_paper(record_id):
        s = _require()
        if s["role"] not in CONTROLLER_ROLES:
            abort(403)
        # must be verified in THIS session (re-verify to avoid stale labels)
        status, res, _ = _verify_record(s, record_id)
        if status != "Verified" or res is None:
            abort(403, "not verified")
        return Response(res.pdf_bytes, mimetype="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{_safe_filename(res.filename)}"',
                                 "Cache-Control": "no-store"})

    # ---------- attacker view ----------
    @app.get("/attacker")
    def attacker():
        s = _require("attacker")
        try:
            feed = _storage("GET", "/attacker/feed", token=s["token"]).json().get("intercepted", [])
        except requests.RequestException:
            feed = []
        return render_template("attacker.html", feed=feed)

    @app.post("/attacker/break/<int:row>")
    def attacker_break(row):
        s = _require("attacker")
        try:
            rr = _storage("GET", f"/attacker/record/{row}", token=s["token"])
            rec = rr.json()["record"] if rr.status_code == 200 else None
        except (requests.RequestException, KeyError, ValueError):
            rec = None
        if rec is None:
            abort(404)
        job_id = uuid.uuid4().hex
        with _JOBS_LOCK:
            running = sum(1 for j in _JOBS.values()
                          if j["owner"] == s["login"] and j["status"] == "running")
            if running >= MAX_JOBS_PER_ATTACKER:
                return jsonify(error="too many attacks running; wait for one to finish"), 429
            _JOBS[job_id] = {"status": "running", "row": row, "kind": None,
                             "result": None, "started": time.time(), "owner": s["login"]}
        t = threading.Thread(target=_run_break_job, args=(job_id, rec), daemon=True)
        t.start()
        return jsonify(job_id=job_id, status="running")

    def _own_job(s, job_id):
        """Jobs are bound to the attacker login that started them (no IDOR)."""
        if not JOB_ID_RE.match(job_id or ""):
            abort(404)
        job = _JOBS.get(job_id)
        if not job or not hmac.compare_digest(job["owner"], s["login"]):
            abort(404)
        return job

    @app.get("/attacker/job/<job_id>")
    def attacker_job(job_id):
        s = _require("attacker")
        with _JOBS_LOCK:
            job = _own_job(s, job_id)
            out = {k: v for k, v in job.items() if k not in ("paper_bytes", "owner")}
        return jsonify(out)

    @app.get("/attacker/job/<job_id>/paper")
    def attacker_job_paper(job_id):
        s = _require("attacker")
        with _JOBS_LOCK:
            job = _own_job(s, job_id)
            if not job.get("paper_bytes"):
                abort(404)
            data = job["paper_bytes"]
        return Response(data, mimetype="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="recovered.pdf"',
                                 "Cache-Control": "no-store"})

    @app.get("/favicon.ico")
    def favicon():
        # browsers request this path on their own; serve the SVG icon (no 404 noise)
        return app.send_static_file("img/favicon.svg")

    @app.get("/health")
    def health():
        return jsonify(status="ok", service="client")

    return app


# ---------------------------------------------------------------------------
# attacker job worker (module-level so threads can see it)
# ---------------------------------------------------------------------------
def _run_break_job(job_id, rec):
    try:
        n = int(rec["recipient_public_key"]["n"])
        e = int(rec["recipient_public_key"]["e"])
        paper = rec["encrypted_paper"]
        # Reconstruct the AES-GCM associated data from the public framing the
        # attacker intercepted (record id, version, alg, key ids). These cross
        # the wire in the clear, so the attacker legitimately has them; using
        # them means a correctly-recovered key decrypts the real paper, a true
        # end-to-end break rather than a staged one.
        from .envelope import canonical_aad
        fr = rec.get("framing") or {}
        aad = canonical_aad(fr.get("record_id", ""), fr.get("version", ""),
                            fr.get("alg", ""), fr.get("sender_key_id", ""),
                            fr.get("recipient_key_id", "")) if fr else b""
        bundle = {"nonce": bytes.fromhex(paper["nonce_hex"]),
                  "ciphertext": bytes.fromhex(paper["ciphertext_hex"]),
                  "tag": bytes.fromhex(paper["tag_hex"]), "aad": aad}
        if rec.get("is_weak_test_key"):
            blocks = [int(b) for b in rec["encrypted_key_blocks"]]
            res = factor_toy_semiprime(n, e, blocks, bundle)
            # The decrypted bytes are the inner envelope payload (the attacker now
            # holds everything inside it). Extract the actual PDF for download; if
            # the payload isn't an envelope (e.g. a raw-sealed fixture), keep it.
            pdf_for_download = res.recovered_paper
            if res.recovered_paper:
                try:
                    from .envelope import InnerPayload
                    pdf_for_download = InnerPayload.decode(res.recovered_paper).pdf_bytes
                except Exception:
                    pdf_for_download = res.recovered_paper
            pub = res.to_public_dict()
            if pdf_for_download is not None:
                pub["recovered_pdf_len"] = len(pdf_for_download)
                # show the recovered paper ON SCREEN (text extracted in memory)
                pub["recovered_text"] = pdf_text_preview(pdf_for_download, limit=1200)
            with _JOBS_LOCK:
                job = _JOBS[job_id]
                job["kind"] = "toy"
                job["status"] = "done"
                job["result"] = pub
                job["table_row"] = res.table_row()
                if pdf_for_download:
                    job["paper_bytes"] = pdf_for_download
        else:
            res = benchmark_2048_semiprime(n, time_limit_s=REAL_BENCH_SECONDS)
            with _JOBS_LOCK:
                job = _JOBS[job_id]
                job["kind"] = "real"
                job["status"] = "done"
                job["result"] = res.to_public_dict()
                job["table_row"] = res.table_row()
    except Exception as exc:  # pragma: no cover
        with _JOBS_LOCK:
            _JOBS[job_id]["status"] = "error"
            _JOBS[job_id]["result"] = {"error": str(exc)}


def _synthetic_pdf(sender_name: str, recipient: str) -> bytes:
    """The built-in synthetic sample paper. No real exam material."""
    return build_text_pdf([
        "SecureExam SYNTHETIC question paper",
        f"From: {sender_name}",
        f"To: {recipient}",
        "Q1. State the Chinese Remainder Theorem.",
        "Q2. Why is 48-bit RSA unsafe?",
    ])


app = create_app()

if __name__ == "__main__":
    # Python's HTTP server looks up this machine's network name before it starts
    # listening, which can take many seconds on macOS. Loopback needs no name.
    import socket
    socket.getfqdn = lambda name="": name or "localhost"
    if os.environ.get("SECUREEXAM_QUIET"):   # the launcher hides per-request lines
        import logging
        logging.getLogger("werkzeug").setLevel(logging.ERROR)
    app.run(host="127.0.0.1", port=CLIENT_PORT, debug=False)
