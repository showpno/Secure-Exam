"""
Reset SecureExam to the four ready-made demo accounts.

    python scripts/reset_demo.py            # fresh demo accounts
    python scripts/reset_demo.py --empty    # no accounts at all

Stop SecureExam first. All accounts and papers are deleted. The demo accounts
are then created through the application's real registration pages: real RSA
and ElGamal keys, Argon2id-encrypted key bundles, and (after one verified paper
per controller) real sender-key pins. The rehearsal papers are removed again, so
both inboxes start empty.

Data locations follow SECUREEXAM_DB and SECUREEXAM_PROFILES when set.
"""
import argparse
import logging
import os
import re
import shutil
import socket
import sqlite3
import sys
import threading

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _busy(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _remove_data(db: str, profiles: str) -> None:
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(db + suffix):
            os.remove(db + suffix)
    if not os.path.isdir(profiles):
        return
    for name in os.listdir(profiles):        # only what SecureExam itself creates
        path = os.path.join(profiles, name)
        if name == ".demo-accounts":
            os.remove(path)
        elif os.path.isdir(path) and (os.path.exists(os.path.join(path, "bundle.json")) or not os.listdir(path)):
            shutil.rmtree(path)


def seed(db: str, profiles: str) -> None:
    """Create the demo accounts by driving the real app over loopback."""
    storage_port, client_port = _free_port(), _free_port()
    os.environ.update(
        SECUREEXAM_STORAGE_PORT=str(storage_port), SECUREEXAM_CLIENT_PORT=str(client_port),
        SECUREEXAM_DB=db, SECUREEXAM_PROFILES=profiles,
        SECUREEXAM_STORAGE_URL=f"http://127.0.0.1:{storage_port}")
    import requests
    from werkzeug.serving import make_server
    from client import app as client_app, demo
    from storage import app as storage_app
    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    servers = [make_server("127.0.0.1", storage_port, storage_app.create_app(db), threaded=True),
               make_server("127.0.0.1", client_port, client_app.create_app(), threaded=True)]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{client_port}"

    def session():
        s = requests.Session()
        s.trust_env = False
        return s

    def field(html, name):
        return re.search(rf'name="{name}" value="([0-9a-f]+)"', html).group(1)

    def sign_in(login):
        s = session()
        token = field(s.get(base + "/login").text, "csrf_token")
        r = s.post(base + "/login", data={"csrf_token": token, "login": login, "password": demo.DEMO_PASSPHRASE})
        if r.url.endswith("/login"):
            raise RuntimeError(f"sign-in failed for {login}")
        return s

    try:
        for login, role, full_name in demo.DEMO_ACCOUNTS:
            s = session()
            token = field(s.get(base + "/register").text, "csrf_token")
            r = s.post(base + "/register", data={
                "csrf_token": token, "full_name": full_name, "login": login, "role": role,
                "password": demo.DEMO_PASSPHRASE, "confirm": demo.DEMO_PASSPHRASE})
            if "Account created" not in r.text:
                raise RuntimeError(f"registration failed for {login}")
        # one rehearsal paper per controller, so each verifies (and pins) the teacher key
        teacher = sign_in("teacher_demo")
        for recipient in ("exam_controller", "test_controller"):
            html = teacher.get(base + "/teacher/dispatch").text
            r = teacher.post(base + "/teacher/dispatch",
                             data={"csrf_token": field(html, "csrf_token"),
                                   "dispatch_nonce": field(html, "dispatch_nonce"), "recipient": recipient},
                             files={"pdf": ("", b"", "application/pdf")})
            if "Only the encrypted paper is stored" not in r.text:
                raise RuntimeError(f"rehearsal dispatch to {recipient} failed")
            if "pill verified" not in sign_in(recipient).get(base + "/inbox").text:
                raise RuntimeError(f"rehearsal paper did not verify for {recipient}")
    finally:
        for server in servers:
            server.shutdown()

    conn = sqlite3.connect(db)
    conn.execute("DELETE FROM records")
    conn.commit()
    conn.execute("VACUUM")
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.close()
    with open(os.path.join(profiles, demo.MARKER), "w", encoding="ascii") as f:
        f.write("\n".join(login for login, _, _ in demo.DEMO_ACCOUNTS) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser(description="Reset SecureExam to the ready-made demo accounts.")
    ap.add_argument("--empty", action="store_true", help="delete everything and create no accounts")
    args = ap.parse_args()
    db = os.environ.get("SECUREEXAM_DB") or os.path.join(ROOT, "storage", "data", "secureexam.sqlite3")
    profiles = os.environ.get("SECUREEXAM_PROFILES") or os.path.join(ROOT, "client", "profiles")
    for name, default in (("SECUREEXAM_CLIENT_PORT", 5001), ("SECUREEXAM_STORAGE_PORT", 5002)):
        if _busy(int(os.environ.get(name, default))):
            print("ERROR: SecureExam is still running. Stop it with Ctrl+C, then run this again.")
            return 1
    _remove_data(db, profiles)
    if args.empty:
        print("All accounts and papers removed.")
        return 0
    os.makedirs(os.path.dirname(os.path.abspath(db)), exist_ok=True)
    print("Creating the demo accounts (real key generation, a few seconds) ...", flush=True)
    seed(db, profiles)
    from client import demo
    for login, role, _ in demo.DEMO_ACCOUNTS:
        print(f"  {login:17s} {role}")
    print(f"Passphrase for all four: {demo.DEMO_PASSPHRASE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
