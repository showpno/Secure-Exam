"""
Shared fixtures for the integration tests: boot the storage service and the
client app on loopback test ports in background threads, with throwaway temp
DB + profile directories, then drive them over HTTP like a browser.
"""
import os
import re
import socket
import threading
import time

import pytest
import requests
from werkzeug.serving import make_server


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _Server:
    def __init__(self, app, port):
        self.srv = make_server("127.0.0.1", port, app, threaded=True)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.srv.shutdown()


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    storage_port = _free_port()
    client_port = _free_port()
    data = tmp_path_factory.mktemp("data")
    db_path = str(data / "secureexam.sqlite3")
    profiles = str(data / "profiles")

    # Configure both apps via env before importing them fresh.
    os.environ["SECUREEXAM_STORAGE_PORT"] = str(storage_port)
    os.environ["SECUREEXAM_CLIENT_PORT"] = str(client_port)
    os.environ["SECUREEXAM_DB"] = db_path
    os.environ["SECUREEXAM_PROFILES"] = profiles
    os.environ["SECUREEXAM_STORAGE_URL"] = f"http://127.0.0.1:{storage_port}"
    os.environ["SECUREEXAM_REAL_BENCH_SECONDS"] = "2"  # short real-key bound for CI

    # Import after env is set so module-level constants pick it up.
    import importlib
    import storage.db as sdb
    import storage.app as sapp
    import client.app as capp
    importlib.reload(sdb)
    importlib.reload(sapp)
    importlib.reload(capp)

    storage_app = sapp.create_app(db_path)
    client_app = capp.create_app()

    s1 = _Server(storage_app, storage_port)
    s2 = _Server(client_app, client_port)
    s1.start(); s2.start()

    base_client = f"http://127.0.0.1:{client_port}"
    base_storage = f"http://127.0.0.1:{storage_port}"
    # wait for health
    for _ in range(50):
        try:
            if requests.get(base_client + "/health", timeout=1).status_code == 200:
                break
        except requests.RequestException:
            time.sleep(0.1)

    yield {"client": base_client, "storage": base_storage,
           "profiles": profiles, "db": db_path, "capp": capp, "sapp": sapp}

    s1.stop(); s2.stop()


# ---- helpers available to tests ----
def csrf_of(sess, url):
    html = sess.get(url).text
    return re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)


def register(base, full_name, login, role, pw="demo-pass-123"):
    s = requests.Session()
    tok = csrf_of(s, base + "/register")
    r = s.post(base + "/register", data={
        "csrf_token": tok, "full_name": full_name, "login": login,
        "role": role, "password": pw, "confirm": pw})
    return s, r


def login(base, login_id, pw="demo-pass-123"):
    s = requests.Session()
    tok = csrf_of(s, base + "/login")
    s.post(base + "/login", data={"csrf_token": tok, "login": login_id, "password": pw})
    return s


def dispatch(base, sess, recipient):
    html = sess.get(base + "/teacher/dispatch").text
    tok = re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)
    nonce = re.search(r'name="dispatch_nonce" value="([0-9a-f]+)"', html).group(1)
    r = sess.post(base + "/teacher/dispatch",
                  data={"csrf_token": tok, "dispatch_nonce": nonce, "recipient": recipient},
                  files={"pdf": ("", b"", "application/pdf")})
    rid = re.search(r'(rec-[0-9a-f]+)', r.text)
    return r, (rid.group(1) if rid else None), (tok, nonce)
