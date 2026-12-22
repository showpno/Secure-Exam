"""
The ready-made demo accounts: seeded through the real registration flow into a
temporary directory (never the real runtime data).
"""
import json
import os
import sqlite3
import subprocess
import sys

import pytest
import requests

from client import demo
from client.crypto.keybundle import open_bundle

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


@pytest.fixture(scope="module")
def seeded(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("seed")
    db, profiles = str(tmp / "data" / "s.sqlite3"), str(tmp / "profiles")
    env = dict(os.environ, SECUREEXAM_DB=db, SECUREEXAM_PROFILES=profiles,
               SECUREEXAM_CLIENT_PORT="1", SECUREEXAM_STORAGE_PORT="1")
    r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "reset_demo.py")],
                       env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    return {"db": db, "profiles": profiles, "env": env}


def test_four_accounts_with_the_right_keys(seeded):
    bits = {}
    for login, role, _ in demo.DEMO_ACCOUNTS:
        payload = open_bundle(os.path.join(seeded["profiles"], login, "bundle.json"), demo.DEMO_PASSPHRASE)
        assert payload["role"] == role
        bits[login] = int(payload["rsa_priv"]["n"]).bit_length() if "rsa_priv" in payload else None
        assert ("eg_priv" in payload) == (role == "teacher")
    assert bits["teacher_demo"] == bits["exam_controller"] == 2048
    assert bits["test_controller"] <= 48 and bits["attacker_demo"] is None


def test_pins_exist_and_inboxes_start_empty(seeded):
    for login in ("exam_controller", "test_controller"):
        with open(os.path.join(seeded["profiles"], login, "pins.json"), encoding="utf-8") as f:
            assert "teacher_demo" in json.load(f)["pins"]
    conn = sqlite3.connect(seeded["db"])
    assert conn.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 4
    conn.close()
    assert not os.path.exists(seeded["db"] + "-wal")


def test_sign_in_page_lists_them_only_when_installed(seeded, live, monkeypatch):
    base = live["client"]
    assert demo.DEMO_PASSPHRASE not in requests.get(base + "/login").text
    monkeypatch.setattr(live["capp"], "PROFILES_DIR", seeded["profiles"])
    page = requests.get(base + "/login").text
    assert "Ready-to-use demo accounts" in page and demo.DEMO_PASSPHRASE in page
    for login, _, _ in demo.DEMO_ACCOUNTS:
        assert f">{login}</span>" in page


def test_reset_empty_removes_accounts(seeded, tmp_path):
    import shutil
    profiles = str(tmp_path / "profiles")
    shutil.copytree(seeded["profiles"], profiles)
    db = str(tmp_path / "s.sqlite3")
    shutil.copy(seeded["db"], db)
    env = dict(seeded["env"], SECUREEXAM_DB=db, SECUREEXAM_PROFILES=profiles)
    r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "reset_demo.py"), "--empty"],
                       env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and os.listdir(profiles) == [] and not os.path.exists(db)
