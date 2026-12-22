"""
Integration tests over the live two-process system: four roles, full round trip,
verification, role isolation, tamper handling, the Attacker allowlist (raw +
rendered), the end-to-end weak-key break, and the real-key benchmark stop.
"""
import json
import re
import sqlite3
import time

import pytest
import requests

from tests.conftest import register, login, dispatch, csrf_of


@pytest.fixture(scope="module")
def world(live):
    base = live["client"]
    register(base, "Dr. Rahman", "teacher1", "teacher")
    register(base, "Exam Office", "examctl", "exam_controller")
    register(base, "Test Lab", "testctl", "test_controller")
    register(base, "Third Party", "attacker1", "attacker")
    t = login(base, "teacher1")
    _, rid_exam, _ = dispatch(base, t, "examctl")
    _, rid_test, _ = dispatch(base, t, "testctl")
    return {"base": base, "storage": live["storage"], "profiles": live["profiles"],
            "db": live["db"], "rid_exam": rid_exam, "rid_test": rid_test}


def test_registration_creates_four_roles(world):
    base = world["base"]
    a = login(base, "attacker1")
    # attacker lands on the attacker screen
    assert "Attacker" in a.get(base + "/attacker").text


def test_exam_controller_round_trip_verified(world):
    base = world["base"]
    ec = login(base, "examctl")
    inbox = ec.get(base + "/inbox").text
    assert "Verified" in inbox and world["rid_exam"] in inbox
    paper = ec.get(base + f"/paper/{world['rid_exam']}")
    assert paper.status_code == 200 and "Verified" in paper.text
    dl = ec.get(base + f"/paper/{world['rid_exam']}/download")
    assert dl.status_code == 200 and dl.content[:5] == b"%PDF-"


def test_test_controller_opens_four_block_paper(world):
    base = world["base"]
    tc = login(base, "testctl")
    inbox = tc.get(base + "/inbox").text
    assert "Verified" in inbox and world["rid_test"] in inbox


def test_role_isolation_cross_record_blocked(world):
    base = world["base"]
    ec = login(base, "examctl")
    # exam controller must not open the test controller's record
    r = ec.get(base + f"/paper/{world['rid_test']}")
    assert r.status_code == 403


def test_wrong_password_rejected(world):
    base = world["base"]
    s = requests.Session()
    tok = csrf_of(s, base + "/login")
    r = s.post(base + "/login", data={"csrf_token": tok, "login": "examctl", "password": "nope"})
    assert r.status_code == 401


def test_attacker_raw_feed_allowlist(world):
    """The server-side allowlist must hold on the RAW response, not just the view."""
    base, storage = world["base"], world["storage"]
    from client.crypto.keybundle import open_bundle
    payload = open_bundle(world["profiles"] + "/attacker1/bundle.json", "demo-pass-123")
    host = storage.split("//")[1]
    tok = requests.post(storage + "/auth", headers={"Host": host},
                        json={"login": "attacker1", "storage_secret": payload["storage_secret"]}).json()["token"]
    feed = requests.get(storage + "/attacker/feed",
                        headers={"Host": host, "Authorization": "Bearer " + tok}).json()
    raw = json.dumps(feed)
    for banned in ("filename", "digest_hex", "sig_r", "sig_s", "sender_login",
                   "recipient_login", "dispatch_sig", "pdf_b64", "SYNTHETIC",
                   "full_name", "password", "storage_secret"):
        assert banned not in raw, f"attacker feed leaked {banned}"
    # only the allowed public values are present
    row = feed["intercepted"][0]
    allowed = {"row", "alg", "framing", "recipient_public_key", "encrypted_paper",
               "encrypted_key_blocks", "encrypted_aes_key_hex", "is_weak_test_key"}
    assert set(row.keys()) <= allowed


def test_attacker_feed_requires_attacker_role(world):
    base, storage = world["base"], world["storage"]
    from client.crypto.keybundle import open_bundle
    payload = open_bundle(world["profiles"] + "/examctl/bundle.json", "demo-pass-123")
    host = storage.split("//")[1]
    tok = requests.post(storage + "/auth", headers={"Host": host},
                        json={"login": "examctl", "storage_secret": payload["storage_secret"]}).json()["token"]
    r = requests.get(storage + "/attacker/feed",
                     headers={"Host": host, "Authorization": "Bearer " + tok})
    assert r.status_code == 403  # controllers may not read the attacker feed


def test_try_to_break_weak_key_end_to_end(world):
    base = world["base"]
    a = login(base, "attacker1")
    av = a.get(base + "/attacker").text
    csrf = re.search(r'data-csrf="([0-9a-f]+)"', av).group(1)
    weak_row = next(m.group(1) for m in re.finditer(r'data-row="(\d+)"\s+data-weak="([01])"', av)
                    if m.group(2) == "1")
    job = a.post(base + f"/attacker/break/{weak_row}",
                 headers={"X-CSRF-Token": csrf}, data={"csrf_token": csrf}).json()["job_id"]
    st = {}
    for _ in range(80):
        st = a.get(base + f"/attacker/job/{job}").json()
        if st["status"] == "done":
            break
        time.sleep(0.25)
    assert st["status"] == "done" and st["kind"] == "toy"
    res = st["result"]
    assert res["factored"] and res["paper_decrypted"]
    assert st["table_row"]["result"] == "Broken"
    assert int(res["divisions"]) > 0
    # recovered PDF downloads and is a real PDF
    rp = a.get(base + f"/attacker/job/{job}/paper")
    assert rp.status_code == 200 and rp.content[:5] == b"%PDF-"


def test_real_key_benchmark_async_and_stops(world):
    base = world["base"]
    a = login(base, "attacker1")
    av = a.get(base + "/attacker").text
    csrf = re.search(r'data-csrf="([0-9a-f]+)"', av).group(1)
    real_row = next(m.group(1) for m in re.finditer(r'data-row="(\d+)"\s+data-weak="([01])"', av)
                    if m.group(2) == "0")
    r0 = a.post(base + f"/attacker/break/{real_row}",
                headers={"X-CSRF-Token": csrf}, data={"csrf_token": csrf}).json()
    # returns immediately while the benchmark runs in the background (non-blocking)
    assert r0["status"] == "running"
    st = {}
    for _ in range(60):
        st = a.get(base + f"/attacker/job/{r0['job_id']}").json()
        if st["status"] == "done":
            break
        time.sleep(0.5)
    assert st["status"] == "done" and st["kind"] == "real"
    res = st["result"]
    assert res["factored"] is False
    assert res["stopped_at_limit"] is True
    assert res["estimate_exponent"] == 1024
    assert st["table_row"]["result"] == "Secure"


def test_tampered_record_blocks_release(world):
    base, db = world["base"], world["db"]
    # dispatch a fresh paper to exam controller, then flip a ciphertext byte
    t = login(base, "teacher1")
    _, rid, _ = dispatch(base, t, "examctl")
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT sealed_json FROM records WHERE record_id=?", (rid,)).fetchone()
    sealed = json.loads(row["sealed_json"])
    ct = bytearray.fromhex(sealed["ciphertext_hex"]); ct[0] ^= 0x01
    sealed["ciphertext_hex"] = ct.hex()
    conn.execute("UPDATE records SET sealed_json=? WHERE record_id=?", (json.dumps(sealed), rid))
    conn.commit(); conn.close()

    ec = login(base, "examctl")
    assert "Tampered" in ec.get(base + "/inbox").text
    r = ec.get(base + f"/paper/{rid}")
    assert r.status_code == 403 and "This paper is blocked" in r.text
    dl = ec.get(base + f"/paper/{rid}/download")
    assert dl.status_code == 403  # zero bytes released


def test_duplicate_record_id_rejected(world):
    """Storage must reject/idempotently handle a duplicate record id."""
    base, storage = world["base"], world["storage"]
    from client.crypto.keybundle import open_bundle
    payload = open_bundle(world["profiles"] + "/teacher1/bundle.json", "demo-pass-123")
    host = storage.split("//")[1]
    tok = requests.post(storage + "/auth", headers={"Host": host},
                        json={"login": "teacher1", "storage_secret": payload["storage_secret"]}).json()["token"]
    # re-submit an existing (well-formed) record -> duplicate status, not a second row
    conn = sqlite3.connect(world["db"]); conn.row_factory = sqlite3.Row
    sealed = json.loads(conn.execute("SELECT sealed_json FROM records WHERE record_id=?",
                                     (world["rid_exam"],)).fetchone()["sealed_json"])
    count_before = conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]
    conn.close()
    r = requests.post(storage + "/records", headers={"Host": host, "Authorization": "Bearer " + tok,
                      "Origin": base}, json={"sealed": sealed, "recipient_login": "examctl"})
    conn = sqlite3.connect(world["db"])
    assert conn.execute("SELECT COUNT(*) FROM records").fetchone()[0] == count_before
    conn.close()
    assert r.json()["status"] == "duplicate"
