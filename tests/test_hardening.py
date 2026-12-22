"""
Hardening tests (final audit): object-level authorization (IDOR), login/path
validation, sealed-record schema checks, the full tamper matrix (ciphertext,
nonce, tag, AAD header fields, wrapped key, key blocks, signatures, corrupt
JSON), missing-key / storage-down classification (never "Tampered"), persisted
key pins, attacker-job ownership, exact Host allowlist, CSRF, file permissions,
ElGamal range boundaries and the in-memory PDF text preview.
"""
import json
import os
import re
import sqlite3
import stat
import time

import pytest
import requests

from tests.conftest import register, login, dispatch, csrf_of


@pytest.fixture(scope="module")
def hw(live):
    base = live["client"]
    register(base, "Teacher One", "teacher1", "teacher")
    register(base, "Teacher Two", "teacher2", "teacher")
    register(base, "Exam Office", "examctl", "exam_controller")
    register(base, "Test Lab", "testctl", "test_controller")
    register(base, "Eve", "attacker1", "attacker")
    register(base, "Mallory", "attacker2", "attacker")
    t1 = login(base, "teacher1")
    ec = login(base, "examctl")
    tc = login(base, "testctl")
    return {**live, "base": base, "t1": t1, "ec": ec, "tc": tc}


def _db(hw):
    c = sqlite3.connect(hw["db"]); c.row_factory = sqlite3.Row
    return c


def _sealed(hw, rid):
    with _db(hw) as c:
        return json.loads(c.execute("SELECT sealed_json FROM records WHERE record_id=?",
                                    (rid,)).fetchone()["sealed_json"])


def _put_raw(hw, rid, text):
    c = _db(hw)
    c.execute("UPDATE records SET sealed_json=? WHERE record_id=?", (text, rid))
    c.commit(); c.close()


def _storage_token(hw, login_id, pw="demo-pass-123"):
    from client.crypto.keybundle import open_bundle
    payload = open_bundle(os.path.join(hw["profiles"], login_id, "bundle.json"), pw)
    host = hw["storage"].split("//")[1]
    r = requests.post(hw["storage"] + "/auth", headers={"Host": host},
                      json={"login": login_id, "storage_secret": payload["storage_secret"]})
    return r.json()["token"], host


# ---------------------------------------------------------------- storage authz
def test_directory_and_pubkey_require_token(hw):
    host = hw["storage"].split("//")[1]
    assert requests.get(hw["storage"] + "/directory", headers={"Host": host}).status_code == 401
    assert requests.get(hw["storage"] + "/pubkey/teacher1", headers={"Host": host}).status_code == 401
    tok, _ = _storage_token(hw, "attacker1")
    r = requests.get(hw["storage"] + "/pubkey/teacher1",
                     headers={"Host": host, "Authorization": "Bearer " + tok})
    assert r.status_code == 200 and r.json()["role"] == "teacher"


def test_storage_rejects_bad_host(hw):
    assert requests.get(hw["storage"] + "/health", headers={"Host": "evil.example:80"}).status_code == 400


def test_storage_session_expires(hw):
    tok, host = _storage_token(hw, "examctl")
    sapp = hw["sapp"]
    old = sapp._SESSION_TTL
    sapp._SESSION_TTL = -1
    try:
        r = requests.get(hw["storage"] + "/records", headers={"Host": host, "Authorization": "Bearer " + tok})
        assert r.status_code == 401
    finally:
        sapp._SESSION_TTL = old


@pytest.mark.parametrize("bad", ["../etc", "a/b", "ab", "x" * 33, ".hidden", "a b", "a\\b", "..", ""])
def test_invalid_login_rejected_everywhere(hw, bad):
    host = hw["storage"].split("//")[1]
    r = requests.post(hw["storage"] + "/register", headers={"Host": host},
                      json={"login": bad, "role": "attacker", "storage_secret": "x" * 20})
    assert r.status_code == 400
    _, rc = register(hw["base"], "Path Test", bad, "attacker")
    assert rc.status_code == 400
    # nothing was created outside (or inside) the profiles directory
    parent = os.path.dirname(os.path.realpath(hw["profiles"]))
    assert not os.path.exists(os.path.join(parent, "etc", "bundle.json"))
    assert sorted(os.listdir(hw["profiles"])) == sorted(
        ["teacher1", "teacher2", "examctl", "testctl", "attacker1", "attacker2"])


def test_storage_rejects_malformed_sealed_record(hw):
    tok, host = _storage_token(hw, "teacher1")
    junk = {"record_id": "rec-0123456789ab", "version": "1", "alg": "x",
            "sender_key_id": "s", "recipient_key_id": "r", "nonce_hex": "00",
            "ciphertext_hex": "00", "tag_hex": "00", "wrapped_key_hex": "00", "key_blocks": None,
            "dispatch_sig_r": "1", "dispatch_sig_s": "1", "dispatch_digest_hex": "00"}
    r = requests.post(hw["storage"] + "/records", headers={"Host": host, "Authorization": "Bearer " + tok},
                      json={"sealed": junk, "recipient_login": "examctl"})
    assert r.status_code == 400 and "malformed" in r.json()["error"]


def test_storage_rejects_non_controller_recipient(hw):
    _, rid, _ = dispatch(hw["base"], hw["t1"], "examctl")
    sealed = _sealed(hw, rid)
    sealed["record_id"] = "rec-" + "f" * 12
    tok, host = _storage_token(hw, "teacher1")
    for recip in ("teacher2", "attacker1"):
        r = requests.post(hw["storage"] + "/records",
                          headers={"Host": host, "Authorization": "Bearer " + tok},
                          json={"sealed": sealed, "recipient_login": recip})
        assert r.status_code == 400, recip
    # and only teachers may store at all
    tok_c, _ = _storage_token(hw, "examctl")
    r = requests.post(hw["storage"] + "/records", headers={"Host": host, "Authorization": "Bearer " + tok_c},
                      json={"sealed": sealed, "recipient_login": "examctl"})
    assert r.status_code == 403


def test_client_dispatch_to_non_controller_refused(hw):
    t = hw["t1"]
    html = t.get(hw["base"] + "/teacher/dispatch").text
    assert "teacher2" not in html and "attacker1" not in html   # not offered
    assert "weak 48-bit" in html                                 # weak key labelled
    tok = re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)
    nonce = re.search(r'name="dispatch_nonce" value="([0-9a-f]+)"', html).group(1)
    r = t.post(hw["base"] + "/teacher/dispatch",
               data={"csrf_token": tok, "dispatch_nonce": nonce, "recipient": "teacher2"},
               files={"pdf": ("", b"", "application/pdf")})
    assert r.status_code == 400


def test_dispatch_nonce_prevents_replay(hw):
    t = hw["t1"]
    r, rid, (tok, nonce) = dispatch(hw["base"], t, "examctl")
    assert rid
    again = t.post(hw["base"] + "/teacher/dispatch",
                   data={"csrf_token": tok, "dispatch_nonce": nonce, "recipient": "examctl"},
                   files={"pdf": ("", b"", "application/pdf")})
    assert again.status_code == 400


def test_receipt_shows_real_signature_and_aes_details(hw):
    r, rid, _ = dispatch(hw["base"], hw["t1"], "examctl")
    assert re.search(r"r=\d{6,}… s=\d{6,}…", r.text)
    assert "96-bit nonce" in r.text and "AAD" in r.text and "RCPT-" + rid in r.text


def test_uploaded_filename_is_sanitized(hw):
    t = hw["t1"]
    html = t.get(hw["base"] + "/teacher/dispatch").text
    tok = re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)
    nonce = re.search(r'name="dispatch_nonce" value="([0-9a-f]+)"', html).group(1)
    pdf = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF"
    r = t.post(hw["base"] + "/teacher/dispatch",
               data={"csrf_token": tok, "dispatch_nonce": nonce, "recipient": "examctl"},
               files={"pdf": ('../../x"\r\nSet-Cookie: a=b.pdf', pdf, "application/pdf")})
    rid = re.search(r"(rec-[0-9a-f]{12})", r.text).group(1)
    dl = hw["ec"].get(hw["base"] + f"/paper/{rid}/download")
    assert dl.status_code == 200 and dl.content == pdf
    cd = dl.headers["Content-Disposition"]
    assert "\r" not in cd and "\n" not in cd and ".." not in cd and "/" not in cd
    assert "Set-Cookie" not in dl.headers


def test_upload_must_be_pdf_and_capped(hw):
    t = hw["t1"]
    for payload, code in ((b"MZ\x90\x00 not a pdf", 400),
                          (b"%PDF-" + b"0" * (5 * 1024 * 1024), 413)):
        html = t.get(hw["base"] + "/teacher/dispatch").text
        tok = re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)
        nonce = re.search(r'name="dispatch_nonce" value="([0-9a-f]+)"', html).group(1)
        r = t.post(hw["base"] + "/teacher/dispatch",
                   data={"csrf_token": tok, "dispatch_nonce": nonce, "recipient": "examctl"},
                   files={"pdf": ("p.pdf", payload, "application/pdf")})
        assert r.status_code == code


# ----------------------------------------------------------------- IDOR
def test_cross_controller_idor_blocked(hw):
    _, rid, _ = dispatch(hw["base"], hw["t1"], "examctl")
    tok, host = _storage_token(hw, "testctl")
    r = requests.get(hw["storage"] + f"/record/{rid}", headers={"Host": host, "Authorization": "Bearer " + tok})
    assert r.status_code == 403
    page = hw["tc"].get(hw["base"] + f"/paper/{rid}")
    assert page.status_code == 403 and "Locked" in page.text and "Tampered" not in page.text
    assert hw["tc"].get(hw["base"] + f"/paper/{rid}/download").status_code == 403
    # a teacher or attacker cannot use the controller routes at all
    assert hw["t1"].get(hw["base"] + f"/paper/{rid}").status_code == 403
    # and the record does not appear in the other controller's list
    assert rid not in hw["tc"].get(hw["base"] + "/inbox").text


def test_record_id_path_injection_is_not_forwarded(hw):
    for bad in ("..%2F..%2Fattacker%2Ffeed", "rec-zz", "rec-0123456789ab%3Fx%3D1"):
        r = hw["ec"].get(hw["base"] + f"/paper/{bad}")
        assert r.status_code in (403, 404)
        assert "intercepted" not in r.text


# ----------------------------------------------------------- tamper matrix
def _flip_hex(h, i=0):
    b = bytearray.fromhex(h); b[i] ^= 0x01; return b.hex()


TAMPERS = {
    "ciphertext": lambda s: s.update(ciphertext_hex=_flip_hex(s["ciphertext_hex"], 5)),
    "nonce": lambda s: s.update(nonce_hex=_flip_hex(s["nonce_hex"])),
    "tag": lambda s: s.update(tag_hex=_flip_hex(s["tag_hex"], 15)),
    "aad_record_id": lambda s: s.update(record_id="rec-" + "0" * 12),
    "aad_sender_key_id": lambda s: s.update(sender_key_id="eg-" + "0" * 16),
    "aad_recipient_key_id": lambda s: s.update(recipient_key_id="rsa-" + "0" * 16),
    "aad_alg_swapped": lambda s: s.update(alg="rsa-4block-textbook+aesgcm"),
    "aad_alg_unknown": lambda s: s.update(alg="rsa-none"),
    "wrapped_key_flip": lambda s: s.update(wrapped_key_hex=_flip_hex(s["wrapped_key_hex"], 100)),
    "wrapped_key_removed": lambda s: s.update(wrapped_key_hex=None),
    "dispatch_sig_r": lambda s: s.update(dispatch_sig_r=str(int(s["dispatch_sig_r"]) + 1)),
    "dispatch_sig_s": lambda s: s.update(dispatch_sig_s=str(int(s["dispatch_sig_s"]) + 1)),
    "dispatch_sig_zero": lambda s: s.update(dispatch_sig_r="0"),
    "dispatch_digest": lambda s: s.update(dispatch_digest_hex=_flip_hex(s["dispatch_digest_hex"])),
    "field_deleted": lambda s: s.pop("tag_hex"),
    "bad_hex": lambda s: s.update(ciphertext_hex="zz" + s["ciphertext_hex"][2:]),
}


@pytest.mark.parametrize("name", sorted(TAMPERS))
def test_tamper_matrix_oaep_is_tampered_and_releases_nothing(hw, name):
    _, rid, _ = dispatch(hw["base"], hw["t1"], "examctl")
    sealed = _sealed(hw, rid)
    TAMPERS[name](sealed)
    _put_raw(hw, rid, json.dumps(sealed))
    ec = hw["ec"]
    page = ec.get(hw["base"] + f"/paper/{rid}")
    assert page.status_code == 403
    assert "Tampered" in page.text and "%PDF" not in page.text
    dl = ec.get(hw["base"] + f"/paper/{rid}/download")
    assert dl.status_code == 403 and b"%PDF" not in dl.content


def test_corrupt_json_at_rest_is_tampered(hw):
    _, rid, _ = dispatch(hw["base"], hw["t1"], "examctl")
    _put_raw(hw, rid, "{not json")
    page = hw["ec"].get(hw["base"] + f"/paper/{rid}")
    assert page.status_code == 403 and "Tampered" in page.text
    assert "Tampered" in hw["ec"].get(hw["base"] + "/inbox").text


@pytest.mark.parametrize("how", ["block_changed", "block_removed", "blocks_reordered"])
def test_tamper_four_block_key(hw, how):
    _, rid, _ = dispatch(hw["base"], hw["t1"], "testctl")
    sealed = _sealed(hw, rid)
    kb = sealed["key_blocks"]
    if how == "block_changed":
        kb[2] = str(int(kb[2]) + 1)
    elif how == "block_removed":
        sealed["key_blocks"] = None
    else:
        kb[0], kb[1] = kb[1], kb[0]
    _put_raw(hw, rid, json.dumps(sealed))
    page = hw["tc"].get(hw["base"] + f"/paper/{rid}")
    assert page.status_code == 403 and "Tampered" in page.text
    assert hw["tc"].get(hw["base"] + f"/paper/{rid}/download").status_code == 403


# ------------------------------------------- availability is never "Tampered"
def test_storage_down_is_unable_to_verify_not_tampered(hw):
    _, rid, _ = dispatch(hw["base"], hw["t1"], "examctl")
    capp = hw["capp"]
    old = capp.STORAGE_URL
    capp.STORAGE_URL = "http://127.0.0.1:9"   # nothing listens on the discard port
    try:
        page = hw["ec"].get(hw["base"] + f"/paper/{rid}")
        assert page.status_code == 403
        assert "Unable to verify" in page.text and "Tampered" not in page.text
        inbox = hw["ec"].get(hw["base"] + "/inbox").text
        assert "unreachable" in inbox and "not evidence of tampering" in inbox
    finally:
        capp.STORAGE_URL = old


def test_pins_persist_and_key_change_or_removal_locks(hw):
    base = hw["base"]
    t2 = login(base, "teacher2")
    _, rid, _ = dispatch(base, t2, "examctl")
    assert hw["ec"].get(base + f"/paper/{rid}").status_code == 200   # pins teacher2
    pins = os.path.join(hw["profiles"], "examctl", "pins.json")
    assert os.path.exists(pins)
    assert os.name == "nt" or stat.S_IMODE(os.stat(pins).st_mode) == 0o600   # Windows has no POSIX modes
    # sender key fingerprint changes on the server -> Locked (halt), never Tampered
    c = _db(hw)
    c.execute("UPDATE pubkeys SET eg_fpr='ffff' WHERE login='teacher2'"); c.commit()
    page = hw["ec"].get(base + f"/paper/{rid}")
    assert page.status_code == 403 and "Locked" in page.text and "Tampered" not in page.text
    # a brand-new session still enforces the persisted pin
    ec2 = login(base, "examctl")
    page = ec2.get(base + f"/paper/{rid}")
    assert page.status_code == 403 and "pinned key changed" in page.text
    # key version bump is also a halt
    c.execute("UPDATE pubkeys SET eg_fpr=(SELECT eg_fpr FROM pubkeys WHERE login='teacher1'), "
              "key_version=2 WHERE login='teacher2'"); c.commit()
    assert "Locked" in ec2.get(base + f"/paper/{rid}").text
    # sender key missing entirely -> Locked
    c.execute("DELETE FROM pubkeys WHERE login='teacher2'"); c.commit(); c.close()
    page = ec2.get(base + f"/paper/{rid}")
    assert page.status_code == 403 and "Locked" in page.text and "Tampered" not in page.text


def test_tampered_pin_file_fails_closed(hw):
    base = hw["base"]
    _, rid, _ = dispatch(base, hw["t1"], "examctl")
    assert hw["ec"].get(base + f"/paper/{rid}").status_code == 200
    pins = os.path.join(hw["profiles"], "examctl", "pins.json")
    original = open(pins, encoding="utf-8").read()
    doc = json.loads(original)
    doc["pins"]["teacher1"][0] = "0" * 16           # attacker rewrites a pin locally
    with open(pins, "w", encoding="utf-8") as f:
        json.dump(doc, f)
    try:
        ec3 = login(base, "examctl")
        page = ec3.get(base + f"/paper/{rid}")
        assert page.status_code == 403 and "Locked" in page.text and "integrity" in page.text
    finally:
        with open(pins, "w", encoding="utf-8") as f:
            f.write(original)


# -------------------------------------------------------------- verified view
def test_verified_paper_shows_checks_and_text_on_screen(hw):
    _, rid, _ = dispatch(hw["base"], hw["t1"], "examctl")
    page = hw["ec"].get(hw["base"] + f"/paper/{rid}")
    assert page.status_code == 200 and "Verified" in page.text
    for step in ("AES key decrypted with RSA (using CRT)", "Paper decrypted with AES-128-GCM",
                 "SHA-256 recomputed", "ElGamal signature valid"):
        assert step in page.text
    assert "SYNTHETIC question paper" in page.text


# ---------------------------------------------------------------- attacker
def _start_break(sess, base, row):
    tok = csrf_of(sess, base + "/attacker")
    return sess.post(base + f"/attacker/break/{row}", data={"csrf_token": tok},
                     headers={"X-CSRF-Token": tok})


def _weak_row(sess, base):
    html = sess.get(base + "/attacker").text
    rows = re.findall(r'data-row="(\d+)"\s+data-weak="1"', html)
    return max(int(r) for r in rows)   # the most recent (untampered) weak intercept


def test_attacker_job_bound_to_owner_and_shows_recovered_paper(hw):
    base = hw["base"]
    dispatch(base, hw["t1"], "testctl")
    a1 = login(base, "attacker1")
    a2 = login(base, "attacker2")
    row = _weak_row(a1, base)
    r = _start_break(a1, base, row)
    job = r.json()["job_id"]
    # another attacker account cannot read or download someone else's job
    assert a2.get(base + f"/attacker/job/{job}").status_code == 404
    assert a2.get(base + f"/attacker/job/{job}/paper").status_code == 404
    assert a1.get(base + "/attacker/job/../../inbox").status_code in (404, 403)
    for _ in range(200):
        st = a1.get(base + f"/attacker/job/{job}").json()
        if st["status"] != "running":
            break
        time.sleep(0.1)
    assert st["status"] == "done" and "owner" not in st
    res = st["result"]
    assert res["paper_decrypted"] is True
    assert "SYNTHETIC question paper" in res["recovered_text"]
    pdf = a1.get(base + f"/attacker/job/{job}/paper")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-")
    assert a2.get(base + f"/attacker/job/{job}/paper").status_code == 404


def test_attacker_break_unknown_row_404(hw):
    a1 = login(hw["base"], "attacker1")
    assert _start_break(a1, hw["base"], 9999).status_code == 404


def test_attacker_feed_still_allowlisted_after_hardening(hw):
    tok, host = _storage_token(hw, "attacker1")
    feed = requests.get(hw["storage"] + "/attacker/feed",
                        headers={"Host": host, "Authorization": "Bearer " + tok}).text
    for banned in ("teacher1", "teacher2", "examctl", "testctl", "SYNTHETIC", ".pdf",
                   "dispatch_sig", "digest", "sender_login", "recipient_login", "secret",
                   "password", "profiles", "sqlite"):
        assert banned not in feed, banned
    ui = login(hw["base"], "attacker1").get(hw["base"] + "/attacker").text
    for banned in ("teacher1", "teacher2", "examctl", "testctl", "SYNTHETIC", "dispatch_sig"):
        assert banned not in ui.replace("Ref. SE/attacker1", ""), banned


# ------------------------------------------------------------- client guards
def test_client_exact_host_allowlist(hw):
    port = hw["base"].rsplit(":", 1)[1]
    for host in ("127.0.0.1.evil.example", "localhost.evil.example:" + port, "evil.example"):
        assert requests.get(hw["base"] + "/login", headers={"Host": host}).status_code == 400


def test_client_csrf_and_origin(hw):
    s = requests.Session()
    csrf_of(s, hw["base"] + "/login")
    r = s.post(hw["base"] + "/login", data={"csrf_token": "0" * 32, "login": "examctl", "password": "x"})
    assert r.status_code == 400
    tok = csrf_of(s, hw["base"] + "/login")
    r = s.post(hw["base"] + "/login", data={"csrf_token": tok, "login": "examctl", "password": "x"},
               headers={"Origin": "http://evil.example"})
    assert r.status_code == 403


def test_security_headers(hw):
    r = requests.get(hw["base"] + "/login")
    csp = r.headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp and "script-src 'self'" in csp and "unsafe-inline" not in csp
    assert r.headers["Cache-Control"] == "no-store"
    assert r.headers["X-Frame-Options"] == "DENY"


def test_bundle_and_profile_permissions(hw):
    d = os.path.join(hw["profiles"], "teacher1")
    assert os.name == "nt" or stat.S_IMODE(os.stat(d).st_mode) == 0o700   # Windows has no POSIX modes
    assert os.name == "nt" or stat.S_IMODE(os.stat(os.path.join(d, "bundle.json")).st_mode) == 0o600   # Windows has no POSIX modes
    assert not [f for f in os.listdir(d) if ".tmp-" in f]


# ------------------------------------------------------------------- units
def test_elgamal_range_boundaries():
    from client.crypto.elgamal import generate_elgamal_keypair, sign, verify, ElGamalSignature
    from client.crypto.digest import sha256_bytes
    k = generate_elgamal_keypair()
    pub = k.public(); p = pub.params.p
    d = sha256_bytes(b"x")
    good = sign(d, k)
    assert verify(d, good, pub)
    for r, s_ in ((0, good.s), (p, good.s), (p + good.r, good.s), (-good.r, good.s),
                  (good.r, 0), (good.r, p - 1), (good.r, good.s + (p - 1)), (good.r, -good.s)):
        assert verify(d, ElGamalSignature(r=r, s=s_), pub) is False


def test_pdf_text_preview_is_bounded_and_safe():
    from client.pdfpreview import pdf_text_preview
    import zlib
    raw = b"BT (Hello \\(world\\)) Tj [(A) -20 (B)] TJ ET"
    comp = zlib.compress(raw)
    pdf = (b"%PDF-1.4\n4 0 obj<</Length " + str(len(comp)).encode() + b"/Filter/FlateDecode>>stream\n"
           + comp + b"\nendstream endobj\n%%EOF")
    text = pdf_text_preview(pdf)
    assert "Hello (world)" in text and "AB" in text
    assert pdf_text_preview(b"not a pdf") == ""
    assert len(pdf_text_preview(b"%PDF-1.4\n<<>>stream\nBT (" + b"x" * 5000 + b") Tj ET\nendstream", 100)) == 100


def test_templates_have_no_inline_styles_or_scripts():
    """The CSP is style-src/script-src 'self': inline style attributes, <style>
    blocks, inline handlers or <script> bodies would be blocked by the browser
    (and log console errors), so none may appear in any template."""
    import glob
    root = os.path.join(os.path.dirname(__file__), "..", "client", "templates")
    offenders = []
    for path in glob.glob(os.path.join(root, "*.html")):
        html = open(path, encoding="utf-8").read()
        for pat in (r"\sstyle\s*=", r"<style", r"\son[a-z]+\s*=", r"<script(?![^>]*\ssrc=)[^>]*>"):
            if re.search(pat, html, re.I):
                offenders.append((os.path.basename(path), pat))
    assert not offenders, offenders


def test_favicon_served_and_linked(hw):
    r = requests.get(hw["base"] + "/favicon.ico")
    assert r.status_code == 200 and b"<svg" in r.content
    assert 'rel="icon"' in requests.get(hw["base"] + "/login").text


# ------------------------------------------------------- cold-start robustness
def test_sample_pdf_is_well_formed():
    from client.pdfpreview import pdf_text_preview
    from client.samplepdf import build_text_pdf
    pdf = build_text_pdf(["Line (one", "Back\\slash", "Q2. last"])
    start = int(re.search(rb"startxref\n(\d+)\n%%EOF", pdf).group(1))
    assert pdf[start:start + 4] == b"xref"
    offsets = [int(m) for m in re.findall(rb"(\d{10}) 00000 n ", pdf)]
    assert len(offsets) == 5
    for num, off in enumerate(offsets, 1):
        assert pdf[off:].startswith(b"%d 0 obj" % num)
    length = int(re.search(rb"/Length (\d+)", pdf).group(1))
    assert len(re.search(rb"stream\n(.*)\nendstream", pdf, re.S).group(1)) == length
    assert pdf_text_preview(pdf).splitlines() == ["Line (one", "Back\\slash", "Q2. last"]


def test_storage_calls_ignore_system_proxy(hw, monkeypatch):
    for k in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(k, "http://127.0.0.1:9")   # nothing listens there
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    assert hw["capp"]._storage("GET", "/health").json()["service"] == "storage"


def test_failed_enrolment_can_be_retried(hw, monkeypatch):
    capp = hw["capp"]
    good = capp.STORAGE_URL
    monkeypatch.setattr(capp, "STORAGE_URL", "http://127.0.0.1:9")
    _, r = register(hw["base"], "Late One", "lateuser", "attacker")
    assert r.status_code == 503 and "nothing was registered" in r.text
    assert not os.path.exists(os.path.join(hw["profiles"], "lateuser", "bundle.json"))
    monkeypatch.setattr(capp, "STORAGE_URL", good)
    _, r = register(hw["base"], "Late One", "lateuser", "attacker")
    assert r.status_code == 200 and "Account created" in r.text


def test_errors_are_readable_pages(hw):
    base = hw["base"]
    for sess, path, code, text in (
            (requests, "/inbox", 401, "Please sign in first"),
            (hw["t1"], "/inbox", 403, "Not available to this role"),
            (requests, "/nope", 404, "Page not found")):
        r = sess.get(base + path)
        assert r.status_code == code and text in r.text and 'id="main"' in r.text
    r = requests.post(base + "/login", data={"csrf_token": "0" * 32})
    assert r.status_code == 400 and "This page has expired" in r.text
    r = requests.get(base + "/attacker/job/" + "0" * 32)
    assert r.status_code == 401 and r.json()["error"]


def test_launcher_reports_busy_port():
    import socket, subprocess, sys
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); s.listen()
        env = dict(os.environ, SECUREEXAM_STORAGE_PORT=str(s.getsockname()[1]))
        r = subprocess.run([sys.executable, os.path.join(root, "scripts", "launch.py")],
                           env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 1 and "already in use" in r.stdout


def test_launchers_are_ascii():
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    for name in ("run_demo.sh", "run_demo.ps1", "run_demo.bat", "scripts/launch.py"):
        with open(os.path.join(root, name), "rb") as f:
            f.read().decode("ascii")


def test_preview_stays_fast_on_large_pdfs():
    import zlib
    from client.pdfpreview import pdf_text_preview
    from client.samplepdf import build_text_pdf
    noise = os.urandom(200_000)
    blob = b"".join(b"%d 0 obj\n<</Length 9/Filter/FlateDecode>>\nstream\n" % n
                    + zlib.compress(noise) + b"\nendstream\nendobj\n" for n in range(9, 24))
    for body in (blob, b"<<" * 2_000_000, b"[(" * 2_000_000, b"stream" * 700_000,
                 b"<<>>stream\nBT" + b"[(" * 1_000_000 + b"\nendstream"):
        t = time.time()
        assert "Hello" in pdf_text_preview(build_text_pdf(["Hello"]) + body)
        assert time.time() - t < 5
