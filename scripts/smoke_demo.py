"""
End-to-end smoke test driving the LIVE client app over HTTP as a browser would:
register four roles, dispatch to both controllers, verify inboxes, run the
attacker break on the weak record, and start the real-key benchmark.

Run with both services up. Exits non-zero on any failed expectation.
"""
import re
import sys
import time
import requests

CLIENT = "http://127.0.0.1:5001"


def csrf(sess, path):
    html = sess.get(CLIENT + path).text
    m = re.search(r'name="csrf_token" value="([0-9a-f]+)"', html)
    assert m, f"no csrf token on {path}"
    return m.group(1)


def register(full_name, login, role, pw):
    s = requests.Session()
    tok = csrf(s, "/register")
    r = s.post(CLIENT + "/register", data={
        "csrf_token": tok, "full_name": full_name, "login": login,
        "role": role, "password": pw, "confirm": pw,
    })
    assert r.status_code < 400, f"register {login} -> {r.status_code}: {r.text[:200]}"
    assert "Account created" in r.text, f"register {login} body unexpected"
    return login


def login(login_id, pw):
    s = requests.Session()
    tok = csrf(s, "/login")
    r = s.post(CLIENT + "/login", data={"csrf_token": tok, "login": login_id, "password": pw},
               allow_redirects=True)
    assert r.status_code < 400, f"login {login_id} -> {r.status_code}"
    return s


def dispatch(sess, recipient):
    html = sess.get(CLIENT + "/teacher/dispatch").text
    tok = re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)
    nonce = re.search(r'name="dispatch_nonce" value="([0-9a-f]+)"', html).group(1)
    r = sess.post(CLIENT + "/teacher/dispatch",
                  data={"csrf_token": tok, "dispatch_nonce": nonce, "recipient": recipient},
                  files={"pdf": ("", b"", "application/pdf")})  # empty -> synthetic
    assert r.status_code < 400, f"dispatch -> {r.status_code}: {r.text[:300]}"
    assert "Only the encrypted paper is stored" in r.text, "no receipt confirmation"
    rid = re.search(r'Record ID</span><span class="mono"[^>]*>(rec-[0-9a-f]+)', r.text)
    assert rid, "no record id in receipt"
    return rid.group(1)


def main():
    pw = "demo-pass-123"
    print("registering roles...")
    register("Dr. Rahman", "teacher1", "teacher", pw)
    register("Exam Office", "examctl", "exam_controller", pw)
    register("Test Lab", "testctl", "test_controller", pw)
    register("Third Party", "attacker1", "attacker", pw)

    print("teacher dispatching to both controllers...")
    t = login("teacher1", pw)
    rid_exam = dispatch(t, "examctl")
    rid_test = dispatch(t, "testctl")
    print("  exam record:", rid_exam, "| test record:", rid_test)

    print("exam controller inbox...")
    ec = login("examctl", pw)
    inbox = ec.get(CLIENT + "/inbox").text
    assert "Verified" in inbox, "exam controller did not see Verified"
    assert rid_exam in inbox
    # open + download verified
    paper = ec.get(CLIENT + f"/paper/{rid_exam}")
    assert "Verified" in paper.text, "open verified failed"
    dl = ec.get(CLIENT + f"/paper/{rid_exam}/download")
    assert dl.status_code == 200 and dl.content[:5] == b"%PDF-", "download not a PDF"
    print("  exam controller verified + downloaded OK")

    print("test controller opens its own four-block paper...")
    tc = login("testctl", pw)
    tinbox = tc.get(CLIENT + "/inbox").text
    assert "Verified" in tinbox and rid_test in tinbox, "test controller verify failed"
    print("  test controller verified its weak-format paper OK")

    print("attacker view + try to break (weak record)...")
    a = login("attacker1", pw)
    av = a.get(CLIENT + "/attacker")
    assert "intercepted" in av.text.lower() or "Intercept #" in av.text, "attacker view empty"
    csrf_a = re.search(r'data-csrf="([0-9a-f]+)"', av.text).group(1)
    # find the weak row number
    feed = a.get("http://127.0.0.1:5002/attacker/feed",
                 headers={"Host": "127.0.0.1:5002"})  # will 401 (no token) -> just use UI rows
    # identify weak row from the page
    weak_row = None
    real_row = None
    for m in re.finditer(r'data-row="(\d+)"\s+data-weak="([01])"', av.text):
        if m.group(2) == "1":
            weak_row = m.group(1)
        else:
            real_row = m.group(1)
    assert weak_row, "no weak row found"
    print("  weak row:", weak_row, "real row:", real_row)

    r = a.post(CLIENT + f"/attacker/break/{weak_row}",
               headers={"X-CSRF-Token": csrf_a},
               data={"csrf_token": csrf_a})
    job = r.json()["job_id"]
    for _ in range(60):
        st = a.get(CLIENT + f"/attacker/job/{job}").json()
        if st["status"] == "done":
            break
        time.sleep(0.3)
    assert st["status"] == "done", f"weak break did not finish: {st}"
    assert st["kind"] == "toy"
    res = st["result"]
    assert res["factored"] and res["paper_decrypted"], f"weak break failed: {res}"
    assert st["table_row"]["result"] == "Broken"
    print(f"  BROKEN: p={res['p']} q={res['q']} divisions={res['divisions']} "
          f"time={float(res['factor_seconds']):.3f}s key={res['aes_key_hex']}")
    # recovered paper download
    rp = a.get(CLIENT + f"/attacker/job/{job}/paper")
    assert rp.status_code == 200 and rp.content[:5] == b"%PDF-", "recovered paper not a PDF"
    print("  recovered paper downloaded OK (%d bytes)" % len(rp.content))

    if real_row:
        print("attacker real-key benchmark (3s bound via env not set -> 60s; we poll briefly)...")
        r = a.post(CLIENT + f"/attacker/break/{real_row}",
                   headers={"X-CSRF-Token": csrf_a}, data={"csrf_token": csrf_a})
        job = r.json()["job_id"]
        st = a.get(CLIENT + f"/attacker/job/{job}").json()
        assert st["status"] == "running", "real benchmark should run async"
        print("  real benchmark started async (status=running) - not blocking the UI")

    print("\nSMOKE OK: all four roles, round trip, verify, and weak break succeeded.")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as e:
        print("SMOKE FAIL:", e)
        sys.exit(1)
