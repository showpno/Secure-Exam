"""
Capture real browser screenshots of every key screen with Playwright, using a
FRESH browser context per screen (no cross-role cookie bleed). Drives the actual
UI; nothing is mocked. Assumes both services are running on 5001/5002 with
SECUREEXAM_REAL_BENCH_SECONDS=60 so the comparison table reads "stopped at 60 s".
"""
import os
import re
import sqlite3
import json
import time

import requests
from playwright.sync_api import sync_playwright

C = "http://127.0.0.1:5001"
OUT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "evidence", "screenshots"))
PW = "demo-pass-123"
CHROME = os.environ.get("SECUREEXAM_CHROME", "/opt/pw-browsers/chromium")
VIEWPORTS = {"desktop": (1440, 900), "tablet": (1024, 768), "mobile": (390, 844)}


def csrf(sess, path):
    return re.search(r'name="csrf_token" value="([0-9a-f]+)"', sess.get(C + path).text).group(1)


def seed():
    def reg(name, login, role):
        s = requests.Session()
        s.post(C + "/register", data={"csrf_token": csrf(s, "/register"), "full_name": name,
               "login": login, "role": role, "password": PW, "confirm": PW})
    for name, login, role in [("Dr. Rahman", "teacher1", "teacher"),
                              ("Exam Office", "examctl", "exam_controller"),
                              ("Test Lab", "testctl", "test_controller"),
                              ("Third Party", "attacker1", "attacker")]:
        reg(name, login, role)
    t = requests.Session()
    t.post(C + "/login", data={"csrf_token": csrf(t, "/login"), "login": "teacher1", "password": PW})
    rids = {}
    for recip in ("examctl", "testctl"):
        html = t.get(C + "/teacher/dispatch").text
        tok = re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)
        nonce = re.search(r'name="dispatch_nonce" value="([0-9a-f]+)"', html).group(1)
        r = t.post(C + "/teacher/dispatch",
                   data={"csrf_token": tok, "dispatch_nonce": nonce, "recipient": recip},
                   files={"pdf": ("", b"", "application/pdf")})
        rids[recip] = re.search(r'(rec-[0-9a-f]+)', r.text).group(1)
    return rids


def tamper(rid):
    db = os.path.join(os.path.dirname(__file__), "..", "storage", "data", "secureexam.sqlite3")
    conn = sqlite3.connect(db); conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT sealed_json FROM records WHERE record_id=?", (rid,)).fetchone()
    sealed = json.loads(row["sealed_json"]); ct = bytearray.fromhex(sealed["ciphertext_hex"])
    ct[0] ^= 1; sealed["ciphertext_hex"] = ct.hex()
    conn.execute("UPDATE records SET sealed_json=? WHERE record_id=?", (json.dumps(sealed), rid))
    conn.commit(); conn.close()


def main():
    os.makedirs(OUT, exist_ok=True)
    rids = seed()
    print("seeded:", rids)
    # dispatch one extra paper to tamper for the blocked screen
    t = requests.Session()
    t.post(C + "/login", data={"csrf_token": csrf(t, "/login"), "login": "teacher1", "password": PW})
    html = t.get(C + "/teacher/dispatch").text
    tok = re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)
    nonce = re.search(r'name="dispatch_nonce" value="([0-9a-f]+)"', html).group(1)
    r = t.post(C + "/teacher/dispatch", data={"csrf_token": tok, "dispatch_nonce": nonce,
               "recipient": "examctl"}, files={"pdf": ("", b"", "application/pdf")})
    bad_rid = re.search(r'(rec-[0-9a-f]+)', r.text).group(1)
    tamper(bad_rid)

    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME,
                                    args=["--headless=new", "--no-sandbox", "--disable-gpu"])

        def ctx(vp="desktop"):
            w, h = VIEWPORTS[vp]
            return browser.new_context(viewport={"width": w, "height": h}, device_scale_factor=2)

        def login(page, who):
            page.goto(C + "/login")
            page.fill("#login", who); page.fill("#password", PW)
            page.click("button[type=submit]")
            page.wait_for_url(re.compile(r".*/(teacher/dispatch|inbox|attacker)$"), timeout=15000)

        def shot(page, name, wait_sel=None, timeout=30000):
            if wait_sel:
                try:
                    page.wait_for_selector(wait_sel, timeout=timeout)
                except Exception as e:
                    print(f"  WARN {name}: selector {wait_sel!r} not found ({e.__class__.__name__}); capturing anyway")
            page.screenshot(path=os.path.join(OUT, name), full_page=True)
            print("  saved", name)

        # 01 register (form filled)
        cx = ctx(); page = cx.new_page()
        page.goto(C + "/register"); page.fill("#full_name", "Dr. S. Akter"); page.select_option("#role", "teacher")
        shot(page, "01_register.png"); cx.close()

        # 02 dispatch receipt
        cx = ctx(); page = cx.new_page(); login(page, "teacher1")
        page.goto(C + "/teacher/dispatch"); page.select_option("#recipient", "examctl")
        page.click("button:has-text('Seal and send')")
        shot(page, "02_dispatch.png", "text=Only the encrypted paper is stored"); cx.close()

        # 03 inbox verified
        cx = ctx(); page = cx.new_page(); login(page, "examctl")
        page.goto(C + "/inbox")
        shot(page, "03_inbox.png", "span.pill.verified"); cx.close()

        # 08 verified paper view (checks + on-screen text)
        cx = ctx(); page = cx.new_page(); login(page, "examctl")
        page.goto(C + "/inbox")
        page.click("a:has-text('Open verified paper')")
        shot(page, "08_paper.png", "text=Paper contents"); cx.close()

        # 04 blocked (tampered)
        cx = ctx(); page = cx.new_page(); login(page, "examctl")
        page.goto(C + f"/paper/{bad_rid}")
        shot(page, "04_blocked.png", "text=This paper is blocked"); cx.close()

        # 05 attacker interception
        cx = ctx(); page = cx.new_page(); login(page, "attacker1")
        page.goto(C + "/attacker")
        shot(page, "05_attacker.png", "text=Intercept #")

        # 06 toy-key break + 07 comparison table (same context/page)
        page.query_selector('.try-break[data-weak="1"]').click()
        shot(page, "06_break.png", ".break-result .result-grid", timeout=40000)
        real = page.query_selector('.try-break[data-weak="0"]')
        if real:
            real.click()
            try:
                page.wait_for_selector('#comparison tr[data-target="Real key"] .pill.secure', timeout=85000)
            except Exception:
                print("  WARN: real-key row not Secure in time; capturing current table")
        page.query_selector("#comparison").scroll_into_view_if_needed()
        shot(page, "07_table.png")
        # the measured values and element positions behind the two screenshots
        for el in page.query_selector_all(".panel"):
            box = el.bounding_box()
            print("  panel y", round(box["y"] + page.evaluate("scrollY")), "h", round(box["height"]))
        for el in page.query_selector_all(".break-result"):
            if el.inner_text().strip():
                print("  measured:", " | ".join(el.inner_text().split("\n")))
        cx.close()

        # responsive captures
        for vp in ("tablet", "mobile"):
            cx = ctx(vp); page = cx.new_page(); login(page, "examctl")
            page.goto(C + "/inbox"); shot(page, f"inbox_{vp}.png", "span.pill.verified"); cx.close()
            cx = ctx(vp); page = cx.new_page(); login(page, "attacker1")
            page.goto(C + "/attacker"); shot(page, f"attacker_{vp}.png", "text=Intercept #"); cx.close()

        browser.close()
    print("evidence capture complete ->", OUT)


if __name__ == "__main__":
    main()
