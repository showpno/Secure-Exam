"""
Guided-flow tests: the "Next step" hints follow what the user has really done,
copy buttons have their hooks, and an expired session leads back to sign-in
instead of showing empty screens.
"""
import re
import sqlite3

import pytest
import requests

from tests.conftest import register, login, dispatch, csrf_of


@pytest.fixture(scope="module")
def ux(live):
    return live


def hint(html):
    block = re.search(r'class="next-step".*?</div>', html, re.S).group(0)
    return " ".join(re.sub(r"<[^>]+>", " ", block).split())


def sign_in(s, base, who):
    tok = csrf_of(s, base + "/login")
    return s.post(base + "/login", data={"csrf_token": tok, "login": who, "password": "demo-pass-123"})


def sign_out(s, base):
    html = s.get(base + "/home").text
    tok = re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)
    s.post(base + "/logout", data={"csrf_token": tok})


def test_hints_follow_the_demo(ux):
    base = ux["client"]
    s = requests.Session()
    assert "Start by creating the four demo accounts" in hint(s.get(base + "/login").text)

    roles = [("tea1", "teacher", "Exam Controller"), ("ec1", "exam_controller", "Test Controller"),
             ("tc1", "test_controller", "Attacker"), ("at1", "attacker", "All four roles are ready")]
    for login_id, role, expected in roles:
        tok = csrf_of(s, base + "/register")
        r = s.post(base + "/register", data={"csrf_token": tok, "full_name": "Person", "login": login_id,
                                             "role": role, "password": "demo-pass-123",
                                             "confirm": "demo-pass-123"})
        assert expected in hint(r.text)

    r = sign_in(s, base, "tea1")
    assert "choose ec1" in hint(r.text)
    r, _, _ = dispatch(base, s, "ec1")
    assert "second paper to tc1" in hint(r.text)
    r, _, _ = dispatch(base, s, "tc1")
    assert "sign in as ec1" in hint(r.text)
    sign_out(s, base)
    assert "( ec1 )" in hint(s.get(base + "/login").text)   # tour survives sign-out

    r = sign_in(s, base, "ec1")
    assert "tamper_record.py --to ec1" in hint(r.text) and 'data-copy="command"' in r.text
    with sqlite3.connect(ux["db"]) as c:
        c.execute("UPDATE records SET sealed_json='{}' WHERE recipient_login='ec1'")
    assert "blocked, as it should be" in hint(s.get(base + "/inbox").text)
    sign_out(s, base)

    r = sign_in(s, base, "tc1")
    assert "break this weak key" in hint(r.text) and "tamper_record" not in r.text


def test_copy_hooks_and_script(ux):
    base = ux["client"]
    _, r = register(base, "Copy Person", "copyec", "exam_controller")
    assert 'data-copy="RSA fingerprint"' in r.text and "js/copy.js" in r.text
    assert requests.get(base + "/static/js/copy.js").status_code == 200


def test_storage_restart_sends_user_to_sign_in(ux):
    base = ux["client"]
    register(base, "Exp Teacher", "expt", "teacher")
    register(base, "Exp Ctl", "expc", "exam_controller")
    register(base, "Exp Att", "expa", "attacker")
    for who, page in (("expt", "/teacher/dispatch"), ("expc", "/inbox"), ("expa", "/attacker")):
        s = login(base, who)
        ux["sapp"]._SESSIONS.clear()          # what a storage restart does
        r = s.get(base + page)
        assert r.url.endswith("/login") and "Your session ended" in r.text, who
        assert s.get(base + page).status_code == 401
    s = login(base, "expa")
    ux["sapp"]._SESSIONS.clear()
    html_token = requests.utils.dict_from_cookiejar(s.cookies)
    assert html_token                            # still holds a client cookie
    r = s.post(base + "/attacker/break/1", headers={"X-CSRF-Token": "0" * 32})
    assert r.status_code in (400, 401)


def test_failed_sign_in_renders_a_page_not_a_crash(ux):
    base = ux["client"]
    s = requests.Session()
    for who in ("nobody", "x"):
        r = sign_in(s, base, who)
        assert r.status_code == 400 and "No account with that login" in r.text


def test_smoke_demo_script_runs_against_the_app(ux, monkeypatch, capsys):
    """The scripted demo parses the pages, so a template change must not break it."""
    import importlib.util, os
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    spec = importlib.util.spec_from_file_location("smoke_demo", os.path.join(root, "scripts", "smoke_demo.py"))
    smoke = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(smoke)
    monkeypatch.setattr(smoke, "CLIENT", ux["client"])
    register(ux["client"], "S Teacher", "smoket", "teacher")
    register(ux["client"], "S Ctl", "smokec", "exam_controller")
    rid = smoke.dispatch(smoke.login("smoket", "demo-pass-123"), "smokec")
    assert re.fullmatch(r"rec-[0-9a-f]{12}", rid)
