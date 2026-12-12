"""
Regression tests for the CyberRange security fixes.

Finding IDs (F1..F8) match the "Security Validation and Fixes" report.
Each security test FAILS on the original vulnerable code and PASSES after the fix.
A final group checks that normal application behaviour still works.
"""
import os
import sqlite3
import subprocess
import sys

import pytest

from app import app

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OLD_DEFAULT_KEY = "cyberrange-dev-secret-change-me"
FLAG_COOKIE_CRUMBS = "flag{cookie_crumbs}"  


def query(sql, args=()):
    """Read straight from the test database."""
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


def submit(client, challenge_id, flag):
    return client.post(f"/submit/{challenge_id}", data={"flag": flag}, follow_redirects=True)


@pytest.mark.parametrize("payload", ["a'", "' OR '1'='1", "admin'--"])
def test_f1_login_sql_injection_is_not_possible(client, payload):
    r = client.post("/login", data={"identity": payload, "password": "wrong"})
    assert r.status_code == 200, "quote in login must not crash the app"
    assert b"Invalid credentials" in r.data
    with client.session_transaction() as s:
        assert "user_id" not in s


@pytest.mark.parametrize("payload", ["a'", "x' --", "%'"])
def test_f2_search_quote_does_not_crash(client, login, payload):
    login("maya")
    r = client.get("/search", query_string={"q": payload})
    assert r.status_code == 200


def test_f2_search_injection_does_not_return_extra_rows(client, login):
    login("maya")
    r = client.get("/search", query_string={"q": "zzz' OR 1=1 --"})
    assert r.status_code == 200
    assert b"/challenge/" not in r.data, "injected condition must not match every row"


def test_f3_player_cannot_make_themselves_admin(client, login):
    login("omar")
    assert client.get("/manage").status_code == 403
    client.post("/profile", data={"email": "omar@cyberrange.local", "role": "admin"})
    assert client.get("/manage").status_code == 403
    assert query("SELECT role FROM users WHERE username='omar'")[0][0] == "player"


def test_f3_profile_page_has_no_role_field(client, login):
    login("omar")
    r = client.get("/profile")
    assert b"name=role" not in r.data


def test_f4_same_flag_scores_only_once(client, login):
    login("maya")
    submit(client, 1, FLAG_COOKIE_CRUMBS)
    r = submit(client, 1, FLAG_COOKIE_CRUMBS)
    assert b"already solved" in r.data
    assert query("SELECT COUNT(*) FROM solves WHERE team_id=1 AND challenge_id=1")[0][0] == 1
    assert query("SELECT SUM(points_awarded) FROM solves WHERE team_id=1")[0][0] == 100


def test_f5_other_team_activity_is_forbidden(client, login):
    login("omar")  
    assert client.get("/api/team/1/activity").status_code == 403


def test_f5_own_team_and_admin_can_read_activity(client, login):
    login("maya")  
    assert client.get("/api/team/1/activity").status_code == 200
    client.get("/logout")
    login("admin")
    assert client.get("/api/team/1/activity").status_code == 200


def test_f5_activity_does_not_leak_submitted_flags(client, login):
    login("maya")
    submit(client, 1, "flag{my_wrong_guess}")
    data = client.get("/api/team/1/activity").get_json()
    assert data, "the submission should be listed"
    for row in data:
        assert "submitted_flag" not in row


def test_f5_challenge_api_hides_flag_hash_and_unpublished(client, login):
    login("maya")
    r = client.get("/api/challenge/1")
    assert r.status_code == 200
    body = r.get_json()
    assert "flag_hash" not in body
    assert "file_name" not in body
    assert client.get("/api/challenge/3").status_code == 404  


def test_f6_debug_mode_is_off():
    assert app.debug is False
    with open(os.path.join(ROOT, "app.py"), encoding="utf-8") as f:
        assert "debug=True" not in f.read().replace(" ", "")


def test_f6_debug_console_is_not_exposed(client):
    assert client.get("/console").status_code == 404


def test_f7_login_page_does_not_show_demo_passwords(client):
    r = client.get("/login")
    assert r.status_code == 200
    for secret in (b"AdminPass", b"MayaPass", b"OmarPass", b"SaraPass", b"Demo:"):
        assert secret not in r.data


def _secret_key_from_fresh_process(extra_env=None):
    env = {k: v for k, v in os.environ.items() if k != "SECRET_KEY"}
    env.update(extra_env or {})
    out = subprocess.run(
        [sys.executable, "-c", "import app; print(app.app.config['SECRET_KEY'])"],
        cwd=ROOT, env=env, capture_output=True, text=True, check=True,
    )
    return out.stdout.strip()


def test_f8_secret_key_is_not_hardcoded():
    first = _secret_key_from_fresh_process()
    second = _secret_key_from_fresh_process()
    assert first != OLD_DEFAULT_KEY and second != OLD_DEFAULT_KEY
    assert len(first) >= 32
    assert first != second, "without SECRET_KEY set, a new random key is generated"


def test_f8_secret_key_comes_from_environment_when_set():
    assert _secret_key_from_fresh_process({"SECRET_KEY": "from-env-123"}) == "from-env-123"


def test_f8_session_cookie_is_httponly_and_samesite(client, login):
    r = login("maya")
    cookie = " ".join(r.headers.getlist("Set-Cookie"))
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_valid_login_redirects_to_dashboard(client, login):
    r = login("maya")
    assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")


def test_wrong_password_is_rejected(client):
    r = client.post("/login", data={"identity": "maya", "password": "nope"})
    assert b"Invalid credentials" in r.data


def test_login_by_email_still_works(client):
    r = client.post("/login", data={"identity": "maya@cyberrange.local", "password": "MayaPass!2026"})
    assert r.status_code == 302


def test_pages_require_login(client):
    assert client.get("/dashboard").status_code == 302
    assert client.get("/api/me").status_code == 302


def test_normal_search_still_finds_challenges(client, login):
    login("maya")
    r = client.get("/search", query_string={"q": "cookie"})
    assert b"Cookie Crumbs" in r.data


def test_first_correct_flag_awards_points(client, login):
    login("maya")
    r = submit(client, 1, FLAG_COOKIE_CRUMBS)
    assert b"Points added" in r.data
    assert query("SELECT SUM(points_awarded) FROM solves WHERE team_id=1")[0][0] == 100


def test_wrong_flag_awards_nothing(client, login):
    login("maya")
    r = submit(client, 1, "flag{nope}")
    assert b"Incorrect flag" in r.data
    assert query("SELECT COUNT(*) FROM solves")[0][0] == 0


def test_different_teams_can_each_solve_the_same_challenge(client, login):
    login("maya")
    submit(client, 1, FLAG_COOKIE_CRUMBS)
    client.get("/logout")
    login("omar")
    submit(client, 1, FLAG_COOKIE_CRUMBS)
    assert query("SELECT COUNT(*) FROM solves WHERE challenge_id=1")[0][0] == 2


def test_profile_email_update_still_works(client, login):
    login("omar")
    client.post("/profile", data={"email": "new@cyberrange.local"})
    assert query("SELECT email FROM users WHERE username='omar'")[0][0] == "new@cyberrange.local"


def test_admin_and_author_can_open_manage(client, login):
    login("admin")
    assert client.get("/manage").status_code == 200
    client.get("/logout")
    login("sara")
    assert client.get("/manage").status_code == 200


def test_player_can_open_own_challenge_api(client, login):
    login("maya")
    body = client.get("/api/challenge/1").get_json()
    assert body["title"] == "Cookie Crumbs" and body["points"] == 100


def _use_temp_uploads(tmp_path):
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    (tmp_path / "secret.txt").write_text("top secret")
    (uploads / "ok.txt").write_text("hello")
    old = app.config["UPLOAD_FOLDER"]
    app.config["UPLOAD_FOLDER"] = str(uploads)
    return uploads, old


def test_f03_download_cannot_escape_upload_folder(client, login, tmp_path):
    uploads, old = _use_temp_uploads(tmp_path)
    try:
        login("maya")
        assert client.get("/challenge-file/..%2fsecret.txt").status_code == 404
        assert client.get("/challenge-file/../secret.txt").status_code == 404
    finally:
        app.config["UPLOAD_FOLDER"] = old


def test_f03_normal_download_still_works(client, login, tmp_path):
    uploads, old = _use_temp_uploads(tmp_path)
    try:
        login("maya")
        r = client.get("/challenge-file/ok.txt")
        assert r.status_code == 200 and r.data == b"hello"
    finally:
        app.config["UPLOAD_FOLDER"] = old


def test_f03_upload_filename_is_sanitised(client, login, tmp_path):
    import io
    uploads, old = _use_temp_uploads(tmp_path)
    try:
        login("sara")
        client.post("/manage/new", content_type="multipart/form-data", data={
            "title": "t", "category": "c", "description": "d", "points": "10",
            "flag": "flag{x}", "hint": "h", "file": (io.BytesIO(b"x"), "../evil.txt")})
        assert not (tmp_path / "evil.txt").exists()
        assert (uploads / "evil.txt").exists()
    finally:
        app.config["UPLOAD_FOLDER"] = old


def _announce(client, title, body):
    return client.post("/manage/announcement", data={"title": title, "body": body})


def _new_challenge(client, title, description):
    client.post("/manage/new", data={"title": title, "category": "web", "description": description,
                                     "points": "10", "flag": "flag{x}", "hint": "h"})
    return query("SELECT MAX(id) FROM challenges")[0][0]


def test_f06_search_input_is_escaped(client, login):
    login("maya")
    r = client.get("/search", query_string={"q": "<script>alert(1)</script>"})
    assert b"<script>alert(1)</script>" not in r.data
    assert b"&lt;script&gt;" in r.data


def test_f06_search_cannot_break_out_of_attribute(client, login):
    login("maya")
    r = client.get("/search", query_string={"q": "'><img src=x onerror=alert(1)>"})
    assert b"<img src=x" not in r.data


def test_f06_search_does_not_evaluate_template_syntax(client, login):
    login("maya")
    r = client.get("/search", query_string={"q": "{{1234*5}}"})
    assert b"{{1234*5}}" in r.data
    assert b"6170" not in r.data


def test_f06_announcement_is_escaped_on_dashboard(client, login):
    login("sara")
    _announce(client, "<script>alert(1)</script>", "<img src=x onerror=alert(2)>")
    r = client.get("/dashboard")
    assert b"<script>alert(1)</script>" not in r.data
    assert b"<img src=x" not in r.data
    assert b"&lt;script&gt;" in r.data


def test_f06_announcement_template_syntax_is_not_evaluated(client, login):
    login("sara")
    _announce(client, "{{1234*5}}", "{{config}}")
    r = client.get("/dashboard")
    assert b"{{1234*5}}" in r.data
    assert b"SECRET_KEY" not in r.data


def test_f06_challenge_description_is_escaped(client, login):
    login("sara")
    cid = _new_challenge(client, "<b>title</b>", "<script>alert(1)</script>")
    for url in (f"/challenge/{cid}", "/competition/1", "/manage", "/search?q=title"):
        r = client.get(url)
        assert b"<script>alert(1)</script>" not in r.data, url
        assert b"<b>title</b>" not in r.data, url


def test_f06_challenge_description_template_syntax_is_not_evaluated(client, login):
    login("sara")
    cid = _new_challenge(client, "t", "{{1234*5}}")
    r = client.get(f"/challenge/{cid}")
    assert b"{{1234*5}}" in r.data
    assert b"6170" not in r.data


def test_f06_team_name_is_escaped(client, login):
    login("maya")
    import sqlite3 as _sql
    conn = _sql.connect(app.config["DATABASE"])
    conn.execute("UPDATE teams SET name='<script>alert(1)</script>' WHERE id=1")
    conn.commit()
    conn.close()
    for url in ("/team/1", "/leaderboard/1"):
        r = client.get(url)
        assert b"<script>alert(1)</script>" not in r.data, url


def test_f06_pages_still_show_normal_content(client):
    login(client, "maya")
    dash = client.get("/dashboard")
    assert b"Welcome to Winter CTF" in dash.data
    comp = client.get("/competition/1")
    assert b"Cookie Crumbs" in comp.data
    board = client.get("/leaderboard/1")
    assert b"NullPointers" in board.data
    team = client.get("/team/1")
    assert b"NullPointers" in team.data and b"maya" in team.data
    chal = client.get("/challenge/1")
    assert b"Cookie Crumbs" in chal.data and b"Inspect how identity" in chal.data


"""Regression tests for CSRF protection in app.py.  Run: pytest -v test_csrf.py"""
import re
import sqlite3
import pytest

import app as A

TOKEN_RE = re.compile(r'name="csrf_token" value="([^"]+)"')
USERS = {"maya": "MayaPass!2026", "sara": "SaraPass!2026", "admin": "AdminPass!2026"}


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.setitem(A.app.config, "DATABASE", str(tmp_path / "t.sqlite"))
    monkeypatch.setitem(A.app.config, "UPLOAD_FOLDER", str(tmp_path))
    A.app.config["TESTING"] = True
    return A.app


@pytest.fixture()
def client(app):
    return app.test_client()


def token_from(resp):
    m = TOKEN_RE.search(resp.get_data(as_text=True))
    assert m, "no csrf_token field found in page"
    return m.group(1)


def login(client, user="maya"):
    t = token_from(client.get("/login"))
    r = client.post("/login", data={"identity": user, "password": USERS[user], "csrf_token": t})
    assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")
    return token_from(client.get("/profile"))


def query(app, sql, args=()):
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


@pytest.mark.parametrize("path", ["/login", "/register"])
def test_public_forms_contain_token(client, path):
    assert token_from(client.get(path))


def test_every_post_form_has_token(client):
    login(client, "sara")
    for path in ["/profile", "/challenge/1", "/manage/new", "/login", "/register"]:
        html = client.get(path).get_data(as_text=True)
        for form in re.findall(r"<form\b[^>]*>.*?</form>", html, re.S | re.I):
            if re.search(r"method\s*=\s*[\"']?post", form, re.I):
                assert 'name="csrf_token"' in form, f"{path}: POST form without token"


def test_get_forms_do_not_get_token(client):
    login(client)
    html = client.get("/search").get_data(as_text=True)
    assert "csrf_token" not in html.split("<nav>")[0] + html.split("</nav>")[1]


def test_token_stable_within_session(client):
    t1 = token_from(client.get("/login"))
    t2 = token_from(client.get("/register"))
    assert t1 == t2


@pytest.mark.parametrize("data", [{}, {"csrf_token": ""}, {"csrf_token": "wrong"}])
def test_login_rejects_missing_or_bad_token(client, data):
    client.get("/login")
    r = client.post("/login", data={"identity": "maya", "password": USERS["maya"], **data})
    assert r.status_code == 400


def test_post_without_any_session_rejected(client):
    r = client.post("/login", data={"identity": "maya", "password": USERS["maya"]})
    assert r.status_code == 400


def test_register_forged_creates_no_user(client, app):
    client.get("/register")
    r = client.post("/register", data={"username": "evilbob", "email": "e@e", "password": "longpassword"})
    assert r.status_code == 400
    assert query(app, "SELECT 1 FROM users WHERE username='evilbob'") == []


def test_profile_forged_does_not_change_email(client, app):
    login(client)
    before = query(app, "SELECT email FROM users WHERE username='maya'")
    assert client.post("/profile", data={"email": "pwned@evil.com"}).status_code == 400
    assert query(app, "SELECT email FROM users WHERE username='maya'") == before


def test_submit_forged_creates_no_submission(client, app):
    login(client)
    r = client.post("/submit/1", data={"flag": "flag{cookie_crumbs}"})
    assert r.status_code == 400
    assert query(app, "SELECT COUNT(*) FROM submissions")[0][0] == 0


def test_join_team_forged_rejected(client, app):
    login(client)
    r = client.post("/team/join", data={"team_id": 2, "invite_code": "PACKET-2026"})
    assert r.status_code == 400
    assert query(app, "SELECT 1 FROM members WHERE team_id=2 AND user_id=2") == []


def test_admin_actions_forged_rejected(client, app):
    login(client, "sara")
    assert client.post("/manage/announcement", data={"title": "x", "body": "y"}).status_code == 400
    assert client.post("/manage/new", data={"title": "evil", "flag": "f", "points": 1}).status_code == 400
    assert query(app, "SELECT COUNT(*) FROM announcements")[0][0] == 1
    assert query(app, "SELECT 1 FROM challenges WHERE title='evil'") == []


@pytest.mark.parametrize("method", ["put", "patch", "delete"])
def test_other_unsafe_methods_checked(client, method):
    login(client)
    r = getattr(client, method)("/profile")
    assert r.status_code in (400, 405)  


def test_valid_token_accepted_in_form(client, app):
    t = login(client)
    r = client.post("/profile", data={"email": "new@x.com", "csrf_token": t})
    assert r.status_code == 302
    assert query(app, "SELECT email FROM users WHERE username='maya'") == [("new@x.com",)]


def test_valid_token_accepted_in_header(client):
    t = login(client)
    r = client.post("/profile", data={"email": "h@x.com"}, headers={"X-CSRFToken": t})
    assert r.status_code == 302


def test_valid_submit_with_token_works(client, app):
    t = login(client)
    assert client.post("/submit/1", data={"flag": "flag{cookie_crumbs}", "csrf_token": t}).status_code == 302
    assert query(app, "SELECT COUNT(*) FROM solves")[0][0] == 1


def test_multipart_upload_accepts_token(client, app):
    import io
    t = login(client, "sara")
    r = client.post("/manage/new", content_type="multipart/form-data", data={
        "title": "up", "category": "c", "description": "d", "points": "5", "flag": "f", "hint": "h",
        "csrf_token": t, "file": (io.BytesIO(b"data"), "a.txt")})
    assert r.status_code == 302
    assert query(app, "SELECT file_name FROM challenges WHERE title='up'") == [("a.txt",)]


def test_token_from_other_session_rejected(app):
    victim, attacker = app.test_client(), app.test_client()
    login(victim)
    attacker_token = token_from(attacker.get("/login"))
    r = victim.post("/profile", data={"email": "x@x", "csrf_token": attacker_token})
    assert r.status_code == 400


def test_token_rotates_on_login(client):
    pre = token_from(client.get("/login"))
    post = login(client)
    assert pre != post


def test_old_token_invalid_after_login(client):
    pre = token_from(client.get("/login"))
    login(client)
    assert client.post("/profile", data={"email": "a@a", "csrf_token": pre}).status_code == 400


def test_token_rotates_on_register(client):
    pre = token_from(client.get("/register"))
    r = client.post("/register", data={"username": "newuser", "email": "n@n", "password": "longpassword", "csrf_token": pre})
    assert r.status_code == 302
    assert token_from(client.get("/profile")) != pre


def test_logout_get_not_allowed(client):
    login(client)
    assert client.get("/logout").status_code == 405
    assert client.get("/api/me").status_code == 200  


def test_logout_forged_post_keeps_session(client):
    login(client)
    assert client.post("/logout").status_code == 400
    assert client.get("/api/me").status_code == 200


def test_logout_with_token_clears_session(client):
    t = login(client)
    assert client.post("/logout", data={"csrf_token": t}).status_code == 302
    assert client.get("/api/me").status_code == 302  # redirected to /login
    assert client.post("/profile", data={"email": "a@a", "csrf_token": t}).status_code == 400


def test_get_requests_need_no_token(client):
    login(client)
    for path in ["/dashboard", "/profile", "/search?q=web", "/leaderboard/1", "/api/me"]:
        assert client.get(path).status_code == 200


def test_token_is_long_and_random(app):
    tokens = {token_from(app.test_client().get("/login")) for _ in range(5)}
    assert len(tokens) == 5 and all(len(t) >= 32 for t in tokens)


def test_token_not_reflected_in_urls(client):
    login(client)
    r = client.get("/dashboard")
    assert "csrf_token=" not in r.get_data(as_text=True)
