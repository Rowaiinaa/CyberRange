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


# ---------- token presence ----------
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


# ---------- rejection ----------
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

