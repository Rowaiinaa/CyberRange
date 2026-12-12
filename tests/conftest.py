import os
import re
import sys

import pytest


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app import app  

DEMO_PASSWORDS = {
    "admin": "AdminPass!2026",
    "maya": "MayaPass!2026",
    "omar": "OmarPass!2026",
    "sara": "SaraPass!2026",
}


def post_with_csrf(client, path, *, data=None, **kwargs):
    page = client.get("/login")
    if page.status_code == 302:
        page = client.get("/profile")
    assert page.status_code == 200
    match = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True))
    assert match, "CSRF token missing from form"
    return client.post(path, data={**(data or {}), "csrf_token": match.group(1)}, **kwargs)


@pytest.fixture
def client(tmp_path):
    """Test client backed by a brand-new SQLite file, so tests never share state."""
    old_db = app.config["DATABASE"]
    old_key = app.config["SECRET_KEY"]
    old_testing = app.config.get("TESTING")
    old_propagate = app.config.get("PROPAGATE_EXCEPTIONS")
    app.config.update(
        TESTING=True,
        PROPAGATE_EXCEPTIONS=False, 
        SECRET_KEY="test-only-secret",
        DATABASE=str(tmp_path / "test.sqlite"),
    )
    with app.test_client() as c:
        yield c
    app.config.update(
        DATABASE=old_db,
        SECRET_KEY=old_key,
        TESTING=old_testing,
        PROPAGATE_EXCEPTIONS=old_propagate,
    )


@pytest.fixture
def login(client):
    """login("maya") signs in as a demo user and returns the response."""

    def _login(username):
        response = post_with_csrf(
            client, "/login",
            data={"identity": username, "password": DEMO_PASSWORDS[username]},
        )

        assert response.status_code == 302 and response.headers["Location"].endswith("/dashboard")
        return response

    return _login
