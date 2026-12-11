import os
import sys

import pytest

# Make the project root importable so `from app import app` works under pytest.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app import app  # noqa: E402

DEMO_PASSWORDS = {
    "admin": "AdminPass!2026",
    "maya": "MayaPass!2026",
    "omar": "OmarPass!2026",
    "sara": "SaraPass!2026",
}


@pytest.fixture
def client(tmp_path):
    """Test client backed by a brand-new SQLite file, so tests never share state."""
    old_db = app.config["DATABASE"]
    old_key = app.config["SECRET_KEY"]
    app.config.update(
        TESTING=True,
        PROPAGATE_EXCEPTIONS=False,  # a crash returns 500 instead of raising
        SECRET_KEY="test-only-secret",
        DATABASE=str(tmp_path / "test.sqlite"),
    )
    with app.test_client() as c:
        yield c
    app.config.update(DATABASE=old_db, SECRET_KEY=old_key)


@pytest.fixture
def login(client):
    """login("maya") signs in as a demo user and returns the response."""

    def _login(username):
        return client.post(
            "/login",
            data={"identity": username, "password": DEMO_PASSWORDS[username]},
        )

    return _login
