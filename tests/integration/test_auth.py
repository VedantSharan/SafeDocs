"""Login, session validation, logout and account status."""

import hashlib

import pytest

from tests.integration.dataset import ADMIN, USER_PASSWORD

pytestmark = pytest.mark.integration


def test_health_reports_database_ready(app):
    body = app.test_client().get("/api/health").get_json()
    assert body == {"status": "ok", "service": "safedocs", "db_ready": True}


@pytest.mark.parametrize(
    ("username", "password"),
    [("alice_morgan", "wrong"), ("nobody", USER_PASSWORD), ("alice_morgan", "")],
)
def test_bad_credentials_are_rejected_without_detail(app, username, password):
    response = app.test_client().post("/login", json={"user": username, "password": password})
    assert response.status_code == 401
    assert response.get_json()["error"] in {"Invalid credentials", "Missing parameters"}


def test_login_sets_http_only_session_cookie(app):
    response = app.test_client().post("/login", json={"user": "alice_morgan", "password": USER_PASSWORD})
    assert response.status_code == 200
    cookie = response.headers["Set-Cookie"]
    assert "session_token=" in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_bearer_token_authenticates_but_query_string_does_not(app, login):
    token = login("alice_morgan").token
    fresh = app.test_client()
    assert fresh.get("/isAuth", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    assert fresh.get(f"/isAuth?session_token={token}").status_code == 401


def test_logout_invalidates_the_session(app, login):
    client = login("ben_carter")
    token = client.token
    assert client.post("/logout").status_code == 200
    reuse = app.test_client().get("/isAuth", headers={"Authorization": f"Bearer {token}"})
    assert reuse.status_code == 401


def test_only_token_hashes_are_stored(login, shard_sql):
    token = login(*ADMIN).token
    digest = hashlib.sha256(token.encode()).hexdigest()
    assert shard_sql(0, "SELECT COUNT(*) AS n FROM CoreSessions WHERE token_hash = :h", h=digest)[0]["n"] == 1
    leaked = shard_sql(0, "SELECT COUNT(*) AS n FROM CoreSessions WHERE token_hash LIKE 'eyJ%'")[0]["n"]
    assert leaked == 0


def test_inactive_project_account_cannot_log_in(app, shard_sql):
    shard_sql(1, "UPDATE Users SET AccountStatus = 'Suspended' WHERE UserID = 1000000005")
    try:
        response = app.test_client().post("/login", json={"user": "elena_ruiz", "password": USER_PASSWORD})
        assert response.status_code == 403
        # A wrong password still reports invalid credentials, so status cannot be probed.
        wrong = app.test_client().post("/login", json={"user": "elena_ruiz", "password": "nope"})
        assert wrong.status_code == 401
    finally:
        shard_sql(1, "UPDATE Users SET AccountStatus = 'Active' WHERE UserID = 1000000005")


def test_responses_carry_basic_security_headers(login):
    response = login("alice_morgan").get("/documents")
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Cache-Control"] == "no-store"
