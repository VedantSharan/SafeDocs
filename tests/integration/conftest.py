"""Fixtures for tests that run the real application against MySQL.

The test databases are rebuilt once per session with scripts/seed_demo.py,
so the data is deterministic (see dataset.py).
"""

import os
import subprocess
import sys

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError

from tests.conftest import PROJECT_ROOT
from tests.integration.dataset import ADMIN, USER_PASSWORD


@pytest.fixture(scope="session")
def app():
    from dotenv import load_dotenv

    load_dotenv(PROJECT_ROOT / ".env")  # DB credentials only; test settings are already set
    from safedocs.config import Config

    server_url = Config.shard_database_url(0).rsplit("/", 1)[0] + "/"
    try:
        engine = create_engine(server_url)
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        engine.dispose()
    except SQLAlchemyError as exc:
        pytest.skip(f"MySQL is not reachable ({type(exc).__name__}); integration tests skipped")

    result = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "scripts" / "seed_demo.py"), "--prefix", "safedocs_test", "--reset"],
        env=os.environ.copy(),
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr

    from safedocs import create_app

    application = create_app()
    application.config["TESTING"] = True
    assert application.config["DB_READY"], "database bootstrap failed"
    return application


@pytest.fixture
def login(app):
    """Return a test client logged in as the given user (cookie-based session)."""

    def _login(username: str, password: str = USER_PASSWORD):
        client = app.test_client()
        response = client.post("/login", json={"user": username, "password": password})
        assert response.status_code == 200, response.get_json()
        client.token = response.get_json()["session_token"]
        return client

    return _login


@pytest.fixture
def admin(login):
    return login(*ADMIN)


@pytest.fixture
def shard_sql(app):
    """Run SQL directly against one shard: shard_sql(index, sql, **params)."""
    from safedocs.database import get_shard_session

    def _run(shard_index: int, sql: str, **params):
        session = get_shard_session(shard_index)
        try:
            result = session.execute(text(sql), params)
            rows = result.mappings().all() if result.returns_rows else []
            session.commit()
            return rows
        finally:
            session.close()

    return _run
