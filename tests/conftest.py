"""Pytest fixtures backed by a real PostgreSQL test database."""

import os
import re
from collections.abc import Generator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings, normalize_postgres_url
from app.database import get_db
from app.main import create_app


def _get_test_database_url() -> str:
    from app.config import get_settings

    cfg = get_settings()
    raw = (
        os.getenv("TEST_DATABASE_URL")
        or cfg.test_database_url
        or os.getenv("DATABASE_URL")
        or cfg.database_url
    )
    normalized = normalize_postgres_url(raw.strip())
    if not normalized.startswith("postgresql+psycopg://"):
        raise RuntimeError(
            "Mandatory PostgreSQL tests require a PostgreSQL TEST_DATABASE_URL."
        )
    return normalized


@pytest.fixture(scope="session")
def test_settings(tmp_path_factory: pytest.TempPathFactory) -> Settings:
    storage_dir = tmp_path_factory.mktemp("trustvault_storage")
    return Settings(
        ENVIRONMENT="testing",
        DATABASE_URL=_get_test_database_url(),
        TEST_DATABASE_URL=_get_test_database_url(),
        SECRET_KEY="test-secret-key-for-trustvault-pytest-suite-32bytes",
        COOKIE_SECURE=False,
        STORAGE_ROOT=storage_dir,
        MAX_UPLOAD_SIZE_BYTES=2 * 1024 * 1024,
    )


@pytest.fixture(scope="session")
def pg_engine(test_settings: Settings) -> Generator[Engine, None, None]:
    engine = create_engine(test_settings.test_database_url, pool_pre_ping=True, future=True)

    # Verify PostgreSQL connectivity & run real Alembic migrations (including triggers)
    with engine.connect() as conn:
        conn.execute(text("SELECT 1"))

    alembic_cfg = Config(str(Path(__file__).resolve().parent.parent / "alembic.ini"))
    alembic_cfg.set_main_option("sqlalchemy.url", test_settings.test_database_url)
    command.upgrade(alembic_cfg, "head")

    yield engine
    engine.dispose()


@pytest.fixture(autouse=True)
def clean_database(pg_engine: Engine, test_settings: Settings) -> Generator[None, None, None]:
    """Reset PostgreSQL tables and test storage before each test."""
    with pg_engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE document_shares, documents, sessions, users, audit_logs "
                "RESTART IDENTITY CASCADE"
            )
        )
    for item in test_settings.storage_root.glob("*"):
        if item.is_file():
            item.unlink()
    yield


@pytest.fixture()
def db_session(pg_engine: Engine) -> Generator[Session, None, None]:
    factory = sessionmaker(bind=pg_engine, autocommit=False, autoflush=False, expire_on_commit=False)
    session = factory()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def client(pg_engine: Engine, test_settings: Settings) -> Generator[TestClient, None, None]:
    from app.config import get_settings

    factory = sessionmaker(bind=pg_engine, autocommit=False, autoflush=False, expire_on_commit=False)
    application = create_app(custom_settings=test_settings)

    def _override_get_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    application.dependency_overrides[get_db] = _override_get_db
    application.dependency_overrides[get_settings] = lambda: test_settings

    with TestClient(application) as tc:
        yield tc


def extract_csrf_from_html(html_text: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    if not match:
        raise AssertionError("CSRF token hidden input not found in HTML response")
    return match.group(1)


def register_and_login_api(
    client: TestClient, full_name: str, email: str, password: str = "SecurePass123"
) -> dict:
    """Register via JSON API and return user + csrf_token while holding session cookie."""
    res = client.post(
        "/api/auth/register",
        json={"full_name": full_name, "email": email, "password": password},
    )
    assert res.status_code == 201, res.text
    return res.json()


def login_api(client: TestClient, email: str, password: str = "SecurePass123") -> dict:
    """Login via JSON API and return user + csrf_token while setting session cookie."""
    res = client.post(
        "/api/auth/login",
        json={"email": email, "password": password},
    )
    assert res.status_code == 200, res.text
    return res.json()
