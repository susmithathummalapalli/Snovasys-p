"""Database configuration, URL normalization, migration, and health checks."""

import pytest
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.engine import Engine

from app.config import Settings, normalize_postgres_url


def test_normalize_postgres_url_and_render_ssl():
    # Render postgres:// scheme is normalized for SQLAlchemy + psycopg v3
    local = normalize_postgres_url("postgres://user:pass@localhost:5432/trustvault")
    assert local == "postgresql+psycopg://user:pass@localhost:5432/trustvault"

    # External *.render.com host gets sslmode=require automatically when omitted
    render_ext = normalize_postgres_url(
        "postgresql://trustvault:secret@dpg-abc123.oregon-postgres.render.com/trustvault_db"
    )
    assert render_ext.startswith("postgresql+psycopg://")
    assert "sslmode=require" in render_ext

    # Existing sslmode is preserved without duplication
    render_explicit = normalize_postgres_url(
        "postgres://trustvault:secret@dpg-abc123.oregon-postgres.render.com/trustvault_db?sslmode=verify-full"
    )
    assert render_explicit.count("sslmode=") == 1
    assert "sslmode=verify-full" in render_explicit

    # Non-PostgreSQL schemes (e.g. SQLite) are rejected
    with pytest.raises(ValidationError):
        Settings(DATABASE_URL="sqlite:///./local.db")


def test_production_database_url_rejects_localhost_and_test_db():
    prod_local = Settings(
        ENVIRONMENT="production",
        DATABASE_URL="postgresql://user:pass@localhost:5432/trustvault",
        SECRET_KEY="a" * 32,
    )
    with pytest.raises(RuntimeError, match="localhost"):
        prod_local.validate_production_database_url()

    prod_test_db = Settings(
        ENVIRONMENT="production",
        DATABASE_URL="postgresql://user:pass@dpg-abc123.oregon-postgres.render.com/trustvault_test",
        SECRET_KEY="a" * 32,
    )
    with pytest.raises(RuntimeError, match="test database"):
        prod_test_db.validate_production_database_url()

    prod_valid = Settings(
        ENVIRONMENT="production",
        DATABASE_URL="postgresql://user:pass@dpg-abc123-a/trustvault_db",
        SECRET_KEY="a" * 32,
    )
    prod_valid.validate_production_database_url()


def test_postgresql_connection_migrations_and_trigger_present(pg_engine: Engine, client):
    with pg_engine.connect() as conn:
        dialect_name = conn.dialect.name
        assert dialect_name == "postgresql"

        version_row = conn.execute(text("SELECT version()")).scalar_one()
        assert "PostgreSQL" in version_row

        tables = set(
            conn.execute(
                text(
                    "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
                )
            )
            .scalars()
            .all()
        )
        assert {
            "users",
            "sessions",
            "documents",
            "document_shares",
            "audit_logs",
            "alembic_version",
        }.issubset(tables)

        trigger_count = conn.execute(
            text(
                "SELECT count(*) FROM pg_trigger "
                "WHERE tgname = 'trg_audit_logs_immutable' AND NOT tgisinternal"
            )
        ).scalar_one()
        assert trigger_count == 1

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "database": "connected"}
