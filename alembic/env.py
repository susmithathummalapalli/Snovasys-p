"""Alembic migration environment configured for TrustVault PostgreSQL."""

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine, pool

from app.config import get_settings, normalize_postgres_url
from app.database import Base
import app.models  # noqa: F401  Ensure all ORM models are registered on Base.metadata

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def get_database_url() -> str:
    """Resolve normalized PostgreSQL URL from Alembic option or app settings."""
    configured = config.get_main_option("sqlalchemy.url")
    if configured:
        return normalize_postgres_url(configured)

    settings = get_settings()
    if settings.is_production:
        if not os.getenv("DATABASE_URL"):
            raise RuntimeError(
                "DATABASE_URL environment variable must be set when ENVIRONMENT=production."
            )
        settings.validate_production_database_url(settings.database_url)
    return settings.database_url


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    url = get_database_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    existing_conn = config.attributes.get("connection", None)
    if existing_conn is not None:
        context.configure(
            connection=existing_conn,
            target_metadata=target_metadata,
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()
        return

    connectable = create_engine(
        get_database_url(),
        poolclass=pool.NullPool,
        future=True,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
