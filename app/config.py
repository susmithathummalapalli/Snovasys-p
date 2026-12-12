"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


def normalize_postgres_url(url: str) -> str:
    """Normalize PostgreSQL connection URLs for SQLAlchemy + psycopg v3.

    Also ensures external Render PostgreSQL hosts (*.render.com) default to
    ``sslmode=require`` if no sslmode query parameter is specified.
    """
    normalized = url.strip()
    if normalized.startswith("postgres://"):
        normalized = "postgresql+psycopg://" + normalized[len("postgres://") :]
    elif normalized.startswith("postgresql://") and "+psycopg" not in normalized:
        normalized = "postgresql+psycopg://" + normalized[len("postgresql://") :]

    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    if host.endswith(".render.com"):
        query_params = parse_qs(parsed.query, keep_blank_values=True)
        if "sslmode" not in query_params:
            query_params["sslmode"] = ["require"]
            new_query = urlencode(query_params, doseq=True)
            normalized = urlunparse(parsed._replace(query=new_query))
    return normalized


class Settings(BaseSettings):
    """Runtime settings for TrustVault."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Literal["development", "production", "testing"] = Field(
        default="development", alias="ENVIRONMENT"
    )
    app_name: str = Field(default="TrustVault", alias="APP_NAME")
    app_url: str = Field(default="http://127.0.0.1:8000", alias="APP_URL")

    database_url: str = Field(
        default="postgresql+psycopg://postgres:postgres@localhost:5432/trustvault",
        alias="DATABASE_URL",
    )
    test_database_url: str = Field(
        default="postgresql+psycopg://postgres:postgres@localhost:5432/trustvault_test",
        alias="TEST_DATABASE_URL",
    )

    secret_key: str = Field(
        default="",
        alias="SECRET_KEY",
    )

    session_ttl_hours: int = Field(default=24, ge=1, le=720, alias="SESSION_TTL_HOURS")
    session_cookie_name: str = Field(
        default="trustvault_session", alias="SESSION_COOKIE_NAME"
    )
    cookie_secure: bool | None = Field(default=None, alias="COOKIE_SECURE")
    cookie_samesite: Literal["lax", "strict", "none"] = Field(
        default="lax", alias="COOKIE_SAMESITE"
    )

    storage_root: Path = Field(
        default=BASE_DIR / "storage" / "documents", alias="STORAGE_ROOT"
    )
    max_upload_size_bytes: int = Field(
        default=10 * 1024 * 1024, ge=1024, alias="MAX_UPLOAD_SIZE_BYTES"
    )
    trust_proxy_headers: bool = Field(default=False, alias="TRUST_PROXY_HEADERS")

    allowed_extensions: frozenset[str] = frozenset(
        {"pdf", "doc", "docx", "txt", "png", "jpg", "jpeg"}
    )

    @field_validator("database_url", "test_database_url", mode="before")
    @classmethod
    def _normalize_db_url(cls, value: str) -> str:
        if not value:
            raise ValueError("Database URL must not be empty.")
        normalized = normalize_postgres_url(value.strip())
        if not normalized.startswith("postgresql+psycopg://"):
            raise ValueError(
                "TrustVault requires PostgreSQL (postgresql+psycopg://). SQLite is not permitted."
            )
        return normalized

    @field_validator("storage_root", mode="before")
    @classmethod
    def _resolve_storage_root(cls, value: str | Path) -> Path:
        path = Path(value)
        if not path.is_absolute():
            path = (BASE_DIR / path).resolve()
        return path

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def effective_cookie_secure(self) -> bool:
        if self.cookie_secure is not None:
            return self.cookie_secure
        return self.is_production

    def validate_production_database_url(self, url: str | None = None) -> None:
        """Ensure production migrations and runtime never target localhost or a test DB."""
        target = url or self.database_url
        parsed = urlparse(target)
        host = (parsed.hostname or "").lower()
        db_name = parsed.path.lstrip("/").lower()
        if not host or host in {"localhost", "127.0.0.1", "::1"}:
            raise RuntimeError(
                "Production DATABASE_URL must not point to localhost or loopback."
            )
        if db_name == "trustvault_test" or db_name.endswith("_test"):
            raise RuntimeError(
                "Production DATABASE_URL must not target a test database."
            )

    def validate_runtime_security(self) -> None:
        """Fail fast if production configuration is insecure."""
        if self.is_production:
            self.validate_production_database_url()
            if not self.secret_key or len(self.secret_key) < 32:
                raise RuntimeError(
                    "SECRET_KEY must be set to at least 32 characters in production."
                )
            if "replace-with" in self.secret_key.lower():
                raise RuntimeError(
                    "SECRET_KEY must not use the example placeholder in production."
                )
        static_dir = (BASE_DIR / "app" / "static").resolve()
        if self.storage_root == static_dir or static_dir in self.storage_root.parents:
            raise RuntimeError(
                "STORAGE_ROOT must never reside inside the public static directory."
            )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
