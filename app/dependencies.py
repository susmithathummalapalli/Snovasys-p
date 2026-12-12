"""FastAPI dependencies for authentication, sessions, IP extraction, and templates."""

from dataclasses import dataclass
from pathlib import Path

from fastapi import Depends, HTTPException, Request, status
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db
from app.models.session import UserSession
from app.models.user import User
from app.security.session import get_active_session

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


@dataclass(frozen=True)
class AuthContext:
    """Authenticated user and their active database session."""

    user: User
    session: UserSession


def get_client_ip(request: Request, settings: Settings | None = None) -> str | None:
    """Extract client IP, respecting X-Forwarded-For only when behind trusted proxy."""
    cfg = settings or get_settings()
    if cfg.trust_proxy_headers:
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()[:64]
    if request.client:
        return request.client.host[:64]
    return None


def get_optional_auth(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthContext | None:
    """Return AuthContext if a valid active session cookie is present, else None."""
    raw_token = request.cookies.get(settings.session_cookie_name)
    session_obj = get_active_session(db, raw_token)
    if session_obj is None:
        return None
    return AuthContext(user=session_obj.user, session=session_obj)


class RedirectToLogin(Exception):
    """Internal exception caught by app exception handler to redirect browser pages."""


def require_auth_api(
    auth: AuthContext | None = Depends(get_optional_auth),
) -> AuthContext:
    """Require authenticated session for API and document endpoints (returns 401)."""
    if auth is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return auth


def require_auth_page(
    auth: AuthContext | None = Depends(get_optional_auth),
) -> AuthContext:
    """Require authenticated session for HTML pages (redirects to /login)."""
    if auth is None:
        raise RedirectToLogin()
    return auth
