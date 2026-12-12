"""CSRF token generation and validation helpers."""

import secrets

from fastapi import HTTPException, Request, Response, status

from app.config import Settings

PREAUTH_CSRF_COOKIE = "trustvault_csrf"


def issue_preauth_csrf(request: Request, response: Response, settings: Settings) -> str:
    """Return existing pre-auth CSRF cookie or issue a fresh one."""
    existing = request.cookies.get(PREAUTH_CSRF_COOKIE)
    if existing and len(existing) >= 16:
        return existing
    token = secrets.token_urlsafe(32)
    response.set_cookie(
        key=PREAUTH_CSRF_COOKIE,
        value=token,
        max_age=3600,
        httponly=True,
        secure=settings.effective_cookie_secure,
        samesite=settings.cookie_samesite,
        path="/",
    )
    return token


def verify_preauth_csrf(request: Request, submitted_token: str | None) -> None:
    """Verify pre-auth double-submit CSRF token on login and registration forms."""
    cookie_token = request.cookies.get(PREAUTH_CSRF_COOKIE)
    if (
        not cookie_token
        or not submitted_token
        or not secrets.compare_digest(cookie_token, submitted_token)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token. Please refresh the page and try again.",
        )


def verify_session_csrf(
    expected_csrf_token: str,
    submitted_token: str | None,
    request: Request | None = None,
) -> None:
    """Verify per-session CSRF token from form body or X-CSRF-Token header."""
    candidate = submitted_token
    if not candidate and request is not None:
        candidate = request.headers.get("X-CSRF-Token")
    if (
        not expected_csrf_token
        or not candidate
        or not secrets.compare_digest(expected_csrf_token, candidate)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF validation failed. Please reload the page and try again.",
        )
