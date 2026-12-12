"""Database-backed server-side session management."""

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session, joinedload

from app.config import Settings
from app.models.session import UserSession


def generate_raw_session_token() -> str:
    """Generate a high-entropy random session token for the client cookie."""
    return secrets.token_urlsafe(32)


def hash_session_token(raw_token: str) -> str:
    """Hash a raw session token with SHA-256 before storing or looking up in DB."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_csrf_token() -> str:
    """Generate a high-entropy per-session CSRF token."""
    return secrets.token_urlsafe(32)


def create_user_session(
    db: Session,
    user_id: uuid.UUID,
    ip_address: str | None,
    user_agent: str | None,
    ttl_hours: int,
) -> tuple[UserSession, str]:
    """Create and persist a new server-side session, returning (session, raw_token)."""
    raw_token = generate_raw_session_token()
    now = datetime.now(timezone.utc)
    session_obj = UserSession(
        token_hash=hash_session_token(raw_token),
        user_id=user_id,
        csrf_token=generate_csrf_token(),
        ip_address=ip_address[:64] if ip_address else None,
        user_agent=user_agent[:512] if user_agent else None,
        created_at=now,
        expires_at=now + timedelta(hours=ttl_hours),
        revoked_at=None,
    )
    db.add(session_obj)
    db.flush()
    return session_obj, raw_token


def get_active_session(db: Session, raw_token: str | None) -> UserSession | None:
    """Resolve an active, unexpired, non-revoked session with its active user."""
    if not raw_token:
        return None
    token_hash = hash_session_token(raw_token)
    now = datetime.now(timezone.utc)
    stmt = (
        select(UserSession)
        .options(joinedload(UserSession.user))
        .where(
            UserSession.token_hash == token_hash,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
        )
    )
    session_obj = db.execute(stmt).scalar_one_or_none()
    if session_obj is None:
        return None
    if not session_obj.user or not session_obj.user.is_active:
        return None
    return session_obj


def revoke_session(db: Session, session_obj: UserSession) -> None:
    """Mark a single session as revoked immediately."""
    session_obj.revoked_at = datetime.now(timezone.utc)
    db.flush()


def revoke_all_user_sessions(db: Session, user_id: uuid.UUID) -> int:
    """Revoke all active sessions belonging to a user."""
    now = datetime.now(timezone.utc)
    result = db.execute(
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    db.flush()
    return int(result.rowcount or 0)


def set_session_cookie(response: Response, raw_token: str, settings: Settings) -> None:
    """Attach the HttpOnly session cookie to an HTTP response."""
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        max_age=settings.session_ttl_hours * 3600,
        httponly=True,
        secure=settings.effective_cookie_secure,
        samesite=settings.cookie_samesite,
        path="/",
    )


def clear_session_cookie(response: Response, settings: Settings) -> None:
    """Clear the session cookie on logout or invalidation."""
    response.delete_cookie(
        key=settings.session_cookie_name,
        path="/",
        httponly=True,
        secure=settings.effective_cookie_secure,
        samesite=settings.cookie_samesite,
    )
