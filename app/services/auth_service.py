"""Authentication, registration, and session lifecycle services."""

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import Settings
from app.models.session import UserSession
from app.models.user import User
from app.security.password import (
    hash_password,
    needs_rehash,
    validate_password_strength,
    verify_password,
)
from app.security.session import create_user_session, revoke_session
from app.services.audit_service import record_audit_event


class AuthError(Exception):
    """Domain error raised for invalid registration or login attempts."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def normalize_email(email: str) -> str:
    """Normalize email address for case-insensitive uniqueness."""
    return email.strip().lower()


def register_user(
    db: Session,
    *,
    full_name: str,
    email: str,
    password: str,
    ip_address: str | None,
) -> User:
    """Register a new user account with Argon2id hashing and duplicate prevention."""
    clean_name = " ".join(full_name.strip().split())
    clean_email = normalize_email(email)

    if len(clean_name) < 2 or len(clean_name) > 120:
        raise AuthError("Full name must be between 2 and 120 characters.")
    if "@" not in clean_email or "." not in clean_email.split("@")[-1]:
        raise AuthError("Please enter a valid email address.")
    pwd_err = validate_password_strength(password)
    if pwd_err:
        raise AuthError(pwd_err)

    existing = db.execute(
        select(User).where(User.email == clean_email)
    ).scalar_one_or_none()
    if existing is not None:
        raise AuthError("An account with this email already exists.", status_code=409)

    user = User(
        full_name=clean_name,
        email=clean_email,
        password_hash=hash_password(password),
        role="user",
        is_active=True,
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise AuthError(
            "An account with this email already exists.", status_code=409
        ) from exc

    record_audit_event(
        db,
        action="USER_REGISTER",
        actor_id=user.id,
        actor_email=user.email,
        resource_type="user",
        target_user_id=user.id,
        status="SUCCESS",
        details={"role": user.role},
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(user)
    return user


def authenticate_user(
    db: Session,
    *,
    email: str,
    password: str,
    ip_address: str | None,
    user_agent: str | None,
    settings: Settings,
) -> tuple[User, UserSession, str]:
    """Validate credentials, issue a server-side session, and record audit event."""
    clean_email = normalize_email(email)
    user = db.execute(
        select(User).where(User.email == clean_email)
    ).scalar_one_or_none()

    if user is None or not user.is_active or not verify_password(password, user.password_hash):
        record_audit_event(
            db,
            action="USER_LOGIN",
            actor_id=user.id if user else None,
            actor_email=clean_email or None,
            resource_type="session",
            target_user_id=user.id if user else None,
            status="DENIED",
            details={"reason": "invalid_credentials"},
            ip_address=ip_address,
        )
        db.commit()
        raise AuthError("Invalid email or password.", status_code=401)

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)

    session_obj, raw_token = create_user_session(
        db,
        user_id=user.id,
        ip_address=ip_address,
        user_agent=user_agent,
        ttl_hours=settings.session_ttl_hours,
    )
    record_audit_event(
        db,
        action="USER_LOGIN",
        actor_id=user.id,
        actor_email=user.email,
        resource_type="session",
        target_user_id=user.id,
        status="SUCCESS",
        details={"session_id": str(session_obj.id)},
        ip_address=ip_address,
    )
    db.commit()
    return user, session_obj, raw_token


def logout_user(
    db: Session,
    *,
    session_obj: UserSession,
    user: User,
    ip_address: str | None,
) -> None:
    """Revoke active session and record logout audit event."""
    revoke_session(db, session_obj)
    record_audit_event(
        db,
        action="USER_LOGOUT",
        actor_id=user.id,
        actor_email=user.email,
        resource_type="session",
        target_user_id=user.id,
        status="SUCCESS",
        details={"session_id": str(session_obj.id)},
        ip_address=ip_address,
    )
    db.commit()
