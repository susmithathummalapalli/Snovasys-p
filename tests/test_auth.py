"""Scenario A: Authentication, session management, and CSRF security tests."""

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.session import UserSession
from app.models.user import User
from tests.conftest import extract_csrf_from_html, login_api, register_and_login_api


def test_registration_hashes_password_and_prevents_duplicates(
    client, db_session: Session
):
    # HTML registration flow with pre-auth CSRF
    reg_page = client.get("/register")
    assert reg_page.status_code == 200
    preauth_csrf = extract_csrf_from_html(reg_page.text)

    res = client.post(
        "/register",
        data={
            "full_name": "Alice Security",
            "email": "Alice@Example.com",
            "password": "StrongPassword1",
            "confirm_password": "StrongPassword1",
            "csrf_token": preauth_csrf,
        },
        follow_redirects=False,
    )
    assert res.status_code == 303
    assert res.headers["location"] == "/dashboard"

    user = db_session.execute(
        select(User).where(User.email == "alice@example.com")
    ).scalar_one()
    assert user.password_hash != "StrongPassword1"
    assert user.password_hash.startswith("$argon2id$")

    # Duplicate email (different casing) must be rejected
    dup = client.post(
        "/api/auth/register",
        json={
            "full_name": "Alice Clone",
            "email": "ALICE@example.com",
            "password": "StrongPassword1",
        },
    )
    assert dup.status_code == 409


def test_login_logout_and_session_expiration(client, db_session: Session):
    register_and_login_api(client, "Bob User", "bob@example.com", "BobPass123")

    # Wrong password fails
    bad = client.post(
        "/api/auth/login",
        json={"email": "bob@example.com", "password": "WrongPassword9"},
    )
    assert bad.status_code == 401

    # Valid login creates DB session with HttpOnly cookie
    auth_data = login_api(client, "bob@example.com", "BobPass123")
    csrf = auth_data["csrf_token"]
    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["email"] == "bob@example.com"

    # CSRF check: logout without X-CSRF-Token must fail
    no_csrf = client.post("/api/auth/logout")
    assert no_csrf.status_code == 403

    # Logout with CSRF revokes session in PostgreSQL
    ok_logout = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
    assert ok_logout.status_code == 200
    assert client.get("/api/auth/me").status_code == 401

    # Expired session in DB is rejected
    auth_data2 = login_api(client, "bob@example.com", "BobPass123")
    assert auth_data2["user"]["email"] == "bob@example.com"
    sess = db_session.execute(
        select(UserSession)
        .where(UserSession.revoked_at.is_(None))
        .order_by(UserSession.created_at.desc())
    ).scalars().first()
    assert sess is not None
    sess.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    db_session.commit()

    assert client.get("/api/auth/me").status_code == 401
