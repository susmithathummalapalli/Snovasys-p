"""Authentication, registration, logout, and profile management routes."""

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db
from app.dependencies import (
    AuthContext,
    get_client_ip,
    get_optional_auth,
    require_auth_api,
    require_auth_page,
    templates,
)
from app.models.session import UserSession
from app.schemas.auth import AuthResponse, LoginRequest, RegisterRequest, UserResponse
from app.security.csrf import (
    issue_preauth_csrf,
    verify_preauth_csrf,
    verify_session_csrf,
)
from app.security.password import (
    hash_password,
    validate_password_strength,
    verify_password,
)
from app.security.session import (
    clear_session_cookie,
    create_user_session,
    revoke_all_user_sessions,
    set_session_cookie,
)
from app.services.audit_service import record_audit_event
from app.services.auth_service import (
    AuthError,
    authenticate_user,
    logout_user,
    register_user,
)

router = APIRouter(tags=["auth"])


@router.get("/register", response_class=HTMLResponse)
def register_page(
    request: Request,
    response: Response,
    auth: AuthContext | None = Depends(get_optional_auth),
    settings: Settings = Depends(get_settings),
):
    if auth is not None:
        return RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    csrf_token = issue_preauth_csrf(request, response, settings)
    return templates.TemplateResponse(
        request=request,
        name="register.html",
        context={"preauth_csrf": csrf_token, "error": None, "form_data": {}},
        headers=dict(response.headers),
    )


@router.post("/register", response_class=HTMLResponse)
def register_submit(
    request: Request,
    response: Response,
    full_name: str = Form(""),
    email: str = Form(""),
    password: str = Form(""),
    confirm_password: str = Form(""),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    verify_preauth_csrf(request, csrf_token)
    if password != confirm_password:
        token = issue_preauth_csrf(request, response, settings)
        return templates.TemplateResponse(
            request=request,
            name="register.html",
            context={
                "preauth_csrf": token,
                "error": "Passwords do not match.",
                "form_data": {"full_name": full_name, "email": email},
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    try:
        user = register_user(
            db,
            full_name=full_name,
            email=email,
            password=password,
            ip_address=get_client_ip(request, settings),
        )
    except AuthError as exc:
        token = issue_preauth_csrf(request, response, settings)
        return templates.TemplateResponse(
            request=request,
            name="register.html",
            context={
                "preauth_csrf": token,
                "error": exc.message,
                "form_data": {"full_name": full_name, "email": email},
            },
            status_code=exc.status_code,
        )

    # Auto-create session upon successful registration
    _, raw_token = create_user_session(
        db,
        user_id=user.id,
        ip_address=get_client_ip(request, settings),
        user_agent=request.headers.get("User-Agent"),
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
        details={"via": "registration"},
        ip_address=get_client_ip(request, settings),
    )
    db.commit()

    redirect = RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(redirect, raw_token, settings)
    return redirect


@router.get("/login", response_class=HTMLResponse)
def login_page(
    request: Request,
    response: Response,
    auth: AuthContext | None = Depends(get_optional_auth),
    settings: Settings = Depends(get_settings),
):
    if auth is not None:
        return RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    csrf_token = issue_preauth_csrf(request, response, settings)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"preauth_csrf": csrf_token, "error": None, "email": ""},
        headers=dict(response.headers),
    )


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    response: Response,
    email: str = Form(""),
    password: str = Form(""),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    verify_preauth_csrf(request, csrf_token)
    try:
        _, _, raw_token = authenticate_user(
            db,
            email=email,
            password=password,
            ip_address=get_client_ip(request, settings),
            user_agent=request.headers.get("User-Agent"),
            settings=settings,
        )
    except AuthError as exc:
        token = issue_preauth_csrf(request, response, settings)
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"preauth_csrf": token, "error": exc.message, "email": email},
            status_code=exc.status_code,
        )

    redirect = RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(redirect, raw_token, settings)
    return redirect


@router.post("/logout")
def logout_submit(
    request: Request,
    csrf_token: str = Form(""),
    auth: AuthContext = Depends(require_auth_page),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    verify_session_csrf(auth.session.csrf_token, csrf_token, request)
    logout_user(
        db,
        session_obj=auth.session,
        user=auth.user,
        ip_address=get_client_ip(request, settings),
    )
    redirect = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    clear_session_cookie(redirect, settings)
    return redirect


@router.get("/profile", response_class=HTMLResponse)
def profile_page(
    request: Request,
    auth: AuthContext = Depends(require_auth_page),
    db: Session = Depends(get_db),
):
    active_sessions = (
        db.execute(
            select(UserSession)
            .where(
                UserSession.user_id == auth.user.id,
                UserSession.revoked_at.is_(None),
            )
            .order_by(UserSession.created_at.desc())
        )
        .scalars()
        .all()
    )
    return templates.TemplateResponse(
        request=request,
        name="profile.html",
        context={
            "current_user": auth.user,
            "current_session": auth.session,
            "csrf_token": auth.session.csrf_token,
            "active_nav": "profile",
            "active_sessions": active_sessions,
            "success": request.query_params.get("success"),
            "error": request.query_params.get("error"),
        },
    )


@router.post("/profile/password")
def change_password_submit(
    request: Request,
    current_password: str = Form(""),
    new_password: str = Form(""),
    confirm_password: str = Form(""),
    csrf_token: str = Form(""),
    auth: AuthContext = Depends(require_auth_page),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    verify_session_csrf(auth.session.csrf_token, csrf_token, request)
    if not verify_password(current_password, auth.user.password_hash):
        return RedirectResponse(
            url="/profile?error=Current+password+is+incorrect",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    if new_password != confirm_password:
        return RedirectResponse(
            url="/profile?error=New+passwords+do+not+match",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    err = validate_password_strength(new_password)
    if err:
        return RedirectResponse(
            url=f"/profile?error={err.replace(' ', '+')}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    auth.user.password_hash = hash_password(new_password)
    record_audit_event(
        db,
        action="USER_PASSWORD_CHANGE",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="user",
        target_user_id=auth.user.id,
        status="SUCCESS",
        ip_address=get_client_ip(request, settings),
    )
    db.commit()
    return RedirectResponse(
        url="/profile?success=Password+updated+successfully",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/profile/sessions/revoke-all")
def revoke_all_sessions_submit(
    request: Request,
    csrf_token: str = Form(""),
    auth: AuthContext = Depends(require_auth_page),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    verify_session_csrf(auth.session.csrf_token, csrf_token, request)
    revoked_count = revoke_all_user_sessions(db, auth.user.id)
    record_audit_event(
        db,
        action="SESSIONS_REVOKED_ALL",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="session",
        target_user_id=auth.user.id,
        status="SUCCESS",
        details={"revoked_count": revoked_count},
        ip_address=get_client_ip(request, settings),
    )
    db.commit()
    redirect = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    clear_session_cookie(redirect, settings)
    return redirect


# --- JSON API endpoints ---


@router.post("/api/auth/register", response_model=AuthResponse, status_code=201)
def api_register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    try:
        user = register_user(
            db,
            full_name=payload.full_name,
            email=payload.email,
            password=payload.password,
            ip_address=get_client_ip(request, settings),
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    session_obj, raw_token = create_user_session(
        db,
        user_id=user.id,
        ip_address=get_client_ip(request, settings),
        user_agent=request.headers.get("User-Agent"),
        ttl_hours=settings.session_ttl_hours,
    )
    db.commit()
    set_session_cookie(response, raw_token, settings)
    return AuthResponse(
        user=UserResponse(
            id=user.id,
            full_name=user.full_name,
            email=user.email,
            role=user.role,
            created_at=user.created_at,
        ),
        csrf_token=session_obj.csrf_token,
    )


@router.post("/api/auth/login", response_model=AuthResponse)
def api_login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    try:
        user, session_obj, raw_token = authenticate_user(
            db,
            email=payload.email,
            password=payload.password,
            ip_address=get_client_ip(request, settings),
            user_agent=request.headers.get("User-Agent"),
            settings=settings,
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    set_session_cookie(response, raw_token, settings)
    return AuthResponse(
        user=UserResponse(
            id=user.id,
            full_name=user.full_name,
            email=user.email,
            role=user.role,
            created_at=user.created_at,
        ),
        csrf_token=session_obj.csrf_token,
    )


@router.post("/api/auth/logout")
def api_logout(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(require_auth_api),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    verify_session_csrf(auth.session.csrf_token, None, request)
    logout_user(
        db,
        session_obj=auth.session,
        user=auth.user,
        ip_address=get_client_ip(request, settings),
    )
    clear_session_cookie(response, settings)
    return {"status": "logged_out"}


@router.get("/api/auth/me", response_model=UserResponse)
def api_me(auth: AuthContext = Depends(require_auth_api)):
    u = auth.user
    return UserResponse(
        id=u.id,
        full_name=u.full_name,
        email=u.email,
        role=u.role,
        created_at=u.created_at,
    )
