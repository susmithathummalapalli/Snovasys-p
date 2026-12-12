"""Document sharing, permission management, and revocation routes."""

import uuid

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.config import Settings, get_settings
from app.database import get_db
from app.dependencies import (
    AuthContext,
    get_client_ip,
    require_auth_api,
    require_auth_page,
    templates,
)
from app.models.share import DocumentShare
from app.schemas.share import ShareCreateRequest, ShareResponse, ShareUpdateRequest
from app.security.csrf import verify_session_csrf
from app.services.document_service import require_document_owner_or_admin
from app.services.share_service import (
    revoke_share,
    share_or_update_permission,
    update_share_permission,
)

router = APIRouter(tags=["shares"])


def _load_document_shares(db: Session, document_id: uuid.UUID) -> list[DocumentShare]:
    return (
        db.execute(
            select(DocumentShare)
            .options(joinedload(DocumentShare.recipient))
            .where(DocumentShare.document_id == document_id)
            .order_by(DocumentShare.is_active.desc(), DocumentShare.updated_at.desc())
        )
        .scalars()
        .all()
    )


@router.get("/documents/{document_id}/share", response_class=HTMLResponse)
def share_document_page(
    document_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth_page),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    doc = require_document_owner_or_admin(
        db,
        document_id=document_id,
        user=auth.user,
        action_name="SHARE_PAGE_ACCESS",
        ip_address=get_client_ip(request, settings),
    )
    shares = _load_document_shares(db, doc.id)
    return templates.TemplateResponse(
        request=request,
        name="share_document.html",
        context={
            "current_user": auth.user,
            "csrf_token": auth.session.csrf_token,
            "active_nav": "mine",
            "document": doc,
            "shares": [s for s in shares if s.is_active],
            "success": request.query_params.get("success"),
            "error": request.query_params.get("error"),
        },
    )


@router.post("/documents/{document_id}/share", response_class=HTMLResponse)
def share_document_submit(
    document_id: uuid.UUID,
    request: Request,
    recipient_email: str = Form(""),
    permission: str = Form("VIEW"),
    csrf_token: str = Form(""),
    auth: AuthContext = Depends(require_auth_page),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    verify_session_csrf(auth.session.csrf_token, csrf_token, request)
    try:
        share_or_update_permission(
            db,
            document_id=document_id,
            actor=auth.user,
            recipient_email=recipient_email,
            permission=permission,
            ip_address=get_client_ip(request, settings),
        )
    except HTTPException as exc:
        if exc.status_code == status.HTTP_403_FORBIDDEN:
            raise
        doc = require_document_owner_or_admin(
            db,
            document_id=document_id,
            user=auth.user,
            action_name="SHARE_PAGE_ACCESS",
            ip_address=get_client_ip(request, settings),
        )
        shares = _load_document_shares(db, doc.id)
        return templates.TemplateResponse(
            request=request,
            name="share_document.html",
            context={
                "current_user": auth.user,
                "csrf_token": auth.session.csrf_token,
                "active_nav": "mine",
                "document": doc,
                "shares": [s for s in shares if s.is_active],
                "success": None,
                "error": exc.detail,
            },
            status_code=exc.status_code,
        )

    return RedirectResponse(
        url=f"/documents/{document_id}/permissions?success=Share+permission+saved",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/documents/{document_id}/permissions", response_class=HTMLResponse)
def manage_permissions_page(
    document_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth_page),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    doc = require_document_owner_or_admin(
        db,
        document_id=document_id,
        user=auth.user,
        action_name="PERMISSIONS_PAGE_ACCESS",
        ip_address=get_client_ip(request, settings),
    )
    shares = _load_document_shares(db, doc.id)
    return templates.TemplateResponse(
        request=request,
        name="manage_permissions.html",
        context={
            "current_user": auth.user,
            "csrf_token": auth.session.csrf_token,
            "active_nav": "mine",
            "document": doc,
            "shares": shares,
            "success": request.query_params.get("success"),
            "error": request.query_params.get("error"),
        },
    )


@router.post("/documents/{document_id}/shares/{share_id}/permission")
def update_permission_submit(
    document_id: uuid.UUID,
    share_id: uuid.UUID,
    request: Request,
    permission: str = Form(...),
    csrf_token: str = Form(""),
    auth: AuthContext = Depends(require_auth_page),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    verify_session_csrf(auth.session.csrf_token, csrf_token, request)
    update_share_permission(
        db,
        document_id=document_id,
        share_id=share_id,
        actor=auth.user,
        new_permission=permission,
        ip_address=get_client_ip(request, settings),
    )
    return RedirectResponse(
        url=f"/documents/{document_id}/permissions?success=Permission+updated",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/documents/{document_id}/shares/{share_id}/revoke")
def revoke_share_submit(
    document_id: uuid.UUID,
    share_id: uuid.UUID,
    request: Request,
    csrf_token: str = Form(""),
    auth: AuthContext = Depends(require_auth_page),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    verify_session_csrf(auth.session.csrf_token, csrf_token, request)
    revoke_share(
        db,
        document_id=document_id,
        share_id=share_id,
        actor=auth.user,
        ip_address=get_client_ip(request, settings),
    )
    return RedirectResponse(
        url=f"/documents/{document_id}/permissions?success=Access+revoked+immediately",
        status_code=status.HTTP_303_SEE_OTHER,
    )


# --- JSON API endpoints ---


@router.post(
    "/api/documents/{document_id}/shares",
    response_model=ShareResponse,
    status_code=201,
)
def api_create_share(
    document_id: uuid.UUID,
    payload: ShareCreateRequest,
    request: Request,
    auth: AuthContext = Depends(require_auth_api),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    verify_session_csrf(auth.session.csrf_token, None, request)
    share = share_or_update_permission(
        db,
        document_id=document_id,
        actor=auth.user,
        recipient_email=payload.recipient_email,
        permission=payload.permission,
        ip_address=get_client_ip(request, settings),
    )
    return ShareResponse(
        id=share.id,
        document_id=share.document_id,
        shared_with_user_id=share.shared_with_user_id,
        recipient_email=payload.recipient_email.strip().lower(),
        permission=share.permission,
        is_active=share.is_active,
        created_at=share.created_at,
        revoked_at=share.revoked_at,
    )


@router.patch(
    "/api/documents/{document_id}/shares/{share_id}",
    response_model=ShareResponse,
)
def api_update_share(
    document_id: uuid.UUID,
    share_id: uuid.UUID,
    payload: ShareUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(require_auth_api),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    verify_session_csrf(auth.session.csrf_token, None, request)
    share = update_share_permission(
        db,
        document_id=document_id,
        share_id=share_id,
        actor=auth.user,
        new_permission=payload.permission,
        ip_address=get_client_ip(request, settings),
    )
    return ShareResponse(
        id=share.id,
        document_id=share.document_id,
        shared_with_user_id=share.shared_with_user_id,
        recipient_email=share.recipient.email if share.recipient else None,
        permission=share.permission,
        is_active=share.is_active,
        created_at=share.created_at,
        revoked_at=share.revoked_at,
    )


@router.post(
    "/api/documents/{document_id}/shares/{share_id}/revoke",
    response_model=ShareResponse,
)
def api_revoke_share(
    document_id: uuid.UUID,
    share_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth_api),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    verify_session_csrf(auth.session.csrf_token, None, request)
    share = revoke_share(
        db,
        document_id=document_id,
        share_id=share_id,
        actor=auth.user,
        ip_address=get_client_ip(request, settings),
    )
    return ShareResponse(
        id=share.id,
        document_id=share.document_id,
        shared_with_user_id=share.shared_with_user_id,
        recipient_email=share.recipient.email if share.recipient else None,
        permission=share.permission,
        is_active=share.is_active,
        created_at=share.created_at,
        revoked_at=share.revoked_at,
    )
