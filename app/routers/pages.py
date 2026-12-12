"""Landing page and user dashboard routes."""

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import AuthContext, get_optional_auth, require_auth_page, templates
from app.models.audit_log import AuditLog
from app.models.document import Document
from app.models.share import DocumentShare

router = APIRouter(tags=["pages"])


@router.get("/", response_class=HTMLResponse)
def landing_page(
    request: Request,
    auth: AuthContext | None = Depends(get_optional_auth),
):
    """Public landing page (redirects or links cleanly if already signed in)."""
    return templates.TemplateResponse(
        request=request,
        name="landing.html",
        context={
            "current_user": auth.user if auth else None,
            "csrf_token": auth.session.csrf_token if auth else "",
        },
    )


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(
    request: Request,
    auth: AuthContext = Depends(require_auth_page),
    db: Session = Depends(get_db),
):
    """Enterprise user dashboard with ownership, share, and audit summaries."""
    user = auth.user

    owned_count = (
        db.execute(
            select(func.count(Document.id)).where(Document.owner_id == user.id)
        ).scalar_one()
        or 0
    )
    shared_with_me_count = (
        db.execute(
            select(func.count(DocumentShare.id)).where(
                DocumentShare.shared_with_user_id == user.id,
                DocumentShare.is_active.is_(True),
                DocumentShare.revoked_at.is_(None),
            )
        ).scalar_one()
        or 0
    )
    active_outgoing_shares_count = (
        db.execute(
            select(func.count(DocumentShare.id))
            .join(Document, Document.id == DocumentShare.document_id)
            .where(
                Document.owner_id == user.id,
                DocumentShare.is_active.is_(True),
                DocumentShare.revoked_at.is_(None),
            )
        ).scalar_one()
        or 0
    )

    owned_doc_ids = select(Document.id).where(Document.owner_id == user.id)
    recent_activity = (
        db.execute(
            select(AuditLog)
            .where(
                or_(
                    AuditLog.actor_id == user.id,
                    AuditLog.target_user_id == user.id,
                    AuditLog.document_id.in_(owned_doc_ids),
                )
            )
            .order_by(AuditLog.id.desc())
            .limit(8)
        )
        .scalars()
        .all()
    )

    recent_docs = (
        db.execute(
            select(Document)
            .where(Document.owner_id == user.id)
            .order_by(Document.created_at.desc())
            .limit(5)
        )
        .scalars()
        .all()
    )

    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "current_user": user,
            "csrf_token": auth.session.csrf_token,
            "active_nav": "dashboard",
            "owned_count": owned_count,
            "shared_with_me_count": shared_with_me_count,
            "active_shares_count": active_outgoing_shares_count,
            "recent_activity": recent_activity,
            "recent_docs": recent_docs,
        },
    )
