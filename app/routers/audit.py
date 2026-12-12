"""Audit log history and hash-chain verification routes."""

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import AuthContext, require_auth_api, require_auth_page, templates
from app.models.audit_log import AuditLog
from app.models.document import Document
from app.services.audit_service import verify_audit_chain

router = APIRouter(tags=["audit"])


def _query_scoped_audit_logs(db: Session, auth: AuthContext, limit: int = 100) -> list[AuditLog]:
    user = auth.user
    if user.role == "admin":
        stmt = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    else:
        owned_doc_ids = select(Document.id).where(Document.owner_id == user.id)
        stmt = (
            select(AuditLog)
            .where(
                or_(
                    AuditLog.actor_id == user.id,
                    AuditLog.target_user_id == user.id,
                    AuditLog.document_id.in_(owned_doc_ids),
                )
            )
            .order_by(AuditLog.id.desc())
            .limit(limit)
        )
    return db.execute(stmt).scalars().all()


@router.get("/audit", response_class=HTMLResponse)
def audit_history_page(
    request: Request,
    auth: AuthContext = Depends(require_auth_page),
    db: Session = Depends(get_db),
):
    logs = _query_scoped_audit_logs(db, auth, limit=150)
    verification = verify_audit_chain(db)
    return templates.TemplateResponse(
        request=request,
        name="audit_history.html",
        context={
            "current_user": auth.user,
            "csrf_token": auth.session.csrf_token,
            "active_nav": "audit",
            "logs": logs,
            "verification": verification,
        },
    )


@router.get("/api/audit")
def api_audit_logs(
    auth: AuthContext = Depends(require_auth_api),
    db: Session = Depends(get_db),
):
    logs = _query_scoped_audit_logs(db, auth, limit=150)
    return {
        "entries": [
            {
                "id": row.id,
                "event_uuid": str(row.event_uuid),
                "actor_id": str(row.actor_id) if row.actor_id else None,
                "actor_email": row.actor_email,
                "action": row.action,
                "resource_type": row.resource_type,
                "document_id": str(row.document_id) if row.document_id else None,
                "target_user_id": str(row.target_user_id) if row.target_user_id else None,
                "status": row.status,
                "details": row.details,
                "prev_hash": row.prev_hash,
                "entry_hash": row.entry_hash,
                "created_at": row.created_at.isoformat(),
            }
            for row in logs
        ]
    }


@router.get("/api/audit/verify")
def api_verify_audit_chain(
    auth: AuthContext = Depends(require_auth_api),
    db: Session = Depends(get_db),
):
    verification = verify_audit_chain(db)
    return {
        "is_valid": verification.is_valid,
        "total_entries": verification.total_entries,
        "broken_at_id": verification.broken_at_id,
        "reason": verification.reason,
    }
