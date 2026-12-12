"""Document sharing, permission modification, and immediate revocation service."""

import uuid
from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.models.share import DocumentShare
from app.models.user import User
from app.services.audit_service import record_audit_event
from app.services.auth_service import normalize_email
from app.services.document_service import require_document_owner_or_admin

VALID_PERMISSIONS = {"VIEW", "DOWNLOAD"}


def share_or_update_permission(
    db: Session,
    *,
    document_id: uuid.UUID,
    actor: User,
    recipient_email: str,
    permission: str,
    ip_address: str | None,
) -> DocumentShare:
    """Grant or update VIEW/DOWNLOAD access for a target user (G4 owner/admin only)."""
    perm = permission.strip().upper()
    if perm not in VALID_PERMISSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Permission must be either VIEW or DOWNLOAD.",
        )

    doc = require_document_owner_or_admin(
        db,
        document_id=document_id,
        user=actor,
        action_name="SHARE_GRANT",
        ip_address=ip_address,
    )

    clean_recipient = normalize_email(recipient_email)
    recipient = db.execute(
        select(User).where(User.email == clean_recipient, User.is_active.is_(True))
    ).scalar_one_or_none()
    if recipient is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Recipient user not found.",
        )
    if recipient.id == doc.owner_id or recipient.id == actor.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot share a document with its owner or yourself.",
        )

    existing = db.execute(
        select(DocumentShare).where(
            DocumentShare.document_id == doc.id,
            DocumentShare.shared_with_user_id == recipient.id,
        )
    ).scalar_one_or_none()

    if existing is None:
        share = DocumentShare(
            document_id=doc.id,
            shared_with_user_id=recipient.id,
            shared_by_user_id=actor.id,
            permission=perm,
            is_active=True,
            revoked_at=None,
        )
        db.add(share)
        db.flush()
        record_audit_event(
            db,
            action="SHARE_GRANT",
            actor_id=actor.id,
            actor_email=actor.email,
            resource_type="share",
            document_id=doc.id,
            target_user_id=recipient.id,
            status="SUCCESS",
            details={
                "recipient_email": recipient.email,
                "permission": perm,
                "share_id": str(share.id),
            },
            ip_address=ip_address,
        )
    else:
        was_active = existing.is_active
        old_permission = existing.permission
        existing.permission = perm
        existing.is_active = True
        existing.revoked_at = None
        existing.shared_by_user_id = actor.id
        db.flush()
        share = existing
        action = "PERMISSION_CHANGE" if was_active else "SHARE_GRANT"
        record_audit_event(
            db,
            action=action,
            actor_id=actor.id,
            actor_email=actor.email,
            resource_type="share",
            document_id=doc.id,
            target_user_id=recipient.id,
            status="SUCCESS",
            details={
                "recipient_email": recipient.email,
                "previous_permission": old_permission if was_active else None,
                "permission": perm,
                "share_id": str(share.id),
            },
            ip_address=ip_address,
        )

    db.commit()
    db.refresh(share)
    return share


def update_share_permission(
    db: Session,
    *,
    document_id: uuid.UUID,
    share_id: uuid.UUID,
    actor: User,
    new_permission: str,
    ip_address: str | None,
) -> DocumentShare:
    """Update permission level on an active share (G4 owner/admin only)."""
    perm = new_permission.strip().upper()
    if perm not in VALID_PERMISSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Permission must be either VIEW or DOWNLOAD.",
        )

    doc = require_document_owner_or_admin(
        db,
        document_id=document_id,
        user=actor,
        action_name="PERMISSION_CHANGE",
        ip_address=ip_address,
    )

    share = db.execute(
        select(DocumentShare)
        .options(joinedload(DocumentShare.recipient))
        .where(
            DocumentShare.id == share_id,
            DocumentShare.document_id == doc.id,
        )
    ).scalar_one_or_none()
    if share is None or not share.is_active:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Active share record not found.",
        )

    old_perm = share.permission
    if old_perm == perm:
        return share

    share.permission = perm
    db.flush()
    record_audit_event(
        db,
        action="PERMISSION_CHANGE",
        actor_id=actor.id,
        actor_email=actor.email,
        resource_type="share",
        document_id=doc.id,
        target_user_id=share.shared_with_user_id,
        status="SUCCESS",
        details={
            "recipient_email": share.recipient.email if share.recipient else None,
            "previous_permission": old_perm,
            "permission": perm,
            "share_id": str(share.id),
        },
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(share)
    return share


def revoke_share(
    db: Session,
    *,
    document_id: uuid.UUID,
    share_id: uuid.UUID,
    actor: User,
    ip_address: str | None,
) -> DocumentShare:
    """Immediately revoke an active share (G2 & G4)."""
    doc = require_document_owner_or_admin(
        db,
        document_id=document_id,
        user=actor,
        action_name="SHARE_REVOKE",
        ip_address=ip_address,
    )

    share = db.execute(
        select(DocumentShare)
        .options(joinedload(DocumentShare.recipient))
        .where(
            DocumentShare.id == share_id,
            DocumentShare.document_id == doc.id,
        )
    ).scalar_one_or_none()
    if share is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Share record not found.",
        )
    if not share.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Share access is already revoked.",
        )

    share.is_active = False
    share.revoked_at = datetime.now(timezone.utc)
    db.flush()
    record_audit_event(
        db,
        action="SHARE_REVOKE",
        actor_id=actor.id,
        actor_email=actor.email,
        resource_type="share",
        document_id=doc.id,
        target_user_id=share.shared_with_user_id,
        status="SUCCESS",
        details={
            "recipient_email": share.recipient.email if share.recipient else None,
            "revoked_permission": share.permission,
            "share_id": str(share.id),
        },
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(share)
    return share
