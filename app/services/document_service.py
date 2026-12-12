"""Document upload, retrieval, and server-side authorization enforcement."""

import uuid
from dataclasses import dataclass

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.config import Settings
from app.models.document import Document
from app.models.share import DocumentShare
from app.models.user import User
from app.security.file_validation import validate_uploaded_file
from app.services.audit_service import record_audit_event
from app.services.storage_service import PrivateStorageService


@dataclass(frozen=True)
class AccessDecision:
    """Server-computed document access decision for a specific user."""

    can_view: bool
    can_download: bool
    can_manage: bool
    access_level: str  # OWNER | ADMIN | VIEW | DOWNLOAD | NONE
    share: DocumentShare | None = None


def resolve_document_access(
    db: Session, document: Document, user: User
) -> AccessDecision:
    """Compute effective authorization for ``user`` on ``document`` from PostgreSQL."""
    if document.owner_id == user.id:
        return AccessDecision(
            can_view=True,
            can_download=True,
            can_manage=True,
            access_level="OWNER",
        )
    if user.role == "admin":
        return AccessDecision(
            can_view=True,
            can_download=True,
            can_manage=True,
            access_level="ADMIN",
        )
    share = db.execute(
        select(DocumentShare).where(
            DocumentShare.document_id == document.id,
            DocumentShare.shared_with_user_id == user.id,
            DocumentShare.is_active.is_(True),
            DocumentShare.revoked_at.is_(None),
        )
    ).scalar_one_or_none()

    if share is None:
        return AccessDecision(
            can_view=False,
            can_download=False,
            can_manage=False,
            access_level="NONE",
        )
    if share.permission == "DOWNLOAD":
        return AccessDecision(
            can_view=True,
            can_download=True,
            can_manage=False,
            access_level="DOWNLOAD",
            share=share,
        )
    return AccessDecision(
        can_view=True,
        can_download=False,
        can_manage=False,
        access_level="VIEW",
        share=share,
    )


def get_document_or_404(db: Session, document_id: uuid.UUID) -> Document:
    """Fetch a document with owner relationship or raise 404."""
    doc = db.execute(
        select(Document)
        .options(joinedload(Document.owner))
        .where(Document.id == document_id)
    ).scalar_one_or_none()
    if doc is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found.",
        )
    return doc


def require_document_view(
    db: Session,
    *,
    document_id: uuid.UUID,
    user: User,
    ip_address: str | None,
    log_denied: bool = True,
) -> tuple[Document, AccessDecision]:
    """Verify G1/G2 view permission; commit DENIED audit log if unauthorized."""
    doc = get_document_or_404(db, document_id)
    decision = resolve_document_access(db, doc, user)
    if not decision.can_view:
        if log_denied:
            record_audit_event(
                db,
                action="DOCUMENT_VIEW",
                actor_id=user.id,
                actor_email=user.email,
                resource_type="document",
                document_id=doc.id,
                status="DENIED",
                details={"reason": "no_active_access"},
                ip_address=ip_address,
            )
            db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied. You do not have permission to view this document.",
        )
    return doc, decision


def require_document_download(
    db: Session,
    *,
    document_id: uuid.UUID,
    user: User,
    ip_address: str | None,
) -> tuple[Document, AccessDecision]:
    """Verify G1/G2/G3 download permission; reject VIEW-only users with 403."""
    doc = get_document_or_404(db, document_id)
    decision = resolve_document_access(db, doc, user)
    if not decision.can_download:
        record_audit_event(
            db,
            action="DOCUMENT_DOWNLOAD",
            actor_id=user.id,
            actor_email=user.email,
            resource_type="document",
            document_id=doc.id,
            status="DENIED",
            details={"access_level": decision.access_level},
            ip_address=ip_address,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Download denied. DOWNLOAD permission or ownership is required.",
        )
    return doc, decision


def require_document_owner_or_admin(
    db: Session,
    *,
    document_id: uuid.UUID,
    user: User,
    action_name: str,
    ip_address: str | None,
) -> Document:
    """Verify G4 owner/admin control; reject non-owners with 403 + DENIED audit log."""
    doc = get_document_or_404(db, document_id)
    decision = resolve_document_access(db, doc, user)
    if not decision.can_manage:
        record_audit_event(
            db,
            action=action_name,
            actor_id=user.id,
            actor_email=user.email,
            resource_type="document",
            document_id=doc.id,
            status="DENIED",
            details={"reason": "owner_or_admin_required", "access_level": decision.access_level},
            ip_address=ip_address,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the document owner or an administrator can perform this action.",
        )
    return doc


def upload_document(
    db: Session,
    *,
    owner: User,
    title: str,
    raw_filename: str | None,
    content: bytes,
    settings: Settings,
    ip_address: str | None,
) -> Document:
    """Validate, store privately on disk, persist metadata, and log upload audit event."""
    validated = validate_uploaded_file(
        raw_filename=raw_filename,
        content=content,
        max_size_bytes=settings.max_upload_size_bytes,
        allowed_extensions=settings.allowed_extensions,
    )
    clean_title = " ".join((title or "").strip().split())
    if not clean_title:
        clean_title = validated.original_filename.rsplit(".", 1)[0]
    clean_title = clean_title[:255]

    storage = PrivateStorageService(settings)
    stored_filename = storage.save_bytes(validated.content, validated.file_extension)

    doc = Document(
        owner_id=owner.id,
        title=clean_title,
        original_filename=validated.original_filename,
        stored_filename=stored_filename,
        mime_type=validated.mime_type,
        file_extension=validated.file_extension,
        file_size=validated.file_size,
        sha256_checksum=validated.sha256_checksum,
    )
    try:
        db.add(doc)
        db.flush()
        record_audit_event(
            db,
            action="DOCUMENT_UPLOAD",
            actor_id=owner.id,
            actor_email=owner.email,
            resource_type="document",
            document_id=doc.id,
            status="SUCCESS",
            details={
                "title": doc.title,
                "original_filename": doc.original_filename,
                "file_extension": doc.file_extension,
                "file_size": doc.file_size,
                "sha256_checksum": doc.sha256_checksum,
            },
            ip_address=ip_address,
        )
        db.commit()
        db.refresh(doc)
        return doc
    except Exception:
        db.rollback()
        storage.delete_file(stored_filename)
        raise


def delete_document(
    db: Session,
    *,
    document_id: uuid.UUID,
    actor: User,
    settings: Settings,
    ip_address: str | None,
) -> None:
    """Delete a document (G4 owner/admin only), audit it, and remove private blob."""
    doc = require_document_owner_or_admin(
        db,
        document_id=document_id,
        user=actor,
        action_name="DOCUMENT_DELETE",
        ip_address=ip_address,
    )
    stored_filename = doc.stored_filename
    doc_title = doc.title
    doc_uuid = doc.id

    db.delete(doc)
    record_audit_event(
        db,
        action="DOCUMENT_DELETE",
        actor_id=actor.id,
        actor_email=actor.email,
        resource_type="document",
        document_id=doc_uuid,
        status="SUCCESS",
        details={"title": doc_title},
        ip_address=ip_address,
    )
    db.commit()

    storage = PrivateStorageService(settings)
    storage.delete_file(stored_filename)
