"""Tamper-evident, hash-chained PostgreSQL audit logging service."""

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditChainVerification:
    """Result of verifying the entire audit hash chain."""

    is_valid: bool
    total_entries: int
    broken_at_id: int | None = None
    reason: str | None = None


def compute_audit_entry_hash(
    *,
    event_uuid: uuid.UUID,
    actor_id: uuid.UUID | None,
    actor_email: str | None,
    action: str,
    resource_type: str,
    document_id: uuid.UUID | None,
    target_user_id: uuid.UUID | None,
    status: str,
    details: dict[str, Any],
    ip_address: str | None,
    prev_hash: str,
    created_at: datetime,
) -> str:
    """Compute deterministic SHA-256 hash over canonical audit record fields."""
    payload = {
        "event_uuid": str(event_uuid),
        "actor_id": str(actor_id) if actor_id else None,
        "actor_email": actor_email,
        "action": action,
        "resource_type": resource_type,
        "document_id": str(document_id) if document_id else None,
        "target_user_id": str(target_user_id) if target_user_id else None,
        "status": status,
        "details": details or {},
        "ip_address": ip_address,
        "prev_hash": prev_hash,
        "created_at": created_at.astimezone(timezone.utc).isoformat(),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_audit_event(
    db: Session,
    *,
    action: str,
    actor_id: uuid.UUID | None = None,
    actor_email: str | None = None,
    resource_type: str = "document",
    document_id: uuid.UUID | None = None,
    target_user_id: uuid.UUID | None = None,
    status: str = "SUCCESS",
    details: dict[str, Any] | None = None,
    ip_address: str | None = None,
) -> AuditLog:
    """Append a single hash-chained audit entry inside the current transaction.

    Uses a transaction-scoped PostgreSQL advisory lock so concurrent requests
    never race on ``prev_hash`` and fork the chain.
    """
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext('trustvault_audit_chain'))"))

    last_hash = db.execute(
        select(AuditLog.entry_hash).order_by(AuditLog.id.desc()).limit(1)
    ).scalar_one_or_none()
    prev_hash = last_hash if last_hash is not None else GENESIS_HASH

    event_uuid = uuid.uuid4()
    created_at = datetime.now(timezone.utc)
    clean_details = details if details is not None else {}

    entry_hash = compute_audit_entry_hash(
        event_uuid=event_uuid,
        actor_id=actor_id,
        actor_email=actor_email,
        action=action,
        resource_type=resource_type,
        document_id=document_id,
        target_user_id=target_user_id,
        status=status,
        details=clean_details,
        ip_address=ip_address,
        prev_hash=prev_hash,
        created_at=created_at,
    )

    entry = AuditLog(
        event_uuid=event_uuid,
        actor_id=actor_id,
        actor_email=actor_email,
        action=action,
        resource_type=resource_type,
        document_id=document_id,
        target_user_id=target_user_id,
        status=status,
        details=clean_details,
        ip_address=ip_address[:64] if ip_address else None,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=created_at,
    )
    db.add(entry)
    db.flush()
    return entry


def verify_audit_chain(db: Session) -> AuditChainVerification:
    """Walk the entire audit_logs table in id order and verify cryptographic linkage."""
    rows = db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    if not rows:
        return AuditChainVerification(is_valid=True, total_entries=0)

    expected_prev = GENESIS_HASH
    for row in rows:
        if row.prev_hash != expected_prev:
            return AuditChainVerification(
                is_valid=False,
                total_entries=len(rows),
                broken_at_id=row.id,
                reason="prev_hash mismatch in chain linkage",
            )
        recomputed = compute_audit_entry_hash(
            event_uuid=row.event_uuid,
            actor_id=row.actor_id,
            actor_email=row.actor_email,
            action=row.action,
            resource_type=row.resource_type,
            document_id=row.document_id,
            target_user_id=row.target_user_id,
            status=row.status,
            details=row.details or {},
            ip_address=row.ip_address,
            prev_hash=row.prev_hash,
            created_at=row.created_at,
        )
        if recomputed != row.entry_hash:
            return AuditChainVerification(
                is_valid=False,
                total_entries=len(rows),
                broken_at_id=row.id,
                reason="entry_hash mismatch (record content tampered)",
            )
        expected_prev = row.entry_hash

    return AuditChainVerification(is_valid=True, total_entries=len(rows))
