"""Scenario G: Tamper-evident hash-chained audit logging & PostgreSQL trigger protection."""

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog
from app.services.audit_service import compute_audit_entry_hash, verify_audit_chain
from tests.conftest import login_api, register_and_login_api

SAMPLE_PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<<>>\n%%EOF\n"


def test_audit_trail_records_all_events_without_duplicates_and_verifies_chain(
    client, db_session: Session
):
    owner = register_and_login_api(client, "Audit Owner", "audit_owner@example.com")
    register_and_login_api(client, "Audit Guest", "audit_guest@example.com")

    owner_login = login_api(client, "audit_owner@example.com")
    owner_csrf = owner_login["csrf_token"]

    # Upload (1 DOCUMENT_UPLOAD)
    up = client.post(
        "/api/documents",
        data={"title": "Compliance Audit", "csrf_token": owner_csrf},
        files={"file": ("audit.pdf", SAMPLE_PDF, "application/pdf")},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    # Share VIEW (1 SHARE_GRANT)
    share_res = client.post(
        f"/api/documents/{doc_id}/shares",
        json={"recipient_email": "audit_guest@example.com", "permission": "VIEW"},
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert share_res.status_code == 201
    share_id = share_res.json()["id"]

    # Guest views (1 DOCUMENT_VIEW) and tries disallowed download (1 DENIED DOCUMENT_DOWNLOAD)
    login_api(client, "audit_guest@example.com")
    assert client.get(f"/api/documents/{doc_id}/view").status_code == 200
    assert client.get(f"/api/documents/{doc_id}/download").status_code == 403

    # Owner upgrades to DOWNLOAD (1 PERMISSION_CHANGE), guest downloads (1 SUCCESS DOCUMENT_DOWNLOAD)
    owner_login = login_api(client, "audit_owner@example.com")
    owner_csrf = owner_login["csrf_token"]
    assert (
        client.patch(
            f"/api/documents/{doc_id}/shares/{share_id}",
            json={"permission": "DOWNLOAD"},
            headers={"X-CSRF-Token": owner_csrf},
        ).status_code
        == 200
    )
    login_api(client, "audit_guest@example.com")
    assert client.get(f"/api/documents/{doc_id}/download").status_code == 200

    # Owner revokes (1 SHARE_REVOKE)
    owner_login = login_api(client, "audit_owner@example.com")
    assert (
        client.post(
            f"/api/documents/{doc_id}/shares/{share_id}/revoke",
            headers={"X-CSRF-Token": owner_login["csrf_token"]},
        ).status_code
        == 200
    )

    logs = db_session.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    actions = [(row.action, row.status) for row in logs]

    assert ("USER_REGISTER", "SUCCESS") in actions
    assert ("USER_LOGIN", "SUCCESS") in actions
    assert actions.count(("DOCUMENT_UPLOAD", "SUCCESS")) == 1
    assert actions.count(("SHARE_GRANT", "SUCCESS")) == 1
    assert actions.count(("DOCUMENT_VIEW", "SUCCESS")) == 1
    assert actions.count(("DOCUMENT_DOWNLOAD", "DENIED")) == 1
    assert actions.count(("PERMISSION_CHANGE", "SUCCESS")) == 1
    assert actions.count(("DOCUMENT_DOWNLOAD", "SUCCESS")) == 1
    assert actions.count(("SHARE_REVOKE", "SUCCESS")) == 1

    # Verify cryptographic chain integrity via service & API
    verification = verify_audit_chain(db_session)
    assert verification.is_valid is True
    assert verification.total_entries == len(logs)

    api_verify = client.get("/api/audit/verify")
    assert api_verify.status_code == 200
    assert api_verify.json()["is_valid"] is True


def test_postgresql_triggers_prevent_audit_update_and_delete(
    client, db_session: Session
):
    register_and_login_api(client, "Trigger Tester", "trigger@example.com")

    first_row = db_session.execute(
        select(AuditLog).order_by(AuditLog.id.asc()).limit(1)
    ).scalar_one()

    # PostgreSQL BEFORE UPDATE trigger must raise an exception
    with pytest.raises(DBAPIError) as update_exc:
        db_session.execute(
            text("UPDATE audit_logs SET action = 'TAMPERED' WHERE id = :id"),
            {"id": first_row.id},
        )
    assert "append-only" in str(update_exc.value).lower()
    db_session.rollback()

    # PostgreSQL BEFORE DELETE trigger must raise an exception
    with pytest.raises(DBAPIError) as delete_exc:
        db_session.execute(
            text("DELETE FROM audit_logs WHERE id = :id"),
            {"id": first_row.id},
        )
    assert "append-only" in str(delete_exc.value).lower()
    db_session.rollback()

    # Verify hash function detects even a single-bit alteration
    tampered_hash = compute_audit_entry_hash(
        event_uuid=first_row.event_uuid,
        actor_id=first_row.actor_id,
        actor_email="attacker@example.com",
        action=first_row.action,
        resource_type=first_row.resource_type,
        document_id=first_row.document_id,
        target_user_id=first_row.target_user_id,
        status=first_row.status,
        details=first_row.details,
        ip_address=first_row.ip_address,
        prev_hash=first_row.prev_hash,
        created_at=first_row.created_at,
    )
    assert tampered_hash != first_row.entry_hash
