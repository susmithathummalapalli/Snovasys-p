"""Scenario B & File Security: Private documents, IDOR defense, and upload validation."""

from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.document import Document
from tests.conftest import login_api, register_and_login_api

SAMPLE_PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<<>>\n%%EOF\n"


def test_private_document_owner_vs_unauthorized_user(client, db_session: Session):
    owner_auth = register_and_login_api(client, "Owner One", "owner@example.com")
    upload = client.post(
        "/api/documents",
        data={"title": "Board Minutes", "csrf_token": owner_auth["csrf_token"]},
        files={"file": ("../../secret_minutes.pdf", SAMPLE_PDF, "application/pdf")},
    )
    assert upload.status_code == 201, upload.text
    doc = upload.json()
    doc_id = doc["id"]

    # Filename sanitized against path traversal
    assert doc["original_filename"] == "secret_minutes.pdf"

    # Stored file is NOT inside app/static
    db_doc = db_session.execute(select(Document)).scalar_one()
    static_dir = (Path(__file__).resolve().parent.parent / "app" / "static").resolve()
    assert static_dir.as_posix() not in db_doc.stored_filename

    # Security headers present on document endpoints
    view_res = client.get(f"/api/documents/{doc_id}/view")
    assert view_res.status_code == 200
    assert view_res.content == SAMPLE_PDF
    assert view_res.headers.get("x-content-type-options") == "nosniff"
    assert "no-store" in view_res.headers.get("cache-control", "")

    dl_res = client.get(f"/api/documents/{doc_id}/download")
    assert dl_res.status_code == 200
    assert "attachment" in dl_res.headers.get("content-disposition", "")

    # Unauthenticated access is blocked
    client.cookies.clear()
    assert client.get(f"/api/documents/{doc_id}").status_code == 401
    assert client.get(f"/api/documents/{doc_id}/view").status_code == 401
    assert client.get(f"/api/documents/{doc_id}/download").status_code == 401

    # Another user (Bob) has zero access (G1 IDOR defense)
    register_and_login_api(client, "Stranger Bob", "stranger@example.com")
    assert client.get(f"/api/documents/{doc_id}").status_code == 403
    assert client.get(f"/api/documents/{doc_id}/view").status_code == 403
    assert client.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert client.get(f"/documents/{doc_id}/content").status_code == 403
    assert client.get(f"/documents/{doc_id}/download").status_code == 403


def test_file_validation_rejects_spoofed_and_disallowed_files(client):
    auth = register_and_login_api(client, "Uploader", "uploader@example.com")
    csrf = auth["csrf_token"]

    # Spoofed PDF (HTML payload claiming .pdf)
    spoofed = client.post(
        "/api/documents",
        data={"title": "Fake PDF", "csrf_token": csrf},
        files={"file": ("evil.pdf", b"<script>alert(1)</script>", "application/pdf")},
    )
    assert spoofed.status_code == 400

    # Disallowed extension
    disallowed = client.post(
        "/api/documents",
        data={"title": "Script", "csrf_token": csrf},
        files={"file": ("run.exe", b"MZ\x90\x00", "application/octet-stream")},
    )
    assert disallowed.status_code == 400

    # Empty file
    empty = client.post(
        "/api/documents",
        data={"title": "Empty", "csrf_token": csrf},
        files={"file": ("empty.txt", b"", "text/plain")},
    )
    assert empty.status_code == 400

    # Valid TXT succeeds
    ok_txt = client.post(
        "/api/documents",
        data={"title": "Notes", "csrf_token": csrf},
        files={"file": ("notes.txt", b"Confidential release plan.", "text/plain")},
    )
    assert ok_txt.status_code == 201
    login_api(client, "uploader@example.com")
