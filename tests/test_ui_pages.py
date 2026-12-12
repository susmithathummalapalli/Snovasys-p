"""End-to-end HTML page rendering, form CSRF, and DOCX preview tests against PostgreSQL."""

import io
import zipfile

from tests.conftest import extract_csrf_from_html


def _make_minimal_docx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="xml" ContentType="application/xml"/>'
            "</Types>",
        )
        zf.writestr(
            "word/document.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body><w:p><w:r><w:t>Confidential DOCX Preview</w:t></w:r></w:p></w:body>"
            "</w:document>",
        )
    return buf.getvalue()


def test_all_12_application_pages_and_health_render_cleanly(client):
    # Health check against real PostgreSQL
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "database": "connected"}

    # 1. Landing page
    assert client.get("/").status_code == 200

    # 2. Registration page & submit
    reg_page = client.get("/register")
    assert reg_page.status_code == 200
    reg_csrf = extract_csrf_from_html(reg_page.text)

    # Register recipient first
    client.post(
        "/api/auth/register",
        json={
            "full_name": "Recipient UI",
            "email": "ui_recipient@example.com",
            "password": "Password123",
        },
    )
    client.cookies.clear()

    # Register owner via HTML form
    reg_page = client.get("/register")
    reg_csrf = extract_csrf_from_html(reg_page.text)
    reg_submit = client.post(
        "/register",
        data={
            "full_name": "Owner UI",
            "email": "ui_owner@example.com",
            "password": "Password123",
            "confirm_password": "Password123",
            "csrf_token": reg_csrf,
        },
        follow_redirects=False,
    )
    assert reg_submit.status_code == 303

    # 4. Dashboard
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert "Security Dashboard" in dash.text
    session_csrf = extract_csrf_from_html(dash.text)

    # 5. Upload page & DOCX upload
    up_page = client.get("/documents/upload")
    assert up_page.status_code == 200
    docx_bytes = _make_minimal_docx()
    up_submit = client.post(
        "/documents/upload",
        data={"title": "Board Briefing", "csrf_token": session_csrf},
        files={
            "file": (
                "briefing.docx",
                docx_bytes,
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            )
        },
        follow_redirects=False,
    )
    assert up_submit.status_code == 303
    doc_url = up_submit.headers["location"].split("?")[0]
    doc_id = doc_url.rsplit("/", 1)[-1]

    # 6. My documents page
    mine = client.get("/documents/mine")
    assert mine.status_code == 200
    assert "Board Briefing" in mine.text

    # 8. Document preview page + safe DOCX preview frame
    preview = client.get(f"/documents/{doc_id}")
    assert preview.status_code == 200
    assert "Board Briefing" in preview.text
    docx_frame = client.get(f"/documents/{doc_id}/preview")
    assert docx_frame.status_code == 200
    assert "Confidential DOCX Preview" in docx_frame.text

    # 9. Share document page & submit
    share_page = client.get(f"/documents/{doc_id}/share")
    assert share_page.status_code == 200
    share_submit = client.post(
        f"/documents/{doc_id}/share",
        data={
            "recipient_email": "ui_recipient@example.com",
            "permission": "VIEW",
            "csrf_token": session_csrf,
        },
        follow_redirects=False,
    )
    assert share_submit.status_code == 303

    # 10. Manage permissions page
    perms = client.get(f"/documents/{doc_id}/permissions")
    assert perms.status_code == 200
    assert "ui_recipient@example.com" in perms.text

    # 11. Audit history page
    audit_page = client.get("/audit")
    assert audit_page.status_code == 200
    assert "CHAIN VERIFIED" in audit_page.text

    # 12. User profile page
    profile = client.get("/profile")
    assert profile.status_code == 200
    assert "ui_owner@example.com" in profile.text

    # Logout & login as recipient to verify 7. Shared With Me & 3. Login page
    logout = client.post(
        "/logout", data={"csrf_token": session_csrf}, follow_redirects=False
    )
    assert logout.status_code == 303

    login_page = client.get("/login")
    assert login_page.status_code == 200
    login_csrf = extract_csrf_from_html(login_page.text)
    login_submit = client.post(
        "/login",
        data={
            "email": "ui_recipient@example.com",
            "password": "Password123",
            "csrf_token": login_csrf,
        },
        follow_redirects=False,
    )
    assert login_submit.status_code == 303

    shared_page = client.get("/documents/shared")
    assert shared_page.status_code == 200
    assert "Board Briefing" in shared_page.text
    assert "VIEW ONLY" in shared_page.text
