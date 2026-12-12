"""Document upload, listing, preview, download, and deletion routes."""

import html
import io
import uuid
import xml.etree.ElementTree as ET
import zipfile

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Request,
    Response,
    UploadFile,
    status,
)
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import func, select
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
from app.models.document import Document
from app.models.share import DocumentShare
from app.schemas.document import DocumentResponse
from app.security.csrf import verify_session_csrf
from app.services.audit_service import record_audit_event
from app.services.document_service import (
    delete_document,
    require_document_download,
    require_document_view,
    upload_document,
)
from app.services.storage_service import PrivateStorageService

router = APIRouter(tags=["documents"])


def _extract_docx_text(raw_bytes: bytes) -> str:
    """Safely extract plain text paragraphs from a DOCX archive for VIEW preview."""
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            if "word/document.xml" not in zf.namelist():
                return "Preview unavailable for this DOCX file."
            xml_bytes = zf.read("word/document.xml")
            if b"<!DOCTYPE" in xml_bytes or b"<!ENTITY" in xml_bytes:
                return "Preview blocked due to unsupported XML directives."
            root = ET.fromstring(xml_bytes)
            paragraphs: list[str] = []
            for para in root.iter():
                if para.tag.endswith("}p"):
                    texts = [
                        node.text
                        for node in para.iter()
                        if node.tag.endswith("}t") and node.text
                    ]
                    if texts:
                        paragraphs.append("".join(texts))
            return "\n\n".join(paragraphs) if paragraphs else "(Empty DOCX document)"
    except Exception:
        return "Unable to render inline preview for this DOCX file."


# --- HTML Pages ---


@router.get("/documents/upload", response_class=HTMLResponse)
def upload_page(
    request: Request,
    auth: AuthContext = Depends(require_auth_page),
    settings: Settings = Depends(get_settings),
):
    return templates.TemplateResponse(
        request=request,
        name="upload.html",
        context={
            "current_user": auth.user,
            "csrf_token": auth.session.csrf_token,
            "active_nav": "upload",
            "max_size_mb": settings.max_upload_size_bytes // (1024 * 1024),
            "error": None,
        },
    )


@router.post("/documents/upload", response_class=HTMLResponse)
async def upload_submit(
    request: Request,
    title: str = Form(""),
    file: UploadFile = File(...),
    csrf_token: str = Form(""),
    auth: AuthContext = Depends(require_auth_page),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    verify_session_csrf(auth.session.csrf_token, csrf_token, request)
    content = await file.read()
    try:
        doc = upload_document(
            db,
            owner=auth.user,
            title=title,
            raw_filename=file.filename,
            content=content,
            settings=settings,
            ip_address=get_client_ip(request, settings),
        )
    except HTTPException as exc:
        return templates.TemplateResponse(
            request=request,
            name="upload.html",
            context={
                "current_user": auth.user,
                "csrf_token": auth.session.csrf_token,
                "active_nav": "upload",
                "max_size_mb": settings.max_upload_size_bytes // (1024 * 1024),
                "error": exc.detail,
            },
            status_code=exc.status_code,
        )

    return RedirectResponse(
        url=f"/documents/{doc.id}?success=Document+uploaded+securely",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/documents/mine", response_class=HTMLResponse)
def my_documents_page(
    request: Request,
    auth: AuthContext = Depends(require_auth_page),
    db: Session = Depends(get_db),
):
    docs = (
        db.execute(
            select(Document)
            .where(Document.owner_id == auth.user.id)
            .order_by(Document.created_at.desc())
        )
        .scalars()
        .all()
    )

    share_counts_rows = db.execute(
        select(DocumentShare.document_id, func.count(DocumentShare.id))
        .where(
            DocumentShare.document_id.in_([d.id for d in docs]) if docs else False,
            DocumentShare.is_active.is_(True),
            DocumentShare.revoked_at.is_(None),
        )
        .group_by(DocumentShare.document_id)
    ).all()
    share_counts = {doc_id: count for doc_id, count in share_counts_rows}

    return templates.TemplateResponse(
        request=request,
        name="my_documents.html",
        context={
            "current_user": auth.user,
            "csrf_token": auth.session.csrf_token,
            "active_nav": "mine",
            "documents": docs,
            "share_counts": share_counts,
            "success": request.query_params.get("success"),
            "error": request.query_params.get("error"),
        },
    )


@router.get("/documents/shared", response_class=HTMLResponse)
def shared_with_me_page(
    request: Request,
    auth: AuthContext = Depends(require_auth_page),
    db: Session = Depends(get_db),
):
    shares = (
        db.execute(
            select(DocumentShare)
            .options(joinedload(DocumentShare.document).joinedload(Document.owner))
            .where(
                DocumentShare.shared_with_user_id == auth.user.id,
                DocumentShare.is_active.is_(True),
                DocumentShare.revoked_at.is_(None),
            )
            .order_by(DocumentShare.updated_at.desc())
        )
        .scalars()
        .all()
    )
    return templates.TemplateResponse(
        request=request,
        name="shared_with_me.html",
        context={
            "current_user": auth.user,
            "csrf_token": auth.session.csrf_token,
            "active_nav": "shared",
            "shares": shares,
        },
    )


@router.get("/documents/{document_id}", response_class=HTMLResponse)
def document_preview_page(
    document_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth_page),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    doc, decision = require_document_view(
        db,
        document_id=document_id,
        user=auth.user,
        ip_address=get_client_ip(request, settings),
    )
    return templates.TemplateResponse(
        request=request,
        name="document_preview.html",
        context={
            "current_user": auth.user,
            "csrf_token": auth.session.csrf_token,
            "active_nav": "mine" if decision.can_manage else "shared",
            "document": doc,
            "decision": decision,
            "success": request.query_params.get("success"),
            "error": request.query_params.get("error"),
        },
    )


@router.get("/documents/{document_id}/content")
def document_inline_content(
    document_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth_api),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    """Stream private document inline for authorized viewers (logs 1 DOCUMENT_VIEW)."""
    ip = get_client_ip(request, settings)
    doc, decision = require_document_view(
        db, document_id=document_id, user=auth.user, ip_address=ip
    )
    storage = PrivateStorageService(settings)
    content = storage.read_bytes(doc.stored_filename)

    record_audit_event(
        db,
        action="DOCUMENT_VIEW",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="document",
        document_id=doc.id,
        status="SUCCESS",
        details={"access_level": decision.access_level},
        ip_address=ip,
    )
    db.commit()

    media_type = doc.mime_type
    if doc.file_extension == "txt":
        media_type = "text/plain; charset=utf-8"

    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'inline; filename="{doc.original_filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/documents/{document_id}/preview")
def document_office_preview(
    document_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth_api),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    """Render safe server-side preview for DOC/DOCX without exposing raw download."""
    ip = get_client_ip(request, settings)
    doc, decision = require_document_view(
        db, document_id=document_id, user=auth.user, ip_address=ip
    )
    storage = PrivateStorageService(settings)
    content = storage.read_bytes(doc.stored_filename)

    record_audit_event(
        db,
        action="DOCUMENT_VIEW",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="document",
        document_id=doc.id,
        status="SUCCESS",
        details={"access_level": decision.access_level, "mode": "office_preview"},
        ip_address=ip,
    )
    db.commit()

    if doc.file_extension == "docx":
        extracted = _extract_docx_text(content)
    else:
        extracted = (
            "Legacy .doc binary format cannot be rendered natively in a browser sandbox.\n"
            f"Filename: {doc.original_filename}\n"
            f"Size: {doc.file_size} bytes\n"
            f"SHA-256: {doc.sha256_checksum}\n\n"
            "Users with DOWNLOAD permission can download the original file."
        )

    safe_html = (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<style>body{font-family:system-ui,-apple-system,sans-serif;padding:24px;"
        "line-height:1.6;color:#0f172a;background:#ffffff;white-space:pre-wrap;}</style>"
        f"</head><body>{html.escape(extracted)}</body></html>"
    )
    return HTMLResponse(
        content=safe_html,
        headers={"X-Content-Type-Options": "nosniff"},
    )


@router.get("/documents/{document_id}/download")
def document_download(
    document_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth_api),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    """Download private document (G3: requires ownership, admin, or DOWNLOAD share)."""
    ip = get_client_ip(request, settings)
    doc, decision = require_document_download(
        db, document_id=document_id, user=auth.user, ip_address=ip
    )
    storage = PrivateStorageService(settings)
    content = storage.read_bytes(doc.stored_filename)

    record_audit_event(
        db,
        action="DOCUMENT_DOWNLOAD",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="document",
        document_id=doc.id,
        status="SUCCESS",
        details={"access_level": decision.access_level},
        ip_address=ip,
    )
    db.commit()

    return Response(
        content=content,
        media_type=doc.mime_type,
        headers={
            "Content-Disposition": f'attachment; filename="{doc.original_filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/documents/{document_id}/delete")
def document_delete_submit(
    document_id: uuid.UUID,
    request: Request,
    csrf_token: str = Form(""),
    auth: AuthContext = Depends(require_auth_page),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    verify_session_csrf(auth.session.csrf_token, csrf_token, request)
    delete_document(
        db,
        document_id=document_id,
        actor=auth.user,
        settings=settings,
        ip_address=get_client_ip(request, settings),
    )
    return RedirectResponse(
        url="/documents/mine?success=Document+deleted+permanently",
        status_code=status.HTTP_303_SEE_OTHER,
    )


# --- JSON API endpoints ---


@router.post("/api/documents", response_model=DocumentResponse, status_code=201)
async def api_upload_document(
    request: Request,
    title: str = Form(""),
    file: UploadFile = File(...),
    csrf_token: str = Form(""),
    auth: AuthContext = Depends(require_auth_api),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    verify_session_csrf(auth.session.csrf_token, csrf_token, request)
    content = await file.read()
    doc = upload_document(
        db,
        owner=auth.user,
        title=title,
        raw_filename=file.filename,
        content=content,
        settings=settings,
        ip_address=get_client_ip(request, settings),
    )
    return DocumentResponse(
        id=doc.id,
        owner_id=doc.owner_id,
        title=doc.title,
        original_filename=doc.original_filename,
        mime_type=doc.mime_type,
        file_extension=doc.file_extension,
        file_size=doc.file_size,
        sha256_checksum=doc.sha256_checksum,
        created_at=doc.created_at,
        access_level="OWNER",
    )


@router.get("/api/documents/{document_id}", response_model=DocumentResponse)
def api_get_document(
    document_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth_api),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    doc, decision = require_document_view(
        db,
        document_id=document_id,
        user=auth.user,
        ip_address=get_client_ip(request, settings),
    )
    return DocumentResponse(
        id=doc.id,
        owner_id=doc.owner_id,
        title=doc.title,
        original_filename=doc.original_filename,
        mime_type=doc.mime_type,
        file_extension=doc.file_extension,
        file_size=doc.file_size,
        sha256_checksum=doc.sha256_checksum,
        created_at=doc.created_at,
        access_level=decision.access_level,
    )


@router.get("/api/documents/{document_id}/view")
def api_view_document(
    document_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth_api),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    return document_inline_content(document_id, request, auth, db, settings)


@router.get("/api/documents/{document_id}/download")
def api_download_document(
    document_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth_api),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    return document_download(document_id, request, auth, db, settings)


@router.delete("/api/documents/{document_id}")
def api_delete_document(
    document_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth_api),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    verify_session_csrf(auth.session.csrf_token, None, request)
    delete_document(
        db,
        document_id=document_id,
        actor=auth.user,
        settings=settings,
        ip_address=get_client_ip(request, settings),
    )
    return {"status": "deleted", "document_id": str(document_id)}
