"""Strict file validation, magic-byte inspection, and filename sanitization."""

import hashlib
import io
import os
import re
import zipfile
from dataclasses import dataclass

from fastapi import HTTPException, status

ALLOWED_EXTENSION_MIME_MAP: dict[str, str] = {
    "pdf": "application/pdf",
    "doc": "application/msword",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "txt": "text/plain",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
}

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._ -]+")


@dataclass(frozen=True)
class ValidatedUpload:
    """Validated file metadata ready for isolated persistence."""

    original_filename: str
    file_extension: str
    mime_type: str
    file_size: int
    sha256_checksum: str
    content: bytes


def sanitize_filename(raw_filename: str | None) -> str:
    """Sanitize a client-supplied filename against path traversal and control chars."""
    if not raw_filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A file with a valid filename is required.",
        )
    # Strip any Windows or POSIX directory components
    base = os.path.basename(raw_filename.replace("\\", "/")).strip()
    base = base.replace("\x00", "")
    cleaned = _SAFE_NAME_RE.sub("_", base).strip(" .")
    if not cleaned or "." not in cleaned:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename or missing supported extension.",
        )
    if len(cleaned) > 200:
        stem, ext = cleaned.rsplit(".", 1)
        cleaned = f"{stem[: 190 - len(ext)]}.{ext}"
    return cleaned


def _verify_magic_bytes(ext: str, content: bytes) -> bool:
    """Verify file signature matches the declared extension."""
    if ext == "pdf":
        return content.startswith(b"%PDF-")
    if ext == "png":
        return content.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in {"jpg", "jpeg"}:
        return content.startswith(b"\xff\xd8\xff")
    if ext == "doc":
        return content.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
    if ext == "docx":
        if not content.startswith(b"PK\x03\x04"):
            return False
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                names = set(zf.namelist())
                return "[Content_Types].xml" in names or any(
                    n.startswith("word/") for n in names
                )
        except zipfile.BadZipFile:
            return False
    if ext == "txt":
        if b"\x00" in content:
            return False
        try:
            content.decode("utf-8")
            return True
        except UnicodeDecodeError:
            return False
    return False


def validate_uploaded_file(
    raw_filename: str | None,
    content: bytes,
    max_size_bytes: int,
    allowed_extensions: frozenset[str],
) -> ValidatedUpload:
    """Validate extension, size, magic bytes, and compute SHA-256 checksum."""
    safe_name = sanitize_filename(raw_filename)
    ext = safe_name.rsplit(".", 1)[-1].lower()
    if ext not in allowed_extensions or ext not in ALLOWED_EXTENSION_MIME_MAP:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported file type. Allowed: PDF, DOC, DOCX, TXT, PNG, JPG, JPEG.",
        )
    file_size = len(content)
    if file_size <= 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )
    if file_size > max_size_bytes:
        max_mb = max_size_bytes / (1024 * 1024)
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"File exceeds the maximum allowed size of {max_mb:.1f} MB.",
        )
    if not _verify_magic_bytes(ext, content):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File content does not match the declared file extension.",
        )
    checksum = hashlib.sha256(content).hexdigest()
    return ValidatedUpload(
        original_filename=safe_name,
        file_extension=ext,
        mime_type=ALLOWED_EXTENSION_MIME_MAP[ext],
        file_size=file_size,
        sha256_checksum=checksum,
        content=content,
    )
