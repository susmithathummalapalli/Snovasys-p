"""Private filesystem storage service outside public static paths."""

import uuid
from pathlib import Path

from fastapi import HTTPException, status

from app.config import Settings


class PrivateStorageService:
    """Reads and writes uploaded documents inside an isolated private directory."""

    def __init__(self, settings: Settings) -> None:
        self.root = settings.storage_root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _safe_resolve(self, stored_filename: str) -> Path:
        candidate = (self.root / stored_filename).resolve()
        if candidate.parent != self.root:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid storage path reference.",
            )
        return candidate

    def save_bytes(self, content: bytes, extension: str) -> str:
        """Persist validated bytes under a randomized UUID filename."""
        stored_filename = f"{uuid.uuid4().hex}.{extension.lower()}"
        target = self._safe_resolve(stored_filename)
        temp_target = self._safe_resolve(f".tmp_{stored_filename}")
        temp_target.write_bytes(content)
        temp_target.replace(target)
        return stored_filename

    def read_bytes(self, stored_filename: str) -> bytes:
        """Read private document bytes; raises 404 if missing on disk."""
        target = self._safe_resolve(stored_filename)
        if not target.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Document content is unavailable in secure storage.",
            )
        return target.read_bytes()

    def get_file_path(self, stored_filename: str) -> Path:
        """Return verified absolute path inside STORAGE_ROOT for streaming responses."""
        target = self._safe_resolve(stored_filename)
        if not target.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Document content is unavailable in secure storage.",
            )
        return target

    def delete_file(self, stored_filename: str) -> None:
        """Delete a stored document file if present."""
        target = self._safe_resolve(stored_filename)
        if target.is_file():
            target.unlink()
