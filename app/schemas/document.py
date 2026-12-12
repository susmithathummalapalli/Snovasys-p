"""Document response schemas."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel


class DocumentResponse(BaseModel):
    id: UUID
    owner_id: UUID
    title: str
    original_filename: str
    mime_type: str
    file_extension: str
    file_size: int
    sha256_checksum: str
    created_at: datetime
    access_level: str
