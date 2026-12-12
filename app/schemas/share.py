"""Sharing and permission schemas."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field


class ShareCreateRequest(BaseModel):
    recipient_email: str = Field(min_length=5, max_length=255)
    permission: Literal["VIEW", "DOWNLOAD"]


class ShareUpdateRequest(BaseModel):
    permission: Literal["VIEW", "DOWNLOAD"]


class ShareResponse(BaseModel):
    id: UUID
    document_id: UUID
    shared_with_user_id: UUID
    recipient_email: str | None = None
    permission: str
    is_active: bool
    created_at: datetime
    revoked_at: datetime | None = None
