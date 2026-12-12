"""Document sharing and permission ORM model."""

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class DocumentShare(Base):
    """Per-user sharing record with VIEW or DOWNLOAD permission."""

    __tablename__ = "document_shares"
    __table_args__ = (
        CheckConstraint(
            "permission IN ('VIEW', 'DOWNLOAD')",
            name="ck_document_shares_permission",
        ),
        CheckConstraint(
            "shared_with_user_id <> shared_by_user_id",
            name="ck_document_shares_no_self_share",
        ),
        UniqueConstraint(
            "document_id",
            "shared_with_user_id",
            name="uq_document_shares_doc_recipient",
        ),
        Index(
            "ix_document_shares_active_lookup",
            "document_id",
            "shared_with_user_id",
            "is_active",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    document_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("documents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    shared_with_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    shared_by_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    permission: Mapped[str] = mapped_column(String(16), nullable=False)
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true"), default=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    document = relationship("Document", back_populates="shares")
    recipient = relationship("User", foreign_keys=[shared_with_user_id])
    granter = relationship("User", foreign_keys=[shared_by_user_id])
