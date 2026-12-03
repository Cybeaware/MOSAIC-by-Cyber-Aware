"""Token monouso per verifica email e recupero password."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKeyConstraint, Index, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPrimaryKey


class EmailActionToken(UUIDPrimaryKey, Base):
    __tablename__ = "email_action_tokens"
    __table_args__ = (
        ForeignKeyConstraint(
            ["user_id", "identity_installation_id"],
            ["identity.users.id", "identity.users.identity_installation_id"],
            ondelete="CASCADE",
            name="fk_email_action_tokens_user_installation",
        ),
        UniqueConstraint("token_hash", name="uq_email_action_tokens_token_hash"),
        CheckConstraint(
            "purpose IN ('email_verification', 'password_reset')",
            name="valid_email_action_token_purpose",
        ),
        Index(
            "ix_email_action_tokens_user_purpose",
            "user_id", "identity_installation_id", "purpose",
        ),
        {"schema": "identity"},
    )

    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    identity_installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    purpose: Mapped[str] = mapped_column(String(32), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
