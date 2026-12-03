"""Contatore persistente tentativi auth senza conservare email/IP in chiaro."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import DateTime, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPrimaryKey


class AuthAttemptBucket(UUIDPrimaryKey, Base):
    __tablename__ = "auth_attempt_buckets"
    __table_args__ = (
        UniqueConstraint("installation_id", "subject_key_hash", name="uq_auth_attempt_bucket_subject"),
        {"schema": "security"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    subject_key_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    window_started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    attempts: Mapped[int] = mapped_column(default=0, nullable=False)
    blocked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
