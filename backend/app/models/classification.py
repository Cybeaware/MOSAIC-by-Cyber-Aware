"""Classificazione e decisioni versionate; AI non autorizza declassificazioni."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKey


class ClassificationPolicy(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "policies"
    __table_args__ = (
        UniqueConstraint("installation_id", "policy_key", "version", name="uq_classification_policy_version"),
        CheckConstraint("status IN ('draft', 'active', 'retired')", name="valid_classification_policy_status"),
        {"schema": "classification"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    policy_key: Mapped[str] = mapped_column(String(120), nullable=False)
    version: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="draft")
    rules: Mapped[dict] = mapped_column(JSONB, nullable=False)
    created_by: Mapped[str] = mapped_column(String(160), nullable=False)


class ClassificationRecord(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "classification_records"
    __table_args__ = (
        UniqueConstraint("installation_id", "resource_type", "resource_id", name="uq_classification_resource"),
        CheckConstraint(
            "classification_level IN ('public', 'internal', 'confidential', 'highly_confidential')",
            name="valid_classification_level",
        ),
        CheckConstraint("revision >= 1", name="valid_classification_revision"),
        {"schema": "classification"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(120), nullable=False)
    resource_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    classification_level: Mapped[str] = mapped_column(String(24), nullable=False, default="internal")
    sensitivity_labels: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    policy_version: Mapped[str] = mapped_column(String(80), nullable=False)
    revision: Mapped[int] = mapped_column(default=1, nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    assigned_by: Mapped[str] = mapped_column(String(160), nullable=False)


class ClassificationEvent(UUIDPrimaryKey, Base):
    __tablename__ = "classification_events"
    __table_args__ = (
        CheckConstraint("event_type IN ('assigned', 'increased', 'suggested', 'declassification_requested', 'declassified')", name="valid_classification_event_type"),
        CheckConstraint("source IN ('deterministic', 'ai', 'human', 'system')", name="valid_classification_source"),
        {"schema": "classification"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(120), nullable=False)
    resource_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    previous_level: Mapped[str | None] = mapped_column(String(24), nullable=True)
    new_level: Mapped[str] = mapped_column(String(24), nullable=False)
    event_type: Mapped[str] = mapped_column(String(40), nullable=False)
    source: Mapped[str] = mapped_column(String(24), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(80), nullable=False)
    actor_reference: Mapped[str] = mapped_column(String(160), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    approval_reference: Mapped[str | None] = mapped_column(String(160), nullable=True)
