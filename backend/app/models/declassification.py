"""Richieste di declassificazione con approvazione separata e auditabile."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKey


class DeclassificationRequest(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "declassification_requests"
    __table_args__ = (
        ForeignKeyConstraint(
            ["investigation_id", "organization_id", "installation_id"],
            [
                "investigations.investigations.id",
                "investigations.investigations.organization_id",
                "investigations.investigations.installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_declassification_requests_investigation_scope",
        ),
        CheckConstraint(
            "resource_type IN ('investigation', 'evidence')",
            name="valid_declassification_resource_type",
        ),
        CheckConstraint(
            "current_level IN ('public', 'internal', 'confidential', 'highly_confidential') "
            "AND requested_level IN ('public', 'internal', 'confidential', 'highly_confidential')",
            name="valid_declassification_levels",
        ),
        CheckConstraint(
            "status IN ('pending', 'approved', 'rejected', 'cancelled', 'applied')",
            name="valid_declassification_status",
        ),
        CheckConstraint(
            "approver_id IS NULL OR approver_id <> requester_id",
            name="declassification_separation_of_duties",
        ),
        {"schema": "classification"},
    )

    investigation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    organization_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(32), nullable=False)
    resource_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    current_level: Mapped[str] = mapped_column(String(24), nullable=False)
    requested_level: Mapped[str] = mapped_column(String(24), nullable=False)
    requester_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    approver_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approval_reference: Mapped[str | None] = mapped_column(String(160), nullable=True)
    decision_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
