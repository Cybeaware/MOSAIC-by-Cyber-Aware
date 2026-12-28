"""Politiche di conservazione, legal hold e registro cancellazioni."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint, DateTime, ForeignKeyConstraint, Integer, String,
    Text, UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKey


class RetentionPolicy(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "retention_policies"
    __table_args__ = (
        ForeignKeyConstraint(
            ["installation_id"], ["organizations.installations.id"],
            ondelete="RESTRICT", name="fk_retention_policies_installation",
        ),
        UniqueConstraint("installation_id", "data_category", "scope_type", "scope_id",
                         name="uq_retention_policy_scope_category"),
        CheckConstraint(
            "scope_type IN ('installation', 'organization', 'investigation')",
            name="valid_retention_scope_type",
        ),
        CheckConstraint(
            "data_category IN ('evidence_original', 'evidence_derivative', 'investigation_activity', "
            "'audit_event', 'operational_log', 'report_export', 'temporary_file', 'backup')",
            name="valid_retention_data_category",
        ),
        CheckConstraint("retention_days IS NULL OR retention_days BETWEEN 1 AND 36500",
                        name="valid_retention_days"),
        {"schema": "operations"},
    )
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    scope_type: Mapped[str] = mapped_column(String(24), nullable=False)
    scope_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    data_category: Mapped[str] = mapped_column(String(48), nullable=False)
    retention_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    enabled: Mapped[bool] = mapped_column(nullable=False, default=True, server_default="true")
    reason: Mapped[str] = mapped_column(Text, nullable=False)


class LegalHold(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "legal_holds"
    __table_args__ = (
        ForeignKeyConstraint(
            ["installation_id"], ["organizations.installations.id"],
            ondelete="RESTRICT", name="fk_legal_holds_installation",
        ),
        CheckConstraint("scope_type IN ('investigation', 'resource')",
                        name="valid_legal_hold_scope_type"),
        CheckConstraint("status IN ('active', 'released')", name="valid_legal_hold_status"),
        {"schema": "operations"},
    )
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    scope_type: Mapped[str] = mapped_column(String(24), nullable=False)
    scope_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    created_by: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    released_by: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    released_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DeletionRegistryEntry(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "deletion_registry"
    __table_args__ = (
        ForeignKeyConstraint(
            ["installation_id"], ["organizations.installations.id"],
            ondelete="RESTRICT", name="fk_deletion_registry_installation",
        ),
        CheckConstraint("status IN ('pending', 'held', 'completed', 'cancelled')",
                        name="valid_deletion_registry_status"),
        CheckConstraint("target_type IN ('evidence', 'file', 'report', 'investigation', 'temporary_object')",
                        name="valid_deletion_target_type"),
        {"schema": "operations"},
    )
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    scope_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    hold_reference: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completion_reference: Mapped[str | None] = mapped_column(String(512), nullable=True)
