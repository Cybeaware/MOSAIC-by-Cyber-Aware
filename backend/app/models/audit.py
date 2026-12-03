"""Registri audit separati e ancoraggi di integrità."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPrimaryKey


class SecurityAuditEvent(UUIDPrimaryKey, Base):
    __tablename__ = "security_audit_events"
    __table_args__ = (
        CheckConstraint("result IN ('success', 'failure', 'denied')", name="valid_audit_result"),
        CheckConstraint("actor_type IN ('user', 'worker', 'system')", name="valid_audit_actor_type"),
        {"schema": "audit"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_reference: Mapped[str] = mapped_column(String(160), nullable=False)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    resource_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    resource_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    result: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    source: Mapped[str] = mapped_column(String(120), nullable=False)
    correlation_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    policy_version: Mapped[str | None] = mapped_column(String(80), nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    previous_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    event_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    details: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)


class InvestigationActivity(UUIDPrimaryKey, Base):
    __tablename__ = "investigation_activity"
    __table_args__ = (
        ForeignKeyConstraint(
            ["investigation_id", "organization_id", "installation_id"],
            [
                "investigations.investigations.id",
                "investigations.investigations.organization_id",
                "investigations.investigations.installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_investigation_activity_scope",
        ),
        CheckConstraint("result IN ('success', 'failure', 'denied')", name="valid_activity_result"),
        {"schema": "audit"},
    )

    investigation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    organization_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_reference: Mapped[str] = mapped_column(String(160), nullable=False)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    resource_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    resource_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    result: Mapped[str] = mapped_column(String(16), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    details: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    previous_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    event_hash: Mapped[str] = mapped_column(String(128), nullable=False)


class OperationalLog(UUIDPrimaryKey, Base):
    __tablename__ = "operational_logs"
    __table_args__ = (
        CheckConstraint("severity IN ('debug', 'info', 'warning', 'error', 'critical')", name="valid_log_severity"),
        {"schema": "operations"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    service_name: Mapped[str] = mapped_column(String(120), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    event_code: Mapped[str] = mapped_column(String(120), nullable=False)
    correlation_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    log_metadata: Mapped[dict] = mapped_column("metadata", JSONB, nullable=False, default=dict)


class AuditCheckpoint(UUIDPrimaryKey, Base):
    __tablename__ = "audit_checkpoints"
    __table_args__ = (
        UniqueConstraint("installation_id", "sequence_number", name="uq_audit_checkpoint_sequence"),
        UniqueConstraint("id", "installation_id", name="uq_audit_checkpoint_id_installation"),
        CheckConstraint("event_count > 0", name="valid_checkpoint_event_count"),
        CheckConstraint("status IN ('created', 'attested', 'failed')", name="valid_checkpoint_status"),
        {"schema": "audit"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    sequence_number: Mapped[int] = mapped_column(BigInteger, nullable=False)
    first_event_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    last_event_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False)
    merkle_root: Mapped[str] = mapped_column(String(128), nullable=False)
    previous_checkpoint_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    checkpoint_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    signature: Mapped[bytes] = mapped_column(nullable=False)
    signing_key_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="created")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AuditAnchor(UUIDPrimaryKey, Base):
    __tablename__ = "audit_anchors"
    __table_args__ = (
        ForeignKeyConstraint(
            ["checkpoint_id", "installation_id"],
            ["audit.audit_checkpoints.id", "audit.audit_checkpoints.installation_id"],
            ondelete="RESTRICT",
            name="fk_audit_anchors_checkpoint_scope",
        ),
        CheckConstraint("verification_status IN ('pending', 'verified', 'failed')", name="valid_anchor_status"),
        {"schema": "audit"},
    )

    checkpoint_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    provider: Mapped[str] = mapped_column(String(120), nullable=False)
    request_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    proof_reference: Mapped[str | None] = mapped_column(String(512), nullable=True)
    verification_status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
