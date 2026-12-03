"""Worker registry e orchestrazione dei job."""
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

from app.db.base import Base, TimestampMixin, UUIDPrimaryKey


class Worker(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "workers"
    __table_args__ = (
        ForeignKeyConstraint(
            ["installation_id"],
            ["organizations.installations.id"],
            ondelete="RESTRICT",
            name="fk_workers_installation",
        ),
        UniqueConstraint("id", "installation_id", name="uq_workers_id_installation"),
        UniqueConstraint("installation_id", "worker_name", name="uq_workers_installation_name"),
        CheckConstraint(
            "status IN ('registered', 'online', 'busy', 'degraded', 'offline', 'revoked', 'quarantined')",
            name="valid_worker_status",
        ),
        CheckConstraint("capacity_cpu >= 0 AND capacity_memory_mb >= 0", name="valid_worker_capacity"),
        {"schema": "operations"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    worker_name: Mapped[str] = mapped_column(String(160), nullable=False)
    worker_version: Mapped[str] = mapped_column(String(80), nullable=False)
    region: Mapped[str] = mapped_column(String(80), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="registered")
    capabilities: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    capacity_cpu: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    capacity_memory_mb: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class WorkerCredential(UUIDPrimaryKey, Base):
    __tablename__ = "worker_credentials"
    __table_args__ = (
        ForeignKeyConstraint(
            ["worker_id", "installation_id"],
            ["operations.workers.id", "operations.workers.installation_id"],
            ondelete="CASCADE",
            name="fk_worker_credentials_worker_scope",
        ),
        UniqueConstraint("token_hash", name="uq_worker_credentials_token_hash"),
        {"schema": "operations"},
    )

    worker_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Job(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "jobs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["investigation_id", "organization_id", "installation_id"],
            [
                "investigations.investigations.id",
                "investigations.investigations.organization_id",
                "investigations.investigations.installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_jobs_investigation_scope",
        ),
        ForeignKeyConstraint(
            ["module_version_id"],
            ["osint.module_versions.id"],
            ondelete="RESTRICT",
            name="fk_jobs_module_version",
        ),
        ForeignKeyConstraint(
            ["assigned_worker_id", "installation_id"],
            ["operations.workers.id", "operations.workers.installation_id"],
            ondelete="RESTRICT",
            name="fk_jobs_assigned_worker_scope",
        ),
        UniqueConstraint("id", "installation_id", name="uq_jobs_id_installation"),
        UniqueConstraint("installation_id", "idempotency_key", name="uq_jobs_idempotency"),
        CheckConstraint(
            "status IN ('queued', 'assigned', 'running', 'succeeded', 'failed', 'timed_out', 'cancelled', 'dead_letter')",
            name="valid_job_status",
        ),
        CheckConstraint(
            "classification_level IN ('public', 'internal', 'confidential', 'highly_confidential')",
            name="valid_job_classification",
        ),
        CheckConstraint("attempt_count >= 0", name="valid_job_attempt_count"),
        CheckConstraint("priority BETWEEN 0 AND 100", name="valid_job_priority"),
        {"schema": "operations"},
    )

    investigation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    organization_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    module_version_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    assigned_worker_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    requested_by_reference: Mapped[str] = mapped_column(String(160), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(160), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="queued")
    classification_level: Mapped[str] = mapped_column(String(24), nullable=False, default="internal")
    input_parameters: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    deadline_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class JobAttempt(UUIDPrimaryKey, Base):
    __tablename__ = "job_attempts"
    __table_args__ = (
        ForeignKeyConstraint(
            ["job_id", "installation_id"],
            ["operations.jobs.id", "operations.jobs.installation_id"],
            ondelete="CASCADE",
            name="fk_job_attempts_job_scope",
        ),
        ForeignKeyConstraint(
            ["worker_id", "installation_id"],
            ["operations.workers.id", "operations.workers.installation_id"],
            ondelete="RESTRICT",
            name="fk_job_attempts_worker_scope",
        ),
        UniqueConstraint("job_id", "attempt_number", name="uq_job_attempts_number"),
        CheckConstraint("status IN ('assigned', 'running', 'succeeded', 'failed', 'timed_out', 'cancelled')", name="valid_attempt_status"),
        CheckConstraint("attempt_number >= 1", name="valid_attempt_number"),
        {"schema": "operations"},
    )

    job_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    worker_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    attempt_number: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="assigned")
    assigned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(120), nullable=True)
    output_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    output_metadata: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)


class OutboxEvent(UUIDPrimaryKey, Base):
    """Evento durevole da pubblicare dopo il commit della transazione applicativa."""
    __tablename__ = "outbox_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["installation_id"],
            ["organizations.installations.id"],
            ondelete="RESTRICT",
            name="fk_outbox_events_installation",
        ),
        UniqueConstraint("id", "installation_id", name="uq_outbox_id_installation"),
        UniqueConstraint("installation_id", "event_key", name="uq_outbox_event_key"),
        CheckConstraint(
            "length(event_key) > 0 AND event_key = btrim(event_key)",
            name="valid_outbox_event_key",
        ),
        CheckConstraint(
            "length(schema_version) > 0 AND schema_version = btrim(schema_version)",
            name="valid_outbox_schema_version",
        ),
        CheckConstraint(
            "payload_hash IS NULL OR payload_hash ~ '^[0-9a-f]{64}$'",
            name="valid_outbox_payload_hash",
        ),
        CheckConstraint(
            "status IN ('pending', 'processing', 'published', 'dead_letter')",
            name="valid_outbox_status",
        ),
        CheckConstraint("attempt_count >= 0", name="valid_outbox_attempt_count"),
        {"schema": "operations"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_key: Mapped[str] = mapped_column(String(200), nullable=False)
    event_type: Mapped[str] = mapped_column(String(160), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(40), nullable=False, default="v1")
    aggregate_type: Mapped[str] = mapped_column(String(80), nullable=False)
    aggregate_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    locked_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    lease_token: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class InboxMessage(UUIDPrimaryKey, Base):
    """Deduplicazione durevole dei messaggi ricevuti dai consumer."""
    __tablename__ = "inbox_messages"
    __table_args__ = (
        ForeignKeyConstraint(
            ["installation_id"],
            ["organizations.installations.id"],
            ondelete="RESTRICT",
            name="fk_inbox_messages_installation",
        ),
        UniqueConstraint(
            "installation_id", "consumer_name", "message_id",
            name="uq_inbox_consumer_message",
        ),
        CheckConstraint(
            "status IN ('received', 'processed', 'failed')",
            name="valid_inbox_status",
        ),
        CheckConstraint(
            "payload_hash IS NULL OR payload_hash ~ '^[0-9a-f]{64}$'",
            name="valid_inbox_payload_hash",
        ),
        {"schema": "operations"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    consumer_name: Mapped[str] = mapped_column(String(120), nullable=False)
    message_id: Mapped[str] = mapped_column(String(200), nullable=False)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="received")
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    outcome: Mapped[str | None] = mapped_column(String(32), nullable=True)


class DeadLetterEvent(UUIDPrimaryKey, Base):
    """Copia immutabile del messaggio che ha superato la soglia di retry."""
    __tablename__ = "dead_letter_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["outbox_event_id", "installation_id"],
            ["operations.outbox_events.id", "operations.outbox_events.installation_id"],
            ondelete="RESTRICT",
            name="fk_dead_letter_outbox_scope",
        ),
        UniqueConstraint("installation_id", "outbox_event_id", name="uq_dead_letter_outbox"),
        CheckConstraint("attempt_count >= 1", name="valid_dead_letter_attempt_count"),
        CheckConstraint(
            "payload_hash IS NULL OR payload_hash ~ '^[0-9a-f]{64}
        {"schema": "operations"},
    )

    outbox_event_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(String(160), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False)
    failed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    error_code: Mapped[str] = mapped_column(String(80), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_reference: Mapped[str | None] = mapped_column(String(160), nullable=True)
",
            name="valid_outbox_payload_hash",
        ),
        CheckConstraint(
            "("
            "(status = 'processing' AND locked_at IS NOT NULL "
            "AND locked_by IS NOT NULL AND length(locked_by) > 0 AND lease_token IS NOT NULL)"
            " OR "
            "(status <> 'processing' AND locked_by IS NULL AND lease_token IS NULL)"
            ")",
            name="valid_outbox_lease",
        ),
        CheckConstraint(
            "status IN ('pending', 'processing', 'published', 'dead_letter')",
            name="valid_outbox_status",
        ),
        CheckConstraint("attempt_count >= 0", name="valid_outbox_attempt_count"),
        {"schema": "operations"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_key: Mapped[str] = mapped_column(String(200), nullable=False)
    event_type: Mapped[str] = mapped_column(String(160), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(40), nullable=False, default="v1")
    aggregate_type: Mapped[str] = mapped_column(String(80), nullable=False)
    aggregate_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    locked_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    lease_token: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class InboxMessage(UUIDPrimaryKey, Base):
    """Deduplicazione durevole dei messaggi ricevuti dai consumer."""
    __tablename__ = "inbox_messages"
    __table_args__ = (
        ForeignKeyConstraint(
            ["installation_id"],
            ["organizations.installations.id"],
            ondelete="RESTRICT",
            name="fk_inbox_messages_installation",
        ),
        UniqueConstraint(
            "installation_id", "consumer_name", "message_id",
            name="uq_inbox_consumer_message",
        ),
        CheckConstraint(
            "status IN ('received', 'processed', 'failed')",
            name="valid_inbox_status",
        ),
        {"schema": "operations"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    consumer_name: Mapped[str] = mapped_column(String(120), nullable=False)
    message_id: Mapped[str] = mapped_column(String(200), nullable=False)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="received")
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    outcome: Mapped[str | None] = mapped_column(String(32), nullable=True)


class DeadLetterEvent(UUIDPrimaryKey, Base):
    """Copia immutabile del messaggio che ha superato la soglia di retry."""
    __tablename__ = "dead_letter_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["outbox_event_id", "installation_id"],
            ["operations.outbox_events.id", "operations.outbox_events.installation_id"],
            ondelete="RESTRICT",
            name="fk_dead_letter_outbox_scope",
        ),
        UniqueConstraint("installation_id", "outbox_event_id", name="uq_dead_letter_outbox"),
        CheckConstraint("attempt_count >= 1", name="valid_dead_letter_attempt_count"),
        {"schema": "operations"},
    )

    outbox_event_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(String(160), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False)
    failed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    error_code: Mapped[str] = mapped_column(String(80), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_reference: Mapped[str | None] = mapped_column(String(160), nullable=True)
",
            name="valid_inbox_payload_hash",
        ),
        {"schema": "operations"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    consumer_name: Mapped[str] = mapped_column(String(120), nullable=False)
    message_id: Mapped[str] = mapped_column(String(200), nullable=False)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="received")
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    outcome: Mapped[str | None] = mapped_column(String(32), nullable=True)


class DeadLetterEvent(UUIDPrimaryKey, Base):
    """Copia immutabile del messaggio che ha superato la soglia di retry."""
    __tablename__ = "dead_letter_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["outbox_event_id", "installation_id"],
            ["operations.outbox_events.id", "operations.outbox_events.installation_id"],
            ondelete="RESTRICT",
            name="fk_dead_letter_outbox_scope",
        ),
        UniqueConstraint("installation_id", "outbox_event_id", name="uq_dead_letter_outbox"),
        CheckConstraint("attempt_count >= 1", name="valid_dead_letter_attempt_count"),
        {"schema": "operations"},
    )

    outbox_event_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(String(160), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False)
    failed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    error_code: Mapped[str] = mapped_column(String(80), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_reference: Mapped[str | None] = mapped_column(String(160), nullable=True)
",
            name="valid_outbox_payload_hash",
        ),
        CheckConstraint(
            "("
            "(status = 'processing' AND locked_at IS NOT NULL "
            "AND locked_by IS NOT NULL AND length(locked_by) > 0 AND lease_token IS NOT NULL)"
            " OR "
            "(status <> 'processing' AND locked_by IS NULL AND lease_token IS NULL)"
            ")",
            name="valid_outbox_lease",
        ),
        CheckConstraint(
            "status IN ('pending', 'processing', 'published', 'dead_letter')",
            name="valid_outbox_status",
        ),
        CheckConstraint("attempt_count >= 0", name="valid_outbox_attempt_count"),
        {"schema": "operations"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_key: Mapped[str] = mapped_column(String(200), nullable=False)
    event_type: Mapped[str] = mapped_column(String(160), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(40), nullable=False, default="v1")
    aggregate_type: Mapped[str] = mapped_column(String(80), nullable=False)
    aggregate_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    locked_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    lease_token: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class InboxMessage(UUIDPrimaryKey, Base):
    """Deduplicazione durevole dei messaggi ricevuti dai consumer."""
    __tablename__ = "inbox_messages"
    __table_args__ = (
        ForeignKeyConstraint(
            ["installation_id"],
            ["organizations.installations.id"],
            ondelete="RESTRICT",
            name="fk_inbox_messages_installation",
        ),
        UniqueConstraint(
            "installation_id", "consumer_name", "message_id",
            name="uq_inbox_consumer_message",
        ),
        CheckConstraint(
            "status IN ('received', 'processed', 'failed')",
            name="valid_inbox_status",
        ),
        {"schema": "operations"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    consumer_name: Mapped[str] = mapped_column(String(120), nullable=False)
    message_id: Mapped[str] = mapped_column(String(200), nullable=False)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="received")
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    outcome: Mapped[str | None] = mapped_column(String(32), nullable=True)


class DeadLetterEvent(UUIDPrimaryKey, Base):
    """Copia immutabile del messaggio che ha superato la soglia di retry."""
    __tablename__ = "dead_letter_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["outbox_event_id", "installation_id"],
            ["operations.outbox_events.id", "operations.outbox_events.installation_id"],
            ondelete="RESTRICT",
            name="fk_dead_letter_outbox_scope",
        ),
        UniqueConstraint("installation_id", "outbox_event_id", name="uq_dead_letter_outbox"),
        CheckConstraint("attempt_count >= 1", name="valid_dead_letter_attempt_count"),
        {"schema": "operations"},
    )

    outbox_event_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(String(160), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False)
    failed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    error_code: Mapped[str] = mapped_column(String(80), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_reference: Mapped[str | None] = mapped_column(String(160), nullable=True)
",
            name="valid_dead_letter_payload_hash",
        ),
        CheckConstraint(
            "length(error_code) > 0 AND error_code = btrim(error_code)",
            name="valid_dead_letter_error_code",
        ),
        {"schema": "operations"},
    )

    outbox_event_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(String(160), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False)
    failed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    error_code: Mapped[str] = mapped_column(String(80), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_reference: Mapped[str | None] = mapped_column(String(160), nullable=True)
",
            name="valid_outbox_payload_hash",
        ),
        CheckConstraint(
            "("
            "(status = 'processing' AND locked_at IS NOT NULL "
            "AND locked_by IS NOT NULL AND length(locked_by) > 0 AND lease_token IS NOT NULL)"
            " OR "
            "(status <> 'processing' AND locked_by IS NULL AND lease_token IS NULL)"
            ")",
            name="valid_outbox_lease",
        ),
        CheckConstraint(
            "status IN ('pending', 'processing', 'published', 'dead_letter')",
            name="valid_outbox_status",
        ),
        CheckConstraint("attempt_count >= 0", name="valid_outbox_attempt_count"),
        {"schema": "operations"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_key: Mapped[str] = mapped_column(String(200), nullable=False)
    event_type: Mapped[str] = mapped_column(String(160), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(40), nullable=False, default="v1")
    aggregate_type: Mapped[str] = mapped_column(String(80), nullable=False)
    aggregate_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    locked_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    lease_token: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class InboxMessage(UUIDPrimaryKey, Base):
    """Deduplicazione durevole dei messaggi ricevuti dai consumer."""
    __tablename__ = "inbox_messages"
    __table_args__ = (
        ForeignKeyConstraint(
            ["installation_id"],
            ["organizations.installations.id"],
            ondelete="RESTRICT",
            name="fk_inbox_messages_installation",
        ),
        UniqueConstraint(
            "installation_id", "consumer_name", "message_id",
            name="uq_inbox_consumer_message",
        ),
        CheckConstraint(
            "status IN ('received', 'processed', 'failed')",
            name="valid_inbox_status",
        ),
        {"schema": "operations"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    consumer_name: Mapped[str] = mapped_column(String(120), nullable=False)
    message_id: Mapped[str] = mapped_column(String(200), nullable=False)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="received")
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    outcome: Mapped[str | None] = mapped_column(String(32), nullable=True)


class DeadLetterEvent(UUIDPrimaryKey, Base):
    """Copia immutabile del messaggio che ha superato la soglia di retry."""
    __tablename__ = "dead_letter_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["outbox_event_id", "installation_id"],
            ["operations.outbox_events.id", "operations.outbox_events.installation_id"],
            ondelete="RESTRICT",
            name="fk_dead_letter_outbox_scope",
        ),
        UniqueConstraint("installation_id", "outbox_event_id", name="uq_dead_letter_outbox"),
        CheckConstraint("attempt_count >= 1", name="valid_dead_letter_attempt_count"),
        {"schema": "operations"},
    )

    outbox_event_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(String(160), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False)
    failed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    error_code: Mapped[str] = mapped_column(String(80), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_reference: Mapped[str | None] = mapped_column(String(160), nullable=True)
",
            name="valid_inbox_payload_hash",
        ),
        {"schema": "operations"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    consumer_name: Mapped[str] = mapped_column(String(120), nullable=False)
    message_id: Mapped[str] = mapped_column(String(200), nullable=False)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="received")
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    outcome: Mapped[str | None] = mapped_column(String(32), nullable=True)


class DeadLetterEvent(UUIDPrimaryKey, Base):
    """Copia immutabile del messaggio che ha superato la soglia di retry."""
    __tablename__ = "dead_letter_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["outbox_event_id", "installation_id"],
            ["operations.outbox_events.id", "operations.outbox_events.installation_id"],
            ondelete="RESTRICT",
            name="fk_dead_letter_outbox_scope",
        ),
        UniqueConstraint("installation_id", "outbox_event_id", name="uq_dead_letter_outbox"),
        CheckConstraint("attempt_count >= 1", name="valid_dead_letter_attempt_count"),
        {"schema": "operations"},
    )

    outbox_event_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(String(160), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False)
    failed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    error_code: Mapped[str] = mapped_column(String(80), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_reference: Mapped[str | None] = mapped_column(String(160), nullable=True)
",
            name="valid_outbox_payload_hash",
        ),
        CheckConstraint(
            "("
            "(status = 'processing' AND locked_at IS NOT NULL "
            "AND locked_by IS NOT NULL AND length(locked_by) > 0 AND lease_token IS NOT NULL)"
            " OR "
            "(status <> 'processing' AND locked_by IS NULL AND lease_token IS NULL)"
            ")",
            name="valid_outbox_lease",
        ),
        CheckConstraint(
            "status IN ('pending', 'processing', 'published', 'dead_letter')",
            name="valid_outbox_status",
        ),
        CheckConstraint("attempt_count >= 0", name="valid_outbox_attempt_count"),
        {"schema": "operations"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_key: Mapped[str] = mapped_column(String(200), nullable=False)
    event_type: Mapped[str] = mapped_column(String(160), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(40), nullable=False, default="v1")
    aggregate_type: Mapped[str] = mapped_column(String(80), nullable=False)
    aggregate_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    locked_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    lease_token: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class InboxMessage(UUIDPrimaryKey, Base):
    """Deduplicazione durevole dei messaggi ricevuti dai consumer."""
    __tablename__ = "inbox_messages"
    __table_args__ = (
        ForeignKeyConstraint(
            ["installation_id"],
            ["organizations.installations.id"],
            ondelete="RESTRICT",
            name="fk_inbox_messages_installation",
        ),
        UniqueConstraint(
            "installation_id", "consumer_name", "message_id",
            name="uq_inbox_consumer_message",
        ),
        CheckConstraint(
            "status IN ('received', 'processed', 'failed')",
            name="valid_inbox_status",
        ),
        {"schema": "operations"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    consumer_name: Mapped[str] = mapped_column(String(120), nullable=False)
    message_id: Mapped[str] = mapped_column(String(200), nullable=False)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="received")
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    outcome: Mapped[str | None] = mapped_column(String(32), nullable=True)


class DeadLetterEvent(UUIDPrimaryKey, Base):
    """Copia immutabile del messaggio che ha superato la soglia di retry."""
    __tablename__ = "dead_letter_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["outbox_event_id", "installation_id"],
            ["operations.outbox_events.id", "operations.outbox_events.installation_id"],
            ondelete="RESTRICT",
            name="fk_dead_letter_outbox_scope",
        ),
        UniqueConstraint("installation_id", "outbox_event_id", name="uq_dead_letter_outbox"),
        CheckConstraint("attempt_count >= 1", name="valid_dead_letter_attempt_count"),
        {"schema": "operations"},
    )

    outbox_event_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(String(160), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False)
    failed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    error_code: Mapped[str] = mapped_column(String(80), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_reference: Mapped[str | None] = mapped_column(String(160), nullable=True)


class OrganizationQuota(UUIDPrimaryKey, TimestampMixin, Base):
    """Limiti operativi per organizzazione; non rappresentano piani commerciali."""
    __tablename__ = "organization_quotas"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "installation_id"],
            ["organizations.organizations.id", "organizations.organizations.installation_id"],
            ondelete="CASCADE",
            name="fk_organization_quotas_org_scope",
        ),
        UniqueConstraint("organization_id", "installation_id", name="uq_org_quotas_org_installation"),
        CheckConstraint("max_queued_jobs BETWEEN 1 AND 100000", name="valid_quota_queued_jobs"),
        CheckConstraint("max_concurrent_jobs BETWEEN 1 AND 10000", name="valid_quota_concurrent_jobs"),
        CheckConstraint("max_jobs_per_day BETWEEN 1 AND 10000000", name="valid_quota_jobs_per_day"),
        CheckConstraint("max_worker_cpu BETWEEN 1 AND 100000", name="valid_quota_worker_cpu"),
        CheckConstraint("max_worker_memory_mb BETWEEN 256 AND 1099511627776", name="valid_quota_worker_memory"),
        {"schema": "operations"},
    )

    organization_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    max_queued_jobs: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    max_concurrent_jobs: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    max_jobs_per_day: Mapped[int] = mapped_column(Integer, nullable=False, default=1000)
    max_worker_cpu: Mapped[int] = mapped_column(Integer, nullable=False, default=64)
    max_worker_memory_mb: Mapped[int] = mapped_column(BigInteger, nullable=False, default=262144)
