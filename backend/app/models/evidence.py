"""Dominio evidence con originali/derivati e catena di custodia."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKey


class Evidence(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "evidence"
    __table_args__ = (
        ForeignKeyConstraint(
            ["investigation_id", "organization_id", "installation_id"],
            [
                "investigations.investigations.id",
                "investigations.investigations.organization_id",
                "investigations.investigations.installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_evidence_investigation_scope",
        ),
        UniqueConstraint("id", "installation_id", name="uq_evidence_id_installation"),
        UniqueConstraint(
            "id", "investigation_id", "installation_id",
            name="uq_evidence_id_investigation_installation",
        ),
        CheckConstraint(
            "status IN ('acquired', 'to_verify', 'verified', 'disputed', 'untrusted', 'archived')",
            name="valid_evidence_status",
        ),
        CheckConstraint(
            "classification_level IN ('public', 'internal', 'confidential', 'highly_confidential')",
            name="valid_classification_level",
        ),
        {"schema": "evidence"},
    )

    investigation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    organization_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="acquired")
    classification_level: Mapped[str] = mapped_column(String(24), nullable=False, default="internal")
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class EvidenceAcquisition(UUIDPrimaryKey, Base):
    __tablename__ = "acquisitions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["evidence_id", "installation_id"],
            ["evidence.evidence.id", "evidence.evidence.installation_id"],
            ondelete="RESTRICT",
            name="fk_acquisitions_evidence_scope",
        ),
        UniqueConstraint("id", "evidence_id", "installation_id", name="uq_acquisitions_evidence_scope"),
        CheckConstraint(
            "status IN ('started', 'completed', 'failed', 'cancelled')",
            name="valid_acquisition_status",
        ),
        {"schema": "evidence"},
    )

    evidence_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    source_name: Mapped[str] = mapped_column(String(255), nullable=False)
    source_record_id: Mapped[str | None] = mapped_column(String(512), nullable=True)
    method: Mapped[str] = mapped_column(String(120), nullable=False)
    module_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    module_version: Mapped[str | None] = mapped_column(String(80), nullable=True)
    worker_reference: Mapped[str | None] = mapped_column(String(120), nullable=True)
    acquired_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="started")
    parameters: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)


class EvidenceFile(UUIDPrimaryKey, Base):
    __tablename__ = "evidence_files"
    __table_args__ = (
        ForeignKeyConstraint(
            ["evidence_id", "installation_id"],
            ["evidence.evidence.id", "evidence.evidence.installation_id"],
            ondelete="RESTRICT",
            name="fk_evidence_files_evidence_scope",
        ),
        ForeignKeyConstraint(
            ["acquisition_id", "evidence_id", "installation_id"],
            [
                "evidence.acquisitions.id",
                "evidence.acquisitions.evidence_id",
                "evidence.acquisitions.installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_evidence_files_acquisition_scope",
        ),
        ForeignKeyConstraint(
            ["original_file_id", "evidence_id", "installation_id"],
            [
                "evidence.evidence_files.id",
                "evidence.evidence_files.evidence_id",
                "evidence.evidence_files.installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_evidence_files_original_scope",
        ),
        UniqueConstraint("id", "evidence_id", "installation_id", name="uq_evidence_files_scope"),
        UniqueConstraint("evidence_id", "file_role", "version", name="uq_evidence_files_role_version"),
        CheckConstraint("file_role IN ('original', 'normalized', 'derivative')", name="valid_file_role"),
        CheckConstraint(
            "(file_role = 'original' AND original_file_id IS NULL) OR "
            "(file_role IN ('normalized', 'derivative') AND original_file_id IS NOT NULL)",
            name="valid_file_lineage",
        ),
        CheckConstraint("size_bytes >= 0 AND version >= 1", name="valid_file_size_version"),
        CheckConstraint("storage_backend IN ('filesystem', 's3')", name="valid_storage_backend"),
        {"schema": "evidence"},
    )

    evidence_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    acquisition_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    original_file_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    file_role: Mapped[str] = mapped_column(String(24), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    storage_key: Mapped[str] = mapped_column(String(512), nullable=False)
    storage_backend: Mapped[str] = mapped_column(String(24), nullable=False, default="filesystem", server_default="filesystem")
    storage_version_id: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    media_type: Mapped[str | None] = mapped_column(String(160), nullable=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    hash_algorithm: Mapped[str] = mapped_column(String(24), nullable=False, default="sha256")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class CustodyEvent(UUIDPrimaryKey, Base):
    __tablename__ = "custody_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["evidence_id", "installation_id"],
            ["evidence.evidence.id", "evidence.evidence.installation_id"],
            ondelete="RESTRICT",
            name="fk_custody_events_evidence_scope",
        ),
        UniqueConstraint("id", "evidence_id", "installation_id", name="uq_custody_events_scope"),
        CheckConstraint(
            "actor_type IN ('user', 'worker', 'system')",
            name="valid_custody_actor_type",
        ),
        {"schema": "evidence"},
    )

    evidence_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_reference: Mapped[str] = mapped_column(String(160), nullable=False)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    details: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    previous_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    event_hash: Mapped[str] = mapped_column(String(128), nullable=False)


class EvidenceTransformation(UUIDPrimaryKey, Base):
    """Append-only edge describing how an output file relates to its input."""

    __tablename__ = "evidence_transformations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["evidence_id", "installation_id"],
            ["evidence.evidence.id", "evidence.evidence.installation_id"],
            ondelete="RESTRICT",
            name="fk_evidence_transformations_evidence_scope",
        ),
        ForeignKeyConstraint(
            ["input_file_id", "evidence_id", "installation_id"],
            ["evidence.evidence_files.id", "evidence.evidence_files.evidence_id",
             "evidence.evidence_files.installation_id"],
            ondelete="RESTRICT",
            name="fk_evidence_transformations_input_scope",
        ),
        ForeignKeyConstraint(
            ["output_file_id", "evidence_id", "installation_id"],
            ["evidence.evidence_files.id", "evidence.evidence_files.evidence_id",
             "evidence.evidence_files.installation_id"],
            ondelete="RESTRICT",
            name="fk_evidence_transformations_output_scope",
        ),
        UniqueConstraint("output_file_id", name="uq_evidence_transformation_output"),
        CheckConstraint("input_file_id <> output_file_id", name="no_evidence_transformation_self_link"),
        CheckConstraint("length(configuration_sha256) = 64 AND configuration_sha256 !~ '[^0-9a-f]'", name="valid_transformation_config_sha256"),
        { "schema": "evidence" },
    )

    evidence_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    input_file_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    output_file_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    tool_name: Mapped[str] = mapped_column(String(120), nullable=False)
    tool_version: Mapped[str] = mapped_column(String(80), nullable=False)
    configuration_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    execution_attestation: Mapped[str] = mapped_column(String(100), nullable=False, default="operator_declared_external_execution")
    runner_image_digest: Mapped[str | None] = mapped_column(String(255), nullable=True)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    actor_reference: Mapped[str] = mapped_column(String(160), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class EvidenceStorageWriteIntent(UUIDPrimaryKey, Base):
    """Intento immutabile registrato prima di scrivere un oggetto nello storage."""

    __tablename__ = "storage_write_intents"
    __table_args__ = (
        ForeignKeyConstraint(
            ["evidence_id", "installation_id"],
            ["evidence.evidence.id", "evidence.evidence.installation_id"],
            ondelete="RESTRICT",
            name="fk_storage_write_intents_evidence_scope",
        ),
        ForeignKeyConstraint(
            ["source_file_id", "evidence_id", "installation_id"],
            ["evidence.evidence_files.id", "evidence.evidence_files.evidence_id",
             "evidence.evidence_files.installation_id"],
            ondelete="RESTRICT",
            name="fk_storage_write_intents_source_scope",
        ),
        UniqueConstraint("output_file_id", name="uq_storage_write_intents_output"),
        UniqueConstraint("storage_backend", "storage_key", name="uq_storage_write_intents_storage_key"),
        CheckConstraint("storage_backend IN ('filesystem', 's3')", name="valid_storage_intent_backend"),
        CheckConstraint("expected_size_bytes >= 0", name="valid_storage_intent_size"),
        CheckConstraint("length(expected_sha256) = 64 AND expected_sha256 !~ '[^0-9a-f]'", name="valid_storage_intent_sha256"),
        CheckConstraint("length(configuration_sha256) = 64 AND configuration_sha256 !~ '[^0-9a-f]'", name="valid_storage_intent_config_sha256"),
        CheckConstraint("execution_attestation IN ('docker_allowlisted_no_network_readonly_root')", name="valid_storage_intent_attestation"),
        CheckConstraint("runner_image_digest ~ '^sha256:[0-9a-f]{64}$'", name="valid_storage_intent_runner_digest"),
        {"schema": "evidence"},
    )

    evidence_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    source_file_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    output_file_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    storage_backend: Mapped[str] = mapped_column(String(24), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(512), nullable=False)
    expected_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    expected_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    tool_name: Mapped[str] = mapped_column(String(120), nullable=False)
    tool_version: Mapped[str] = mapped_column(String(80), nullable=False)
    configuration_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    execution_attestation: Mapped[str] = mapped_column(String(100), nullable=False)
    runner_image_digest: Mapped[str] = mapped_column(String(255), nullable=False)
    actor_reference: Mapped[str] = mapped_column(String(160), nullable=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class EvidenceAnnotation(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "evidence_annotations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["evidence_id", "installation_id"],
            ["evidence.evidence.id", "evidence.evidence.installation_id"],
            ondelete="RESTRICT",
            name="fk_evidence_annotations_evidence_scope",
        ),
        CheckConstraint("annotation_type IN ('fact', 'interpretation', 'opinion')", name="valid_annotation_type"),
        {"schema": "evidence"},
    )

    evidence_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    actor_reference: Mapped[str] = mapped_column(String(160), nullable=False)
    annotation_type: Mapped[str] = mapped_column(String(24), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)


class EvidenceValidation(UUIDPrimaryKey, Base):
    __tablename__ = "evidence_validations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["evidence_id", "installation_id"],
            ["evidence.evidence.id", "evidence.evidence.installation_id"],
            ondelete="RESTRICT",
            name="fk_evidence_validations_evidence_scope",
        ),
        CheckConstraint(
            "validation_status IN ('verified', 'disputed', 'untrusted', 'inconclusive')",
            name="valid_validation_status",
        ),
        {"schema": "evidence"},
    )

    evidence_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    validator_reference: Mapped[str] = mapped_column(String(160), nullable=False)
    method: Mapped[str] = mapped_column(String(160), nullable=False)
    validation_status: Mapped[str] = mapped_column(String(24), nullable=False)
    validated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
", name="valid_storage_intent_runner_digest"),
        {"schema": "evidence"},
    )

    evidence_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    source_file_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    output_file_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    storage_backend: Mapped[str] = mapped_column(String(24), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(512), nullable=False)
    expected_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    expected_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    tool_name: Mapped[str] = mapped_column(String(120), nullable=False)
    tool_version: Mapped[str] = mapped_column(String(80), nullable=False)
    configuration_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    execution_attestation: Mapped[str] = mapped_column(String(100), nullable=False)
    runner_image_digest: Mapped[str] = mapped_column(String(255), nullable=False)
    actor_reference: Mapped[str] = mapped_column(String(160), nullable=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class EvidenceAnnotation(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "evidence_annotations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["evidence_id", "installation_id"],
            ["evidence.evidence.id", "evidence.evidence.installation_id"],
            ondelete="RESTRICT",
            name="fk_evidence_annotations_evidence_scope",
        ),
        CheckConstraint("annotation_type IN ('fact', 'interpretation', 'opinion')", name="valid_annotation_type"),
        {"schema": "evidence"},
    )

    evidence_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    actor_reference: Mapped[str] = mapped_column(String(160), nullable=False)
    annotation_type: Mapped[str] = mapped_column(String(24), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)


class EvidenceValidation(UUIDPrimaryKey, Base):
    __tablename__ = "evidence_validations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["evidence_id", "installation_id"],
            ["evidence.evidence.id", "evidence.evidence.installation_id"],
            ondelete="RESTRICT",
            name="fk_evidence_validations_evidence_scope",
        ),
        CheckConstraint(
            "validation_status IN ('verified', 'disputed', 'untrusted', 'inconclusive')",
            name="valid_validation_status",
        ),
        {"schema": "evidence"},
    )

    evidence_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    validator_reference: Mapped[str] = mapped_column(String(160), nullable=False)
    method: Mapped[str] = mapped_column(String(160), nullable=False)
    validation_status: Mapped[str] = mapped_column(String(24), nullable=False)
    validated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
