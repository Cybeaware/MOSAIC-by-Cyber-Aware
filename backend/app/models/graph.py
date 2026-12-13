"""Knowledge graph e risoluzione entità scoped all'indagine."""
from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Numeric,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKey


class Entity(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "entities"
    __table_args__ = (
        ForeignKeyConstraint(
            ["investigation_id", "organization_id", "installation_id"],
            [
                "investigations.investigations.id",
                "investigations.investigations.organization_id",
                "investigations.investigations.installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_entities_investigation_scope",
        ),
        UniqueConstraint("id", "investigation_id", "installation_id", name="uq_entities_investigation_scope"),
        ForeignKeyConstraint(
            ["canonical_entity_id", "investigation_id", "installation_id"],
            ["graph.entities.id", "graph.entities.investigation_id", "graph.entities.installation_id"],
            ondelete="RESTRICT",
            name="fk_entities_canonical_entity_scope",
        ),
        CheckConstraint("resolution_status IN ('resolved', 'under_review', 'merged')", name="valid_resolution_status"),
        CheckConstraint(
            "(resolution_status = 'merged' AND canonical_entity_id IS NOT NULL) OR "
            "(resolution_status <> 'merged' AND canonical_entity_id IS NULL)",
            name="valid_entity_canonical_pointer",
        ),
        CheckConstraint("canonical_entity_id IS NULL OR canonical_entity_id <> id", name="no_entity_self_merge"),
        {"schema": "graph"},
    )

    investigation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    organization_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(80), nullable=False)
    display_label: Mapped[str] = mapped_column(String(255), nullable=False)
    canonical_entity_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    resolution_status: Mapped[str] = mapped_column(String(24), nullable=False, default="under_review")
    version: Mapped[int] = mapped_column(default=1, nullable=False)


class Observation(UUIDPrimaryKey, Base):
    __tablename__ = "observations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["entity_id", "investigation_id", "installation_id"],
            ["graph.entities.id", "graph.entities.investigation_id", "graph.entities.installation_id"],
            ondelete="RESTRICT",
            name="fk_observations_entity_scope",
        ),
        ForeignKeyConstraint(
            ["evidence_id", "investigation_id", "installation_id"],
            [
                "evidence.evidence.id",
                "evidence.evidence.investigation_id",
                "evidence.evidence.installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_observations_evidence_same_investigation",
        ),
        CheckConstraint("confidence >= 0 AND confidence <= 1", name="valid_observation_confidence"),
        CheckConstraint(
            "observation_kind IN ('raw', 'interpretation', 'suggestion')",
            name="valid_observation_kind",
        ),
        {"schema": "graph"},
    )

    entity_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    evidence_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    investigation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    observation_kind: Mapped[str] = mapped_column(String(24), nullable=False)
    source_reference: Mapped[str] = mapped_column(String(512), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    confidence: Mapped[Decimal] = mapped_column(Numeric(5, 4), nullable=False)
    value: Mapped[dict] = mapped_column(JSONB, nullable=False)


class Identifier(UUIDPrimaryKey, Base):
    __tablename__ = "identifiers"
    __table_args__ = (
        ForeignKeyConstraint(
            ["entity_id", "investigation_id", "installation_id"],
            ["graph.entities.id", "graph.entities.investigation_id", "graph.entities.installation_id"],
            ondelete="CASCADE",
            name="fk_identifiers_entity_scope",
        ),
        CheckConstraint("valid_to IS NULL OR valid_from IS NULL OR valid_to >= valid_from", name="valid_identifier_period"),
        {"schema": "graph"},
    )

    entity_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    investigation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    identifier_type: Mapped[str] = mapped_column(String(80), nullable=False)
    value: Mapped[str] = mapped_column(String(1024), nullable=False)
    normalized_value: Mapped[str] = mapped_column(String(1024), nullable=False)
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    valid_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    provenance_reference: Mapped[str] = mapped_column(String(512), nullable=False)


class EntityAttribute(UUIDPrimaryKey, Base):
    __tablename__ = "entity_attributes"
    __table_args__ = (
        ForeignKeyConstraint(
            ["entity_id", "investigation_id", "installation_id"],
            ["graph.entities.id", "graph.entities.investigation_id", "graph.entities.installation_id"],
            ondelete="CASCADE",
            name="fk_entity_attributes_entity_scope",
        ),
        CheckConstraint("valid_to IS NULL OR valid_from IS NULL OR valid_to >= valid_from", name="valid_attribute_period"),
        {"schema": "graph"},
    )

    entity_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    investigation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    attribute_key: Mapped[str] = mapped_column(String(120), nullable=False)
    value: Mapped[dict] = mapped_column(JSONB, nullable=False)
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    valid_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    provenance_reference: Mapped[str] = mapped_column(String(512), nullable=False)


class Relationship(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "relationships"
    __table_args__ = (
        ForeignKeyConstraint(
            ["source_entity_id", "investigation_id", "installation_id"],
            ["graph.entities.id", "graph.entities.investigation_id", "graph.entities.installation_id"],
            ondelete="RESTRICT",
            name="fk_relationships_source_entity_scope",
        ),
        ForeignKeyConstraint(
            ["target_entity_id", "investigation_id", "installation_id"],
            ["graph.entities.id", "graph.entities.investigation_id", "graph.entities.installation_id"],
            ondelete="RESTRICT",
            name="fk_relationships_target_entity_scope",
        ),
        CheckConstraint("source_entity_id <> target_entity_id", name="no_self_relationship"),
        CheckConstraint("confidence >= 0 AND confidence <= 1", name="valid_relationship_confidence"),
        CheckConstraint(
            "verification_status IN ('suggested', 'verified', 'disputed', 'rejected')",
            name="valid_relationship_status",
        ),
        CheckConstraint("valid_to IS NULL OR valid_from IS NULL OR valid_to >= valid_from", name="valid_relationship_period"),
        {"schema": "graph"},
    )

    source_entity_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    target_entity_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    investigation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    relationship_type: Mapped[str] = mapped_column(String(100), nullable=False)
    direction: Mapped[str] = mapped_column(String(16), nullable=False, default="directed")
    confidence: Mapped[Decimal] = mapped_column(Numeric(5, 4), nullable=False)
    verification_status: Mapped[str] = mapped_column(String(24), nullable=False, default="suggested")
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    valid_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    provenance_reference: Mapped[str] = mapped_column(String(512), nullable=False)


class Correlation(UUIDPrimaryKey, Base):
    __tablename__ = "correlations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["source_entity_id", "investigation_id", "installation_id"],
            ["graph.entities.id", "graph.entities.investigation_id", "graph.entities.installation_id"],
            ondelete="RESTRICT",
            name="fk_correlations_source_entity_scope",
        ),
        ForeignKeyConstraint(
            ["candidate_entity_id", "investigation_id", "installation_id"],
            ["graph.entities.id", "graph.entities.investigation_id", "graph.entities.installation_id"],
            ondelete="RESTRICT",
            name="fk_correlations_candidate_entity_scope",
        ),
        CheckConstraint("source_entity_id <> candidate_entity_id", name="no_self_correlation"),
        CheckConstraint("score >= 0 AND score <= 1", name="valid_correlation_score"),
        CheckConstraint("review_status IN ('pending', 'accepted', 'rejected')", name="valid_correlation_review_status"),
        {"schema": "graph"},
    )

    source_entity_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    candidate_entity_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    investigation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    method: Mapped[str] = mapped_column(String(120), nullable=False)
    model_version: Mapped[str | None] = mapped_column(String(120), nullable=True)
    score: Mapped[Decimal] = mapped_column(Numeric(5, 4), nullable=False)
    review_status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class EntityResolutionEvent(UUIDPrimaryKey, Base):
    __tablename__ = "entity_resolution_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["investigation_id", "installation_id"],
            [
                "investigations.investigations.id",
                "investigations.investigations.installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_entity_resolution_events_investigation_scope",
        ),
        CheckConstraint("operation IN ('merge', 'split', 'confirm', 'reject')", name="valid_resolution_operation"),
        {"schema": "graph"},
    )

    investigation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    operation: Mapped[str] = mapped_column(String(24), nullable=False)
    actor_reference: Mapped[str] = mapped_column(String(160), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    details: Mapped[dict] = mapped_column(JSONB, nullable=False)
    event_hash: Mapped[str] = mapped_column(String(128), nullable=False)
