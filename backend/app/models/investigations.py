"""Dominio investigations: indagini, ownership e partecipanti."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    text,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKey


class Investigation(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "investigations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "owner_user_id", "installation_id", "identity_installation_id"],
            [
                "organizations.memberships.organization_id",
                "organizations.memberships.user_id",
                "organizations.memberships.installation_id",
                "organizations.memberships.identity_installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_investigations_owner_membership",
        ),
        UniqueConstraint("id", "installation_id", name="uq_investigations_id_installation"),
        UniqueConstraint(
            "id", "organization_id", "installation_id",
            name="uq_investigations_id_org_installation",
        ),
        CheckConstraint("status IN ('open', 'in_progress', 'closed', 'archived')", name="valid_status"),
        CheckConstraint("autonomy_mode IN ('manual', 'assisted', 'automatic')", name="valid_autonomy_mode"),
        CheckConstraint(
            "classification_level IN ('public', 'internal', 'confidential', 'highly_confidential')",
            name="valid_classification_level",
        ),
        CheckConstraint("version >= 1", name="valid_version"),
        {"schema": "investigations"},
    )

    organization_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    owner_user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    identity_installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open")
    autonomy_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="manual")
    classification_level: Mapped[str] = mapped_column(String(24), nullable=False, default="internal")
    data_region: Mapped[str | None] = mapped_column(String(32), nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class InvestigationParticipant(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "investigation_participants"
    __table_args__ = (
        ForeignKeyConstraint(
            ["investigation_id", "organization_id", "installation_id"],
            [
                "investigations.investigations.id",
                "investigations.investigations.organization_id",
                "investigations.investigations.installation_id",
            ],
            ondelete="CASCADE",
            name="fk_investigation_participants_investigation_installation",
        ),
        ForeignKeyConstraint(
            ["organization_id", "user_id", "installation_id", "identity_installation_id"],
            [
                "organizations.memberships.organization_id",
                "organizations.memberships.user_id",
                "organizations.memberships.installation_id",
                "organizations.memberships.identity_installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_investigation_participants_membership",
        ),
        UniqueConstraint("investigation_id", "user_id", name="uq_investigation_participants_user"),
        Index(
            "uq_investigation_single_active_owner",
            "investigation_id",
            unique=True,
            postgresql_where=text("role_code = 'owner' AND status = 'active'"),
        ),
        CheckConstraint("role_code IN ('owner', 'admin', 'operator', 'viewer')", name="valid_role_code"),
        CheckConstraint("status IN ('active', 'invited', 'suspended', 'revoked')", name="valid_participant_status"),
        {"schema": "investigations"},
    )

    investigation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    organization_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    identity_installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    role_code: Mapped[str] = mapped_column(String(24), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    joined_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
