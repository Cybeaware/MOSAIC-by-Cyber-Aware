"""Modelli iniziali del dominio organizations."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKeyConstraint, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKey


class Installation(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "installations"
    __table_args__ = {"schema": "organizations"}

    name: Mapped[str] = mapped_column(String(160), nullable=False)
    deployment_profile: Mapped[str] = mapped_column(String(24), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")
    data_region: Mapped[str] = mapped_column(String(32), nullable=False, default="eu")


class Organization(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "organizations"
    __table_args__ = (
        ForeignKeyConstraint(["installation_id"], ["organizations.installations.id"], ondelete="RESTRICT"),
        UniqueConstraint("id", "installation_id", name="uq_organizations_id_installation"),
        UniqueConstraint("installation_id", "slug", name="uq_organizations_installation_slug"),
        {"schema": "organizations"},
    )

    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    name: Mapped[str] = mapped_column(String(180), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")
    data_region: Mapped[str | None] = mapped_column(String(32), nullable=True)


class Membership(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "memberships"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "installation_id"],
            ["organizations.organizations.id", "organizations.organizations.installation_id"],
            ondelete="CASCADE",
            name="fk_memberships_organization_installation",
        ),
        ForeignKeyConstraint(
            ["user_id", "identity_installation_id"],
            ["identity.users.id", "identity.users.identity_installation_id"],
            ondelete="RESTRICT",
            name="fk_memberships_user_identity_installation",
        ),
        UniqueConstraint("organization_id", "user_id", name="uq_memberships_org_user"),
        UniqueConstraint(
            "organization_id", "user_id", "installation_id", "identity_installation_id",
            name="uq_memberships_org_user_installation",
        ),
        CheckConstraint("installation_id = identity_installation_id", name="membership_same_installation"),
        CheckConstraint(
            "clearance_level IN ('public', 'internal', 'confidential', 'highly_confidential')",
            name="valid_membership_clearance",
        ),
        {"schema": "organizations"},
    )

    organization_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    identity_installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    role_code: Mapped[str] = mapped_column(String(40), nullable=False)
    clearance_level: Mapped[str] = mapped_column(String(24), nullable=False, default="internal")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="invited")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
