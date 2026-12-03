"""Modelli per team/unità gerarchiche e membership organizzative."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    String,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKey


class Team(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "teams"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "installation_id"],
            ["organizations.organizations.id", "organizations.organizations.installation_id"],
            ondelete="CASCADE",
            name="fk_teams_organization_scope",
        ),
        ForeignKeyConstraint(
            ["parent_team_id", "organization_id", "installation_id"],
            ["organizations.teams.id", "organizations.teams.organization_id", "organizations.teams.installation_id"],
            ondelete="RESTRICT",
            name="fk_teams_parent_scope",
        ),
        UniqueConstraint("id", "organization_id", "installation_id", name="uq_teams_full_scope"),
        UniqueConstraint("organization_id", "installation_id", "slug", name="uq_teams_org_slug"),
        CheckConstraint("status IN ('active', 'archived')", name="valid_team_status"),
        {"schema": "organizations"},
    )

    organization_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    parent_team_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), nullable=False)
    description: Mapped[str] = mapped_column(String(2000), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")


class TeamMembership(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "team_memberships"
    __table_args__ = (
        ForeignKeyConstraint(
            ["team_id", "organization_id", "installation_id"],
            ["organizations.teams.id", "organizations.teams.organization_id", "organizations.teams.installation_id"],
            ondelete="CASCADE",
            name="fk_team_memberships_team_scope",
        ),
        ForeignKeyConstraint(
            ["organization_id", "user_id", "installation_id", "identity_installation_id"],
            [
                "organizations.memberships.organization_id",
                "organizations.memberships.user_id",
                "organizations.memberships.installation_id",
                "organizations.memberships.identity_installation_id",
            ],
            ondelete="CASCADE",
            name="fk_team_memberships_org_member_scope",
        ),
        UniqueConstraint("team_id", "user_id", name="uq_team_memberships_team_user"),
        CheckConstraint("role_code IN ('lead', 'member')", name="valid_team_membership_role"),
        CheckConstraint("status IN ('active', 'suspended', 'revoked')", name="valid_team_membership_status"),
        {"schema": "organizations"},
    )

    team_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    organization_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    identity_installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    role_code: Mapped[str] = mapped_column(String(16), nullable=False, default="member")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
