"""Associazione esplicita tra team organizzativi e indagini."""
from __future__ import annotations
from datetime import datetime
from uuid import UUID
from sqlalchemy import CheckConstraint, DateTime, ForeignKeyConstraint, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base, TimestampMixin, UUIDPrimaryKey

class InvestigationTeam(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "investigation_teams"
    __table_args__ = (
        ForeignKeyConstraint(
            ["investigation_id", "organization_id", "installation_id"],
            ["investigations.investigations.id", "investigations.investigations.organization_id", "investigations.investigations.installation_id"],
            ondelete="CASCADE", name="fk_investigation_teams_investigation_scope",
        ),
        ForeignKeyConstraint(
            ["team_id", "organization_id", "installation_id"],
            ["organizations.teams.id", "organizations.teams.organization_id", "organizations.teams.installation_id"],
            ondelete="RESTRICT", name="fk_investigation_teams_team_scope",
        ),
        UniqueConstraint("investigation_id", "team_id", name="uq_investigation_teams_team"),
        CheckConstraint("role_code IN ('operator', 'viewer')", name="valid_investigation_team_role"),
        CheckConstraint("status IN ('active', 'revoked')", name="valid_investigation_team_status"),
        {"schema": "investigations"},
    )
    investigation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    team_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    organization_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    role_code: Mapped[str] = mapped_column(String(24), nullable=False, default="viewer")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
