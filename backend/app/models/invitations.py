"""Inviti espliciti, scoped e revocabili per la collaborazione investigativa."""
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

from app.db.base import Base, UUIDPrimaryKey


class InvestigationInvitation(UUIDPrimaryKey, Base):
    __tablename__ = "investigation_invitations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["investigation_id", "organization_id", "installation_id"],
            [
                "investigations.investigations.id",
                "investigations.investigations.organization_id",
                "investigations.investigations.installation_id",
            ],
            ondelete="CASCADE",
            name="fk_investigation_invitations_investigation_scope",
        ),
        ForeignKeyConstraint(
            ["organization_id", "invited_user_id", "installation_id", "identity_installation_id"],
            [
                "organizations.memberships.organization_id",
                "organizations.memberships.user_id",
                "organizations.memberships.installation_id",
                "organizations.memberships.identity_installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_investigation_invitations_invited_membership",
        ),
        ForeignKeyConstraint(
            ["organization_id", "invited_by_user_id", "installation_id", "identity_installation_id"],
            [
                "organizations.memberships.organization_id",
                "organizations.memberships.user_id",
                "organizations.memberships.installation_id",
                "organizations.memberships.identity_installation_id",
            ],
            ondelete="RESTRICT",
            name="fk_investigation_invitations_sponsor_membership",
        ),
        UniqueConstraint("token_hash", name="uq_investigation_invitations_token_hash"),
        CheckConstraint(
            "role_code IN ('admin', 'operator', 'viewer')",
            name="valid_invitation_role",
        ),
        CheckConstraint(
            "status IN ('pending', 'accepted', 'revoked', 'expired')",
            name="valid_invitation_status",
        ),
        CheckConstraint("expires_at > created_at", name="valid_invitation_expiry"),
        {"schema": "investigations"},
    )

    investigation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    organization_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    identity_installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    invited_user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    invited_by_user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    role_code: Mapped[str] = mapped_column(String(24), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
