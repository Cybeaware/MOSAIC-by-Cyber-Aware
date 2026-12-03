"""Inviti monouso per membership organizzative."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKeyConstraint, Index, String, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPrimaryKey


class OrganizationInvitation(UUIDPrimaryKey, Base):
    __tablename__ = "organization_invitations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "installation_id"],
            ["organizations.organizations.id", "organizations.organizations.installation_id"],
            ondelete="CASCADE",
            name="fk_organization_invitations_organization_scope",
        ),
        ForeignKeyConstraint(
            ["invited_user_id", "identity_installation_id"],
            ["identity.users.id", "identity.users.identity_installation_id"],
            ondelete="RESTRICT",
            name="fk_organization_invitations_invited_user_scope",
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
            name="fk_organization_invitations_sponsor_scope",
        ),
        UniqueConstraint("token_hash", name="uq_organization_invitations_token_hash"),
        CheckConstraint("role_code IN ('admin', 'operator', 'viewer')", name="valid_org_invitation_role"),
        CheckConstraint("status IN ('pending', 'accepted', 'revoked', 'expired')", name="valid_org_invitation_status"),
        CheckConstraint("expires_at > created_at", name="valid_org_invitation_expiry"),
        Index(
            "uq_organization_invitation_pending",
            "organization_id", "invited_user_id",
            unique=True,
            postgresql_where=text("status = 'pending'"),
        ),
        {"schema": "organizations"},
    )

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
