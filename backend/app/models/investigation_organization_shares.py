"""Grant espliciti tra organizzazioni della stessa installazione."""
from __future__ import annotations
from datetime import datetime
from uuid import UUID
from sqlalchemy import CheckConstraint, DateTime, ForeignKeyConstraint, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base, TimestampMixin, UUIDPrimaryKey

class InvestigationOrganizationShare(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "investigation_organization_shares"
    __table_args__ = (
        ForeignKeyConstraint(
            ["investigation_id", "source_organization_id", "installation_id"],
            ["investigations.investigations.id", "investigations.investigations.organization_id", "investigations.investigations.installation_id"],
            ondelete="CASCADE", name="fk_investigation_org_shares_investigation",
        ),
        ForeignKeyConstraint(
            ["destination_organization_id", "installation_id"],
            ["organizations.organizations.id", "organizations.organizations.installation_id"],
            ondelete="RESTRICT", name="fk_investigation_org_shares_destination",
        ),
        UniqueConstraint("investigation_id", "destination_organization_id", name="uq_investigation_org_share_destination"),
        CheckConstraint("source_organization_id <> destination_organization_id", name="valid_investigation_org_share_distinct_orgs"),
        CheckConstraint("role_code IN ('operator', 'viewer')", name="valid_investigation_org_share_role"),
        CheckConstraint("status IN ('active', 'revoked')", name="valid_investigation_org_share_status"),
        {"schema": "investigations"},
    )
    investigation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    source_organization_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    destination_organization_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    role_code: Mapped[str] = mapped_column(String(24), nullable=False, default="viewer")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
