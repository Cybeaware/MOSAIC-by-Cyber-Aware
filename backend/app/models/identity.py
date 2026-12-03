"""Modelli iniziali del dominio identity.

Il disegno fisico è incrementale: queste entità costituiscono la prima base
P-03 e non dichiarano completato il dominio di autenticazione.
"""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import DateTime, ForeignKeyConstraint, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKey


class User(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "users"
    __table_args__ = (
        ForeignKeyConstraint(
            ["identity_installation_id"],
            ["organizations.installations.id"],
            ondelete="RESTRICT",
            name="fk_users_identity_installation",
        ),
        UniqueConstraint("id", "identity_installation_id", name="uq_users_id_installation"),
        {"schema": "identity"},
    )

    identity_installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(160), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")


class UserEmail(UUIDPrimaryKey, Base):
    __tablename__ = "user_emails"
    __table_args__ = (
        ForeignKeyConstraint(
            ["user_id", "identity_installation_id"],
            ["identity.users.id", "identity.users.identity_installation_id"],
            ondelete="CASCADE",
            name="fk_user_emails_user_installation",
        ),
        UniqueConstraint("identity_installation_id", "normalized_email", name="uq_user_emails_installation_email"),
        {"schema": "identity"},
    )

    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    identity_installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    normalized_email: Mapped[str] = mapped_column(String(320), nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
