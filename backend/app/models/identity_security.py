"""Modelli di sicurezza dell'identità (P-03).

I segreti TOTP sono memorizzati cifrati; i bearer token non vengono mai
persistiti in chiaro. Le chiavi di cifratura restano esterne al database.
"""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKeyConstraint,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKey


class UserCredential(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "user_credentials"
    __table_args__ = (
        ForeignKeyConstraint(
            ["user_id", "identity_installation_id"],
            ["identity.users.id", "identity.users.identity_installation_id"],
            ondelete="CASCADE",
            name="fk_user_credentials_user_installation",
        ),
        UniqueConstraint("user_id", "identity_installation_id", name="uq_user_credentials_user"),
        {"schema": "identity"},
    )

    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    identity_installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    password_changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    failed_attempts: Mapped[int] = mapped_column(default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class UserMfaMethod(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "user_mfa_methods"
    __table_args__ = (
        ForeignKeyConstraint(
            ["user_id", "identity_installation_id"],
            ["identity.users.id", "identity.users.identity_installation_id"],
            ondelete="CASCADE",
            name="fk_user_mfa_methods_user_installation",
        ),
        UniqueConstraint(
            "user_id", "identity_installation_id", "method_type",
            name="uq_user_mfa_methods_user_type",
        ),
        {"schema": "identity"},
    )

    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    identity_installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    method_type: Mapped[str] = mapped_column(String(24), nullable=False)
    encrypted_secret: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_counter: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    failed_attempts: Mapped[int] = mapped_column(default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")


class UserSession(UUIDPrimaryKey, Base):
    __tablename__ = "user_sessions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["user_id", "identity_installation_id"],
            ["identity.users.id", "identity.users.identity_installation_id"],
            ondelete="CASCADE",
            name="fk_user_sessions_user_installation",
        ),
        UniqueConstraint("token_hash", name="uq_user_sessions_token_hash"),
        {"schema": "identity"},
    )

    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    identity_installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoke_reason: Mapped[str | None] = mapped_column(String(120), nullable=True)
    mfa_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    mfa_recovery_used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class UserMfaRecoveryCode(UUIDPrimaryKey, Base):
    __tablename__ = "user_mfa_recovery_codes"
    __table_args__ = (
        ForeignKeyConstraint(
            ["user_id", "identity_installation_id"],
            ["identity.users.id", "identity.users.identity_installation_id"],
            ondelete="CASCADE",
            name="fk_user_mfa_recovery_codes_user_installation",
        ),
        UniqueConstraint(
            "user_id", "identity_installation_id", "code_hash",
            name="uq_user_mfa_recovery_codes_user_hash",
        ),
        {"schema": "identity"},
    )

    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    identity_installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ExternalIdentityLink(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "external_identity_links"
    __table_args__ = (
        ForeignKeyConstraint(
            ["user_id", "identity_installation_id"],
            ["identity.users.id", "identity.users.identity_installation_id"],
            ondelete="CASCADE",
            name="fk_external_identity_links_user_installation",
        ),
        UniqueConstraint(
            "identity_installation_id", "provider", "external_subject",
            name="uq_external_identity_provider_subject",
        ),
        {"schema": "identity"},
    )

    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    identity_installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    provider: Mapped[str] = mapped_column(String(80), nullable=False)
    external_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    linked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(nullable=True)


class UserRecoveryEvent(UUIDPrimaryKey, Base):
    __tablename__ = "user_recovery_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["user_id", "identity_installation_id"],
            ["identity.users.id", "identity.users.identity_installation_id"],
            ondelete="RESTRICT",
            name="fk_user_recovery_events_user_installation",
        ),
        {"schema": "identity"},
    )

    user_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    identity_installation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(String(40), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    actor_reference: Mapped[str | None] = mapped_column(String(120), nullable=True)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)
