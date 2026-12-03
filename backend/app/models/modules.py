"""Catalogo moduli OSINT versionati."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKeyConstraint, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKey


class ModuleDefinition(UUIDPrimaryKey, TimestampMixin, Base):
    __tablename__ = "modules"
    __table_args__ = (
        UniqueConstraint("module_key", name="uq_modules_module_key"),
        CheckConstraint("status IN ('draft', 'active', 'deprecated', 'revoked')", name="valid_module_status"),
        {"schema": "osint"},
    )

    module_key: Mapped[str] = mapped_column(String(120), nullable=False)
    display_name: Mapped[str] = mapped_column(String(180), nullable=False)
    category: Mapped[str] = mapped_column(String(80), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="draft")


class ModuleVersion(UUIDPrimaryKey, Base):
    __tablename__ = "module_versions"
    __table_args__ = (
        ForeignKeyConstraint(["module_id"], ["osint.modules.id"], ondelete="RESTRICT"),
        UniqueConstraint("module_id", "version", name="uq_module_versions_version"),
        CheckConstraint("status IN ('draft', 'active', 'deprecated', 'revoked')", name="valid_module_version_status"),
        CheckConstraint("timeout_seconds > 0", name="valid_module_timeout"),
        {"schema": "osint"},
    )

    module_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    version: Mapped[str] = mapped_column(String(80), nullable=False)
    manifest: Mapped[dict] = mapped_column(JSONB, nullable=False)
    manifest_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    signature: Mapped[bytes | None] = mapped_column(nullable=True)
    license_expression: Mapped[str] = mapped_column(String(255), nullable=False)
    terms_reference: Mapped[str] = mapped_column(String(512), nullable=False)
    timeout_seconds: Mapped[int] = mapped_column(nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="draft")
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
