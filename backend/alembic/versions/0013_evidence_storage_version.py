"""Store provider version identifiers for immutable evidence objects.

Revision ID: 0013_evidence_storage_version
"""
from alembic import op
import sqlalchemy as sa

revision = "0013_evidence_storage_version"
down_revision = "0012_evidence_files_immutable"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "evidence_files",
        sa.Column(
            "storage_backend",
            sa.String(length=24),
            nullable=False,
            server_default="filesystem",
        ),
        schema="evidence",
    )
    op.add_column(
        "evidence_files",
        sa.Column("storage_version_id", sa.String(length=1024), nullable=True),
        schema="evidence",
    )
    op.create_check_constraint(
        "valid_storage_backend",
        "evidence_files",
        "storage_backend IN ('filesystem', 's3')",
        schema="evidence",
    )


def downgrade() -> None:
    op.drop_constraint(
        "valid_storage_backend",
        "evidence_files",
        schema="evidence",
        type_="check",
    )
    op.drop_column("evidence_files", "storage_version_id", schema="evidence")
    op.drop_column("evidence_files", "storage_backend", schema="evidence")
