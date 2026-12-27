"""Persist how an evidence transformation was executed.

Revision ID: 0032_evidence_transform_execution_attestation
"""
from alembic import op
import sqlalchemy as sa

revision = "0032_evidence_transform_execution_attestation"
down_revision = "0031_evidence_transformations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "evidence_transformations",
        sa.Column(
            "execution_attestation",
            sa.String(length=100),
            nullable=False,
            server_default="operator_declared_external_execution",
        ),
        schema="evidence",
    )
    op.add_column(
        "evidence_transformations",
        sa.Column("runner_image_digest", sa.String(length=255), nullable=True),
        schema="evidence",
    )
    op.create_check_constraint(
        "valid_transformation_execution_attestation",
        "evidence_transformations",
        "execution_attestation IN ("
        "'operator_declared_external_execution', "
        "'builtin_allowlisted_in_process_not_sandboxed', "
        "'builtin_allowlisted_spawn_process_not_os_sandbox', "
        "'docker_allowlisted_no_network_readonly_root'"
        ")",
        schema="evidence",
    )
    op.alter_column(
        "evidence_transformations",
        "execution_attestation",
        server_default=None,
        schema="evidence",
    )


def downgrade() -> None:
    op.drop_constraint(
        "valid_transformation_execution_attestation",
        "evidence_transformations",
        schema="evidence",
        type_="check",
    )
    op.drop_column("evidence_transformations", "runner_image_digest", schema="evidence")
    op.drop_column("evidence_transformations", "execution_attestation", schema="evidence")
