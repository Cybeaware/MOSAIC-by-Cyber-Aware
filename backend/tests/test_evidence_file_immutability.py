"""Prove che originali e record file versionati siano immutabili a livello DB."""
from __future__ import annotations

import os
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from sqlalchemy import delete, text, update
from sqlalchemy.exc import DBAPIError

from app.db.session import SessionLocal
from app.models import (
    Evidence,
    EvidenceAcquisition,
    EvidenceFile,
    Installation,
    Investigation,
    InvestigationParticipant,
    Membership,
    Organization,
    User,
)


@pytest.mark.skipif(
    not os.environ.get("MOSAIC_DATABASE_URL"),
    reason="Richiede PostgreSQL migrato (abilitato nella CI).",
)
def test_evidence_file_records_reject_update_and_delete_at_database_level():
    installation_id = uuid4()
    organization_id = uuid4()
    user_id = uuid4()
    investigation_id = uuid4()
    evidence_id = uuid4()
    acquisition_id = uuid4()
    file_id = uuid4()
    now = datetime.now(timezone.utc)

    with SessionLocal() as db:
        db.execute(
            text("SELECT set_config('mosaic.installation_id', :scope, false)"),
            {"scope": str(installation_id)},
        )
        db.add(Installation(
            id=installation_id,
            name="Evidence immutability test",
            deployment_profile="self_hosted",
            status="active",
        ))
        db.flush()
        db.add_all([
            Organization(
                id=organization_id,
                installation_id=installation_id,
                name="Evidence Test Org",
                slug=f"evidence-{str(organization_id)[:8]}",
                status="active",
            ),
            User(
                id=user_id,
                identity_installation_id=installation_id,
                display_name="Evidence Test Owner",
                status="active",
            ),
        ])
        db.flush()
        db.add(Membership(
            organization_id=organization_id,
            installation_id=installation_id,
            user_id=user_id,
            identity_installation_id=installation_id,
            role_code="owner",
            status="active",
            clearance_level="internal",
        ))
        db.flush()
        db.add_all([
            Investigation(
                id=investigation_id,
                organization_id=organization_id,
                installation_id=installation_id,
                owner_user_id=user_id,
                identity_installation_id=installation_id,
                title="Evidence immutability",
                description="Synthetic database fixture",
                status="open",
                autonomy_mode="manual",
                classification_level="internal",
                version=1,
            ),
            InvestigationParticipant(
                id=uuid4(),
                investigation_id=investigation_id,
                organization_id=organization_id,
                installation_id=installation_id,
                user_id=user_id,
                identity_installation_id=installation_id,
                role_code="owner",
                status="active",
                joined_at=now,
            ),
        ])
        db.flush()
        db.add(Evidence(
            id=evidence_id,
            investigation_id=investigation_id,
            organization_id=organization_id,
            installation_id=installation_id,
            title="synthetic-original.txt",
            description="Synthetic test evidence",
            status="acquired",
            classification_level="internal",
            version=1,
        ))
        db.flush()
        db.add(EvidenceAcquisition(
            id=acquisition_id,
            evidence_id=evidence_id,
            installation_id=installation_id,
            source_name="test_fixture",
            method="synthetic",
            acquired_at=now,
            status="completed",
            parameters={},
        ))
        db.flush()
        db.add(EvidenceFile(
            id=file_id,
            evidence_id=evidence_id,
            acquisition_id=acquisition_id,
            installation_id=installation_id,
            original_file_id=None,
            file_role="original",
            version=1,
            storage_key=f"{installation_id}/{investigation_id}/{file_id}.bin",
            storage_backend="s3",
            storage_version_id="version-synthetic-001",
            original_filename="synthetic-original.txt",
            media_type="text/plain",
            size_bytes=12,
            content_hash="a" * 64,
            hash_algorithm="sha256",
            created_at=now,
        ))
        db.commit()

        with pytest.raises(DBAPIError, match="evidence_files are immutable"):
            db.execute(
                update(EvidenceFile)
                .where(EvidenceFile.id == file_id)
                .values(content_hash="b" * 64)
            )
            db.commit()
        db.rollback()

        stored = db.get(EvidenceFile, file_id)
        assert stored.content_hash == "a" * 64
        assert stored.storage_backend == "s3"
        assert stored.storage_version_id == "version-synthetic-001"

        with pytest.raises(DBAPIError, match="evidence_files are immutable"):
            db.execute(delete(EvidenceFile).where(EvidenceFile.id == file_id))
            db.commit()
        db.rollback()
        assert db.get(EvidenceFile, file_id) is not None
