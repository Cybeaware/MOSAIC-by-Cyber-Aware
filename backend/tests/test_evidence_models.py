from app.db.base import Base
from app.models import CustodyEvent, Evidence, EvidenceAcquisition, EvidenceAnnotation, EvidenceFile, EvidenceValidation, EvidenceStorageWriteIntent


def test_evidence_domain_tables_are_registered():
    expected = {
        "evidence.evidence",
        "evidence.acquisitions",
        "evidence.evidence_files",
        "evidence.custody_events",
        "evidence.evidence_annotations",
        "evidence.evidence_validations",
        "evidence.storage_write_intents",
    }
    assert expected.issubset(set(Base.metadata.tables))


def test_file_lineage_requires_original_for_derivatives():
    table = Base.metadata.tables["evidence.evidence_files"]
    checks = {str(item.sqltext) for item in table.constraints if hasattr(item, "sqltext")}
    assert any("original_file_id IS NOT NULL" in item for item in checks)
    assert any("original_file_id IS NULL" in item for item in checks)


def test_custody_events_have_hash_chain_fields():
    table = Base.metadata.tables["evidence.custody_events"]
    assert "previous_hash" in table.c
    assert "event_hash" in table.c
    assert "occurred_at" in table.c



def test_storage_write_intents_are_tenant_scoped_and_capture_recovery_metadata():
    table = Base.metadata.tables["evidence.storage_write_intents"]
    assert {
        "evidence_id",
        "installation_id",
        "source_file_id",
        "output_file_id",
        "storage_backend",
        "storage_key",
        "expected_sha256",
        "expected_size_bytes",
        "execution_attestation",
        "runner_image_digest",
        "created_at",
    }.issubset(set(table.c.keys()))
    assert EvidenceStorageWriteIntent.__tablename__ == "storage_write_intents"
    foreign_keys = {
        fk.name for fk in table.foreign_key_constraints
    }
    assert "fk_storage_write_intents_evidence_scope" in foreign_keys
    assert "fk_storage_write_intents_source_scope" in foreign_keys
    checks = {str(item.sqltext) for item in table.constraints if hasattr(item, "sqltext")}
    assert any("runner_image_digest" in item for item in checks)
