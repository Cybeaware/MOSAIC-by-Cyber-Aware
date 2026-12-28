from app.db.base import Base
from app.models import CustodyEvent, Evidence, EvidenceAcquisition, EvidenceAnnotation, EvidenceFile, EvidenceTransformation, EvidenceValidation, EvidenceStorageWriteIntent


def test_evidence_domain_tables_are_registered():
    expected = {
        "evidence.evidence",
        "evidence.acquisitions",
        "evidence.evidence_files",
        "evidence.custody_events",
        "evidence.evidence_annotations",
        "evidence.evidence_validations",
        "evidence.storage_write_intents",
        "evidence.evidence_transformations",
    }
    assert expected.issubset(set(Base.metadata.tables))


def test_file_lineage_requires_original_for_derivatives():
    table = Base.metadata.tables["evidence.evidence_files"]
    checks = {
        item.name: str(item.sqltext)
        for item in table.constraints
        if hasattr(item, "sqltext")
    }
    assert any("original_file_id IS NOT NULL" in item for item in checks.values())
    assert any("original_file_id IS NULL" in item for item in checks.values())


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

    
def test_transformation_model_matches_database_constraints_and_indexes():
    table = Base.metadata.tables["evidence.evidence_transformations"]
    checks = {
        item.name: str(item.sqltext)
        for item in table.constraints
        if hasattr(item, "sqltext")
    }
    attestation_check = next(
        name for name in checks
        if name.endswith("valid_transformation_execution_attestation")
    )
    assert "docker_allowlisted_no_network_readonly_root" in checks[attestation_check]
    assert "builtin_allowlisted_spawn_process_not_os_sandbox" in checks[attestation_check]
    indexes = {index.name for index in table.indexes}
    assert "ix_evidence_transformations_evidence_created" in indexes
    assert EvidenceTransformation.__tablename__ == "evidence_transformations"
    assert "write_intent_id" in table.c
    foreign_keys = {fk.name for fk in table.foreign_key_constraints}
    assert "fk_evidence_transformations_write_intent" in foreign_keys
    assert any(
        constraint.name == "uq_evidence_transformation_write_intent"
        for constraint in table.constraints
    )


def test_storage_write_intent_model_matches_database_indexes():
    table = Base.metadata.tables["evidence.storage_write_intents"]
    indexes = {index.name for index in table.indexes}
    assert "ix_storage_write_intents_installation_created" in indexes


def test_custody_chain_indexes_prevent_roots_forks_and_duplicate_hashes():
    table = Base.metadata.tables["evidence.custody_events"]
    indexes = {index.name: index for index in table.indexes}
    assert {
        "uq_custody_events_single_root",
        "uq_custody_events_single_successor",
        "uq_custody_events_event_hash",
    }.issubset(indexes)
    assert indexes["uq_custody_events_single_root"].unique is True
    assert "previous_hash IS NULL" in str(indexes["uq_custody_events_single_root"].dialect_options["postgresql"]["where"])
    assert indexes["uq_custody_events_single_successor"].unique is True
    assert "previous_hash IS NOT NULL" in str(indexes["uq_custody_events_single_successor"].dialect_options["postgresql"]["where"])
    assert indexes["uq_custody_events_event_hash"].unique is True
