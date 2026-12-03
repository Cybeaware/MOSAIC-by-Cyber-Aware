from app.db.base import Base
from app.models import CustodyEvent, Evidence, EvidenceAcquisition, EvidenceAnnotation, EvidenceFile, EvidenceValidation


def test_evidence_domain_tables_are_registered():
    expected = {
        "evidence.evidence",
        "evidence.acquisitions",
        "evidence.evidence_files",
        "evidence.custody_events",
        "evidence.evidence_annotations",
        "evidence.evidence_validations",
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
