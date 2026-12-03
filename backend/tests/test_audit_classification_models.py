from app.db.base import Base
from app.models import (
    AuditAnchor,
    AuditCheckpoint,
    ClassificationEvent,
    ClassificationPolicy,
    ClassificationRecord,
    InvestigationActivity,
    OperationalLog,
    SecurityAuditEvent,
)


def test_audit_and_classification_tables_are_registered():
    expected = {
        "audit.security_audit_events",
        "audit.investigation_activity",
        "operations.operational_logs",
        "audit.audit_checkpoints",
        "audit.audit_anchors",
        "classification.policies",
        "classification.classification_records",
        "classification.classification_events",
    }
    assert expected.issubset(set(Base.metadata.tables))


def test_classification_defaults_to_internal():
    table = Base.metadata.tables["classification.classification_records"]
    assert table.c.classification_level.default.arg == "internal"


def test_audit_events_have_hash_chain_fields():
    table = Base.metadata.tables["audit.security_audit_events"]
    assert "previous_hash" in table.c and "event_hash" in table.c
