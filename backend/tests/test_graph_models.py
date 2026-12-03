from app.db.base import Base
from app.models import Correlation, Entity, EntityAttribute, EntityResolutionEvent, Identifier, Observation, Relationship


def test_graph_domain_tables_are_registered():
    expected = {
        "graph.entities",
        "graph.observations",
        "graph.identifiers",
        "graph.entity_attributes",
        "graph.relationships",
        "graph.correlations",
        "graph.entity_resolution_events",
    }
    assert expected.issubset(set(Base.metadata.tables))


def test_correlations_are_separate_from_verified_relationships():
    correlation = Base.metadata.tables["graph.correlations"]
    relationship = Base.metadata.tables["graph.relationships"]
    assert "review_status" in correlation.c
    assert "verification_status" in relationship.c
    assert correlation.c.review_status.default.arg == "pending"
    assert relationship.c.verification_status.default.arg == "suggested"


def test_graph_observation_requires_investigation_and_evidence_scope():
    table = Base.metadata.tables["graph.observations"]
    assert {"entity_id", "evidence_id", "investigation_id", "installation_id"}.issubset(table.c.keys())
