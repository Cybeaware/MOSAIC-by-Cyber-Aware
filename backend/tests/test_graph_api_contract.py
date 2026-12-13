from fastapi.testclient import TestClient

from app.postgres_main import app


def test_graph_routes_are_registered_and_scoped_by_investigation():
    schema = app.openapi()
    paths = schema["paths"]
    assert "/api/v1/investigations/{investigation_id}/graph" in paths
    assert "/api/v1/investigations/{investigation_id}/graph/entities" in paths
    assert "/api/v1/investigations/{investigation_id}/graph/entities/{entity_id}" in paths
    assert "/api/v1/investigations/{investigation_id}/graph/relationships" in paths
