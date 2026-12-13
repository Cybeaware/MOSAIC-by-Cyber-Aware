from fastapi.testclient import TestClient

from app.postgres_main import app


def test_graph_routes_are_registered_and_scoped_by_investigation():
    schema = app.openapi()
    paths = schema["paths"]
    assert "/api/v1/investigations/{investigation_id}/graph" in paths
    assert "/api/v1/investigations/{investigation_id}/graph/entities" in paths
    assert "/api/v1/investigations/{investigation_id}/graph/entities/{entity_id}" in paths
    assert "/api/v1/investigations/{investigation_id}/graph/relationships" in paths


def test_graph_identifier_search_is_registered_with_bounded_parameters():
    schema = app.openapi()
    route = schema["paths"]["/api/v1/investigations/{investigation_id}/graph/identifiers/search"]["get"]
    parameters = {item["name"]: item for item in route["parameters"]}
    assert {"value", "identifier_type", "limit"}.issubset(parameters)
    assert parameters["limit"]["schema"]["maximum"] == 100
    assert parameters["limit"]["schema"]["minimum"] == 1
