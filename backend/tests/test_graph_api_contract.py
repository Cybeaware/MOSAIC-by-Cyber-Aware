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


def test_graph_correlation_suggestion_and_review_routes_are_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/investigations/{investigation_id}/graph/entities/{entity_id}/correlations/suggest" in paths
    assert "/api/v1/investigations/{investigation_id}/graph/correlations/{correlation_id}/review" in paths
    suggest_parameters = {item["name"]: item for item in paths["/api/v1/investigations/{investigation_id}/graph/entities/{entity_id}/correlations/suggest"]["post"]["parameters"]}
    assert suggest_parameters["limit"]["schema"]["maximum"] == 50



def test_graph_relationship_review_and_json_export_routes_are_registered():
    paths = app.openapi()["paths"]
    review_path = "/api/v1/investigations/{investigation_id}/graph/relationships/{relationship_id}/review"
    export_path = "/api/v1/investigations/{investigation_id}/graph/export"
    assert review_path in paths
    assert export_path in paths
    review_schema = paths[review_path]["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert review_schema
    assert paths[export_path]["get"]["responses"]["200"]



def test_graph_entity_merge_route_is_registered():
    paths = app.openapi()["paths"]
    merge_path = "/api/v1/investigations/{investigation_id}/graph/entities/{entity_id}/merge"
    assert merge_path in paths
    schema = paths[merge_path]["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert schema



def test_graph_entity_split_route_is_registered():
    paths = app.openapi()["paths"]
    split_path = "/api/v1/investigations/{investigation_id}/graph/entities/{entity_id}/split"
    assert split_path in paths
    schema = paths[split_path]["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert schema



def test_graph_entity_resolution_history_route_is_registered():
    paths = app.openapi()["paths"]
    history_path = "/api/v1/investigations/{investigation_id}/graph/entities/{entity_id}/resolution-history"
    assert history_path in paths
    parameters = {item["name"]: item for item in paths[history_path]["get"]["parameters"]}
    assert parameters["limit"]["schema"]["maximum"] == 500



def test_graph_temporal_correlation_route_is_registered_with_bounded_window():
    paths = app.openapi()["paths"]
    route = paths["/api/v1/investigations/{investigation_id}/graph/entities/{entity_id}/temporal-correlations"]["get"]
    parameters = {item["name"]: item for item in route["parameters"]}
    assert parameters["window_hours"]["schema"]["maximum"] == 720
    assert parameters["window_hours"]["schema"]["minimum"] == 1
    assert parameters["limit"]["schema"]["maximum"] == 100
