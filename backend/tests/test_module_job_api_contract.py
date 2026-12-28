from hashlib import sha256
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from app.postgres_main import app
from app.modules.builtin import run_builtin
from app.modules.manifest import ModuleManifest
from app.modules.url_inspect import MANIFEST as URL_INSPECT_MANIFEST, inspect_url


def test_module_worker_job_routes_are_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/modules" in paths
    assert "/api/v1/modules/{module_key}/{version}/revoke" in paths
    assert "/api/v1/modules/{module_key}/revoke" in paths
    assert "/api/v1/workers" in paths
    assert "/api/v1/investigations/{investigation_id}/jobs" in paths
    assert "/api/v1/jobs/{job_id}" in paths
    assert "/internal/v1/worker/heartbeat" in paths
    assert "/internal/v1/worker/jobs/next" in paths
    assert "/internal/v1/worker/jobs/{job_id}/complete" in paths


def test_fixture_text_metrics_runs_without_external_sources():
    result = run_builtin("fixture.text_metrics", {"text": "MOSAIC\nCyber Aware"})
    assert result["character_count"] == 18
    assert result["word_count"] == 3
    assert result["line_count"] == 2
    assert len(result["sha256"]) == 64


def test_fixture_url_inspect_extracts_metadata_without_query_values():
    raw = "https://Example.COM:8443/a/b?token=secret&view=full#section"
    result = run_builtin("fixture.url_inspect", {"url": raw})
    assert result == {
        "scheme": "https",
        "hostname": "example.com",
        "port": 8443,
        "is_ip_literal": False,
        "path_segments": ["a", "b"],
        "query_parameter_names": ["token", "view"],
        "query_parameter_count": 2,
        "has_fragment": True,
        "sha256": sha256(raw.encode("utf-8")).hexdigest(),
    }
    assert "secret" not in str(result)


def test_fixture_url_inspect_does_not_perform_dns_or_network_calls():
    with patch("socket.getaddrinfo", side_effect=AssertionError("DNS non consentito")), \
         patch("socket.create_connection", side_effect=AssertionError("Rete non consentita")):
        result = inspect_url({"url": "https://example.org/path"})
    assert result["hostname"] == "example.org"


@pytest.mark.parametrize("raw", [
    "ftp://example.org/file",
    "https://user:password@example.org/",
    "https://example.org:99999/",
    "https://example.org/\\evil",
    "https://example.org/\nheader",
])
def test_fixture_url_inspect_rejects_unsafe_or_invalid_input(raw):
    with pytest.raises(ValueError):
        inspect_url({"url": raw})


def test_fixture_runner_rejects_unknown_modules_and_invalid_input():
    with pytest.raises(ValueError, match="MODULE_NOT_ALLOWLISTED"):
        run_builtin("arbitrary.python", {})
    with pytest.raises(ValueError, match="INVALID_INPUT"):
        run_builtin("fixture.text_metrics", {"text": "x" * 50001})


def test_manifest_for_local_fixture_is_valid():
    from app.seed_demo_module import MANIFEST
    manifest = ModuleManifest.model_validate(MANIFEST)
    assert manifest.module_key == "fixture.text_metrics"
    assert manifest.network_policy == "none"
    assert manifest.sources[0].source_type == "local_fixture"


def test_url_inspect_manifest_is_valid_and_network_disabled():
    manifest = ModuleManifest.model_validate(URL_INSPECT_MANIFEST)
    assert manifest.module_key == "fixture.url_inspect"
    assert manifest.network_policy == "none"
    assert manifest.sources[0].source_type == "local_fixture"


def test_module_registry_manifest_hash_detects_tampering():
    import json
    from hashlib import sha256
    from app.api.v1.modules import _manifest_hash_matches

    manifest = {"module_key": "fixture.demo", "version": "1.0.0"}
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    digest = sha256(canonical.encode("utf-8")).hexdigest()
    assert _manifest_hash_matches(manifest, digest)
    assert not _manifest_hash_matches({**manifest, "version": "2.0.0"}, digest)
    assert not _manifest_hash_matches({"value": float("nan")}, digest)


def test_api_health_remains_available():
    response = TestClient(app).get("/api/health")
    assert response.status_code == 200


def test_worker_lifecycle_requires_attempt_fencing_header():
    from app.postgres_main import app

    schema = app.openapi()
    for action in ("start", "complete", "fail"):
        operation = schema["paths"][f"/internal/v1/worker/jobs/{{job_id}}/{action}"]["post"]
        parameters = operation.get("parameters", [])
        attempt_header = next(
            (item for item in parameters if item.get("name") == "X-MOSAIC-Attempt-ID"),
            None,
        )
        assert attempt_header is not None
        assert attempt_header["in"] == "header"
        assert attempt_header["required"] is True



def test_indicator_normalizer_canonicalizes_ip_domain_email_and_username():
    from app.modules.indicator_normalize import normalize_indicator

    assert normalize_indicator({"indicator_type": "ip", "value": "2001:0db8::1"})["normalized_value"] == "2001:db8::1"
    domain = normalize_indicator({"indicator_type": "domain", "value": "BÜCHER.example."})
    assert domain["normalized_value"] == "xn--bcher-kva.example"
    assert normalize_indicator({"indicator_type": "email", "value": "Analyst@Example.COM"})["normalized_value"] == "analyst@example.com"
    assert normalize_indicator({"indicator_type": "username", "value": "@Cyber_Aware"})["normalized_value"] == "cyber_aware"


def test_indicator_normalizer_redacts_url_query_values_and_keeps_provenance_hash():
    from app.modules.indicator_normalize import normalize_indicator

    raw = "https://Example.org/search?token=do-not-leak#top"
    result = normalize_indicator({"indicator_type": "url", "value": raw})
    assert result["normalized_value"] == "https://example.org/search?[redacted]"
    assert "do-not-leak" not in str(result)
    assert result["metadata"]["query_parameter_count"] == 1
    assert len(result["original_value_sha256"]) == 64


@pytest.mark.parametrize(("kind", "value"), [
    ("ip", "999.1.1.1"),
    ("domain", "https://example.org"),
    ("domain", "*.example.org"),
    ("email", "not-an-email"),
    ("url", "file:///etc/passwd"),
    ("username", "bad name"),
])
def test_indicator_normalizer_rejects_malformed_values(kind, value):
    from app.modules.indicator_normalize import normalize_indicator

    with pytest.raises(ValueError):
        normalize_indicator({"indicator_type": kind, "value": value})


def test_indicator_normalizer_manifest_is_local_and_network_disabled():
    from app.modules.indicator_normalize import MANIFEST
    manifest = ModuleManifest.model_validate(MANIFEST)
    assert manifest.module_key == "fixture.indicator_normalize"
    assert manifest.network_policy == "none"
    assert manifest.sources[0].source_type == "local_fixture"
    assert manifest.required_permissions == ["analysis.execute"]


def test_successful_indicator_job_can_be_promoted_explicitly_to_graph():
    paths = app.openapi()["paths"]
    route = paths["/api/v1/jobs/{job_id}/promote-indicator"]["post"]
    assert route["responses"]["201"]
    assert route["requestBody"]["content"]["application/json"]["schema"]


def test_indicator_promotion_accepts_optional_evidence_link_and_confidence():
    operation = app.openapi()["paths"]["/api/v1/jobs/{job_id}/promote-indicator"]["post"]
    schema = operation["requestBody"]["content"]["application/json"]["schema"]
    if "$ref" in schema:
        schema = app.openapi()["components"]["schemas"][schema["$ref"].split("/")[-1]]
    properties = schema["properties"]
    assert "evidence_id" in properties
    assert "observation_confidence" in properties


def test_graph_correlation_suggestions_and_review_routes_are_registered():
    paths = app.openapi()["paths"]
    suggest = paths["/api/v1/investigations/{investigation_id}/graph/entities/{entity_id}/correlations/suggest"]["post"]
    review = paths["/api/v1/investigations/{investigation_id}/graph/correlations/{correlation_id}/review"]["post"]
    assert suggest["responses"]["200"]
    assert review["requestBody"]["content"]["application/json"]["schema"]

