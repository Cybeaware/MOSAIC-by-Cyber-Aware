from fastapi.testclient import TestClient

from app.postgres_main import app
from app.modules.builtin import run_builtin
from app.modules.manifest import ModuleManifest


def test_module_worker_job_routes_are_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/modules" in paths
    assert "/api/v1/workers" in paths
    assert "/api/v1/investigations/{investigation_id}/jobs" in paths
    assert "/api/v1/jobs/{job_id}" in paths
    assert "/internal/v1/worker/heartbeat" in paths
    assert "/internal/v1/worker/jobs/next" in paths
    assert "/internal/v1/worker/jobs/{job_id}/complete" in paths


def test_fixture_text_metrics_runs_without_external_sources():
    result = run_builtin(
        "fixture.text_metrics",
        {"text": "MOSAIC\nCyber Aware"},
    )
    assert result["character_count"] == 18
    assert result["word_count"] == 3
    assert result["line_count"] == 2
    assert len(result["sha256"]) == 64


def test_fixture_runner_rejects_unknown_modules_and_invalid_input():
    import pytest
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


def test_api_health_remains_available():
    response = TestClient(app).get("/api/health")
    assert response.status_code == 200



def test_module_manifest_accepts_explicit_local_fixture_only_source():
    from app.seed_demo_module import MANIFEST
    source = MANIFEST["sources"][0]
    assert source["source_type"] == "local_fixture"
    manifest = ModuleManifest.model_validate(MANIFEST)
    assert manifest.network_policy == "none"
    assert manifest.network_allowlist == []
