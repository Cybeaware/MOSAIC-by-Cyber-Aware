"""Test unitari della policy deterministica di assegnazione worker."""
from types import SimpleNamespace

import pytest

from app.api.internal_worker import _worker_compatible_with_job


@pytest.fixture
def job():
    return SimpleNamespace(
        classification_level="internal",
        timeout_seconds=30,
    )


@pytest.fixture
def worker():
    return SimpleNamespace(
        status="online",
        worker_version="1.0",
        capabilities={
            "capabilities": ["python3", "text-metrics"],
            "max_classification": "confidential",
        },
        capacity_cpu=2,
        capacity_memory_mb=1024,
    )


@pytest.fixture
def manifest():
    return {
        "required_capabilities": ["python3"],
        "compatible_worker_versions": ["1.0"],
        "minimum_cpu": 1,
        "minimum_memory_mb": 512,
        "max_classification": "internal",
        "network_policy": "none",
        "sources": [{"source_type": "local_fixture"}],
    }


def test_compatible_worker_is_accepted(job, manifest, worker):
    assert _worker_compatible_with_job(job, manifest, worker)


@pytest.mark.parametrize("status", ["offline", "busy", "quarantined", "revoked", "degraded"])
def test_non_online_worker_is_rejected(job, manifest, worker, status):
    worker.status = status
    assert not _worker_compatible_with_job(job, manifest, worker)


def test_insufficient_clearance_is_rejected(job, manifest, worker):
    job.classification_level = "highly_confidential"
    assert not _worker_compatible_with_job(job, manifest, worker)


def test_module_clearance_is_enforced(job, manifest, worker):
    job.classification_level = "confidential"
    manifest["max_classification"] = "internal"
    assert not _worker_compatible_with_job(job, manifest, worker)


def test_missing_capability_is_rejected(job, manifest, worker):
    manifest["required_capabilities"] = ["python3", "browser"]
    assert not _worker_compatible_with_job(job, manifest, worker)


def test_incompatible_worker_version_is_rejected(job, manifest, worker):
    worker.worker_version = "2.0"
    assert not _worker_compatible_with_job(job, manifest, worker)


def test_insufficient_resources_are_rejected(job, manifest, worker):
    worker.capacity_memory_mb = 128
    assert not _worker_compatible_with_job(job, manifest, worker)


def test_network_access_is_rejected_by_current_local_policy(job, manifest, worker):
    manifest["network_policy"] = "restricted"
    assert not _worker_compatible_with_job(job, manifest, worker)


def test_non_fixture_source_is_rejected(job, manifest, worker):
    manifest["sources"] = [{"source_type": "public_web"}]
    assert not _worker_compatible_with_job(job, manifest, worker)


def test_malformed_manifest_fails_closed(job, worker):
    assert not _worker_compatible_with_job(job, None, worker)
    assert not _worker_compatible_with_job(job, {"required_capabilities": "python3"}, worker)


def test_invalid_classification_fails_closed(job, manifest, worker):
    job.classification_level = "unknown"
    assert not _worker_compatible_with_job(job, manifest, worker)
