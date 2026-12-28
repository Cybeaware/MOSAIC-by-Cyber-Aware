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
        region="eu",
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


def test_queued_job_deadline_expiry_is_terminal_and_audited(monkeypatch):
    from datetime import datetime, timezone
    from uuid import uuid4

    from app.api import internal_worker

    now = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
    job = SimpleNamespace(
        id=uuid4(),
        status="queued",
        deadline_at=datetime(2026, 12, 3, 11, 59, tzinfo=timezone.utc),
        completed_at=None,
        next_attempt_at=now,
    )
    observer = SimpleNamespace(id=uuid4(), installation_id=uuid4())
    captured = []

    class QueryResult:
        def all(self):
            return [job]

    class FakeDB:
        def scalars(self, statement):
            return QueryResult()

    monkeypatch.setattr(
        internal_worker,
        "_audit",
        lambda db, actor, action, job_id, details, **kwargs: captured.append(
            (action, job_id, details, kwargs)
        ),
    )

    count = internal_worker._expire_queued_jobs(
        FakeDB(), observer.installation_id, now, observer
    )

    assert count == 1
    assert job.status == "timed_out"
    assert job.completed_at == now
    assert job.next_attempt_at is None
    assert captured[0][0] == "worker.job.deadline_expired"
    assert captured[0][2]["expired_while"] == "queued"
    assert captured[0][3]["actor_type"] == "service"


def test_no_expired_queued_jobs_returns_zero(monkeypatch):
    from datetime import datetime, timezone
    from uuid import uuid4

    from app.api import internal_worker

    observer = SimpleNamespace(id=uuid4(), installation_id=uuid4())

    class QueryResult:
        def all(self):
            return []

    class FakeDB:
        def scalars(self, statement):
            return QueryResult()

    assert internal_worker._expire_queued_jobs(
        FakeDB(),
        observer.installation_id,
        datetime.now(timezone.utc),
        observer,
    ) == 0


def test_worker_outside_module_allowed_regions_is_rejected(job, manifest, worker):
    manifest["allowed_regions"] = ["us-east", "us-west"]
    assert not _worker_compatible_with_job(job, manifest, worker)


def test_worker_in_module_allowed_regions_is_accepted(job, manifest, worker):
    manifest["allowed_regions"] = ["eu", "us-east"]
    assert _worker_compatible_with_job(job, manifest, worker)


@pytest.mark.parametrize(
    ("worker_region", "allowed_regions"),
    [
        ("EU", ["eu"]),
        (" eu ", ["eu"]),
        ("eu", [" EU "]),
        (" Eu ", [" EU "]),
    ],
)
def test_module_allowed_regions_are_case_and_whitespace_insensitive(
    job, manifest, worker, worker_region, allowed_regions
):
    worker.region = worker_region
    manifest["allowed_regions"] = allowed_regions
    assert _worker_compatible_with_job(job, manifest, worker)


def test_worker_with_blank_region_is_rejected_when_module_restricts_regions(
    job, manifest, worker
):
    worker.region = "   "
    manifest["allowed_regions"] = ["eu"]
    assert not _worker_compatible_with_job(job, manifest, worker)


def test_malformed_allowed_regions_fails_closed(job, manifest, worker):
    manifest["allowed_regions"] = "eu"
    assert not _worker_compatible_with_job(job, manifest, worker)

def test_isolation_required_module_needs_container_capability(job, manifest, worker):
    manifest["isolation_required"] = True
    assert not _worker_compatible_with_job(job, manifest, worker)
    worker.capabilities["capabilities"].append("module_container_runtime")
    assert _worker_compatible_with_job(job, manifest, worker)


@pytest.mark.parametrize("value", ["false", 1, None, []])
def test_invalid_isolation_policy_fails_closed(job, manifest, worker, value):
    manifest["isolation_required"] = value
    assert not _worker_compatible_with_job(job, manifest, worker)



def test_data_region_inheritance_prefers_investigation_then_organization_then_installation():
    from app.api.internal_worker import _effective_data_region

    assert _effective_data_region("it", "eu", "eu") == "it"
    assert _effective_data_region(None, "eu", "eu") == "eu"
    assert _effective_data_region(None, None, "eu") == "eu"
    assert _effective_data_region(None, None, None) is None


def test_data_region_rejects_blank_explicit_value():
    from app.api.internal_worker import _effective_data_region

    with pytest.raises(ValueError, match="DATA_REGION_INVALID"):
        _effective_data_region("  ", "eu", "eu")


def test_module_manifest_integrity_accepts_canonical_sha256():
    import json
    from hashlib import sha256
    from app.api.internal_worker import _module_manifest_hash_is_valid

    manifest = {"module_key": "fixture.demo", "version": "1.0.0"}
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    digest = sha256(canonical.encode("utf-8")).hexdigest()
    assert _module_manifest_hash_is_valid(manifest, digest)


def test_module_manifest_integrity_rejects_tampering_and_invalid_hash():
    from app.api.internal_worker import _module_manifest_hash_is_valid

    assert not _module_manifest_hash_is_valid(
        {"module_key": "fixture.demo", "version": "2.0.0"}, "0" * 64
    )
    assert not _module_manifest_hash_is_valid({"module_key": "fixture.demo"}, None)
    assert not _module_manifest_hash_is_valid({"value": float("nan")}, "0" * 64)



def test_claim_deadline_filter_excludes_expired_jobs_and_keeps_unbounded_jobs():
    from datetime import datetime, timezone
    from sqlalchemy.dialects import postgresql

    from app.api.internal_worker import _queued_job_deadline_filter

    now = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
    statement = _queued_job_deadline_filter(now).compile(
        dialect=postgresql.dialect(),
        compile_kwargs={"literal_binds": True},
    )
    sql = str(statement)
    assert "deadline_at IS NULL" in sql
    assert "deadline_at >" in sql
