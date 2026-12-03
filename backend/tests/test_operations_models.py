from app.db.base import Base
from app.models import Job, JobAttempt, ModuleDefinition, ModuleVersion, Worker, WorkerCredential


def test_worker_job_and_module_tables_are_registered():
    expected = {
        "operations.workers",
        "operations.worker_credentials",
        "operations.jobs",
        "operations.job_attempts",
        "osint.modules",
        "osint.module_versions",
    }
    assert expected.issubset(set(Base.metadata.tables))


def test_jobs_have_installation_scoped_idempotency_and_classification():
    table = Base.metadata.tables["operations.jobs"]
    assert "idempotency_key" in table.c
    assert "installation_id" in table.c
    assert table.c.classification_level.default.arg == "internal"


def test_worker_credentials_store_only_token_digest():
    table = Base.metadata.tables["operations.worker_credentials"]
    assert "token_hash" in table.c
    assert "raw_token" not in table.c
