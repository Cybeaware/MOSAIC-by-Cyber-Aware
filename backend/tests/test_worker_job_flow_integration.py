"""Test PostgreSQL end-to-end: job → worker → output validato."""
from __future__ import annotations

import os
from datetime import datetime, timezone
from hashlib import sha256
import json
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select, text

from app.api.internal_worker import (
    CurrentWorker,
    JobOutput,
    claim_next_job,
    complete_job,
    start_job,
)
from app.api.v1.jobs import JobCreate, create_job
from app.api.v1.workers import WorkerCreate, register_worker
from app.api.v1.dependencies import CurrentActor
from app.db.session import SessionLocal
from app.models import (
    Installation,
    Investigation,
    InvestigationParticipant,
    Membership,
    ModuleDefinition,
    ModuleVersion,
    Organization,
    User,
    Job,
    JobAttempt,
    OutboxEvent,
    Worker,
)
from app.modules.builtin import run_builtin
from app.seed_demo_module import MANIFEST


@pytest.mark.skipif(
    not os.environ.get("MOSAIC_DATABASE_URL"),
    reason="Richiede PostgreSQL migrato (abilitato nella CI).",
)
def test_job_worker_pipeline_is_idempotent_scoped_and_schema_validated():
    installation_id = uuid4()
    organization_id = uuid4()
    owner_user_id = uuid4()
    operator_user_id = uuid4()
    investigation_id = uuid4()
    now = datetime.now(timezone.utc)

    with SessionLocal() as db:
        db.execute(
            text("SELECT set_config('mosaic.installation_id', :scope, false)"),
            {"scope": str(installation_id)},
        )
        # DB CI usa una base usa-e-getta: i record audit non vengono cancellati.
        installation = Installation(
            id=installation_id,
            name="Worker integration test",
            deployment_profile="self_hosted",
            status="active",
        )
        organization = Organization(
            id=organization_id,
            installation_id=installation_id,
            name="Worker Integration Org",
            slug=f"worker-{str(organization_id)[:8]}",
            status="active",
        )
        owner = User(
            id=owner_user_id,
            identity_installation_id=installation_id,
            display_name="Test Owner",
            status="active",
        )
        operator = User(
            id=operator_user_id,
            identity_installation_id=installation_id,
            display_name="Test Operator",
            status="active",
        )
        owner_membership = Membership(
            organization_id=organization_id,
            installation_id=installation_id,
            user_id=owner_user_id,
            identity_installation_id=installation_id,
            role_code="owner",
            status="active",
            clearance_level="internal",
        )
        operator_membership = Membership(
            organization_id=organization_id,
            installation_id=installation_id,
            user_id=operator_user_id,
            identity_installation_id=installation_id,
            role_code="operator",
            status="active",
            clearance_level="internal",
        )
        db.add(installation)
        db.flush()
        db.add_all([organization, owner, operator])
        db.flush()
        db.add_all([owner_membership, operator_membership])
        db.flush()

        investigation = Investigation(
            id=investigation_id,
            organization_id=organization_id,
            installation_id=installation_id,
            owner_user_id=owner_user_id,
            identity_installation_id=installation_id,
            title="Worker pipeline test",
            description="Synthetic integration fixture",
            status="open",
            autonomy_mode="manual",
            classification_level="internal",
            version=1,
        )
        owner_participant = InvestigationParticipant(
            id=uuid4(),
            investigation_id=investigation_id,
            organization_id=organization_id,
            installation_id=installation_id,
            user_id=owner_user_id,
            identity_installation_id=installation_id,
            role_code="owner",
            status="active",
            joined_at=now,
        )
        operator_participant = InvestigationParticipant(
            id=uuid4(),
            investigation_id=investigation_id,
            organization_id=organization_id,
            installation_id=installation_id,
            user_id=operator_user_id,
            identity_installation_id=installation_id,
            role_code="operator",
            status="active",
            joined_at=now,
        )
        db.add_all([investigation, owner_participant, operator_participant])
        db.flush()

        definition = db.scalar(
            select(ModuleDefinition).where(
                ModuleDefinition.module_key == MANIFEST["module_key"]
            )
        )
        if definition is None:
            definition = ModuleDefinition(
                id=uuid4(),
                module_key=MANIFEST["module_key"],
                display_name="Text Metrics (Synthetic)",
                category=MANIFEST["category"],
                description=MANIFEST["description"],
                status="active",
            )
            db.add(definition)
            db.flush()
        else:
            definition.status = "active"

        module_version = db.scalar(
            select(ModuleVersion).where(
                ModuleVersion.module_id == definition.id,
                ModuleVersion.version == MANIFEST["version"],
            )
        )
        canonical = json.dumps(MANIFEST, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if module_version is None:
            module_version = ModuleVersion(
                id=uuid4(),
                module_id=definition.id,
                version=MANIFEST["version"],
                manifest=MANIFEST,
                manifest_hash=sha256(canonical.encode("utf-8")).hexdigest(),
                signature=None,
                license_expression=MANIFEST["license_expression"],
                terms_reference=MANIFEST["terms_reference"],
                timeout_seconds=MANIFEST["timeout_seconds"],
                status="active",
                published_at=now,
            )
            db.add(module_version)
        else:
            module_version.manifest = MANIFEST
            module_version.status = "active"
            module_version.published_at = now
        db.commit()

        owner_actor = CurrentActor(
            user_id=owner_user_id,
            installation_id=installation_id,
            session_id=uuid4(),
            mfa_verified=True,
            memberships=(owner_membership,),
        )
        operator_actor = CurrentActor(
            user_id=operator_user_id,
            installation_id=installation_id,
            session_id=uuid4(),
            mfa_verified=False,
            memberships=(operator_membership,),
        )

        params = {"text": "MOSAIC worker pipeline\nsynthetic test"}
        idempotency_key = f"worker-flow-{uuid4()}"
        first = create_job(
            str(investigation_id),
            JobCreate(
                module_key=MANIFEST["module_key"],
                module_version=MANIFEST["version"],
                input_parameters=params,
            ),
            idempotency_key,
            operator_actor,
            db,
        )
        duplicate = create_job(
            str(investigation_id),
            JobCreate(
                module_key=MANIFEST["module_key"],
                module_version=MANIFEST["version"],
                input_parameters=params,
            ),
            idempotency_key,
            operator_actor,
            db,
        )
        assert duplicate["id"] == first["id"]
        queued_event = db.scalar(
            select(OutboxEvent).where(
                OutboxEvent.installation_id == installation_id,
                OutboxEvent.event_type == "job.created",
                OutboxEvent.aggregate_id == UUID(first["id"]),
            )
        )
        assert queued_event is not None
        assert queued_event.status == "pending"
        assert queued_event.payload["module_key"] == MANIFEST["module_key"]

        with pytest.raises(HTTPException) as idempotency_conflict:
            create_job(
                str(investigation_id),
                JobCreate(
                    module_key=MANIFEST["module_key"],
                    module_version=MANIFEST["version"],
                    input_parameters={"text": "different payload"},
                ),
                idempotency_key,
                operator_actor,
                db,
            )
        assert idempotency_conflict.value.status_code == 409

        registered = register_worker(
            WorkerCreate(
                worker_name=f"ci-worker-{str(uuid4())[:8]}",
                worker_version="1.0",
                region="local",
                capabilities={
                    "capabilities": ["python3"],
                    "max_classification": "internal",
                },
                capacity_cpu=1,
                capacity_memory_mb=512,
                credential_ttl_days=1,
            ),
            owner_actor,
            db,
        )
        worker = db.scalar(
            select(Worker).where(
                Worker.id == UUID(registered["worker"]["id"]),
                Worker.installation_id == installation_id,
            )
        )
        assert worker is not None
        current_worker = CurrentWorker(
            id=worker.id,
            installation_id=installation_id,
            worker=worker,
        )

        claimed = claim_next_job(current_worker, db)
        assert claimed["job"]["id"] == first["id"]
        assert claimed["job"]["module_key"] == MANIFEST["module_key"]
        assert claimed["job"]["attempt_number"] == 1

        started = start_job(UUID(first["id"]), current_worker, db)
        assert started["status"] == "running"

        output = run_builtin(MANIFEST["module_key"], params)
        completed = complete_job(
            UUID(first["id"]),
            JobOutput(output=output),
            current_worker,
            db,
        )
        assert completed["status"] == "succeeded"
        assert completed["output_hash"] == sha256(
            json.dumps(output, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()

        stored_job = db.get(Job, UUID(first["id"]))
        attempt = db.scalar(
            select(JobAttempt).where(
                JobAttempt.job_id == stored_job.id,
                JobAttempt.installation_id == installation_id,
            )
        )
        db.refresh(worker)
        assert stored_job.status == "succeeded"
        assert attempt.status == "succeeded"
        assert attempt.output_metadata["output"] == output
        assert worker.status == "online"
