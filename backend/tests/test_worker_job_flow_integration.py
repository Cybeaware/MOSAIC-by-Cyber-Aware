"""Test PostgreSQL end-to-end: job → worker → output validato."""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select, text

from app.api.internal_worker import (
    CurrentWorker,
    LEASE_TIMEOUT,
    JobOutput,
    claim_next_job,
    complete_job,
    heartbeat,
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
    DeadLetterEvent,
    InboxMessage,
    OutboxEvent,
    Worker,
)
from app.modules.builtin import run_builtin
from app.seed_demo_module import MANIFEST
from app.operations.outbox import (
    InboxPayloadConflict,
    OutboxIdempotencyConflict,
    MAX_OUTBOX_ATTEMPTS,
    OUTBOX_LEASE,
    canonical_payload_hash,
    claim_outbox_batch,
    enqueue_event,
    mark_inbox_processed,
    mark_outbox_published,
    record_inbox_message,
    retry_outbox_event,
)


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
            module_version.manifest_hash = sha256(canonical.encode("utf-8")).hexdigest()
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
                region="eu",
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

        # Un worker registrato non è schedulabile finché non invia il primo heartbeat.
        heartbeat(current_worker, db)
        claimed = claim_next_job(current_worker, db)
        assert claimed["job"]["id"] == first["id"]
        assert claimed["job"]["module_key"] == MANIFEST["module_key"]
        assert claimed["job"]["attempt_number"] == 1

        attempt_id = UUID(claimed["job"]["attempt_id"])
        started = start_job(UUID(first["id"]), attempt_id, current_worker, db)
        assert started["status"] == "running"

        output = run_builtin(MANIFEST["module_key"], params)
        completed = complete_job(
            UUID(first["id"]),
            JobOutput(output=output),
            attempt_id,
            current_worker,
            db,
        )
        assert completed["status"] == "succeeded"
        # Una risposta tardiva che riutilizza il lease concluso non può riaprire il job.
        with pytest.raises(HTTPException) as stale_lease:
            start_job(UUID(first["id"]), attempt_id, current_worker, db)
        assert stale_lease.value.status_code == 409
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

        # Una riconnessione dopo la scadenza dell'heartbeat non deve rinnovare
        # la lease prima che il job precedente venga recuperato.
        second = create_job(
            str(investigation_id),
            JobCreate(
                module_key=MANIFEST["module_key"],
                module_version=MANIFEST["version"],
                input_parameters={"text": "synthetic stale lease test"},
            ),
            f"worker-stale-lease-{uuid4()}",
            operator_actor,
            db,
        )
        second_queued_event = db.scalar(
            select(OutboxEvent).where(
                OutboxEvent.installation_id == installation_id,
                OutboxEvent.event_type == "job.created",
                OutboxEvent.aggregate_id == UUID(second["id"]),
            )
        )
        assert second_queued_event is not None
        second_claim = claim_next_job(current_worker, db)
        assert second_claim["job"]["id"] == second["id"]
        second_attempt_id = UUID(second_claim["job"]["attempt_id"])
        assert start_job(UUID(second["id"]), second_attempt_id, current_worker, db)["status"] == "running"

        db.refresh(worker)
        worker.last_heartbeat_at = datetime.now(timezone.utc) - timedelta(seconds=LEASE_TIMEOUT.total_seconds() + 1)
        db.commit()

        # Il worker non può inviare un risultato tardivo dopo la scadenza
        # dell'heartbeat, anche se il monitor non ha ancora recuperato il job.
        with pytest.raises(HTTPException) as expired_worker_lease:
            complete_job(
                UUID(second["id"]),
                JobOutput(output=output),
                second_attempt_id,
                current_worker,
                db,
            )
        assert expired_worker_lease.value.status_code == 409

        heartbeat_result = heartbeat(current_worker, db)
        db.refresh(worker)
        recovered_job = db.get(Job, UUID(second["id"]))
        recovered_attempt = db.scalar(
            select(JobAttempt).where(
                JobAttempt.job_id == UUID(second["id"]),
                JobAttempt.installation_id == installation_id,
            )
        )
        assert heartbeat_result["monitor"]["jobs_recovered"] >= 1
        assert recovered_job.status == "queued"
        assert recovered_job.assigned_worker_id is None
        assert recovered_attempt.status == "timed_out"
        assert worker.status == "online"

        # L'evento job.created è stato scritto nella stessa transazione del job.
        assert queued_event.event_key
        assert queued_event.schema_version == "v1"
        assert queued_event.payload_hash == canonical_payload_hash(queued_event.payload)
        duplicate_event = enqueue_event(
            db,
            installation_id=installation_id,
            event_type=queued_event.event_type,
            aggregate_type=queued_event.aggregate_type,
            aggregate_id=queued_event.aggregate_id,
            payload=queued_event.payload,
            event_key=queued_event.event_key,
            schema_version=queued_event.schema_version,
        )
        assert duplicate_event.id == queued_event.id
        with pytest.raises(OutboxIdempotencyConflict):
            enqueue_event(
                db,
                installation_id=installation_id,
                event_type=queued_event.event_type,
                aggregate_type=queued_event.aggregate_type,
                aggregate_id=queued_event.aggregate_id,
                payload={"different": "payload"},
                event_key=queued_event.event_key,
                schema_version=queued_event.schema_version,
            )

        # Claim e ACK sono vincolati al lease token assegnato al dispatcher.
        claim_time = datetime.now(timezone.utc) + timedelta(seconds=1)
        batch = claim_outbox_batch(
            db,
            installation_id=installation_id,
            dispatcher_id="integration-test-dispatcher",
            batch_size=10,
            now=claim_time,
        )
        # Entrambi i job creati nel test producono un evento distinto:
        # il claim deve restare completo e limitato all'installazione.
        leases = {item.id: item.lease_token for item in batch}
        assert set(leases) == {queued_event.id, second_queued_event.id}
        assert all(token is not None for token in leases.values())
        db.commit()

        assert mark_outbox_published(
            db,
            installation_id=installation_id,
            event_id=queued_event.id,
            lease_token=uuid4(),  # ACK da lease scaduto/altro dispatcher
        ) is False
        for event in (queued_event, second_queued_event):
            assert mark_outbox_published(
                db,
                installation_id=installation_id,
                event_id=event.id,
                lease_token=leases[event.id],
                published_at=claim_time,
            ) is True
        db.commit()
        for event in (queued_event, second_queued_event):
            db.refresh(event)
            assert event.status == "published"
            assert event.lease_token is None
            assert event.locked_by is None

        # Un dispatcher non può ACK/retry dopo la scadenza del lease,
        # anche se nessun altro dispatcher ha ancora reclamato l'evento.
        lease_expiry_event = enqueue_event(
            db,
            installation_id=installation_id,
            event_type="test.lease-expiry",
            aggregate_type="test",
            aggregate_id=uuid4(),
            payload={"synthetic": "lease-expiry"},
            event_key=f"test-lease-expiry-{uuid4()}",
            schema_version="v1",
        )
        lease_expiry_event_id = lease_expiry_event.id
        db.commit()
        lease_claimed_at = datetime.now(timezone.utc) + timedelta(seconds=1)
        original_claim = claim_outbox_batch(
            db,
            installation_id=installation_id,
            dispatcher_id="lease-expiry-dispatcher",
            batch_size=1,
            now=lease_claimed_at,
            event_types={"test.lease-expiry"},
        )
        assert len(original_claim) == 1
        original_token = original_claim[0].lease_token
        db.commit()
        expired_at = lease_claimed_at + OUTBOX_LEASE + timedelta(seconds=1)
        assert mark_outbox_published(
            db,
            installation_id=installation_id,
            event_id=lease_expiry_event_id,
            lease_token=original_token,
            now=expired_at,
        ) is False
        assert retry_outbox_event(
            db,
            installation_id=installation_id,
            event_id=lease_expiry_event_id,
            lease_token=original_token,
            error_code="late_dispatcher",
            now=expired_at,
        ) is None
        reclaimed = claim_outbox_batch(
            db,
            installation_id=installation_id,
            dispatcher_id="replacement-dispatcher",
            batch_size=1,
            now=expired_at,
            event_types={"test.lease-expiry"},
        )
        assert len(reclaimed) == 1
        assert reclaimed[0].lease_token != original_token
        assert mark_outbox_published(
            db,
            installation_id=installation_id,
            event_id=lease_expiry_event_id,
            lease_token=reclaimed[0].lease_token,
            published_at=expired_at,
            now=expired_at,
        ) is True
        db.commit()

        # Retry progressivo e Dead Letter: 12 tentativi, nessun broker simulato.
        retry_event = enqueue_event(
            db,
            installation_id=installation_id,
            event_type="test.delivery",
            aggregate_type="test",
            aggregate_id=uuid4(),
            payload={"synthetic": True, "value": 7},
            event_key=f"test-delivery-{uuid4()}",
            schema_version="v1",
        )
        retry_event_id = retry_event.id
        db.commit()
        retry_now = retry_event.available_at + timedelta(seconds=1)
        first_claim = claim_outbox_batch(
            db,
            installation_id=installation_id,
            dispatcher_id="retry-test-dispatcher",
            batch_size=1,
            now=retry_now,
        )
        assert len(first_claim) == 1
        lease = first_claim[0].lease_token
        assert retry_outbox_event(
            db,
            installation_id=installation_id,
            event_id=retry_event_id,
            lease_token=lease,
            error_code="timeout: external broker unavailable",
            now=retry_now,
        ) == "pending"
        db.commit()

        while True:
            db.refresh(retry_event)
            if retry_event.status == "dead_letter":
                break
            retry_now = retry_event.available_at
            claimed_retry = claim_outbox_batch(
                db,
                installation_id=installation_id,
                dispatcher_id="retry-test-dispatcher",
                batch_size=1,
                now=retry_now,
            )
            assert len(claimed_retry) == 1
            lease = claimed_retry[0].lease_token
            status = retry_outbox_event(
                db,
                installation_id=installation_id,
                event_id=retry_event_id,
                lease_token=lease,
                error_code="delivery_failed",
                now=retry_now,
            )
            db.commit()
            if status == "dead_letter":
                break

        dead_letter = db.scalar(
            select(DeadLetterEvent).where(
                DeadLetterEvent.installation_id == installation_id,
                DeadLetterEvent.outbox_event_id == retry_event_id,
            )
        )
        db.refresh(retry_event)
        assert retry_event.status == "dead_letter"
        assert retry_event.attempt_count == MAX_OUTBOX_ATTEMPTS
        assert dead_letter is not None
        assert dead_letter.payload_hash == retry_event.payload_hash
        assert dead_letter.payload == retry_event.payload
        assert dead_letter.error_code == "DELIVERY_FAILED"
        assert dead_letter.resolved_at is None

        # Inbox: duplicate identico è ignorato, ID riutilizzato con payload
        # differente viene rifiutato, processing è one-shot.
        message_id = f"synthetic-worker-message-{uuid4()}"
        inbox_payload = {"job_id": str(retry_event_id), "result": "accepted"}
        assert record_inbox_message(
            db,
            installation_id=installation_id,
            consumer_name="worker-result-v1",
            message_id=message_id,
            payload=inbox_payload,
        ) is True
        db.commit()
        assert record_inbox_message(
            db,
            installation_id=installation_id,
            consumer_name="worker-result-v1",
            message_id=message_id,
            payload=inbox_payload,
        ) is False
        with pytest.raises(InboxPayloadConflict):
            record_inbox_message(
                db,
                installation_id=installation_id,
                consumer_name="worker-result-v1",
                message_id=message_id,
                payload={"job_id": str(retry_event_id), "result": "tampered"},
            )
        assert mark_inbox_processed(
            db,
            installation_id=installation_id,
            consumer_name="worker-result-v1",
            message_id=message_id,
            outcome="accepted",
        ) is True
        db.commit()
        inbox = db.scalar(
            select(InboxMessage).where(
                InboxMessage.installation_id == installation_id,
                InboxMessage.consumer_name == "worker-result-v1",
                InboxMessage.message_id == message_id,
            )
        )
        assert inbox.status == "processed"
        assert inbox.payload_hash == canonical_payload_hash(inbox_payload)
        assert mark_inbox_processed(
            db,
            installation_id=installation_id,
            consumer_name="worker-result-v1",
            message_id=message_id,
            outcome="duplicate",
        ) is False
