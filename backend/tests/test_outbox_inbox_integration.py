"""Test PostgreSQL dell'Outbox/Inbox tenant-scoped e idempotente."""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from sqlalchemy import select, text

from app.db.session import SessionLocal
from app.models import DeadLetterEvent, Installation, OutboxEvent
from app.operations.dispatcher import dispatch_once
from app.operations.outbox import (
    InboxPayloadConflict,
    OutboxIdempotencyConflict,
    claim_outbox_batch,
    enqueue_event,
    mark_inbox_processed,
    mark_outbox_published,
    record_inbox_message,
    retry_outbox_event,
)


@pytest.mark.skipif(
    not os.environ.get("MOSAIC_DATABASE_URL"),
    reason="Richiede PostgreSQL migrato.",
)
def test_outbox_lifecycle_and_inbox_deduplication():
    installation_id = uuid4()
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        db.execute(
            text("SELECT set_config('mosaic.installation_id', :scope, false)"),
            {"scope": str(installation_id)},
        )
        db.add(Installation(
            id=installation_id,
            name="Outbox integration test",
            deployment_profile="self_hosted",
            status="active",
        ))
        db.flush()

        aggregate_id = uuid4()
        event = enqueue_event(
            db,
            installation_id=installation_id,
            event_type="test.aggregate.created",
            aggregate_type="test",
            aggregate_id=aggregate_id,
            payload={"synthetic": True},
            event_key=f"test-event-{uuid4()}",
            available_at=now,
        )
        db.commit()

        claimed = claim_outbox_batch(
            db, installation_id=installation_id, dispatcher_id="test-dispatcher", batch_size=10, now=now
        )
        assert [item.id for item in claimed] == [event.id]
        assert claimed[0].status == "processing"
        assert claimed[0].attempt_count == 1
        db.commit()

        assert retry_outbox_event(
            db,
            installation_id=installation_id,
            event_id=event.id,
            lease_token=claimed[0].lease_token,
            error_code="broker_unavailable",
            now=now,
        ) == "pending"
        db.commit()

        claimed_again = claim_outbox_batch(
            db,
            installation_id=installation_id,
            dispatcher_id="test-dispatcher",
            batch_size=10,
            now=now.replace(year=now.year + 1),
        )
        assert len(claimed_again) == 1
        assert claimed_again[0].attempt_count == 2
        assert mark_outbox_published(
            db, installation_id=installation_id, event_id=event.id,
            lease_token=claimed_again[0].lease_token, published_at=now
        )
        db.commit()

        assert record_inbox_message(
            db,
            installation_id=installation_id,
            consumer_name="integration-test",
            message_id="message-001",
            payload={"kind": "synthetic"},
            received_at=now,
        )
        db.commit()
        assert not record_inbox_message(
            db,
            installation_id=installation_id,
            consumer_name="integration-test",
            message_id="message-001",
            payload={"kind": "synthetic"},
            received_at=now,
        )
        with pytest.raises(InboxPayloadConflict):
            record_inbox_message(
                db,
                installation_id=installation_id,
                consumer_name="integration-test",
                message_id="message-001",
                payload={"kind": "tampered"},
                received_at=now,
            )
        assert mark_inbox_processed(
            db,
            installation_id=installation_id,
            consumer_name="integration-test",
            message_id="message-001",
            outcome="accepted",
            processed_at=now,
        )
        db.commit()

        with pytest.raises(OutboxIdempotencyConflict):
            enqueue_event(
                db,
                installation_id=installation_id,
                event_type="test.aggregate.created",
                aggregate_type="test",
                aggregate_id=aggregate_id,
                payload={"synthetic": False},
                event_key=event.event_key,
            )
        db.rollback()

        # La soglia di retry crea una copia nella DLQ e conserva il record Outbox.
        dead_event = enqueue_event(
            db,
            installation_id=installation_id,
            event_type="test.dead-letter",
            aggregate_type="test",
            aggregate_id=uuid4(),
            payload={"synthetic": True, "dead_letter": True},
            event_key=f"dead-letter-{uuid4()}",
            available_at=now,
        )
        db.commit()
        final_status = None
        for attempt in range(12):
            dispatch_time = now + timedelta(days=attempt + 1)
            leased = claim_outbox_batch(
                db,
                installation_id=installation_id,
                dispatcher_id="dead-letter-test",
                batch_size=10,
                now=dispatch_time,
            )
            selected = next((item for item in leased if item.id == dead_event.id), None)
            assert selected is not None
            final_status = retry_outbox_event(
                db,
                installation_id=installation_id,
                event_id=dead_event.id,
                lease_token=selected.lease_token,
                error_code="synthetic_broker_failure",
                now=dispatch_time,
            )
            db.commit()
        assert final_status == "dead_letter"
        stored_dead_letter = db.scalar(
            select(DeadLetterEvent).where(
                DeadLetterEvent.installation_id == installation_id,
                DeadLetterEvent.outbox_event_id == dead_event.id,
            )
        )
        assert stored_dead_letter is not None
        assert stored_dead_letter.attempt_count == 12

        class SuccessfulPublisher:
            def __init__(self):
                self.events = []

            def publish(self, event):
                self.events.append(event)

        dispatched_event = enqueue_event(
            db,
            installation_id=installation_id,
            event_type="test.dispatch.success",
            aggregate_type="test",
            aggregate_id=uuid4(),
            payload={"synthetic": True},
            event_key=f"dispatch-success-{uuid4()}",
            available_at=now,
        )
        db.commit()
        publisher = SuccessfulPublisher()
        result = dispatch_once(
            SessionLocal,
            installation_id=installation_id,
            dispatcher_id="integration-dispatcher",
            publisher=publisher,
            batch_size=10,
        )
        assert result.claimed == 1
        assert result.published == 1
        assert result.retried == 0
        assert publisher.events[0].event_id == dispatched_event.id

        class FailingPublisher:
            def publish(self, event):
                raise ConnectionError("synthetic broker failure")

        failed_event = enqueue_event(
            db,
            installation_id=installation_id,
            event_type="test.dispatch.failure",
            aggregate_type="test",
            aggregate_id=uuid4(),
            payload={"synthetic": True},
            event_key=f"dispatch-failure-{uuid4()}",
            available_at=now,
        )
        db.commit()
        failed_result = dispatch_once(
            SessionLocal,
            installation_id=installation_id,
            dispatcher_id="integration-dispatcher",
            publisher=FailingPublisher(),
            batch_size=10,
        )
        assert failed_result.claimed == 1
        assert failed_result.retried == 1
        db.refresh(failed_event)
        assert failed_event.status == "pending"


@pytest.mark.skipif(
    not os.environ.get("MOSAIC_DATABASE_URL"),
    reason="Richiede PostgreSQL migrato.",
)
def test_outbox_claim_can_be_scoped_to_specific_event_types():
    installation_id = uuid4()
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        db.execute(
            text("SELECT set_config('mosaic.installation_id', :scope, false)"),
            {"scope": str(installation_id)},
        )
        db.add(Installation(
            id=installation_id,
            name="Outbox event filter test",
            deployment_profile="self_hosted",
            status="active",
        ))
        db.flush()
        wanted = enqueue_event(
            db, installation_id=installation_id,
            event_type="organization.invitation.email_requested",
            aggregate_type="organization_invitation", aggregate_id=uuid4(),
            payload={"synthetic": True}, event_key=f"email-filter-{uuid4()}", available_at=now,
        )
        account_action = enqueue_event(
            db, installation_id=installation_id,
            event_type="account.action.email_requested",
            aggregate_type="email_action_token", aggregate_id=uuid4(),
            payload={"synthetic": True}, event_key=f"account-email-filter-{uuid4()}", available_at=now,
        )
        enqueue_event(
            db, installation_id=installation_id,
            event_type="unrelated.event",
            aggregate_type="test", aggregate_id=uuid4(),
            payload={"synthetic": True}, event_key=f"unrelated-filter-{uuid4()}", available_at=now,
        )
        db.commit()
        claimed = claim_outbox_batch(
            db, installation_id=installation_id, dispatcher_id="email-filter-test",
            batch_size=10, now=now,
            event_types={"organization.invitation.email_requested", "account.action.email_requested"},
        )
        assert {row.id for row in claimed} == {wanted.id, account_action.id}
        db.rollback()
