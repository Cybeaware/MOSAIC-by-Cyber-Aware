"""Dispatcher broker-agnostico per eventi Outbox.

Il publisher concreto (NATS/RabbitMQ o altro) è intenzionalmente sostituibile:
la scelta del broker è ancora aperta nella specifica. publish() deve ritornare
solo dopo l'ACK del broker. Un crash dopo l'ACK ma prima del commit può
produrre una riconsegna: i consumer devono quindi usare Inbox/idempotenza.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Protocol
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.operations.outbox import (
    claim_outbox_batch,
    mark_outbox_published,
    retry_outbox_event,
)


@dataclass(frozen=True)
class OutboxEnvelope:
    event_id: UUID
    installation_id: UUID
    event_key: str
    event_type: str
    schema_version: str
    aggregate_type: str
    aggregate_id: UUID
    payload: dict[str, Any]
    payload_hash: str | None
    attempt_count: int
    lease_token: UUID


class EventPublisher(Protocol):
    def publish(self, event: OutboxEnvelope) -> None:
        """Pubblica l'evento e ritorna solo dopo conferma/ACK del broker."""


@dataclass(frozen=True)
class DispatchResult:
    claimed: int
    published: int
    retried: int
    dead_lettered: int
    lease_lost: int


def _set_tenant_context(db: Session, installation_id: UUID) -> None:
    db.execute(
        text("SELECT set_config('mosaic.installation_id', :installation_id, true)"),
        {"installation_id": str(installation_id)},
    )


def dispatch_once(
    session_factory: Callable[[], Session],
    *,
    installation_id: UUID,
    dispatcher_id: str,
    publisher: EventPublisher,
    batch_size: int = 50,
    now: datetime | None = None,
) -> DispatchResult:
    """Esegue un batch; ogni transazione DB è breve e distinta dall'I/O broker."""
    with session_factory() as db:
        _set_tenant_context(db, installation_id)
        claimed_rows = claim_outbox_batch(
            db,
            installation_id=installation_id,
            dispatcher_id=dispatcher_id,
            batch_size=batch_size,
            now=now,
        )
        envelopes = [
            OutboxEnvelope(
                event_id=row.id,
                installation_id=row.installation_id,
                event_key=row.event_key,
                event_type=row.event_type,
                schema_version=row.schema_version,
                aggregate_type=row.aggregate_type,
                aggregate_id=row.aggregate_id,
                payload=dict(row.payload),
                payload_hash=row.payload_hash,
                attempt_count=row.attempt_count,
                lease_token=row.lease_token,
            )
            for row in claimed_rows
        ]
        db.commit()

    published = retried = dead_lettered = lease_lost = 0
    for envelope in envelopes:
        try:
            publisher.publish(envelope)
        except Exception as exc:
            # Persiste solo il tipo dell'eccezione, mai testo/stack trace.
            error_code = f"BROKER_{type(exc).__name__}"
            with session_factory() as db:
                _set_tenant_context(db, installation_id)
                state = retry_outbox_event(
                    db,
                    installation_id=installation_id,
                    event_id=envelope.event_id,
                    lease_token=envelope.lease_token,
                    error_code=error_code,
                )
                db.commit()
            if state == "dead_letter":
                dead_lettered += 1
            elif state == "pending":
                retried += 1
            else:
                lease_lost += 1
            continue

        with session_factory() as db:
            _set_tenant_context(db, installation_id)
            acknowledged = mark_outbox_published(
                db,
                installation_id=installation_id,
                event_id=envelope.event_id,
                lease_token=envelope.lease_token,
            )
            db.commit()
        if acknowledged:
            published += 1
        else:
            # L'ACK è avvenuto ma il lease è stato perso: consumer idempotente
            # assicura sicurezza alla riconsegna, non si forza uno stato stale.
            lease_lost += 1

    return DispatchResult(
        claimed=len(envelopes),
        published=published,
        retried=retried,
        dead_lettered=dead_lettered,
        lease_lost=lease_lost,
    )
