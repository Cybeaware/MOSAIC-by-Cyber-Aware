"""Primitive transazionali Outbox/Inbox.

Queste funzioni operano sulla Session del chiamante: enqueue/Inbox devono
essere committati nella stessa transazione delle modifiche di dominio.
La pubblicazione verso broker esterni resta responsabilità di un dispatcher
separato e non viene eseguita dentro una transazione DB.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import InboxMessage, OutboxEvent
from app.db.base import new_uuid7

MAX_OUTBOX_ATTEMPTS = 12
OUTBOX_LEASE = timedelta(minutes=2)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def enqueue_event(
    db: Session,
    *,
    installation_id: UUID,
    event_type: str,
    aggregate_type: str,
    aggregate_id: UUID,
    payload: dict[str, Any],
    available_at: datetime | None = None,
) -> OutboxEvent:
    """Accoda un evento nella transazione corrente, senza pubblicarlo."""
    event = OutboxEvent(
        id=new_uuid7(),
        installation_id=installation_id,
        event_type=event_type,
        aggregate_type=aggregate_type,
        aggregate_id=aggregate_id,
        payload=payload,
        status="pending",
        attempt_count=0,
        available_at=available_at or _now(),
        locked_at=None,
        published_at=None,
        last_error=None,
    )
    db.add(event)
    db.flush()
    return event


def claim_outbox_batch(
    db: Session,
    *,
    installation_id: UUID,
    batch_size: int = 50,
    now: datetime | None = None,
) -> list[OutboxEvent]:
    """Acquisisce in modo concorrente eventi pronti o lease scadute."""
    if not 1 <= batch_size <= 500:
        raise ValueError("batch_size deve essere compreso tra 1 e 500")
    current = now or _now()
    stale_before = current - OUTBOX_LEASE
    rows = db.scalars(
        select(OutboxEvent)
        .where(
            OutboxEvent.installation_id == installation_id,
            or_(
                (
                    (OutboxEvent.status == "pending")
                    & (OutboxEvent.available_at <= current)
                ),
                (
                    (OutboxEvent.status == "processing")
                    & (OutboxEvent.locked_at.is_not(None))
                    & (OutboxEvent.locked_at < stale_before)
                ),
            ),
        )
        .order_by(OutboxEvent.available_at.asc(), OutboxEvent.id.asc())
        .limit(batch_size)
        .with_for_update(skip_locked=True)
    ).all()
    for event in rows:
        event.status = "processing"
        event.locked_at = current
        event.attempt_count += 1
    db.flush()
    return rows


def mark_outbox_published(
    db: Session,
    *,
    installation_id: UUID,
    event_id: UUID,
    published_at: datetime | None = None,
) -> bool:
    event = db.scalar(
        select(OutboxEvent)
        .where(
            OutboxEvent.id == event_id,
            OutboxEvent.installation_id == installation_id,
            OutboxEvent.status == "processing",
        )
        .with_for_update()
    )
    if event is None:
        return False
    event.status = "published"
    event.published_at = published_at or _now()
    event.locked_at = None
    event.last_error = None
    db.flush()
    return True


def retry_outbox_event(
    db: Session,
    *,
    installation_id: UUID,
    event_id: UUID,
    error_code: str,
    now: datetime | None = None,
) -> str | None:
    """Riprogramma con backoff o sposta in dead-letter dopo il limite."""
    current = now or _now()
    event = db.scalar(
        select(OutboxEvent)
        .where(
            OutboxEvent.id == event_id,
            OutboxEvent.installation_id == installation_id,
            OutboxEvent.status == "processing",
        )
        .with_for_update()
    )
    if event is None:
        return None
    event.locked_at = None
    # Conserva solo un codice controllato, mai stack trace o segreti.
    safe_code = "".join(ch for ch in error_code.upper() if ch.isalnum() or ch in "_-")[:80]
    event.last_error = safe_code or "DELIVERY_FAILED"
    if event.attempt_count >= MAX_OUTBOX_ATTEMPTS:
        event.status = "dead_letter"
        db.flush()
        return event.status
    delay = min(2 ** min(event.attempt_count, 10), 900)
    event.status = "pending"
    event.available_at = current + timedelta(seconds=delay)
    db.flush()
    return event.status


def record_inbox_message(
    db: Session,
    *,
    installation_id: UUID,
    consumer_name: str,
    message_id: str,
    received_at: datetime | None = None,
) -> bool:
    """Registra un messaggio una sola volta nella transazione del consumer.

    Ritorna False se il medesimo message_id è già stato ricevuto da quel
    consumer nella stessa installazione.
    """
    statement = (
        insert(InboxMessage)
        .values(
            id=new_uuid7(),
            installation_id=installation_id,
            consumer_name=consumer_name,
            message_id=message_id,
            received_at=received_at or _now(),
            processed_at=None,
            outcome=None,
        )
        .on_conflict_do_nothing(
            index_elements=["installation_id", "consumer_name", "message_id"]
        )
        .returning(InboxMessage.id)
    )
    return db.execute(statement).scalar_one_or_none() is not None


def mark_inbox_processed(
    db: Session,
    *,
    installation_id: UUID,
    consumer_name: str,
    message_id: str,
    outcome: str,
    processed_at: datetime | None = None,
) -> bool:
    message = db.scalar(
        select(InboxMessage)
        .where(
            InboxMessage.installation_id == installation_id,
            InboxMessage.consumer_name == consumer_name,
            InboxMessage.message_id == message_id,
            InboxMessage.processed_at.is_(None),
        )
        .with_for_update()
    )
    if message is None:
        return False
    message.processed_at = processed_at or _now()
    message.outcome = outcome[:32]
    db.flush()
    return True
