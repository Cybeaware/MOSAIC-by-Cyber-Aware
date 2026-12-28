"""Primitive transazionali Outbox/Inbox con idempotenza e Dead Letter.

Le funzioni operano sulla Session del chiamante: enqueue/Inbox devono essere
committati nella stessa transazione delle modifiche di dominio. La pubblicazione
verso broker esterni resta responsabilità di un dispatcher separato; nessun
messaggio viene dichiarato pubblicato prima dell'ACK del broker.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.db.base import new_uuid7
from app.models import DeadLetterEvent, InboxMessage, OutboxEvent


MAX_OUTBOX_ATTEMPTS = 12
OUTBOX_LEASE = timedelta(minutes=2)


class OutboxIdempotencyConflict(ValueError):
    """La stessa event_key è stata usata per un payload differente."""


class InboxPayloadConflict(ValueError):
    """Lo stesso message_id è stato riutilizzato con contenuto differente."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def canonical_payload_hash(payload: dict[str, Any]) -> str:
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return sha256(encoded).hexdigest()


def enqueue_event(
    db: Session,
    *,
    installation_id: UUID,
    event_type: str,
    aggregate_type: str,
    aggregate_id: UUID,
    payload: dict[str, Any],
    event_key: str | None = None,
    schema_version: str = "v1",
    available_at: datetime | None = None,
) -> OutboxEvent:
    """Accoda un evento nella transazione corrente, senza pubblicarlo.

    event_key è univoca per installazione. Se la chiave è già presente, viene
    restituito l'evento esistente soltanto quando il contenuto è identico.
    """
    if not event_type or not aggregate_type:
        raise ValueError("event_type e aggregate_type sono obbligatori.")
    if not schema_version or len(schema_version) > 40:
        raise ValueError("schema_version non valida.")
    stable_key = event_key or f"{event_type}:{aggregate_type}:{aggregate_id}:{schema_version}"
    if not stable_key or len(stable_key) > 200:
        raise ValueError("event_key deve contenere da 1 a 200 caratteri.")

    payload_hash = canonical_payload_hash(payload)
    now = _now()
    event_id = new_uuid7()
    statement = (
        insert(OutboxEvent)
        .values(
            id=event_id,
            installation_id=installation_id,
            event_key=stable_key,
            event_type=event_type,
            schema_version=schema_version,
            aggregate_type=aggregate_type,
            aggregate_id=aggregate_id,
            payload=payload,
            payload_hash=payload_hash,
            status="pending",
            attempt_count=0,
            created_at=now,
            available_at=available_at or now,
            locked_at=None,
            locked_by=None,
            lease_token=None,
            published_at=None,
            last_error=None,
        )
        .on_conflict_do_nothing(
            index_elements=["installation_id", "event_key"]
        )
        .returning(OutboxEvent.id)
    )
    inserted_id = db.execute(statement).scalar_one_or_none()
    if inserted_id is not None:
        event = db.get(OutboxEvent, inserted_id)
        if event is None:
            raise RuntimeError("Outbox insert succeeded but the event cannot be reloaded.")
        return event

    # ON CONFLICT serializza anche l'assenza del record; dopo il conflitto si
    # rilegge l'evento committato e si verifica che il payload sia identico.
    existing = db.scalar(
        select(OutboxEvent).where(
            OutboxEvent.installation_id == installation_id,
            OutboxEvent.event_key == stable_key,
        ).with_for_update()
    )
    if existing is not None and (
        existing.event_type == event_type
        and existing.aggregate_type == aggregate_type
        and existing.aggregate_id == aggregate_id
        and existing.schema_version == schema_version
        and existing.payload_hash == payload_hash
    ):
        return existing
    raise OutboxIdempotencyConflict(
        "event_key già utilizzata con un evento o payload differente."
    )


def claim_outbox_batch(
    db: Session,
    *,
    installation_id: UUID,
    dispatcher_id: str,
    batch_size: int = 50,
    now: datetime | None = None,
    event_types: set[str] | None = None,
) -> list[OutboxEvent]:
    """Acquisisce eventi pronti o lease scadute con FOR UPDATE SKIP LOCKED."""
    if not dispatcher_id or len(dispatcher_id) > 120:
        raise ValueError("dispatcher_id deve contenere da 1 a 120 caratteri.")
    if not 1 <= batch_size <= 500:
        raise ValueError("batch_size deve essere compreso tra 1 e 500")
    current = now or _now()
    stale_before = current - OUTBOX_LEASE
    rows = db.scalars(
        select(OutboxEvent)
        .where(
            OutboxEvent.installation_id == installation_id,
            *([OutboxEvent.event_type.in_(event_types)] if event_types is not None else []),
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
        .order_by(OutboxEvent.available_at.asc(), OutboxEvent.created_at.asc(), OutboxEvent.id.asc())
        .limit(batch_size)
        .with_for_update(skip_locked=True)
    ).all()
    for event in rows:
        event.status = "processing"
        event.locked_at = current
        event.locked_by = dispatcher_id
        event.lease_token = uuid4()
        event.attempt_count += 1
    db.flush()
    return rows


def mark_outbox_published(
    db: Session,
    *,
    installation_id: UUID,
    event_id: UUID,
    lease_token: UUID,
    published_at: datetime | None = None,
    now: datetime | None = None,
) -> bool:
    """Conferma l'evento solo con token e lease temporale ancora validi."""
    current = now or _now()
    event = db.scalar(
        select(OutboxEvent)
        .where(
            OutboxEvent.id == event_id,
            OutboxEvent.installation_id == installation_id,
            OutboxEvent.status == "processing",
            OutboxEvent.lease_token == lease_token,
        )
        .with_for_update()
    )
    if (
        event is None
        or event.locked_at is None
        or event.locked_at < current - OUTBOX_LEASE
    ):
        return False
    event.status = "published"
    event.published_at = published_at or current
    event.locked_at = None
    event.locked_by = None
    event.lease_token = None
    event.last_error = None
    db.flush()
    return True


def retry_outbox_event(
    db: Session,
    *,
    installation_id: UUID,
    event_id: UUID,
    lease_token: UUID,
    error_code: str,
    now: datetime | None = None,
) -> str | None:
    """Riprogramma con backoff o crea una Dead Letter dopo il limite.

    I dettagli di eccezioni/stack trace non vengono persistiti; si conserva un
    codice sintetico per non esporre segreti o payload nei log operativi.
    """
    current = now or _now()
    event = db.scalar(
        select(OutboxEvent)
        .where(
            OutboxEvent.id == event_id,
            OutboxEvent.installation_id == installation_id,
            OutboxEvent.status == "processing",
            OutboxEvent.lease_token == lease_token,
        )
        .with_for_update()
    )
    if (
        event is None
        or event.locked_at is None
        or event.locked_at < current - OUTBOX_LEASE
    ):
        return None

    safe_code = "".join(
        character for character in error_code.upper()
        if character.isalnum() or character in "_-"
    )[:80] or "DELIVERY_FAILED"
    event.locked_at = None
    event.locked_by = None
    event.lease_token = None
    event.last_error = safe_code

    if event.attempt_count >= MAX_OUTBOX_ATTEMPTS:
        event.status = "dead_letter"
        db.add(DeadLetterEvent(
            id=new_uuid7(),
            outbox_event_id=event.id,
            installation_id=installation_id,
            event_type=event.event_type,
            payload=event.payload,
            payload_hash=event.payload_hash,
            attempt_count=event.attempt_count,
            failed_at=current,
            error_code=safe_code,
            resolved_at=None,
            resolution_reference=None,
        ))
        db.flush()
        return event.status

    delay_seconds = min(2 ** min(event.attempt_count, 10), 900)
    event.status = "pending"
    event.available_at = current + timedelta(seconds=delay_seconds)
    db.flush()
    return event.status


def record_inbox_message(
    db: Session,
    *,
    installation_id: UUID,
    consumer_name: str,
    message_id: str,
    payload: dict[str, Any],
    received_at: datetime | None = None,
) -> bool:
    """Registra una receipt una sola volta e rileva riuso ID con payload diverso.

    False indica un duplicato identico; InboxPayloadConflict indica un
    message_id riutilizzato con contenuto differente.
    """
    if not consumer_name or len(consumer_name) > 120:
        raise ValueError("consumer_name non valida.")
    if not message_id or len(message_id) > 200:
        raise ValueError("message_id non valido.")
    payload_hash = canonical_payload_hash(payload)
    statement = (
        insert(InboxMessage)
        .values(
            id=new_uuid7(),
            installation_id=installation_id,
            consumer_name=consumer_name,
            message_id=message_id,
            payload_hash=payload_hash,
            status="received",
            received_at=received_at or _now(),
            processed_at=None,
            outcome=None,
        )
        .on_conflict_do_nothing(
            index_elements=["installation_id", "consumer_name", "message_id"]
        )
        .returning(InboxMessage.id)
    )
    inserted_id = db.execute(statement).scalar_one_or_none()
    if inserted_id is not None:
        return True

    existing = db.scalar(
        select(InboxMessage).where(
            InboxMessage.installation_id == installation_id,
            InboxMessage.consumer_name == consumer_name,
            InboxMessage.message_id == message_id,
        ).with_for_update()
    )
    if existing is None:
        raise RuntimeError("Inbox deduplication conflict without existing message.")
    if existing.payload_hash is not None and existing.payload_hash != payload_hash:
        raise InboxPayloadConflict(
            "message_id già ricevuto con un payload differente."
        )
    if existing.payload_hash is None:
        existing.payload_hash = payload_hash
        db.flush()
    return False


def mark_inbox_processed(
    db: Session,
    *,
    installation_id: UUID,
    consumer_name: str,
    message_id: str,
    outcome: str,
    status: str = "processed",
    processed_at: datetime | None = None,
) -> bool:
    if status not in {"processed", "failed"}:
        raise ValueError("Inbox status deve essere processed o failed.")
    message = db.scalar(
        select(InboxMessage)
        .where(
            InboxMessage.installation_id == installation_id,
            InboxMessage.consumer_name == consumer_name,
            InboxMessage.message_id == message_id,
            InboxMessage.status == "received",
        )
        .with_for_update()
    )
    if message is None:
        return False
    message.status = status
    message.processed_at = processed_at or _now()
    message.outcome = outcome[:32]
    db.flush()
    return True
