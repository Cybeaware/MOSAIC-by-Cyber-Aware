"""Amministrazione controllata della Dead Letter Queue (DLQ)."""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.db.base import new_uuid7
from app.models import DeadLetterEvent, OrganizationInvitation, OutboxEvent
from app.operations.outbox import canonical_payload_hash
from app.security.email_delivery import EmailDeliveryError, decrypt_email_outbox_token
from app.security.security_audit import append_resource_access_event

router = APIRouter(prefix="/api/v1/operations", tags=["Operations administration"])


def _require_owner_mfa(actor: CurrentActor) -> None:
    if not actor.mfa_verified:
        raise HTTPException(status_code=403, detail="MFA richiesta per l'amministrazione della DLQ.")
    if not any(
        item.role_code.lower() == "owner" and item.status == "active"
        for item in actor.memberships
    ):
        raise HTTPException(status_code=403, detail="Solo un Owner attivo può amministrare la DLQ.")


class DeadLetterResolution(BaseModel):
    resolution_reference: str = Field(min_length=3, max_length=160)


@router.get("/dead-letters")
def list_dead_letters(
    include_resolved: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=100),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Elenca metadati DLQ senza esporre payload o segreti."""
    _require_owner_mfa(actor)
    statement = select(DeadLetterEvent).where(
        DeadLetterEvent.installation_id == actor.installation_id
    )
    if not include_resolved:
        statement = statement.where(DeadLetterEvent.resolved_at.is_(None))
    rows = db.scalars(
        statement.order_by(DeadLetterEvent.failed_at.desc(), DeadLetterEvent.id.desc()).limit(limit)
    ).all()
    append_resource_access_event(
        db,
        installation_id=actor.installation_id,
        actor_user_id=actor.user_id,
        action="operations.dlq.list",
        resource_type="dead_letter_queue",
        resource_id=actor.installation_id,
        details={"returned_count": len(rows), "include_resolved": include_resolved},
    )
    db.commit()
    return [
        {
            "id": str(item.id),
            "outbox_event_id": str(item.outbox_event_id),
            "event_type": item.event_type,
            "payload_hash": item.payload_hash,
            "attempt_count": item.attempt_count,
            "failed_at": item.failed_at,
            "error_code": item.error_code,
            "resolved_at": item.resolved_at,
            "resolution_reference": item.resolution_reference,
        }
        for item in rows
    ]


@router.post("/dead-letters/{dead_letter_id}/resolve")
def resolve_dead_letter(
    dead_letter_id: UUID,
    payload: DeadLetterResolution,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Registra una risoluzione amministrativa; non ripubblica né modifica il payload."""
    _require_owner_mfa(actor)
    item = db.scalar(
        select(DeadLetterEvent)
        .where(
            DeadLetterEvent.id == dead_letter_id,
            DeadLetterEvent.installation_id == actor.installation_id,
        )
        .with_for_update()
    )
    if item is None:
        raise HTTPException(status_code=404, detail="Evento DLQ non trovato.")
    if item.resolved_at is not None:
        raise HTTPException(status_code=409, detail="Evento DLQ già risolto.")
    reference = payload.resolution_reference.strip()
    if len(reference) < 3:
        raise HTTPException(status_code=422, detail="Riferimento di risoluzione non valido.")

    now = datetime.now(timezone.utc)
    item.resolved_at = now
    item.resolution_reference = reference
    append_resource_access_event(
        db,
        installation_id=actor.installation_id,
        actor_user_id=actor.user_id,
        action="operations.dlq.resolve",
        resource_type="dead_letter_event",
        resource_id=item.id,
        details={
            "outbox_event_id": str(item.outbox_event_id),
            "resolution_reference": reference,
            "payload_hash": item.payload_hash,
        },
        occurred_at=now,
    )
    db.commit()
    return {
        "id": str(item.id),
        "status": "resolved",
        "resolved_at": item.resolved_at,
        "resolution_reference": item.resolution_reference,
        "replayed": False,
    }


@router.post("/dead-letters/{dead_letter_id}/replay")
def replay_dead_letter(
    dead_letter_id: UUID,
    payload: DeadLetterResolution,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Riaccoda in modo esplicito un invito email dopo controlli di integrità e validità."""
    _require_owner_mfa(actor)
    item = db.scalar(
        select(DeadLetterEvent)
        .where(
            DeadLetterEvent.id == dead_letter_id,
            DeadLetterEvent.installation_id == actor.installation_id,
        )
        .with_for_update()
    )
    if item is None:
        raise HTTPException(status_code=404, detail="Evento DLQ non trovato.")
    if item.resolved_at is not None:
        raise HTTPException(status_code=409, detail="Evento DLQ già risolto.")
    if item.event_type != "organization.invitation.email_requested":
        raise HTTPException(status_code=409, detail="Replay non supportato per questo tipo di evento.")

    reference = payload.resolution_reference.strip()
    if len(reference) < 3:
        raise HTTPException(status_code=422, detail="Riferimento di risoluzione non valido.")

    event = db.scalar(
        select(OutboxEvent)
        .where(
            OutboxEvent.id == item.outbox_event_id,
            OutboxEvent.installation_id == actor.installation_id,
        )
        .with_for_update()
    )
    if event is None or event.status != "dead_letter":
        raise HTTPException(status_code=409, detail="Evento Outbox non più disponibile per il replay.")
    actual_hash = canonical_payload_hash(event.payload)
    if (
        item.payload_hash != actual_hash
        or event.payload_hash != actual_hash
        or item.payload != event.payload
        or event.event_type != item.event_type
    ):
        raise HTTPException(status_code=409, detail="Payload Outbox e copia DLQ non coerenti.")

    try:
        envelope = event.payload["encrypted_token"]
        invitation_id = UUID(str(event.payload["invitation_id"]))
        invited_user_id = UUID(str(event.payload["invited_user_id"]))
        if invitation_id != event.aggregate_id or event.aggregate_type != "organization_invitation":
            raise ValueError("aggregate mismatch")
        # Verifica che la chiave storica sia ancora disponibile e che il ciphertext sia valido.
        decrypt_email_outbox_token(
            envelope=envelope,
            installation_id=str(actor.installation_id),
            invitation_id=str(invitation_id),
        )
    except (KeyError, TypeError, ValueError, AttributeError, EmailDeliveryError) as exc:
        raise HTTPException(
            status_code=409,
            detail="Token invito non decifrabile: verificare il keyring storico prima del replay.",
        ) from exc

    invitation = db.scalar(
        select(OrganizationInvitation)
        .where(
            OrganizationInvitation.id == invitation_id,
            OrganizationInvitation.installation_id == actor.installation_id,
            OrganizationInvitation.invited_user_id == invited_user_id,
            OrganizationInvitation.status == "pending",
        )
        .with_for_update()
    )
    now = datetime.now(timezone.utc)
    if invitation is None or invitation.expires_at <= now:
        raise HTTPException(status_code=409, detail="Invito non più pendente o scaduto; crearne uno nuovo.")

    replay_event = OutboxEvent(
        id=new_uuid7(),
        installation_id=actor.installation_id,
        event_key=f"dlq-replay:{item.id}:{uuid4().hex}",
        event_type=event.event_type,
        schema_version=event.schema_version,
        aggregate_type=event.aggregate_type,
        aggregate_id=event.aggregate_id,
        payload=dict(event.payload),
        payload_hash=actual_hash,
        status="pending",
        attempt_count=0,
        created_at=now,
        available_at=now,
        locked_at=None,
        locked_by=None,
        lease_token=None,
        published_at=None,
        last_error=None,
    )
    db.add(replay_event)
    item.resolved_at = now
    item.resolution_reference = reference

    append_resource_access_event(
        db,
        installation_id=actor.installation_id,
        actor_user_id=actor.user_id,
        action="operations.dlq.replay",
        resource_type="dead_letter_event",
        resource_id=item.id,
        details={
            "original_outbox_event_id": str(event.id),
            "replay_outbox_event_id": str(replay_event.id),
            "resolution_reference": reference,
            "payload_hash": actual_hash,
            "attempt_count_before_replay": item.attempt_count,
        },
        occurred_at=now,
    )
    db.commit()
    return {
        "id": str(item.id),
        "outbox_event_id": str(replay_event.id),
        "status": "requeued",
        "resolved_at": now,
        "resolution_reference": reference,
        "replayed": True,
    }
