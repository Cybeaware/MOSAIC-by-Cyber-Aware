"""Servizio condiviso per creare e verificare checkpoint audit.

Utilizzabile sia dall'API owner-authenticated sia da un job schedulato per
singola installazione. Il chiamante imposta il tenant RLS e gestisce commit.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuditCheckpoint, SecurityAuditEvent
from app.security.audit_chain import lock_installation_audit_chain
from app.security.audit_checkpoint import (
    canonical_checkpoint_hash,
    checkpoint_payload,
    load_signing_private_key,
    active_signing_key_id,
    load_verification_public_key,
    load_legacy_verification_public_key,
    merkle_root,
    ordered_event_chain,
    public_key_value_base64url,
    sign_checkpoint,
    verify_checkpoint_signature,
)
from app.security.integrity import (
    security_audit_body,
    security_audit_ensure_ascii,
    verify_hash_chain,
)


CHECKPOINT_INTERVAL = timedelta(minutes=5)
CHECKPOINT_EVENT_THRESHOLD = 10_000


def verified_security_events(db: Session, installation_id: UUID):
    rows = db.scalars(
        select(SecurityAuditEvent).where(
            SecurityAuditEvent.installation_id == installation_id
        )
    ).all()
    result = verify_hash_chain(
        rows,
        security_audit_body,
        ensure_ascii=security_audit_ensure_ascii,
    )
    if not result.is_valid:
        codes = ", ".join(item.code for item in result.findings)
        raise ValueError(f"La catena security audit contiene anomalie: {codes}")
    return ordered_event_chain(rows)


def verify_checkpoint_sequence(
    db: Session,
    installation_id: UUID,
    target: AuditCheckpoint,
    ordered_events,
    public_key,
) -> dict:
    checkpoints = db.scalars(
        select(AuditCheckpoint)
        .where(
            AuditCheckpoint.installation_id == installation_id,
            AuditCheckpoint.sequence_number <= target.sequence_number,
        )
        .order_by(AuditCheckpoint.sequence_number.asc())
    ).all()

    sequence_complete = len(checkpoints) == target.sequence_number
    previous_checkpoint_hash = None
    expected_first_event_index = 0
    all_previous_valid = sequence_complete
    target_checks = None

    for index, current in enumerate(checkpoints, start=1):
        sequence_number_valid = current.sequence_number == index
        first_index = next(
            (position for position, event in enumerate(ordered_events) if event.id == current.first_event_id),
            None,
        )
        last_index = next(
            (position for position, event in enumerate(ordered_events) if event.id == current.last_event_id),
            None,
        )
        coverage_valid = (
            sequence_number_valid
            and first_index is not None
            and last_index is not None
            and first_index == expected_first_event_index
            and last_index >= first_index
            and last_index - first_index + 1 == current.event_count
        )
        selected = ordered_events[first_index:last_index + 1] if coverage_valid else []
        computed_root = merkle_root(event.event_hash for event in selected) if selected else None
        merkle_valid = coverage_valid and computed_root == current.merkle_root
        previous_link_valid = current.previous_checkpoint_hash == previous_checkpoint_hash
        body = checkpoint_payload(
            checkpoint_id=current.id,
            installation_id=current.installation_id,
            sequence_number=current.sequence_number,
            first_event_id=current.first_event_id,
            last_event_id=current.last_event_id,
            event_count=current.event_count,
            root=current.merkle_root,
            previous_checkpoint_hash=current.previous_checkpoint_hash,
            created_at=current.created_at,
        )
        checkpoint_hash_valid = canonical_checkpoint_hash(body) == current.checkpoint_hash
        try:
            historical_public_key = (\n                load_legacy_verification_public_key()\n                if current.signing_key_id is None\n                else load_verification_public_key(current.signing_key_id)\n            )
            signature_valid = verify_checkpoint_signature(
                current.checkpoint_hash,
                current.signature,
                historical_public_key,
            )
        except RuntimeError:
            signature_valid = False
        current_valid = all((
            coverage_valid,
            merkle_valid,
            previous_link_valid,
            checkpoint_hash_valid,
            signature_valid,
        ))

        if current.id == target.id:
            target_checks = {
                "coverage_valid": coverage_valid,
                "previous_checkpoint_valid": previous_link_valid and all_previous_valid,
                "merkle_root_valid": merkle_valid,
                "checkpoint_hash_valid": checkpoint_hash_valid,
                "signature_valid": signature_valid,
                "computed_merkle_root": computed_root,
            }

        if not current_valid:
            all_previous_valid = False
        if coverage_valid and last_index is not None:
            expected_first_event_index = last_index + 1
        previous_checkpoint_hash = current.checkpoint_hash

    if target_checks is None:
        return {
            "coverage_valid": False,
            "previous_checkpoint_valid": False,
            "merkle_root_valid": False,
            "checkpoint_hash_valid": False,
            "signature_valid": False,
            "computed_merkle_root": None,
            "is_valid": False,
        }
    target_checks["is_valid"] = all(target_checks.values())
    return target_checks


def create_checkpoint_if_due(
    db: Session,
    installation_id: UUID,
    *,
    now: datetime | None = None,
) -> AuditCheckpoint | None:
    """Crea un checkpoint se dovuto; restituisce None se non ci sono nuovi eventi o soglia non raggiunta."""
    lock_installation_audit_chain(db, installation_id)

    signing_key_id = active_signing_key_id()
    private_key = load_signing_private_key(signing_key_id)
    verification_key = load_verification_public_key(signing_key_id)
    if public_key_value_base64url(private_key.public_key()) != public_key_value_base64url(verification_key):
        raise RuntimeError("La chiave privata di firma e la chiave pubblica di verifica non corrispondono.")

    events = verified_security_events(db, installation_id)
    if not events:
        return None

    latest = db.scalar(
        select(AuditCheckpoint)
        .where(AuditCheckpoint.installation_id == installation_id)
        .order_by(AuditCheckpoint.sequence_number.desc())
        .limit(1)
        .with_for_update()
    )
    sequence_number = 1
    previous_checkpoint_hash = None
    pending_events = events
    timestamp = now or datetime.now(timezone.utc)

    if latest is not None:
        prior_validation = verify_checkpoint_sequence(
            db,
            installation_id,
            latest,
            events,
            verification_key,
        )
        if not prior_validation["is_valid"]:
            raise ValueError("Il checkpoint precedente o la sua sequenza non è valido; creazione bloccata.")
        sequence_number = latest.sequence_number + 1
        previous_checkpoint_hash = latest.checkpoint_hash
        previous_index = next(
            (index for index, item in enumerate(events) if item.id == latest.last_event_id),
            None,
        )
        if previous_index is None:
            raise ValueError("L'ultimo evento coperto dal checkpoint precedente non è presente nella catena.")
        pending_events = events[previous_index + 1:]
        if not pending_events:
            return None
        due_by_time = timestamp - latest.created_at >= CHECKPOINT_INTERVAL
        due_by_count = len(pending_events) >= CHECKPOINT_EVENT_THRESHOLD
        if not due_by_time and not due_by_count:
            return None

    root = merkle_root(item.event_hash for item in pending_events)
    checkpoint_id = uuid4()
    body = checkpoint_payload(
        checkpoint_id=checkpoint_id,
        installation_id=installation_id,
        sequence_number=sequence_number,
        first_event_id=pending_events[0].id,
        last_event_id=pending_events[-1].id,
        event_count=len(pending_events),
        root=root,
        previous_checkpoint_hash=previous_checkpoint_hash,
        created_at=timestamp,
    )
    checkpoint_hash = canonical_checkpoint_hash(body)
    signature = sign_checkpoint(checkpoint_hash, private_key)
    item = AuditCheckpoint(
        id=checkpoint_id,
        installation_id=installation_id,
        sequence_number=sequence_number,
        first_event_id=pending_events[0].id,
        last_event_id=pending_events[-1].id,
        event_count=len(pending_events),
        merkle_root=root,
        previous_checkpoint_hash=previous_checkpoint_hash,
        checkpoint_hash=checkpoint_hash,
        signature=signature,
        signing_key_id=signing_key_id,
        status="created",
        created_at=timestamp,
    )
    db.add(item)
    db.flush()
    return item
