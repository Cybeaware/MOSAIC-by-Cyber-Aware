"""Endpoint read-only per verificare le catene append-only di MOSAIC."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.api.v1.evidence import _evidence_context
from app.api.v1.investigations import _authorized_investigation
from app.models import AuditCheckpoint, CustodyEvent, InvestigationActivity, SecurityAuditEvent
from app.security.classification import level_name, most_restrictive
from app.security.audit_chain import lock_installation_audit_chain
from app.security.audit_checkpoint import (
    canonical_checkpoint_hash,
    checkpoint_payload,
    load_signing_private_key,
    load_verification_public_key,
    merkle_root,
    ordered_event_chain,
    public_key_base64url,
    public_key_value_base64url,
    sign_checkpoint,
    verify_checkpoint_signature,
)
from app.security.integrity import (
    custody_event_body,
    investigation_activity_body,
    security_audit_body,
    security_audit_ensure_ascii,
    verify_hash_chain,
)


router = APIRouter(tags=["Audit integrity"])

LIMITATIONS = [
    "La verifica riguarda soltanto gli eventi attualmente presenti nel database.",
    "Una catena valida non dimostra che tutti gli eventi storici siano stati registrati.",
    "Una catena hash non dimostra la veridicità del contenuto o l'autenticità della fonte.",
    "I checkpoint Ed25519/Merkle sono locali all'installazione; l'ancoraggio TSA/RFC3161 esterno non è ancora implementato.",
]


def _serialize(result, chain_type: str, scope: dict) -> dict:
    return {
        "chain_type": chain_type,
        "scope": scope,
        "event_count": result.event_count,
        "verified_count": result.verified_count,
        "is_valid": result.is_valid,
        "first_event_id": result.first_event_id,
        "last_event_id": result.last_event_id,
        "terminal_hash": result.terminal_hash,
        "findings": [
            {
                "code": item.code,
                "event_id": item.event_id,
                "description": item.description,
            }
            for item in result.findings
        ],
        "limitations": LIMITATIONS,
    }


def _require_installation_owner(actor: CurrentActor) -> None:
    if not actor.mfa_verified:
        raise HTTPException(status_code=403, detail="MFA richiesta per la verifica audit a livello installazione.")
    # In questa alpha, il ruolo Owner è il solo ruolo dotato di visibilità
    # installation-wide. L'amministrazione di una singola indagine non basta.
    if not any(
        item.role_code.lower() == "owner" and item.status == "active"
        for item in actor.memberships
    ):
        raise HTTPException(status_code=403, detail="Solo un Owner attivo può verificare l'audit dell'installazione.")


@router.get("/api/v1/audit/security/integrity")
def verify_security_audit(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_installation_owner(actor)
    rows = db.scalars(
        select(SecurityAuditEvent).where(
            SecurityAuditEvent.installation_id == actor.installation_id
        )
    ).all()
    result = verify_hash_chain(
        rows,
        security_audit_body,
        ensure_ascii=security_audit_ensure_ascii,
    )
    return _serialize(
        result,
        "security_audit",
        {"installation_id": str(actor.installation_id)},
    )


@router.get("/api/v1/investigations/{investigation_id}/audit/integrity")
def verify_investigation_activity(
    investigation_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(
        db, actor, investigation_id, "audit.read"
    )
    rows = db.scalars(
        select(InvestigationActivity).where(
            InvestigationActivity.investigation_id == investigation.id,
            InvestigationActivity.installation_id == actor.installation_id,
        )
    ).all()
    result = verify_hash_chain(rows, investigation_activity_body)
    return _serialize(
        result,
        "investigation_activity",
        {
            "investigation_id": str(investigation.id),
            "classification_level": investigation.classification_level,
        },
    )


@router.get("/api/v1/investigations/{investigation_id}/evidence/{evidence_id}/custody/integrity")
def verify_evidence_custody(
    investigation_id: str,
    evidence_id: UUID,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(
        db, actor, investigation_id, "audit.read"
    )
    evidence = _evidence_context(db, actor, str(evidence_id), "evidence.read")
    if evidence.investigation_id != investigation.id:
        raise HTTPException(status_code=404, detail="Evidenza non trovata nell'indagine.")
    rows = db.scalars(
        select(CustodyEvent).where(
            CustodyEvent.evidence_id == evidence.id,
            CustodyEvent.installation_id == actor.installation_id,
        )
    ).all()
    result = verify_hash_chain(rows, custody_event_body)
    return _serialize(
        result,
        "evidence_custody",
        {
            "investigation_id": str(investigation.id),
            "evidence_id": str(evidence.id),
            "effective_classification": level_name(
                most_restrictive(
                    evidence.classification_level,
                    investigation.classification_level,
                )
            ),
        },
    )


CHECKPOINT_INTERVAL = timedelta(minutes=5)
CHECKPOINT_EVENT_THRESHOLD = 10_000


def _checkpoint_json(item: AuditCheckpoint) -> dict:
    return {
        "id": str(item.id),
        "sequence_number": item.sequence_number,
        "first_event_id": str(item.first_event_id),
        "last_event_id": str(item.last_event_id),
        "event_count": item.event_count,
        "merkle_root": item.merkle_root,
        "previous_checkpoint_hash": item.previous_checkpoint_hash,
        "checkpoint_hash": item.checkpoint_hash,
        "signature_base64url": base64.urlsafe_b64encode(item.signature).decode("ascii").rstrip("="),
        "status": item.status,
        "created_at": item.created_at,
    }


def _security_events(db: Session, actor: CurrentActor):
    rows = db.scalars(
        select(SecurityAuditEvent).where(
            SecurityAuditEvent.installation_id == actor.installation_id
        )
    ).all()
    result = verify_hash_chain(
        rows,
        security_audit_body,
        ensure_ascii=security_audit_ensure_ascii,
    )
    if not result.is_valid:
        raise HTTPException(
            status_code=409,
            detail={
                "message": "La catena security audit contiene anomalie; checkpoint bloccato.",
                "findings": [
                    {"code": item.code, "event_id": item.event_id}
                    for item in result.findings
                ],
            },
        )
    try:
        ordered = ordered_event_chain(rows)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return ordered


@router.get("/api/v1/audit/public-key")
def get_audit_verification_key():
    try:
        public_key = load_verification_public_key()
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {
        "algorithm": "Ed25519",
        "public_key_base64url": public_key_value_base64url(public_key),
        "key_id": __import__("os").environ.get("MOSAIC_AUDIT_KEY_ID", "default"),
        "purpose": "Verifica offline delle firme checkpoint MOSAIC",
    }


@router.post("/api/v1/audit/checkpoints", status_code=201)
def create_audit_checkpoint(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_installation_owner(actor)
    # Serializza emissione eventi e checkpoint sulla riga Installation.
    lock_installation_audit_chain(db, actor.installation_id)
    try:
        private_key = load_signing_private_key()
        verification_key = load_verification_public_key()
        if public_key_value_base64url(private_key.public_key()) != public_key_value_base64url(verification_key):
            raise RuntimeError("La chiave privata di firma e la chiave pubblica di verifica non corrispondono.")
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    events = _security_events(db, actor)
    if not events:
        raise HTTPException(status_code=409, detail="Nessun evento audit da includere nel checkpoint.")

    latest = db.scalar(
        select(AuditCheckpoint)
        .where(AuditCheckpoint.installation_id == actor.installation_id)
        .order_by(AuditCheckpoint.sequence_number.desc())
        .limit(1)
        .with_for_update()
    )
    sequence_number = 1
    previous_checkpoint_hash = None
    pending_events = events
    now = datetime.now(timezone.utc)

    if latest is not None:
        previous_verification = verify_audit_checkpoint(latest.id, actor, db)
        if not previous_verification["is_valid"]:
            raise HTTPException(
                status_code=409,
                detail="Il checkpoint precedente non è valido; la sequenza non può essere estesa.",
            )
        sequence_number = latest.sequence_number + 1
        previous_checkpoint_hash = latest.checkpoint_hash
        previous_index = next(
            (index for index, item in enumerate(events) if item.id == latest.last_event_id),
            None,
        )
        if previous_index is None:
            raise HTTPException(
                status_code=409,
                detail="L'ultimo evento coperto dal checkpoint precedente non è presente nella catena.",
            )
        pending_events = events[previous_index + 1:]
        if not pending_events:
            raise HTTPException(status_code=409, detail="Nessun nuovo evento da includere.")
        due_by_time = now - latest.created_at >= CHECKPOINT_INTERVAL
        due_by_count = len(pending_events) >= CHECKPOINT_EVENT_THRESHOLD
        if not due_by_time and not due_by_count:
            raise HTTPException(
                status_code=409,
                detail={
                    "message": "Checkpoint non ancora dovuto.",
                    "new_events": len(pending_events),
                    "minimum_events": CHECKPOINT_EVENT_THRESHOLD,
                    "minimum_interval_seconds": int(CHECKPOINT_INTERVAL.total_seconds()),
                },
            )

    root = merkle_root(item.event_hash for item in pending_events)
    checkpoint_id = uuid4()
    body = checkpoint_payload(
        checkpoint_id=checkpoint_id,
        installation_id=actor.installation_id,
        sequence_number=sequence_number,
        first_event_id=pending_events[0].id,
        last_event_id=pending_events[-1].id,
        event_count=len(pending_events),
        root=root,
        previous_checkpoint_hash=previous_checkpoint_hash,
        created_at=now,
    )
    checkpoint_hash = canonical_checkpoint_hash(body)
    signature = sign_checkpoint(checkpoint_hash, private_key)
    item = AuditCheckpoint(
        id=checkpoint_id,
        installation_id=actor.installation_id,
        sequence_number=sequence_number,
        first_event_id=pending_events[0].id,
        last_event_id=pending_events[-1].id,
        event_count=len(pending_events),
        merkle_root=root,
        previous_checkpoint_hash=previous_checkpoint_hash,
        checkpoint_hash=checkpoint_hash,
        signature=signature,
        status="created",
        created_at=now,
    )
    db.add(item)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Conflitto nella sequenza dei checkpoint.") from exc

    result = _checkpoint_json(item)
    result["public_key_base64url"] = public_key_base64url(private_key)
    result["external_anchor_status"] = "not_anchored"
    return result


@router.get("/api/v1/audit/checkpoints")
def list_audit_checkpoints(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_installation_owner(actor)
    rows = db.scalars(
        select(AuditCheckpoint)
        .where(AuditCheckpoint.installation_id == actor.installation_id)
        .order_by(AuditCheckpoint.sequence_number.desc())
        .limit(100)
    ).all()
    return [_checkpoint_json(item) for item in rows]


@router.get("/api/v1/audit/checkpoints/{checkpoint_id}/verify")
def verify_audit_checkpoint(
    checkpoint_id: UUID,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_installation_owner(actor)
    checkpoint = db.scalar(
        select(AuditCheckpoint).where(
            AuditCheckpoint.id == checkpoint_id,
            AuditCheckpoint.installation_id == actor.installation_id,
        )
    )
    if checkpoint is None:
        raise HTTPException(status_code=404, detail="Checkpoint non trovato.")

    try:
        public_key = load_verification_public_key()
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    events = _security_events(db, actor)
    ordered = ordered_event_chain(events)
    checkpoints = db.scalars(
        select(AuditCheckpoint)
        .where(
            AuditCheckpoint.installation_id == actor.installation_id,
            AuditCheckpoint.sequence_number <= checkpoint.sequence_number,
        )
        .order_by(AuditCheckpoint.sequence_number.asc())
    ).all()

    sequence_complete = len(checkpoints) == checkpoint.sequence_number
    previous_checkpoint_hash = None
    expected_first_event_index = 0
    all_previous_valid = sequence_complete
    target_checks = None

    for index, current in enumerate(checkpoints, start=1):
        sequence_number_valid = current.sequence_number == index
        first_index = next(
            (position for position, event in enumerate(ordered) if event.id == current.first_event_id),
            None,
        )
        last_index = next(
            (position for position, event in enumerate(ordered) if event.id == current.last_event_id),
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
        selected = ordered[first_index:last_index + 1] if coverage_valid else []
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
        signature_valid = verify_checkpoint_signature(
            current.checkpoint_hash,
            current.signature,
            public_key,
        )
        current_valid = all((
            coverage_valid,
            merkle_valid,
            previous_link_valid,
            checkpoint_hash_valid,
            signature_valid,
        ))

        if current.id == checkpoint.id:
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
        target_checks = {
            "coverage_valid": False,
            "previous_checkpoint_valid": False,
            "merkle_root_valid": False,
            "checkpoint_hash_valid": False,
            "signature_valid": False,
            "computed_merkle_root": None,
        }

    is_valid = all(target_checks.values())
    return {
        "checkpoint_id": str(checkpoint.id),
        "sequence_number": checkpoint.sequence_number,
        "event_count": checkpoint.event_count,
        **target_checks,
        "is_valid": is_valid,
        "stored_merkle_root": checkpoint.merkle_root,
        "checkpoint_hash": checkpoint.checkpoint_hash,
        "signature_base64url": base64.urlsafe_b64encode(checkpoint.signature).decode("ascii").rstrip("="),
        "external_anchor_status": "not_anchored",
        "limitations": [
            "Firma, copertura e collegamenti vengono verificati per tutta la sequenza fino a questo checkpoint.",
            "La firma Ed25519 e il Merkle root attestano solo i digest degli eventi inclusi, non l'autenticità delle fonti.",
            "Non esiste ancora un ancoraggio indipendente TSA/RFC3161 o un archivio WORM esterno.",
        ],
    }
