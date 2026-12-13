"""Endpoint read-only per verificare le catene append-only di MOSAIC."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.api.v1.evidence import _evidence_context
from app.api.v1.investigations import _authorized_investigation
from app.models import AuditCheckpoint, CustodyEvent, InvestigationActivity, SecurityAuditEvent
from app.security.classification import level_name, most_restrictive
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
from app.security.audit_checkpoint_service import (
    create_checkpoint_if_due,
    verified_security_events,
    verify_checkpoint_sequence,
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


@router.get("/api/v1/investigations/{investigation_id}/audit/events")
def list_investigation_audit_events(
    investigation_id: str,
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=100000),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Elenca gli eventi append-only dell'indagine, dal più recente, senza alterare la catena."""
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "audit.read")
    base = select(InvestigationActivity).where(
        InvestigationActivity.investigation_id == investigation.id,
        InvestigationActivity.installation_id == actor.installation_id,
    )
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = db.scalars(
        base.order_by(
            InvestigationActivity.occurred_at.desc(),
            InvestigationActivity.id.desc(),
        ).offset(offset).limit(limit)
    ).all()
    return {
        "investigation_id": str(investigation.id),
        "total": total,
        "limit": limit,
        "offset": offset,
        "events": [{
            "id": str(item.id),
            "actor_type": item.actor_type,
            "actor_reference": item.actor_reference,
            "action": item.action,
            "resource_type": item.resource_type,
            "resource_id": str(item.resource_id) if item.resource_id else None,
            "result": item.result,
            "occurred_at": item.occurred_at,
            "details": item.details,
            "previous_hash": item.previous_hash,
            "event_hash": item.event_hash,
        } for item in rows],
    }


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
        "signing_key_id": item.signing_key_id,
        "status": item.status,
        "created_at": item.created_at,
    }


@router.get("/api/v1/audit/public-key")
def get_audit_verification_key():
    try:
        public_key = load_verification_public_key()
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    from app.security.audit_checkpoint import active_signing_key_id
    return {
        "algorithm": "Ed25519",
        "public_key_base64url": public_key_value_base64url(public_key),
        "key_id": active_signing_key_id(),
        "purpose": "Verifica offline delle firme checkpoint MOSAIC",
    }


@router.post("/api/v1/audit/checkpoints", status_code=201)
def create_audit_checkpoint(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_installation_owner(actor)
    try:
        item = create_checkpoint_if_due(db, actor.installation_id)
        if item is None:
            raise HTTPException(
                status_code=409,
                detail="Checkpoint non dovuto: nessun evento nuovo o soglia temporale/di volume non raggiunta.",
            )
        db.commit()
    except HTTPException:
        db.rollback()
        raise
    except RuntimeError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Conflitto nella sequenza dei checkpoint.") from exc

    result = _checkpoint_json(item)
    try:
        from app.security.audit_checkpoint import active_signing_key_id
        private_key = load_signing_private_key(active_signing_key_id())
        result["public_key_base64url"] = public_key_base64url(private_key)
    except RuntimeError:
        result["public_key_base64url"] = None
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
        events = verified_security_events(db, actor.installation_id)
        result = verify_checkpoint_sequence(
            db,
            actor.installation_id,
            checkpoint,
            events,
            public_key,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    return {
        "checkpoint_id": str(checkpoint.id),
        "sequence_number": checkpoint.sequence_number,
        "event_count": checkpoint.event_count,
        **result,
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
