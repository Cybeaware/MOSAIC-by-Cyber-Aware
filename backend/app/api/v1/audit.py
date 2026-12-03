"""Endpoint read-only per verificare le catene append-only di MOSAIC."""
from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.api.v1.evidence import _evidence_context
from app.api.v1.investigations import _authorized_investigation
from app.models import CustodyEvent, InvestigationActivity, SecurityAuditEvent
from app.security.classification import level_name, most_restrictive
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
    "Checkpoint firmati, Merkle root e ancoraggio TSA/RFC3161 esterno non sono ancora implementati.",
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
