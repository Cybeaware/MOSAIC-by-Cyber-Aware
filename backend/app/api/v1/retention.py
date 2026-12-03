"""Gestione retention, legal hold e registro indipendente delle cancellazioni.

Questa API registra decisioni e scadenze. Non elimina fisicamente dati: un
esecutore separato dovrà essere progettato e validato prima di ogni purge.
"""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select, or_
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.models import (
    DeletionRegistryEntry, Investigation, LegalHold, Organization, RetentionPolicy,
)
from app.security.security_audit import append_resource_access_event


router = APIRouter(prefix="/api/v1/retention", tags=["Retention and legal hold"])

CATEGORIES = {
    "evidence_original", "evidence_derivative", "investigation_activity",
    "audit_event", "operational_log", "report_export", "temporary_file", "backup",
}
TARGET_TYPES = {"evidence", "file", "report", "investigation", "temporary_object"}


def _require_manager(actor: CurrentActor):
    memberships = [
        item for item in actor.memberships
        if item.status == "active" and item.role_code.lower() in {"owner", "admin"}
    ]
    if not memberships or not actor.mfa_verified:
        raise HTTPException(status_code=403, detail="Owner/Admin con MFA richiesti.")
    return memberships


def _audit(db: Session, actor: CurrentActor, action: str, resource_type: str,
           resource_id: UUID, details: dict):
    append_resource_access_event(
        db,
        installation_id=actor.installation_id,
        actor_user_id=actor.user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=details,
    )


class RetentionPolicyInput(BaseModel):
    scope_type: str = Field(pattern=r"^(installation|organization|investigation)$")
    scope_id: UUID | None = None
    data_category: str = Field(pattern=r"^(evidence_original|evidence_derivative|investigation_activity|audit_event|operational_log|report_export|temporary_file|backup)$")
    retention_days: int | None = Field(default=None, ge=1, le=36500)
    enabled: bool = True
    reason: str = Field(min_length=8, max_length=2000)

    @field_validator("scope_id")
    @classmethod
    def installation_scope_has_no_id(cls, value, info):
        if info.data.get("scope_type") == "installation" and value is not None:
            raise ValueError("Lo scope installation non richiede scope_id.")
        if info.data.get("scope_type") != "installation" and value is None:
            raise ValueError("scope_id obbligatorio per questo livello.")
        return value


class LegalHoldInput(BaseModel):
    scope_type: str = Field(pattern=r"^(investigation|resource)$")
    scope_id: UUID
    reason: str = Field(min_length=8, max_length=2000)


class DeletionRegistryInput(BaseModel):
    target_type: str = Field(pattern=r"^(evidence|file|report|investigation|temporary_object)$")
    target_id: UUID
    scope_id: UUID | None = None
    due_at: datetime
    reason: str = Field(min_length=8, max_length=2000)

    @field_validator("due_at")
    @classmethod
    def due_at_must_be_timezone_aware(cls, value):
        if value.tzinfo is None:
            raise ValueError("due_at deve includere il fuso orario.")
        return value


def _validate_scope(db: Session, actor: CurrentActor, scope_type: str, scope_id: UUID | None):
    if scope_type == "installation":
        if scope_id is not None:
            raise HTTPException(status_code=422, detail="Lo scope installation non richiede scope_id.")
        return
    if scope_id is None:
        raise HTTPException(status_code=422, detail="scope_id obbligatorio per questo livello.")
    if scope_type == "organization":
        found = db.scalar(select(Organization.id).where(
            Organization.id == scope_id,
            Organization.installation_id == actor.installation_id,
        ))
    else:
        found = db.scalar(select(Investigation.id).where(
            Investigation.id == scope_id,
            Investigation.installation_id == actor.installation_id,
        ))
    if found is None:
        raise HTTPException(status_code=404, detail="Scope non trovato nell'installazione.")


def _resolve_effective_retention(rows: list[RetentionPolicy]) -> dict:
    """Calcola il periodo più restrittivo senza confondere assenza e infinito."""
    if not rows:
        return {"retention_days": None, "indefinite": False, "has_policy": False}
    if any(row.retention_days is None for row in rows):
        return {"retention_days": None, "indefinite": True, "has_policy": True}
    return {
        "retention_days": max(row.retention_days for row in rows),
        "indefinite": False,
        "has_policy": True,
    }


def _serialize_policy(row: RetentionPolicy) -> dict:
    return {
        "id": str(row.id), "scope_type": row.scope_type,
        "scope_id": str(row.scope_id) if row.scope_id else None,
        "data_category": row.data_category, "retention_days": row.retention_days,
        "enabled": row.enabled, "reason": row.reason,
        "created_at": row.created_at, "updated_at": row.updated_at,
    }


@router.get("/policies")
def list_retention_policies(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_manager(actor)
    rows = db.scalars(select(RetentionPolicy).where(
        RetentionPolicy.installation_id == actor.installation_id
    ).order_by(RetentionPolicy.data_category, RetentionPolicy.scope_type)).all()
    return [_serialize_policy(row) for row in rows]


@router.put("/policies")
def upsert_retention_policy(
    payload: RetentionPolicyInput,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_manager(actor)
    if payload.data_category not in CATEGORIES:
        raise HTTPException(status_code=422, detail="Categoria retention non riconosciuta.")
    _validate_scope(db, actor, payload.scope_type, payload.scope_id)
    statement = select(RetentionPolicy).where(
        RetentionPolicy.installation_id == actor.installation_id,
        RetentionPolicy.scope_type == payload.scope_type,
        RetentionPolicy.scope_id == payload.scope_id,
        RetentionPolicy.data_category == payload.data_category,
    ).with_for_update()
    row = db.scalar(statement)
    previous = None if row is None else {
        "retention_days": row.retention_days, "enabled": row.enabled
    }
    if row is None:
        row = RetentionPolicy(
            id=uuid4(), installation_id=actor.installation_id,
            scope_type=payload.scope_type, scope_id=payload.scope_id,
            data_category=payload.data_category,
            retention_days=payload.retention_days, enabled=payload.enabled,
            reason=payload.reason,
        )
        db.add(row)
    else:
        row.retention_days = payload.retention_days
        row.enabled = payload.enabled
        row.reason = payload.reason
    _audit(db, actor, "retention.policy.upsert", "retention_policy", row.id,
           {"previous": previous, "new": {"retention_days": payload.retention_days,
             "enabled": payload.enabled}, "reason": payload.reason})
    db.commit()
    db.refresh(row)
    return _serialize_policy(row)


@router.get("/effective/{data_category}")
def effective_retention_policy(
    data_category: str,
    investigation_id: UUID | None = None,
    organization_id: UUID | None = None,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_manager(actor)
    if data_category not in CATEGORIES:
        raise HTTPException(status_code=422, detail="Categoria retention non riconosciuta.")
    if investigation_id:
        investigation = db.scalar(select(Investigation).where(
            Investigation.id == investigation_id,
            Investigation.installation_id == actor.installation_id,
        ))
        if investigation is None:
            raise HTTPException(status_code=404, detail="Indagine non trovata nell'installazione.")
        if organization_id and organization_id != investigation.organization_id:
            raise HTTPException(status_code=422, detail="L'organizzazione non corrisponde all'indagine.")
        # Le policy organizzative si applicano automaticamente quando il
        # contesto è un'indagine, senza richiedere al client un secondo ID.
        organization_id = investigation.organization_id
    if organization_id:
        _validate_scope(db, actor, "organization", organization_id)
    rows = db.scalars(select(RetentionPolicy).where(
        RetentionPolicy.installation_id == actor.installation_id,
        RetentionPolicy.data_category == data_category,
        RetentionPolicy.enabled.is_(True),
    )).all()
    applicable = [
        row for row in rows
        if (row.scope_type == "installation")
        or (row.scope_type == "organization" and organization_id == row.scope_id)
        or (row.scope_type == "investigation" and investigation_id == row.scope_id)
    ]
    # Una restrizione più forte prevale: NULL significa conservazione senza
    # scadenza; altrimenti si applica il periodo più lungo. L'assenza di policy
    # resta distinta da una policy esplicitamente illimitata.
    resolved = _resolve_effective_retention(applicable)
    return {
        "data_category": data_category,
        **resolved,
        "applicable_policy_ids": [str(row.id) for row in applicable],
        "note": "La policy restituisce il periodo più restrittivo; non esegue cancellazioni.",
    }


@router.get("/legal-holds")
def list_legal_holds(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_manager(actor)
    rows = db.scalars(select(LegalHold).where(
        LegalHold.installation_id == actor.installation_id
    ).order_by(LegalHold.created_at.desc())).all()
    return [{
        "id": str(row.id), "scope_type": row.scope_type, "scope_id": str(row.scope_id),
        "reason": row.reason, "status": row.status, "created_by": str(row.created_by),
        "created_at": row.created_at, "released_at": row.released_at,
        "released_by": str(row.released_by) if row.released_by else None,
    } for row in rows]


@router.post("/legal-holds", status_code=201)
def create_legal_hold(
    payload: LegalHoldInput,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_manager(actor)
    if payload.scope_type == "investigation":
        _validate_scope(db, actor, "investigation", payload.scope_id)
    row = LegalHold(
        id=uuid4(), installation_id=actor.installation_id,
        scope_type=payload.scope_type, scope_id=payload.scope_id,
        reason=payload.reason, status="active", created_by=actor.user_id,
    )
    db.add(row)
    db.flush()
    # Contrassegna le cancellazioni pendenti che ricadono nello scope.
    query = select(DeletionRegistryEntry).where(
        DeletionRegistryEntry.installation_id == actor.installation_id,
        DeletionRegistryEntry.status == "pending",
    )
    if payload.scope_type == "resource":
        query = query.where(DeletionRegistryEntry.target_id == payload.scope_id)
    else:
        query = query.where(DeletionRegistryEntry.scope_id == payload.scope_id)
    for entry in db.scalars(query.with_for_update()).all():
        entry.status = "held"
        entry.hold_reference = row.id
    _audit(db, actor, "retention.legal_hold.created", "legal_hold", row.id,
           {"scope_type": row.scope_type, "scope_id": str(row.scope_id), "reason": row.reason})
    db.commit()
    return {"id": str(row.id), "status": row.status, "scope_type": row.scope_type,
            "scope_id": str(row.scope_id)}


@router.post("/legal-holds/{hold_id}/release")
def release_legal_hold(
    hold_id: UUID,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_manager(actor)
    row = db.scalar(select(LegalHold).where(
        LegalHold.id == hold_id,
        LegalHold.installation_id == actor.installation_id,
    ).with_for_update())
    if row is None:
        raise HTTPException(status_code=404, detail="Legal hold non trovato.")
    if row.status != "active":
        raise HTTPException(status_code=409, detail="Legal hold già rilasciato.")
    row.status = "released"
    row.released_at = datetime.now(timezone.utc)
    row.released_by = actor.user_id
    # Le voci held non vengono automaticamente riattivate: possono esserci
    # altri legal hold sovrapposti e serve una nuova valutazione controllata.
    _audit(db, actor, "retention.legal_hold.released", "legal_hold", row.id,
           {"scope_type": row.scope_type, "scope_id": str(row.scope_id)})
    db.commit()
    return {"id": str(row.id), "status": row.status, "released_at": row.released_at}


@router.get("/deletion-registry")
def list_deletion_registry(
    status: str | None = None,
    limit: int = 100,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_manager(actor)
    if status and status not in {"pending", "held", "completed", "cancelled"}:
        raise HTTPException(status_code=422, detail="Stato non valido.")
    limit = min(max(limit, 1), 500)
    query = select(DeletionRegistryEntry).where(
        DeletionRegistryEntry.installation_id == actor.installation_id
    )
    if status:
        query = query.where(DeletionRegistryEntry.status == status)
    rows = db.scalars(query.order_by(DeletionRegistryEntry.due_at).limit(limit)).all()
    return [{
        "id": str(row.id), "target_type": row.target_type, "target_id": str(row.target_id),
        "scope_id": str(row.scope_id) if row.scope_id else None, "due_at": row.due_at,
        "status": row.status, "reason": row.reason,
        "hold_reference": str(row.hold_reference) if row.hold_reference else None,
        "completed_at": row.completed_at, "completion_reference": row.completion_reference,
    } for row in rows]


@router.post("/deletion-registry", status_code=201)
def register_deletion(
    payload: DeletionRegistryInput,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_manager(actor)
    if payload.target_type not in TARGET_TYPES:
        raise HTTPException(status_code=422, detail="Tipo di risorsa non valido.")
    if payload.due_at.tzinfo is None:
        raise HTTPException(status_code=422, detail="due_at deve includere il fuso orario.")
    now = datetime.now(timezone.utc)
    if payload.due_at <= now:
        raise HTTPException(status_code=422, detail="La scadenza deve essere futura.")
    if payload.target_type == "investigation":
        _validate_scope(db, actor, "investigation", payload.target_id)
    holds = db.scalars(select(LegalHold).where(
        LegalHold.installation_id == actor.installation_id,
        LegalHold.status == "active",
        or_(
            (LegalHold.scope_type == "resource") & (LegalHold.scope_id == payload.target_id),
            (LegalHold.scope_type == "investigation") & (LegalHold.scope_id == payload.scope_id),
        ),
    )).all()
    hold = holds[0] if holds else None
    row = DeletionRegistryEntry(
        id=uuid4(), installation_id=actor.installation_id,
        target_type=payload.target_type, target_id=payload.target_id,
        scope_id=payload.scope_id, due_at=payload.due_at,
        status="held" if hold else "pending", reason=payload.reason,
        hold_reference=hold.id if hold else None,
    )
    db.add(row)
    db.flush()
    _audit(db, actor, "retention.deletion.registered", "deletion_registry", row.id,
           {"target_type": row.target_type, "target_id": str(row.target_id),
            "status": row.status, "due_at": row.due_at.isoformat(), "reason": row.reason})
    db.commit()
    return {"id": str(row.id), "status": row.status, "physical_deletion_performed": False}
