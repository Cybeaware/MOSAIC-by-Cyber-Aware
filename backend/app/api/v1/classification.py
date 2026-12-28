"""Classificazione deterministica e workflow SoD per declassificazione."""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.api.v1.investigations import _activity, _authorized_investigation
from app.models import (
    ClassificationEvent,
    ClassificationRecord,
    DeclassificationRequest,
    Evidence,
    Investigation,
)
from app.security.classification import (
    DeclassificationRequest as PolicyDeclassificationRequest,
    level_name,
    most_restrictive,
    parse_level,
    validate_declassification,
)


router = APIRouter(prefix="/api/v1/investigations/{investigation_id}/classification", tags=["Classification"])
POLICY_VERSION = "deterministic-baseline-1"


class ResourceReference(BaseModel):
    resource_type: str = Field(pattern="^(investigation|evidence)$")
    resource_id: UUID


class RaiseClassification(ResourceReference):
    new_level: str = Field(pattern="^(public|internal|confidential|highly_confidential)$")
    reason: str = Field(min_length=5, max_length=2000)


class DeclassificationRequestInput(ResourceReference):
    requested_level: str = Field(pattern="^(public|internal|confidential|highly_confidential)$")
    reason: str = Field(min_length=10, max_length=4000)


class DeclassificationDecision(BaseModel):
    approval_reference: str = Field(min_length=3, max_length=160)
    decision_reason: str = Field(min_length=5, max_length=2000)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _resolve_resource(
    db: Session,
    actor: CurrentActor,
    investigation: Investigation,
    resource_type: str,
    resource_id: UUID,
):
    if resource_type == "investigation":
        if resource_id != investigation.id:
            raise HTTPException(status_code=404, detail="Risorsa non trovata nell'indagine.")
        resource = db.scalar(
            select(Investigation).where(
                Investigation.id == resource_id,
                Investigation.installation_id == actor.installation_id,
            ).with_for_update()
        )
    elif resource_type == "evidence":
        # La classificazione del reperto è accessibile solo a chi possiede
        # clearance effettiva per leggerlo, non basta leggere l'indagine.
        from app.api.v1.evidence import _evidence_context
        resource = _evidence_context(db, actor, str(resource_id), "evidence.read")
        if resource.investigation_id != investigation.id:
            raise HTTPException(status_code=404, detail="Risorsa non trovata nell'indagine.")
        resource = db.scalar(
            select(Evidence).where(
                Evidence.id == resource_id,
                Evidence.investigation_id == investigation.id,
                Evidence.installation_id == actor.installation_id,
            ).with_for_update()
        )
    else:
        raise HTTPException(status_code=422, detail="Tipo di risorsa non supportato in questa versione.")
    if resource is None:
        raise HTTPException(status_code=404, detail="Risorsa non trovata nell'indagine.")
    return resource


def _effective_level(db: Session, resource_type: str, resource) -> str:
    if resource_type == "evidence":
        parent = db.get(Investigation, resource.investigation_id)
        if parent is None:
            raise HTTPException(status_code=404, detail="Indagine non trovata.")
        return level_name(
            most_restrictive(resource.classification_level, parent.classification_level)
        )
    return resource.classification_level


def _record_for_resource(
    db: Session,
    installation_id: UUID,
    resource_type: str,
    resource_id: UUID,
    current_level: str,
    *,
    actor_id: UUID,
    rationale: str,
) -> ClassificationRecord:
    record = db.scalar(
        select(ClassificationRecord).where(
            ClassificationRecord.installation_id == installation_id,
            ClassificationRecord.resource_type == resource_type,
            ClassificationRecord.resource_id == resource_id,
        ).with_for_update()
    )
    if record is None:
        record = ClassificationRecord(
            id=uuid4(),
            installation_id=installation_id,
            resource_type=resource_type,
            resource_id=resource_id,
            classification_level=current_level,
            sensitivity_labels=[],
            policy_version=POLICY_VERSION,
            revision=1,
            rationale=rationale,
            assigned_by=str(actor_id),
        )
        db.add(record)
        db.flush()
    return record


def _classification_event(
    db: Session,
    *,
    installation_id: UUID,
    resource_type: str,
    resource_id: UUID,
    previous_level: str | None,
    new_level: str,
    event_type: str,
    source: str,
    actor_id: UUID,
    reason: str,
    approval_reference: str | None = None,
) -> None:
    db.add(ClassificationEvent(
        id=uuid4(),
        installation_id=installation_id,
        resource_type=resource_type,
        resource_id=resource_id,
        previous_level=previous_level,
        new_level=new_level,
        event_type=event_type,
        source=source,
        policy_version=POLICY_VERSION,
        actor_reference=str(actor_id),
        reason=reason,
        occurred_at=_now(),
        approval_reference=approval_reference,
    ))


def _serialize_record(record: ClassificationRecord) -> dict:
    return {
        "resource_type": record.resource_type,
        "resource_id": str(record.resource_id),
        "classification_level": record.classification_level,
        "sensitivity_labels": record.sensitivity_labels,
        "policy_version": record.policy_version,
        "revision": record.revision,
        "rationale": record.rationale,
        "assigned_by": record.assigned_by,
        "updated_at": record.updated_at,
    }


@router.get("")
def get_classification(
    investigation_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "investigation.read")
    evidence_rows = db.scalars(
        select(Evidence).where(
            Evidence.investigation_id == investigation.id,
            Evidence.installation_id == actor.installation_id,
        ).order_by(Evidence.created_at)
    ).all()
    from app.api.v1.evidence import _evidence_context
    visible_evidence = []
    for item in evidence_rows:
        try:
            _evidence_context(db, actor, str(item.id), "evidence.read")
            visible_evidence.append(item)
        except HTTPException as exc:
            if exc.status_code in {403, 404}:
                continue
            raise
    return {
        "investigation": {
            "id": str(investigation.id),
            "classification_level": investigation.classification_level,
        },
        "evidence": [
            {
                "id": str(item.id),
                "title": item.title,
                "classification_level": _effective_level(db, "evidence", item),
            }
            for item in visible_evidence
        ],
        "policy_version": POLICY_VERSION,
    }


@router.post("/raise")
def raise_classification(
    investigation_id: str,
    payload: RaiseClassification,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "classification.raise")
    # Serializza tutte le modifiche della classificazione nella stessa indagine.
    investigation = db.scalar(
        select(Investigation).where(
            Investigation.id == investigation.id,
            Investigation.installation_id == actor.installation_id,
        ).with_for_update()
    )
    resource = _resolve_resource(
        db, actor, investigation, payload.resource_type, payload.resource_id
    )
    current_effective = parse_level(
        _effective_level(db, payload.resource_type, resource)
    )
    target_level = parse_level(payload.new_level)
    if target_level <= current_effective:
        raise HTTPException(
            status_code=422,
            detail="Questo endpoint consente solo di aumentare la protezione effettiva; per ridurre il livello serve approvazione separata.",
        )

    target_name = level_name(target_level)
    previous_resource_level = resource.classification_level
    record = _record_for_resource(
        db,
        actor.installation_id,
        payload.resource_type,
        payload.resource_id,
        previous_resource_level,
        actor_id=actor.user_id,
        rationale=payload.reason,
    )
    resource.classification_level = target_name
    record.classification_level = target_name
    record.policy_version = POLICY_VERSION
    record.revision += 1
    record.rationale = payload.reason
    record.assigned_by = str(actor.user_id)
    _classification_event(
        db,
        installation_id=actor.installation_id,
        resource_type=payload.resource_type,
        resource_id=payload.resource_id,
        previous_level=previous_resource_level,
        new_level=target_name,
        event_type="increased",
        source="human",
        actor_id=actor.user_id,
        reason=payload.reason,
    )

    # Un reperto più riservato dell'indagine innalza anche il contenitore:
    # graph, osservazioni e futuri derivati ereditano così il livello superiore.
    if payload.resource_type == "evidence" and target_level > parse_level(investigation.classification_level):
        previous_parent_level = investigation.classification_level
        investigation.classification_level = target_name
        parent_record = _record_for_resource(
            db,
            actor.installation_id,
            "investigation",
            investigation.id,
            previous_parent_level,
            actor_id=actor.user_id,
            rationale="Innalzamento ereditato da un reperto più riservato.",
        )
        parent_record.classification_level = target_name
        parent_record.policy_version = POLICY_VERSION
        parent_record.revision += 1
        parent_record.rationale = "Innalzamento ereditato da un reperto più riservato."
        parent_record.assigned_by = str(actor.user_id)
        _classification_event(
            db,
            installation_id=actor.installation_id,
            resource_type="investigation",
            resource_id=investigation.id,
            previous_level=previous_parent_level,
            new_level=target_name,
            event_type="increased",
            source="system",
            actor_id=actor.user_id,
            reason="Innalzamento ereditato da un reperto più riservato.",
        )

    _activity(db, investigation, str(actor.user_id), "classification.increased", {
        "resource_type": payload.resource_type,
        "resource_id": str(payload.resource_id),
        "previous_effective_level": level_name(current_effective),
        "new_level": target_name,
    })
    db.commit()
    db.refresh(record)
    return _serialize_record(record)


@router.post("/declassification-requests", status_code=201)
def request_declassification(
    investigation_id: str,
    payload: DeclassificationRequestInput,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(
        db, actor, investigation_id, "classification.request_declassification"
    )
    investigation = db.scalar(
        select(Investigation).where(
            Investigation.id == investigation.id,
            Investigation.installation_id == actor.installation_id,
        ).with_for_update()
    )
    resource = _resolve_resource(
        db, actor, investigation, payload.resource_type, payload.resource_id
    )
    current = parse_level(_effective_level(db, payload.resource_type, resource))
    target = parse_level(payload.requested_level)
    if target >= current:
        raise HTTPException(status_code=422, detail="La richiesta deve ridurre il livello di classificazione.")

    if payload.resource_type == "investigation":
        child_levels = db.scalars(
            select(Evidence.classification_level).where(
                Evidence.investigation_id == investigation.id,
                Evidence.installation_id == actor.installation_id,
            )
        ).all()
        if child_levels and most_restrictive(*child_levels) > target:
            raise HTTPException(
                status_code=409,
                detail="Prima di declassificare l'indagine occorre rivalutare separatamente i reperti con classificazione superiore.",
            )

    # La richiesta su un reperto può abbassare il suo livello intrinseco anche
    # quando il contenitore resta più riservato: il livello effettivo continua
    # a essere il massimo tra reperto e indagine. Questo permette la sequenza
    # sicura reperti -> indagine senza mai esporre prematuramente i dati.
    record = _record_for_resource(
        db,
        actor.installation_id,
        payload.resource_type,
        payload.resource_id,
        level_name(current),
        actor_id=actor.user_id,
        rationale="Classificazione registrata prima della richiesta di declassificazione.",
    )
    pending = db.scalar(
        select(DeclassificationRequest).where(
            DeclassificationRequest.installation_id == actor.installation_id,
            DeclassificationRequest.resource_type == payload.resource_type,
            DeclassificationRequest.resource_id == payload.resource_id,
            DeclassificationRequest.status == "pending",
        ).with_for_update()
    )
    if pending is not None:
        raise HTTPException(status_code=409, detail="Esiste già una richiesta di declassificazione pendente per questa risorsa.")

    request = DeclassificationRequest(
        id=uuid4(),
        investigation_id=investigation.id,
        organization_id=investigation.organization_id,
        installation_id=actor.installation_id,
        resource_type=payload.resource_type,
        resource_id=payload.resource_id,
        current_level=level_name(current),
        requested_level=level_name(target),
        requester_id=actor.user_id,
        reason=payload.reason,
        status="pending",
        approver_id=None,
        approved_at=None,
        approval_reference=None,
        decision_reason=None,
    )
    db.add(request)
    _classification_event(
        db,
        installation_id=actor.installation_id,
        resource_type=payload.resource_type,
        resource_id=payload.resource_id,
        previous_level=level_name(current),
        new_level=level_name(target),
        event_type="declassification_requested",
        source="human",
        actor_id=actor.user_id,
        reason=payload.reason,
    )
    _activity(db, investigation, str(actor.user_id), "classification.declassification_requested", {
        "request_id": str(request.id),
        "resource_type": payload.resource_type,
        "resource_id": str(payload.resource_id),
        "current_level": level_name(current),
        "requested_level": level_name(target),
        "classification_revision": record.revision,
    })
    db.commit()
    return {
        "request_id": str(request.id),
        "status": request.status,
        "current_level": request.current_level,
        "requested_level": request.requested_level,
        "created_at": request.created_at,
    }


@router.get("/declassification-requests")
def list_declassification_requests(
    investigation_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, participant = _authorized_investigation(
        db, actor, investigation_id, "investigation.read"
    )
    query = select(DeclassificationRequest).where(
        DeclassificationRequest.investigation_id == investigation.id,
        DeclassificationRequest.installation_id == actor.installation_id,
    ).order_by(DeclassificationRequest.created_at.desc())
    if participant.role_code not in {"owner", "admin"}:
        query = query.where(DeclassificationRequest.requester_id == actor.user_id)
    rows = db.scalars(query).all()
    from app.api.v1.evidence import _evidence_context
    visible_rows = []
    for item in rows:
        if item.resource_type == "evidence":
            try:
                _evidence_context(db, actor, str(item.resource_id), "evidence.read")
            except HTTPException as exc:
                if exc.status_code in {403, 404}:
                    continue
                raise
        visible_rows.append(item)
    return [
        {
            "request_id": str(item.id),
            "resource_type": item.resource_type,
            "resource_id": str(item.resource_id),
            "current_level": item.current_level,
            "requested_level": item.requested_level,
            "requester_id": str(item.requester_id),
            "reason": item.reason,
            "status": item.status,
            "approver_id": str(item.approver_id) if item.approver_id else None,
            "approved_at": item.approved_at,
            "approval_reference": item.approval_reference,
            "decision_reason": item.decision_reason,
            "created_at": item.created_at,
        }
        for item in visible_rows
    ]


@router.post("/declassification-requests/{request_id}/approve")
def approve_declassification(
    investigation_id: str,
    request_id: UUID,
    payload: DeclassificationDecision,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(
        db, actor, investigation_id, "classification.approve_declassification"
    )
    request = db.scalar(
        select(DeclassificationRequest).where(
            DeclassificationRequest.id == request_id,
            DeclassificationRequest.investigation_id == investigation.id,
            DeclassificationRequest.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if request is None:
        raise HTTPException(status_code=404, detail="Richiesta non trovata.")
    if request.status != "pending":
        raise HTTPException(status_code=409, detail="La richiesta non è più pendente.")
    if request.requester_id == actor.user_id:
        raise HTTPException(status_code=403, detail="Il richiedente non può approvare la propria richiesta.")

    resource = _resolve_resource(
        db, actor, investigation, request.resource_type, request.resource_id
    )
    if _effective_level(db, request.resource_type, resource) != request.current_level:
        raise HTTPException(
            status_code=409,
            detail="La classificazione effettiva è cambiata dopo la richiesta. È necessaria una nuova valutazione.",
        )
    if request.resource_type == "investigation":
        child_levels = db.scalars(
            select(Evidence.classification_level).where(
                Evidence.investigation_id == investigation.id,
                Evidence.installation_id == actor.installation_id,
            )
        ).all()
        if child_levels and most_restrictive(*child_levels) > parse_level(request.requested_level):
            raise HTTPException(
                status_code=409,
                detail="Un reperto mantiene una classificazione superiore al livello richiesto per l'indagine.",
            )
    try:
        target = validate_declassification(
            PolicyDeclassificationRequest(
                current_level=request.current_level,
                requested_level=request.requested_level,
                requester_id=str(request.requester_id),
                approver_id=str(actor.user_id),
                reason=request.reason,
                approver_authorized=True,
                approval_reference=payload.approval_reference,
            )
        )
    except (ValueError, PermissionError) as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    now = _now()
    previous = resource.classification_level
    new_level = level_name(target)
    resource.classification_level = new_level
    record = _record_for_resource(
        db,
        actor.installation_id,
        request.resource_type,
        request.resource_id,
        previous,
        actor_id=actor.user_id,
        rationale=request.reason,
    )
    record.classification_level = new_level
    record.policy_version = POLICY_VERSION
    record.revision += 1
    record.rationale = payload.decision_reason
    record.assigned_by = str(actor.user_id)
    request.status = "applied"
    request.approver_id = actor.user_id
    request.approved_at = now
    request.approval_reference = payload.approval_reference
    request.decision_reason = payload.decision_reason
    _classification_event(
        db,
        installation_id=actor.installation_id,
        resource_type=request.resource_type,
        resource_id=request.resource_id,
        previous_level=previous,
        new_level=new_level,
        event_type="declassified",
        source="human",
        actor_id=actor.user_id,
        reason=payload.decision_reason,
        approval_reference=payload.approval_reference,
    )
    _activity(db, investigation, str(actor.user_id), "classification.declassified", {
        "request_id": str(request.id),
        "requester_id": str(request.requester_id),
        "resource_type": request.resource_type,
        "resource_id": str(request.resource_id),
        "previous_level": previous,
        "new_level": new_level,
        "approval_reference": payload.approval_reference,
    })
    db.commit()
    return {
        "request_id": str(request.id),
        "status": request.status,
        "previous_level": previous,
        "new_level": new_level,
        "effective_level": _effective_level(db, request.resource_type, resource),
        "approver_id": str(request.approver_id),
        "approval_reference": request.approval_reference,
    }


@router.post("/declassification-requests/{request_id}/reject")
def reject_declassification(
    investigation_id: str,
    request_id: UUID,
    payload: DeclassificationDecision,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(
        db, actor, investigation_id, "classification.approve_declassification"
    )
    request = db.scalar(
        select(DeclassificationRequest).where(
            DeclassificationRequest.id == request_id,
            DeclassificationRequest.investigation_id == investigation.id,
            DeclassificationRequest.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if request is None:
        raise HTTPException(status_code=404, detail="Richiesta non trovata.")
    if request.status != "pending":
        raise HTTPException(status_code=409, detail="La richiesta non è più pendente.")
    if request.requester_id == actor.user_id:
        raise HTTPException(status_code=403, detail="Il richiedente non può decidere sulla propria richiesta.")
    request.status = "rejected"
    request.approver_id = actor.user_id
    request.approved_at = _now()
    request.approval_reference = payload.approval_reference
    request.decision_reason = payload.decision_reason
    _activity(db, investigation, str(actor.user_id), "classification.declassification_rejected", {
        "request_id": str(request.id),
        "requester_id": str(request.requester_id),
        "approval_reference": payload.approval_reference,
        "reason": payload.decision_reason,
    })
    db.commit()
    return {
        "request_id": str(request.id),
        "status": request.status,
        "approver_id": str(request.approver_id),
        "approval_reference": request.approval_reference,
    }
