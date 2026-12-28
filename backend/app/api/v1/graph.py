"""API knowledge graph con scope e autorizzazione per indagine."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
from decimal import Decimal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, aliased

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.api.v1.investigations import _activity, _authorized_investigation
from app.api.v1.evidence import _evidence_context
from app.models import (
    Correlation,
    Entity,
    EntityAttribute,
    EntityResolutionEvent,
    Identifier,
    Observation,
    Relationship,
)


router = APIRouter(prefix="/api/v1/investigations/{investigation_id}/graph", tags=["Knowledge graph"])


class EntityCreate(BaseModel):
    entity_type: str = Field(min_length=2, max_length=80)
    display_label: str = Field(min_length=1, max_length=255)


class IdentifierCreate(BaseModel):
    identifier_type: str = Field(min_length=1, max_length=80)
    value: str = Field(min_length=1, max_length=1024)
    provenance_reference: str = Field(min_length=1, max_length=512)


class AttributeCreate(BaseModel):
    attribute_key: str = Field(min_length=1, max_length=120)
    value: dict
    provenance_reference: str = Field(min_length=1, max_length=512)
    valid_from: datetime | None = None
    valid_to: datetime | None = None


class ObservationCreate(BaseModel):
    evidence_id: UUID
    observation_kind: str = Field(pattern="^(raw|interpretation|suggestion)$")
    source_reference: str = Field(min_length=1, max_length=512)
    confidence: float = Field(ge=0, le=1)
    value: dict
    observed_at: datetime | None = None


class RelationshipCreate(BaseModel):
    source_entity_id: UUID
    target_entity_id: UUID
    relationship_type: str = Field(min_length=1, max_length=100)
    confidence: float = Field(ge=0, le=1)
    provenance_reference: str = Field(min_length=1, max_length=512)
    valid_from: datetime | None = None
    valid_to: datetime | None = None


def _entity_json(item: Entity) -> dict:
    return {
        "id": str(item.id),
        "entity_type": item.entity_type,
        "display_label": item.display_label,
        "resolution_status": item.resolution_status,
        "canonical_entity_id": str(item.canonical_entity_id) if item.canonical_entity_id else None,
        "version": item.version,
        "created_at": item.created_at,
    }


def _relationship_json(item: Relationship) -> dict:
    return {
        "id": str(item.id),
        "source_entity_id": str(item.source_entity_id),
        "target_entity_id": str(item.target_entity_id),
        "relationship_type": item.relationship_type,
        "confidence": float(item.confidence),
        "verification_status": item.verification_status,
        "provenance_reference": item.provenance_reference,
        "valid_from": item.valid_from,
        "valid_to": item.valid_to,
    }



class EntityMergeRequest(BaseModel):
    canonical_entity_id: UUID
    reason: str = Field(min_length=8, max_length=1000)


class EntitySplitRequest(BaseModel):
    display_label: str = Field(min_length=1, max_length=255)
    identifier_ids: list[UUID] = Field(default_factory=list, max_length=100)
    attribute_ids: list[UUID] = Field(default_factory=list, max_length=100)
    observation_ids: list[UUID] = Field(default_factory=list, max_length=100)
    reason: str = Field(min_length=8, max_length=1000)


def _resolution_event_hash(event_id: UUID, operation: str, actor_reference: str, occurred_at: datetime, details: dict) -> str:
    payload = {
        "id": str(event_id),
        "operation": operation,
        "actor_reference": actor_reference,
        "occurred_at": occurred_at.isoformat(),
        "details": details,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@router.post("/entities/{entity_id}/merge")
def merge_entity(
    investigation_id: str,
    entity_id: UUID,
    payload: EntityMergeRequest,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Marca un'entità come alias di una canonica, senza cancellare o spostare evidenze."""
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "graph.verify")
    if entity_id == payload.canonical_entity_id:
        raise HTTPException(status_code=422, detail="Un'entità non può essere unita a sé stessa.")

    # Lock ordinato per evitare deadlock tra due richieste concorrenti.
    locked = db.scalars(
        select(Entity).where(
            Entity.id.in_([entity_id, payload.canonical_entity_id]),
            Entity.investigation_id == investigation.id,
            Entity.installation_id == actor.installation_id,
        ).order_by(Entity.id).with_for_update()
    ).all()
    if len(locked) != 2:
        raise HTTPException(status_code=404, detail="Una o più entità non sono disponibili nell'indagine.")
    by_id = {item.id: item for item in locked}
    source = by_id[entity_id]
    canonical = by_id[payload.canonical_entity_id]

    if source.resolution_status == "merged" or source.canonical_entity_id is not None:
        raise HTTPException(status_code=409, detail="L'entità sorgente è già stata unita.")
    if canonical.resolution_status == "merged" or canonical.canonical_entity_id is not None:
        raise HTTPException(status_code=409, detail="La destinazione deve essere un'entità canonica attiva.")
    if source.entity_type != canonical.entity_type:
        raise HTTPException(status_code=422, detail="Le entità devono avere lo stesso tipo.")

    occurred_at = datetime.now(timezone.utc)
    details = {
        "source_entity_id": str(source.id),
        "canonical_entity_id": str(canonical.id),
        "source_version_before": source.version,
        "canonical_version_before": canonical.version,
        "reason": payload.reason.strip(),
        "policy": "alias_pointer_preserve_provenance_v1",
    }
    event_id = uuid4()
    actor_reference = str(actor.user_id)
    db.add(EntityResolutionEvent(
        id=event_id,
        investigation_id=investigation.id,
        installation_id=actor.installation_id,
        operation="merge",
        actor_reference=actor_reference,
        occurred_at=occurred_at,
        details=details,
        event_hash=_resolution_event_hash(event_id, "merge", actor_reference, occurred_at, details),
    ))
    source.resolution_status = "merged"
    source.canonical_entity_id = canonical.id
    source.version += 1
    canonical.resolution_status = "resolved"
    canonical.version += 1

    _activity(db, investigation, actor_reference, "graph.entity.merged", {
        "source_entity_id": str(source.id),
        "canonical_entity_id": str(canonical.id),
        "resolution_event_id": str(event_id),
    })
    db.commit()
    db.refresh(source)
    db.refresh(canonical)
    return {
        "merged_entity": _entity_json(source),
        "canonical_entity": _entity_json(canonical),
        "resolution_event": {
            "id": str(event_id),
            "operation": "merge",
            "event_hash": _resolution_event_hash(event_id, "merge", actor_reference, occurred_at, details),
        },
        "provenance_preserved": True,
        "note": "Identificativi, attributi, osservazioni e relazioni restano associati all'entità originale; usare canonical_entity_id per risolvere l'alias.",
    }



@router.post("/entities/{entity_id}/split", status_code=201)
def split_entity(
    investigation_id: str,
    entity_id: UUID,
    payload: EntitySplitRequest,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Crea una nuova entità e vi riassegna soltanto i record selezionati."""
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "graph.verify")
    if len(set(payload.identifier_ids)) != len(payload.identifier_ids):
        raise HTTPException(status_code=422, detail="identifier_ids contiene duplicati.")
    if len(set(payload.attribute_ids)) != len(payload.attribute_ids):
        raise HTTPException(status_code=422, detail="attribute_ids contiene duplicati.")
    if len(set(payload.observation_ids)) != len(payload.observation_ids):
        raise HTTPException(status_code=422, detail="observation_ids contiene duplicati.")
    if not (payload.identifier_ids or payload.attribute_ids or payload.observation_ids):
        raise HTTPException(status_code=422, detail="Selezionare almeno un record da separare.")

    source = db.scalar(
        select(Entity).where(
            Entity.id == entity_id,
            Entity.investigation_id == investigation.id,
            Entity.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if source is None:
        raise HTTPException(status_code=404, detail="Entità non trovata.")
    if source.resolution_status == "merged":
        raise HTTPException(status_code=409, detail="Non è possibile separare direttamente un alias unito.")

    identifiers = db.scalars(select(Identifier).where(
        Identifier.id.in_(payload.identifier_ids),
        Identifier.entity_id == source.id,
        Identifier.investigation_id == investigation.id,
        Identifier.installation_id == actor.installation_id,
    ).with_for_update()).all() if payload.identifier_ids else []
    attributes = db.scalars(select(EntityAttribute).where(
        EntityAttribute.id.in_(payload.attribute_ids),
        EntityAttribute.entity_id == source.id,
        EntityAttribute.investigation_id == investigation.id,
        EntityAttribute.installation_id == actor.installation_id,
    ).with_for_update()).all() if payload.attribute_ids else []
    observations = db.scalars(select(Observation).where(
        Observation.id.in_(payload.observation_ids),
        Observation.entity_id == source.id,
        Observation.investigation_id == investigation.id,
        Observation.installation_id == actor.installation_id,
    ).with_for_update()).all() if payload.observation_ids else []

    if len(identifiers) != len(payload.identifier_ids) or len(attributes) != len(payload.attribute_ids) or len(observations) != len(payload.observation_ids):
        raise HTTPException(status_code=404, detail="Uno o più record selezionati non appartengono all'entità sorgente.")
    for observation in observations:
        _evidence_context(db, actor, str(observation.evidence_id), "evidence.read")

    new_entity = Entity(
        id=uuid4(),
        investigation_id=investigation.id,
        organization_id=investigation.organization_id,
        installation_id=actor.installation_id,
        entity_type=source.entity_type,
        display_label=payload.display_label.strip(),
        resolution_status="under_review",
        canonical_entity_id=None,
        version=1,
    )
    db.add(new_entity)
    db.flush()
    for item in [*identifiers, *attributes, *observations]:
        item.entity_id = new_entity.id
    source.version += 1

    occurred_at = datetime.now(timezone.utc)
    actor_reference = str(actor.user_id)
    details = {
        "source_entity_id": str(source.id),
        "new_entity_id": str(new_entity.id),
        "identifier_ids": [str(item.id) for item in identifiers],
        "attribute_ids": [str(item.id) for item in attributes],
        "observation_ids": [str(item.id) for item in observations],
        "source_version_after": source.version,
        "reason": payload.reason.strip(),
        "policy": "selective_record_reassignment_preserve_evidence_v1",
    }
    event_id = uuid4()
    event_hash = _resolution_event_hash(event_id, "split", actor_reference, occurred_at, details)
    db.add(EntityResolutionEvent(
        id=event_id,
        investigation_id=investigation.id,
        installation_id=actor.installation_id,
        operation="split",
        actor_reference=actor_reference,
        occurred_at=occurred_at,
        details=details,
        event_hash=event_hash,
    ))
    _activity(db, investigation, actor_reference, "graph.entity.split", {
        "source_entity_id": str(source.id),
        "new_entity_id": str(new_entity.id),
        "resolution_event_id": str(event_id),
        "moved_identifier_count": len(identifiers),
        "moved_attribute_count": len(attributes),
        "moved_observation_count": len(observations),
    })
    db.commit()
    db.refresh(source)
    db.refresh(new_entity)
    return {
        "source_entity": _entity_json(source),
        "new_entity": _entity_json(new_entity),
        "moved": {
            "identifiers": len(identifiers),
            "attributes": len(attributes),
            "observations": len(observations),
        },
        "resolution_event": {"id": str(event_id), "operation": "split", "event_hash": event_hash},
        "evidence_references_preserved": True,
        "note": "Le relazioni e le correlazioni non vengono riassegnate automaticamente; devono essere riesaminate separatamente.",
    }


@router.get("")
def get_graph(
    investigation_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _authorized_investigation(db, actor, investigation_id, "graph.read")
    entities = db.scalars(
        select(Entity).where(
            Entity.investigation_id == investigation_id,
            Entity.installation_id == actor.installation_id,
        ).order_by(Entity.created_at)
    ).all()
    relationships = db.scalars(
        select(Relationship).where(
            Relationship.investigation_id == investigation_id,
            Relationship.installation_id == actor.installation_id,
        ).order_by(Relationship.created_at)
    ).all()
    correlations = db.scalars(
        select(Correlation).where(
            Correlation.investigation_id == investigation_id,
            Correlation.installation_id == actor.installation_id,
        )
    ).all()
    return {
        "entities": [_entity_json(item) for item in entities],
        "relationships": [_relationship_json(item) for item in relationships],
        "correlations": [
            {
                "id": str(item.id),
                "source_entity_id": str(item.source_entity_id),
                "candidate_entity_id": str(item.candidate_entity_id),
                "method": item.method,
                "score": float(item.score),
                "review_status": item.review_status,
                "rationale": item.rationale,
            }
            for item in correlations
        ],
    }


@router.get("/identifiers/search")
def search_identifiers(
    investigation_id: str,
    value: str = Query(min_length=1, max_length=1024),
    identifier_type: str | None = Query(default=None, min_length=1, max_length=80),
    limit: int = Query(default=50, ge=1, le=100),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Cerca identificativi normalizzati senza uscire dal perimetro dell'indagine."""
    _authorized_investigation(db, actor, investigation_id, "graph.read")
    normalized_value = value.strip().casefold()
    if not normalized_value:
        raise HTTPException(status_code=422, detail="Il valore di ricerca non può essere vuoto.")
    statement = (
        select(Identifier, Entity)
        .join(
            Entity,
            (Entity.id == Identifier.entity_id)
            & (Entity.investigation_id == Identifier.investigation_id)
            & (Entity.installation_id == Identifier.installation_id),
        )
        .where(
            Identifier.investigation_id == investigation_id,
            Identifier.installation_id == actor.installation_id,
            Identifier.normalized_value == normalized_value,
            Entity.investigation_id == investigation_id,
            Entity.installation_id == actor.installation_id,
        )
    )
    if identifier_type:
        statement = statement.where(Identifier.identifier_type == identifier_type.strip().lower())
    matches = db.execute(
        statement.order_by(Identifier.identifier_type, Entity.display_label, Identifier.id).limit(limit)
    ).all()
    return {
        "query": {
            "value": normalized_value,
            "identifier_type": identifier_type.strip().lower() if identifier_type else None,
            "limit": limit,
        },
        "count": len(matches),
        "matches": [
            {
                "identifier_id": str(identifier.id),
                "identifier_type": identifier.identifier_type,
                "value": identifier.value,
                "provenance_reference": identifier.provenance_reference,
                "entity": _entity_json(entity),
            }
            for identifier, entity in matches
        ],
    }


@router.get("/entities/{entity_id}/temporal-correlations")
def temporal_entity_correlations(
    investigation_id: str,
    entity_id: UUID,
    window_hours: int = Query(default=24, ge=1, le=720),
    limit: int = Query(default=20, ge=1, le=100),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Trova osservazioni temporalmente vicine, senza inferire causalità o identità."""
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "graph.read")
    source = db.scalar(select(Entity).where(
        Entity.id == entity_id,
        Entity.investigation_id == investigation.id,
        Entity.installation_id == actor.installation_id,
    ))
    if source is None:
        raise HTTPException(status_code=404, detail="Entità non trovata.")

    source_observations = db.scalars(
        select(Observation).where(
            Observation.entity_id == source.id,
            Observation.investigation_id == investigation.id,
            Observation.installation_id == actor.installation_id,
        ).order_by(Observation.observed_at.desc()).limit(200)
    ).all()

    visible_source = []
    for item in source_observations:
        try:
            _evidence_context(db, actor, str(item.evidence_id), "evidence.read")
            visible_source.append(item)
        except HTTPException as exc:
            if exc.status_code not in (403, 404):
                raise

    if not visible_source:
        return {
            "source_entity_id": str(source.id),
            "window_hours": window_hours,
            "count": 0,
            "correlations": [],
            "method": "temporal_proximity_v1",
            "interpretation": "La vicinanza temporale non dimostra causalità, identità o relazione.",
        }

    window = timedelta(hours=window_hours)
    earliest = min(item.observed_at for item in visible_source) - window
    latest = max(item.observed_at for item in visible_source) + window
    candidate_rows = db.execute(
        select(Observation, Entity)
        .join(Entity, Entity.id == Observation.entity_id)
        .where(
            Observation.entity_id != source.id,
            Observation.investigation_id == investigation.id,
            Observation.installation_id == actor.installation_id,
            Observation.observed_at >= earliest,
            Observation.observed_at <= latest,
            Entity.investigation_id == investigation.id,
            Entity.installation_id == actor.installation_id,
            Entity.resolution_status != "merged",
        )
        .order_by(Observation.observed_at.desc())
        .limit(5000)
    ).all()

    candidates: dict[UUID, dict] = {}
    for candidate_observation, candidate_entity in candidate_rows:
        try:
            _evidence_context(db, actor, str(candidate_observation.evidence_id), "evidence.read")
        except HTTPException as exc:
            if exc.status_code in (403, 404):
                continue
            raise
        for source_observation in visible_source:
            delta = abs((candidate_observation.observed_at - source_observation.observed_at).total_seconds())
            if delta > window.total_seconds():
                continue
            current = candidates.get(candidate_entity.id)
            if current is None:
                current = {
                    "entity": _entity_json(candidate_entity),
                    "closest_delta_seconds": int(delta),
                    "source_observation_id": str(source_observation.id),
                    "candidate_observation_id": str(candidate_observation.id),
                    "matching_observation_pairs": 0,
                }
                candidates[candidate_entity.id] = current
            current["matching_observation_pairs"] += 1
            if delta < current["closest_delta_seconds"]:
                current["closest_delta_seconds"] = int(delta)
                current["source_observation_id"] = str(source_observation.id)
                current["candidate_observation_id"] = str(candidate_observation.id)

    results = []
    for item in candidates.values():
        score = max(0.0, 1.0 - item["closest_delta_seconds"] / window.total_seconds())
        item["score"] = round(score, 4)
        item["method"] = "temporal_proximity_v1"
        item["rationale"] = (
            f"Osservazioni accessibili separate da {item['closest_delta_seconds']} secondi "
            f"entro una finestra di {window_hours} ore; sola prossimità temporale."
        )
        results.append(item)
    results.sort(key=lambda item: (-item["score"], item["entity"]["display_label"], item["entity"]["id"]))
    return {
        "source_entity_id": str(source.id),
        "window_hours": window_hours,
        "count": min(len(results), limit),
        "correlations": results[:limit],
        "method": "temporal_proximity_v1",
        "interpretation": "La vicinanza temporale non dimostra causalità, identità o relazione; verificare fonti e contesto.",
    }


class CorrelationReview(BaseModel):
    review_status: str = Field(pattern="^(accepted|rejected)$")


def _correlation_json(item: Correlation) -> dict:
    return {
        "id": str(item.id),
        "source_entity_id": str(item.source_entity_id),
        "candidate_entity_id": str(item.candidate_entity_id),
        "method": item.method,
        "score": float(item.score),
        "review_status": item.review_status,
        "rationale": item.rationale,
        "created_at": item.created_at,
    }


@router.post("/entities/{entity_id}/correlations/suggest")
def suggest_entity_correlations(
    investigation_id: str,
    entity_id: UUID,
    limit: int = Query(default=20, ge=1, le=50),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Genera correlazioni candidate usando identificativi esatti condivisi."""
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "graph.edit")
    source = db.scalar(
        select(Entity).where(
            Entity.id == entity_id,
            Entity.investigation_id == investigation.id,
            Entity.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if source is None:
        raise HTTPException(status_code=404, detail="Entità non trovata.")

    source_identifiers = db.scalars(
        select(Identifier).where(
            Identifier.entity_id == source.id,
            Identifier.investigation_id == investigation.id,
            Identifier.installation_id == actor.installation_id,
        )
    ).all()
    if not source_identifiers:
        return {"source_entity_id": str(source.id), "created_count": 0, "correlations": []}

    source_keys = {(item.identifier_type, item.normalized_value) for item in source_identifiers}
    CandidateIdentifier = aliased(Identifier)
    CandidateEntity = aliased(Entity)
    rows = db.execute(
        select(
            CandidateIdentifier.entity_id,
            CandidateIdentifier.identifier_type,
            CandidateIdentifier.normalized_value,
        )
        .join(
            CandidateEntity,
            (CandidateEntity.id == CandidateIdentifier.entity_id)
            & (CandidateEntity.investigation_id == CandidateIdentifier.investigation_id)
            & (CandidateEntity.installation_id == CandidateIdentifier.installation_id),
        )
        .where(
            CandidateIdentifier.investigation_id == investigation.id,
            CandidateIdentifier.installation_id == actor.installation_id,
            CandidateIdentifier.entity_id != source.id,
            CandidateEntity.investigation_id == investigation.id,
            CandidateEntity.installation_id == actor.installation_id,
        )
        .order_by(CandidateIdentifier.entity_id, CandidateIdentifier.identifier_type)
    ).all()

    shared_by_candidate: dict[UUID, set[str]] = {}
    for candidate_id, identifier_type, normalized_value in rows:
        if (identifier_type, normalized_value) in source_keys:
            shared_by_candidate.setdefault(candidate_id, set()).add(identifier_type)

    ranked = sorted(
        shared_by_candidate.items(),
        key=lambda pair: (-len(pair[1]), str(pair[0])),
    )[:limit]
    created = []
    for candidate_id, shared_types in ranked:
        existing = db.scalar(
            select(Correlation).where(
                Correlation.investigation_id == investigation.id,
                Correlation.installation_id == actor.installation_id,
                Correlation.review_status.in_(["pending", "accepted"]),
                (
                    ((Correlation.source_entity_id == source.id) & (Correlation.candidate_entity_id == candidate_id))
                    | ((Correlation.source_entity_id == candidate_id) & (Correlation.candidate_entity_id == source.id))
                ),
            ).limit(1)
        )
        if existing is not None:
            continue
        # Punteggio euristico deterministico, non una probabilità statistica.
        score = min(Decimal("0.95"), Decimal("0.50") + Decimal("0.10") * Decimal(str(len(shared_types))))
        rationale = (
            f"Identificativi esatti condivisi: {len(shared_types)} tipo/i "
            f"({', '.join(sorted(shared_types))}). Verifica manuale necessaria."
        )
        item = Correlation(
            id=uuid4(),
            source_entity_id=source.id,
            candidate_entity_id=candidate_id,
            investigation_id=investigation.id,
            installation_id=actor.installation_id,
            method="shared_identifier_exact_v1",
            model_version="deterministic-1",
            score=score,
            review_status="pending",
            rationale=rationale,
            created_at=datetime.now(timezone.utc),
        )
        db.add(item)
        created.append(item)
    if created:
        _activity(db, investigation, str(actor.user_id), "graph.correlations.suggested", {
            "source_entity_id": str(source.id),
            "candidate_count": len(created),
            "method": "shared_identifier_exact_v1",
        })
        db.commit()
        for item in created:
            db.refresh(item)
    # Restituisce anche le proposte già esistenti: ripetere l'analisi non
    # deve far sparire dalla UI le correlazioni ancora in attesa di revisione.
    visible_correlations = db.scalars(
        select(Correlation).where(
            Correlation.investigation_id == investigation.id,
            Correlation.installation_id == actor.installation_id,
            (
                (Correlation.source_entity_id == source.id)
                | (Correlation.candidate_entity_id == source.id)
            ),
        ).order_by(Correlation.created_at.desc(), Correlation.id)
    ).all()
    return {
        "source_entity_id": str(source.id),
        "created_count": len(created),
        "correlations": [_correlation_json(item) for item in visible_correlations],
    }


@router.post("/correlations/{correlation_id}/review")
def review_entity_correlation(
    investigation_id: str,
    correlation_id: UUID,
    payload: CorrelationReview,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "graph.verify")
    item = db.scalar(
        select(Correlation).where(
            Correlation.id == correlation_id,
            Correlation.investigation_id == investigation.id,
            Correlation.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if item is None:
        raise HTTPException(status_code=404, detail="Correlazione non trovata.")
    if item.review_status != "pending":
        raise HTTPException(status_code=409, detail="La correlazione è già stata esaminata.")
    item.review_status = payload.review_status
    _activity(db, investigation, str(actor.user_id), "graph.correlation.reviewed", {
        "correlation_id": str(item.id),
        "review_status": item.review_status,
        "source_entity_id": str(item.source_entity_id),
        "candidate_entity_id": str(item.candidate_entity_id),
    })
    db.commit()
    db.refresh(item)
    return _correlation_json(item)


class RelationshipReview(BaseModel):
    verification_status: str = Field(pattern="^(verified|disputed|rejected)$")
    review_note: str | None = Field(default=None, max_length=1000)


@router.post("/relationships/{relationship_id}/review")
def review_relationship(
    investigation_id: str,
    relationship_id: UUID,
    payload: RelationshipReview,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Registra una decisione esplicita e tracciata su una relazione proposta."""
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "graph.verify")
    item = db.scalar(
        select(Relationship).where(
            Relationship.id == relationship_id,
            Relationship.investigation_id == investigation.id,
            Relationship.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if item is None:
        raise HTTPException(status_code=404, detail="Relazione non trovata.")
    if item.verification_status != "suggested":
        raise HTTPException(status_code=409, detail="La relazione è già stata esaminata.")
    item.verification_status = payload.verification_status
    _activity(db, investigation, str(actor.user_id), "graph.relationship.reviewed", {
        "relationship_id": str(item.id),
        "verification_status": item.verification_status,
        "review_note": payload.review_note,
    })
    db.commit()
    db.refresh(item)
    return _relationship_json(item)



@router.get("/entities/{entity_id}/resolution-history")
def entity_resolution_history(
    investigation_id: str,
    entity_id: UUID,
    limit: int = Query(default=100, ge=1, le=500),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Restituisce gli eventi di merge/split che coinvolgono l'entità."""
    _authorized_investigation(db, actor, investigation_id, "graph.read")
    entity = db.scalar(select(Entity).where(
        Entity.id == entity_id,
        Entity.investigation_id == investigation_id,
        Entity.installation_id == actor.installation_id,
    ))
    if entity is None:
        raise HTTPException(status_code=404, detail="Entità non trovata.")
    events = db.scalars(
        select(EntityResolutionEvent).where(
            EntityResolutionEvent.investigation_id == investigation_id,
            EntityResolutionEvent.installation_id == actor.installation_id,
        ).order_by(EntityResolutionEvent.occurred_at.desc(), EntityResolutionEvent.id.desc()).limit(5000)
    ).all()
    entity_id_text = str(entity_id)
    matches = [
        item for item in events
        if entity_id_text in {
            item.details.get("source_entity_id"),
            item.details.get("canonical_entity_id"),
            item.details.get("new_entity_id"),
        }
    ][:limit]
    return {
        "entity_id": entity_id_text,
        "count": len(matches),
        "events": [{
            "id": str(item.id),
            "operation": item.operation,
            "actor_reference": item.actor_reference,
            "occurred_at": item.occurred_at,
            "details": item.details,
            "event_hash": item.event_hash,
        } for item in matches],
    }


@router.get("/export")
def export_graph_json(
    investigation_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Esporta il grafo dell'indagine; le osservazioni seguono evidence.read."""
    _authorized_investigation(db, actor, investigation_id, "graph.read")
    entities = db.scalars(
        select(Entity).where(
            Entity.investigation_id == investigation_id,
            Entity.installation_id == actor.installation_id,
        ).order_by(Entity.created_at).limit(5001)
    ).all()
    if len(entities) > 5000:
        raise HTTPException(status_code=413, detail="Grafo troppo grande per l'esportazione singola.")
    entity_ids = [item.id for item in entities]
    relationships = db.scalars(
        select(Relationship).where(
            Relationship.investigation_id == investigation_id,
            Relationship.installation_id == actor.installation_id,
        ).order_by(Relationship.created_at).limit(10001)
    ).all()
    correlations = db.scalars(
        select(Correlation).where(
            Correlation.investigation_id == investigation_id,
            Correlation.installation_id == actor.installation_id,
        ).order_by(Correlation.created_at).limit(10001)
    ).all()
    identifiers = db.scalars(
        select(Identifier).where(
            Identifier.investigation_id == investigation_id,
            Identifier.installation_id == actor.installation_id,
            Identifier.entity_id.in_(entity_ids),
        ).order_by(Identifier.id).limit(20001)
    ).all() if entity_ids else []
    attributes = db.scalars(
        select(EntityAttribute).where(
            EntityAttribute.investigation_id == investigation_id,
            EntityAttribute.installation_id == actor.installation_id,
            EntityAttribute.entity_id.in_(entity_ids),
        ).order_by(EntityAttribute.id).limit(20001)
    ).all() if entity_ids else []
    observations = db.scalars(
        select(Observation).where(
            Observation.investigation_id == investigation_id,
            Observation.installation_id == actor.installation_id,
            Observation.entity_id.in_(entity_ids),
        ).order_by(Observation.observed_at, Observation.id).limit(20001)
    ).all() if entity_ids else []
    if len(relationships) > 10000 or len(correlations) > 10000 or len(identifiers) > 20000 or len(attributes) > 20000 or len(observations) > 20000:
        raise HTTPException(status_code=413, detail="Grafo troppo grande per l'esportazione singola.")

    visible_observations = []
    for item in observations:
        try:
            _evidence_context(db, actor, str(item.evidence_id), "evidence.read")
        except HTTPException as exc:
            if exc.status_code in {403, 404}:
                continue
            raise
        visible_observations.append({
            "id": str(item.id), "entity_id": str(item.entity_id),
            "evidence_id": str(item.evidence_id), "observation_kind": item.observation_kind,
            "source_reference": item.source_reference, "observed_at": item.observed_at,
            "confidence": float(item.confidence), "value": item.value,
        })
    return {
        "schema_version": "mosaic.graph-export.v1",
        "investigation_id": str(investigation_id),
        "exported_at": datetime.now(timezone.utc),
        "entities": [_entity_json(item) for item in entities],
        "relationships": [_relationship_json(item) for item in relationships],
        "correlations": [_correlation_json(item) for item in correlations],
        "identifiers": [{
            "id": str(item.id), "entity_id": str(item.entity_id),
            "identifier_type": item.identifier_type, "value": item.value,
            "normalized_value": item.normalized_value,
            "provenance_reference": item.provenance_reference,
            "valid_from": item.valid_from, "valid_to": item.valid_to,
        } for item in identifiers],
        "attributes": [{
            "id": str(item.id), "entity_id": str(item.entity_id),
            "attribute_key": item.attribute_key, "value": item.value,
            "provenance_reference": item.provenance_reference,
            "valid_from": item.valid_from, "valid_to": item.valid_to,
        } for item in attributes],
        "observations": visible_observations,
        "omitted_observations_without_evidence_access": len(observations) - len(visible_observations),
    }


@router.get("/entities/{entity_id}")
def get_entity_detail(
    investigation_id: str,
    entity_id: UUID,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Restituisce il dettaglio di un'entità con provenienza e osservazioni accessibili."""
    _authorized_investigation(db, actor, investigation_id, "graph.read")
    entity = db.scalar(
        select(Entity).where(
            Entity.id == entity_id,
            Entity.investigation_id == investigation_id,
            Entity.installation_id == actor.installation_id,
        )
    )
    if entity is None:
        raise HTTPException(status_code=404, detail="Entità non trovata.")

    identifiers = db.scalars(
        select(Identifier).where(
            Identifier.entity_id == entity.id,
            Identifier.investigation_id == investigation_id,
            Identifier.installation_id == actor.installation_id,
        ).order_by(Identifier.id)
    ).all()
    attributes = db.scalars(
        select(EntityAttribute).where(
            EntityAttribute.entity_id == entity.id,
            EntityAttribute.investigation_id == investigation_id,
            EntityAttribute.installation_id == actor.installation_id,
        ).order_by(EntityAttribute.id)
    ).all()
    observations = db.scalars(
        select(Observation).where(
            Observation.entity_id == entity.id,
            Observation.investigation_id == investigation_id,
            Observation.installation_id == actor.installation_id,
        ).order_by(Observation.observed_at, Observation.id)
    ).all()

    visible_observations = []
    for observation in observations:
        try:
            _evidence_context(db, actor, str(observation.evidence_id), "evidence.read")
        except HTTPException as exc:
            if exc.status_code in {403, 404}:
                continue
            raise
        visible_observations.append({
            "id": str(observation.id),
            "evidence_id": str(observation.evidence_id),
            "observation_kind": observation.observation_kind,
            "source_reference": observation.source_reference,
            "observed_at": observation.observed_at,
            "confidence": float(observation.confidence),
            "value": observation.value,
        })

    return {
        **_entity_json(entity),
        "identifiers": [
            {
                "id": str(item.id),
                "identifier_type": item.identifier_type,
                "value": item.value,
                "normalized_value": item.normalized_value,
                "valid_from": item.valid_from,
                "valid_to": item.valid_to,
                "provenance_reference": item.provenance_reference,
            }
            for item in identifiers
        ],
        "attributes": [
            {
                "id": str(item.id),
                "attribute_key": item.attribute_key,
                "value": item.value,
                "valid_from": item.valid_from,
                "valid_to": item.valid_to,
                "provenance_reference": item.provenance_reference,
            }
            for item in attributes
        ],
        "observations": visible_observations,
    }


@router.post("/entities", status_code=201)
def create_entity(
    investigation_id: str,
    payload: EntityCreate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "graph.edit")
    item = Entity(
        id=uuid4(),
        investigation_id=investigation.id,
        organization_id=investigation.organization_id,
        installation_id=actor.installation_id,
        entity_type=payload.entity_type.strip().lower(),
        display_label=payload.display_label.strip(),
        resolution_status="under_review",
        version=1,
    )
    db.add(item)
    _activity(db, investigation, str(actor.user_id), "graph.entity.created", {
        "entity_id": str(item.id),
        "entity_type": item.entity_type,
    })
    db.commit()
    db.refresh(item)
    return _entity_json(item)


@router.post("/entities/{entity_id}/identifiers", status_code=201)
def add_identifier(
    investigation_id: str,
    entity_id: UUID,
    payload: IdentifierCreate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "graph.edit")
    entity = db.scalar(
        select(Entity).where(
            Entity.id == entity_id,
            Entity.investigation_id == investigation.id,
            Entity.installation_id == actor.installation_id,
        )
    )
    if entity is None:
        raise HTTPException(status_code=404, detail="Entità non trovata.")
    item = Identifier(
        id=uuid4(),
        entity_id=entity.id,
        investigation_id=investigation.id,
        installation_id=actor.installation_id,
        identifier_type=payload.identifier_type.strip().lower(),
        value=payload.value,
        normalized_value=payload.value.strip().casefold(),
        provenance_reference=payload.provenance_reference,
    )
    db.add(item)
    _activity(db, investigation, str(actor.user_id), "graph.identifier.added", {
        "entity_id": str(entity.id),
        "identifier_type": item.identifier_type,
    })
    db.commit()
    return {"id": str(item.id), "entity_id": str(entity.id), "identifier_type": item.identifier_type}


@router.post("/entities/{entity_id}/attributes", status_code=201)
def add_attribute(
    investigation_id: str,
    entity_id: UUID,
    payload: AttributeCreate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "graph.edit")
    if payload.valid_from and payload.valid_to and payload.valid_to < payload.valid_from:
        raise HTTPException(status_code=422, detail="Intervallo temporale non valido.")
    entity = db.scalar(
        select(Entity).where(
            Entity.id == entity_id,
            Entity.investigation_id == investigation.id,
            Entity.installation_id == actor.installation_id,
        )
    )
    if entity is None:
        raise HTTPException(status_code=404, detail="Entità non trovata.")
    item = EntityAttribute(
        id=uuid4(),
        entity_id=entity.id,
        investigation_id=investigation.id,
        installation_id=actor.installation_id,
        attribute_key=payload.attribute_key.strip().lower(),
        value=payload.value,
        valid_from=payload.valid_from,
        valid_to=payload.valid_to,
        provenance_reference=payload.provenance_reference,
    )
    db.add(item)
    _activity(db, investigation, str(actor.user_id), "graph.attribute.added", {
        "entity_id": str(entity.id),
        "attribute_key": item.attribute_key,
    })
    db.commit()
    return {"id": str(item.id), "entity_id": str(entity.id), "attribute_key": item.attribute_key}


@router.post("/entities/{entity_id}/observations", status_code=201)
def add_observation(
    investigation_id: str,
    entity_id: UUID,
    payload: ObservationCreate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "graph.edit")
    entity = db.scalar(
        select(Entity).where(
            Entity.id == entity_id,
            Entity.investigation_id == investigation.id,
            Entity.installation_id == actor.installation_id,
        )
    )
    if entity is None:
        raise HTTPException(status_code=404, detail="Entità non trovata.")
    from app.models import Evidence
    evidence = db.scalar(
        select(Evidence).where(
            Evidence.id == payload.evidence_id,
            Evidence.investigation_id == investigation.id,
            Evidence.installation_id == actor.installation_id,
        )
    )
    if evidence is None:
        raise HTTPException(status_code=404, detail="Evidenza non trovata nell'indagine.")
    # Un utente con accesso all'indagine ma clearance insufficiente sul reperto
    # non può creare osservazioni che ne rivelino provenienza o contenuto.
    _evidence_context(db, actor, str(evidence.id), "evidence.read")
    observed_at = payload.observed_at or datetime.now(timezone.utc)
    if observed_at.tzinfo is None:
        raise HTTPException(status_code=422, detail="observed_at deve includere il fuso orario.")
    item = Observation(
        id=uuid4(),
        entity_id=entity.id,
        evidence_id=evidence.id,
        investigation_id=investigation.id,
        installation_id=actor.installation_id,
        observation_kind=payload.observation_kind,
        source_reference=payload.source_reference,
        observed_at=observed_at,
        confidence=Decimal(str(payload.confidence)),
        value=payload.value,
    )
    db.add(item)
    _activity(db, investigation, str(actor.user_id), "graph.observation.added", {
        "entity_id": str(entity.id),
        "evidence_id": str(evidence.id),
        "observation_kind": payload.observation_kind,
    })
    db.commit()
    return {"id": str(item.id), "entity_id": str(entity.id), "evidence_id": str(evidence.id)}


@router.post("/relationships", status_code=201)
def create_relationship(
    investigation_id: str,
    payload: RelationshipCreate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "graph.edit")
    if payload.source_entity_id == payload.target_entity_id:
        raise HTTPException(status_code=422, detail="Una relazione non può collegare un'entità a sé stessa.")
    if payload.valid_from and payload.valid_to and payload.valid_to < payload.valid_from:
        raise HTTPException(status_code=422, detail="Intervallo temporale non valido.")
    entities = db.scalars(
        select(Entity).where(
            Entity.id.in_([payload.source_entity_id, payload.target_entity_id]),
            Entity.investigation_id == investigation.id,
            Entity.installation_id == actor.installation_id,
        )
    ).all()
    if len(entities) != 2:
        raise HTTPException(status_code=404, detail="Una o più entità non sono disponibili nell'indagine.")
    item = Relationship(
        id=uuid4(),
        source_entity_id=payload.source_entity_id,
        target_entity_id=payload.target_entity_id,
        investigation_id=investigation.id,
        installation_id=actor.installation_id,
        relationship_type=payload.relationship_type.strip().lower(),
        direction="directed",
        confidence=Decimal(str(payload.confidence)),
        verification_status="suggested",
        valid_from=payload.valid_from,
        valid_to=payload.valid_to,
        provenance_reference=payload.provenance_reference,
    )
    db.add(item)
    _activity(db, investigation, str(actor.user_id), "graph.relationship.suggested", {
        "relationship_id": str(item.id),
        "source_entity_id": str(item.source_entity_id),
        "target_entity_id": str(item.target_entity_id),
    })
    db.commit()
    db.refresh(item)
    return _relationship_json(item)


@router.post("/relationships/{relationship_id}/verify")
def verify_relationship(
    investigation_id: str,
    relationship_id: UUID,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "graph.verify")
    item = db.scalar(
        select(Relationship).where(
            Relationship.id == relationship_id,
            Relationship.investigation_id == investigation.id,
            Relationship.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if item is None:
        raise HTTPException(status_code=404, detail="Relazione non trovata.")
    if item.verification_status == "rejected":
        raise HTTPException(status_code=409, detail="Una relazione rifiutata non può essere verificata.")
    item.verification_status = "verified"
    _activity(db, investigation, str(actor.user_id), "graph.relationship.verified", {
        "relationship_id": str(item.id),
        "provenance_reference": item.provenance_reference,
    })
    db.commit()
    db.refresh(item)
    return _relationship_json(item)
