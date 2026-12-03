"""Ricerca testuale limitata a una singola indagine autorizzata."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.api.v1.investigations import _authorized_investigation
from app.models import Entity, Evidence, Observation, Relationship, Investigation
from app.api.v1.evidence import _evidence_context
from app.security.classification import level_name, most_restrictive


router = APIRouter(prefix="/api/v1/investigations/{investigation_id}/search", tags=["Search"])


@router.get("")
def search_investigation(
    investigation_id: str,
    q: str = Query(min_length=2, max_length=200),
    limit: int = Query(default=30, ge=1, le=100),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "investigation.read")
    pattern = f"%{q.strip()}%"
    entities = db.scalars(
        select(Entity).where(
            Entity.investigation_id == investigation_id,
            Entity.installation_id == actor.installation_id,
            or_(
                Entity.display_label.ilike(pattern),
                Entity.entity_type.ilike(pattern),
            ),
        ).order_by(Entity.created_at.desc()).limit(limit)
    ).all()
    evidence = db.scalars(
        select(Evidence).where(
            Evidence.investigation_id == investigation_id,
            Evidence.installation_id == actor.installation_id,
            or_(
                Evidence.title.ilike(pattern),
                Evidence.description.ilike(pattern),
            ),
        ).order_by(Evidence.created_at.desc()).limit(limit)
    ).all()
    visible_evidence_ids = set()
    visible_evidence = []
    for item in evidence:
        try:
            _evidence_context(db, actor, str(item.id), "evidence.read")
            visible_evidence_ids.add(item.id)
            visible_evidence.append(item)
        except HTTPException as exc:
            if exc.status_code in {403, 404}:
                continue
            raise
    evidence = visible_evidence

    relations = db.scalars(
        select(Relationship).where(
            Relationship.investigation_id == investigation_id,
            Relationship.installation_id == actor.installation_id,
            Relationship.relationship_type.ilike(pattern),
        ).order_by(Relationship.created_at.desc()).limit(limit)
    ).all()
    observations = db.scalars(
        select(Observation).where(
            Observation.investigation_id == investigation_id,
            Observation.installation_id == actor.installation_id,
            Observation.source_reference.ilike(pattern),
        ).order_by(Observation.observed_at.desc()).limit(limit)
    ).all()
    visible_observations = []
    for item in observations:
        if item.evidence_id not in visible_evidence_ids:
            try:
                _evidence_context(db, actor, str(item.evidence_id), "evidence.read")
                visible_evidence_ids.add(item.evidence_id)
            except HTTPException as exc:
                if exc.status_code in {403, 404}:
                    continue
                raise
        visible_observations.append(item)
    observations = visible_observations

    return {
        "query": q,
        "investigation_id": investigation_id,
        "limit_per_category": limit,
        "results": {
            "entities": [
                {"id": str(item.id), "type": item.entity_type, "label": item.display_label,
                 "resolution_status": item.resolution_status}
                for item in entities
            ],
            "evidence": [
                {"id": str(item.id), "title": item.title, "status": item.status,
                 "classification_level": level_name(most_restrictive(
                     item.classification_level, investigation.classification_level
                 ))}
                for item in evidence
            ],
            "relationships": [
                {"id": str(item.id), "type": item.relationship_type,
                 "verification_status": item.verification_status}
                for item in relations
            ],
            "observations": [
                {"id": str(item.id), "source_reference": item.source_reference,
                 "observation_kind": item.observation_kind, "observed_at": item.observed_at}
                for item in observations
            ],
        },
    }
