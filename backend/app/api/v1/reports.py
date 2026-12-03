"""Report strutturati ed export ZIP con manifest e hash."""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import io
import json
import zipfile
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.api.v1.investigations import _activity, _authorized_investigation
from app.api.v1.evidence import _evidence_context
from app.models import (
    Entity,
    Evidence,
    EvidenceFile,
    InvestigationActivity,
    InvestigationParticipant,
    Observation,
    Relationship,
)


router = APIRouter(tags=["Reporting"])


def _json_default(value):
    if isinstance(value, (datetime,)):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    return str(value)


def _build_report(db: Session, actor: CurrentActor, investigation_id: str) -> dict:
    investigation, participant = _authorized_investigation(
        db, actor, investigation_id, "report.generate"
    )

    evidence_rows = db.scalars(
        select(Evidence).where(
            Evidence.investigation_id == investigation.id,
            Evidence.installation_id == actor.installation_id,
        ).order_by(Evidence.created_at)
    ).all()
    # Il report non deve esporre nemmeno i metadati dei reperti oltre la
    # clearance del richiedente; in caso di un reperto non leggibile, l'export
    # viene negato invece di produrre un report silenziosamente incompleto.
    for evidence_item in evidence_rows:
        _evidence_context(db, actor, str(evidence_item.id), "evidence.read")
    evidence_ids = [item.id for item in evidence_rows]
    files = db.scalars(
        select(EvidenceFile).where(
            EvidenceFile.evidence_id.in_(evidence_ids) if evidence_ids else False,
            EvidenceFile.installation_id == actor.installation_id,
            EvidenceFile.file_role == "original",
        )
    ).all()
    file_by_evidence = {item.evidence_id: item for item in files}

    entities = db.scalars(
        select(Entity).where(
            Entity.investigation_id == investigation.id,
            Entity.installation_id == actor.installation_id,
        ).order_by(Entity.created_at)
    ).all()
    relationships = db.scalars(
        select(Relationship).where(
            Relationship.investigation_id == investigation.id,
            Relationship.installation_id == actor.installation_id,
        ).order_by(Relationship.created_at)
    ).all()
    observations = db.scalars(
        select(Observation).where(
            Observation.investigation_id == investigation.id,
            Observation.installation_id == actor.installation_id,
        ).order_by(Observation.observed_at)
    ).all()
    activity = db.scalars(
        select(InvestigationActivity).where(
            InvestigationActivity.investigation_id == investigation.id,
            InvestigationActivity.installation_id == actor.installation_id,
        ).order_by(InvestigationActivity.occurred_at)
    ).all()

    return {
        "report_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_by": str(actor.user_id),
        "investigation": {
            "id": str(investigation.id),
            "organization_id": str(investigation.organization_id),
            "title": investigation.title,
            "description": investigation.description,
            "status": investigation.status,
            "classification_level": investigation.classification_level,
            "autonomy_mode": investigation.autonomy_mode,
            "version": investigation.version,
        },
        "exporting_role": participant.role_code,
        "evidence": [
            {
                "id": str(item.id),
                "title": item.title,
                "description": item.description,
                "status": item.status,
                "classification_level": item.classification_level,
                "created_at": item.created_at,
                "original_file": (
                    {
                        "filename": file_by_evidence[item.id].original_filename,
                        "size_bytes": file_by_evidence[item.id].size_bytes,
                        "hash_algorithm": file_by_evidence[item.id].hash_algorithm,
                        "content_hash": file_by_evidence[item.id].content_hash,
                        "storage_key_included": False,
                    } if item.id in file_by_evidence else None
                ),
            }
            for item in evidence_rows
        ],
        "entities": [
            {
                "id": str(item.id),
                "entity_type": item.entity_type,
                "display_label": item.display_label,
                "resolution_status": item.resolution_status,
                "version": item.version,
            }
            for item in entities
        ],
        "relationships": [
            {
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
            for item in relationships
        ],
        "observations": [
            {
                "id": str(item.id),
                "entity_id": str(item.entity_id),
                "evidence_id": str(item.evidence_id),
                "observation_kind": item.observation_kind,
                "source_reference": item.source_reference,
                "observed_at": item.observed_at,
                "confidence": float(item.confidence),
                "value": item.value,
            }
            for item in observations
        ],
        "activity": [
            {
                "id": str(item.id),
                "action": item.action,
                "actor_type": item.actor_type,
                "actor_reference": item.actor_reference,
                "occurred_at": item.occurred_at,
                "previous_hash": item.previous_hash,
                "event_hash": item.event_hash,
                "details": item.details,
            }
            for item in activity
        ],
        "limitations": [
            "L'export include metadati e hash, non i byte originali dei file.",
            "La presenza di un hash non dimostra l'autenticità della fonte o la veridicità del contenuto.",
            "Relazioni suggerite restano distinte da quelle verificate.",
            "Classificazione e scope dell'indagine sono preservati; non viene effettuata alcuna declassificazione.",
        ],
    }


@router.get("/api/v1/investigations/{investigation_id}/report")
def get_report(
    investigation_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    return _build_report(db, actor, investigation_id)


@router.post("/api/v1/investigations/{investigation_id}/report/export")
def export_report(
    investigation_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "report.export")
    report = _build_report(db, actor, investigation_id)
    json_bytes = json.dumps(
        report, ensure_ascii=False, sort_keys=True, indent=2, default=_json_default
    ).encode("utf-8")
    manifest = {
        "package_version": "1.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "investigation_id": str(investigation.id),
        "classification_level": investigation.classification_level,
        "files": [
            {
                "path": "report.json",
                "size_bytes": len(json_bytes),
                "hash_algorithm": "sha256",
                "sha256": sha256(json_bytes).hexdigest(),
            }
        ],
        "declassification_performed": False,
    }
    manifest_bytes = json.dumps(
        manifest, ensure_ascii=False, sort_keys=True, indent=2
    ).encode("utf-8")

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("report.json", json_bytes)
        archive.writestr("manifest.json", manifest_bytes)
    buffer.seek(0)

    _activity(db, investigation, str(actor.user_id), "report.exported", {
        "format": "mosaic-report-package-zip",
        "classification_level": investigation.classification_level,
        "manifest_sha256": sha256(manifest_bytes).hexdigest(),
        "report_sha256": sha256(json_bytes).hexdigest(),
    })
    db.commit()

    safe_id = str(investigation.id)
    return StreamingResponse(
        buffer,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="mosaic-report-{safe_id}.zip"',
            "X-MOSAIC-Classification": investigation.classification_level,
            "X-Report-SHA256": sha256(json_bytes).hexdigest(),
        },
    )
