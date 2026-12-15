"""API job asincroni con idempotenza e perimetro investigativo."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, HTTPException
from jsonschema import ValidationError as JsonSchemaValidationError
from app.modules.schema_validation import validate_payload
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.api.v1.investigations import _activity, _authorized_investigation
from app.api.v1.evidence import _evidence_context
from app.models import (
    Entity,
    EntityAttribute,
    Evidence,
    Identifier,
    Observation,
    Investigation,
    Job,
    JobAttempt,
    ModuleDefinition,
    ModuleVersion,
    Organization,
    OrganizationQuota,
)
from app.security.classification import parse_level
from app.operations.outbox import enqueue_event


router = APIRouter(tags=["Jobs"])
MAX_INPUT_BYTES = 64 * 1024
MAX_ATTEMPTS = 3


class PromoteIndicatorRequest(BaseModel):
    display_label: str | None = Field(default=None, min_length=1, max_length=255)
    evidence_id: UUID | None = None
    observation_confidence: float = Field(default=0.5, ge=0, le=1)


class JobCreate(BaseModel):
    module_key: str = Field(min_length=3, max_length=120)
    module_version: str = Field(min_length=1, max_length=80)
    input_parameters: dict = Field(default_factory=dict)
    priority: int = Field(default=0, ge=0, le=100)
    deadline_at: datetime | None = None

    @field_validator("deadline_at")
    @classmethod
    def deadline_must_be_timezone_aware(cls, value: datetime | None):
        if value is not None and value.utcoffset() is None:
            raise ValueError("deadline_at deve includere il fuso orario.")
        return value


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _serialize(job: Job) -> dict:
    return {
        "id": str(job.id),
        "investigation_id": str(job.investigation_id),
        "module_version_id": str(job.module_version_id),
        "status": job.status,
        "classification_level": job.classification_level,
        "attempt_count": job.attempt_count,
        "priority": job.priority,
        "deadline_at": job.deadline_at,
        "timeout_seconds": job.timeout_seconds,
        "created_at": job.created_at,
        "completed_at": job.completed_at,
    }


def _resolve_job(
    db: Session,
    actor: CurrentActor,
    job_id: UUID,
) -> tuple[Job, object]:
    from app.models import Investigation

    job = db.scalar(
        select(Job).where(
            Job.id == job_id,
            Job.installation_id == actor.installation_id,
        )
    )
    if job is None:
        raise HTTPException(status_code=404, detail="Job non trovato.")
    investigation, participant = _authorized_investigation(
        db, actor, str(job.investigation_id), "job.read"
    )
    return job, participant


@router.post("/api/v1/investigations/{investigation_id}/jobs", status_code=202)
def create_job(
    investigation_id: str,
    payload: JobCreate,
    idempotency_key: str = Header(alias="Idempotency-Key", min_length=16, max_length=160),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "analysis.execute")

    definition = db.scalar(
        select(ModuleDefinition).where(
            ModuleDefinition.module_key == payload.module_key,
            ModuleDefinition.status == "active",
        )
    )
    if definition is None:
        raise HTTPException(status_code=404, detail="Modulo attivo non trovato.")
    version = db.scalar(
        select(ModuleVersion).where(
            ModuleVersion.module_id == definition.id,
            ModuleVersion.version == payload.module_version,
            ModuleVersion.status == "active",
        )
    )
    if version is None:
        raise HTTPException(status_code=409, detail="Versione modulo non pubblicata o revocata.")

    manifest = version.manifest
    try:
        source_types = {item["source_type"] for item in manifest["sources"]}
        if source_types != {"local_fixture"} or manifest["network_policy"] != "none":
            raise HTTPException(status_code=422, detail="Il runtime alpha esegue soltanto moduli local_fixture senza rete.")
        validate_payload(manifest["parameters_schema"], payload.input_parameters)
    except JsonSchemaValidationError as exc:
        raise HTTPException(status_code=422, detail=f"Parametri job non validi: {exc.message}") from exc
    except (KeyError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail="Manifest del modulo non valido.") from exc

    serialized_input = json.dumps(payload.input_parameters, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if len(serialized_input.encode("utf-8")) > MAX_INPUT_BYTES:
        raise HTTPException(status_code=413, detail="I parametri superano il limite di 64 KB.")

    try:
        job_level = parse_level(investigation.classification_level)
        module_max = parse_level(manifest["max_classification"])
    except (KeyError, ValueError):
        raise HTTPException(status_code=422, detail="Classificazione del modulo non valida.")
    if job_level > module_max:
        raise HTTPException(status_code=403, detail="Il modulo non è autorizzato per questa classificazione.")

    existing = db.scalar(
        select(Job).where(
            Job.installation_id == actor.installation_id,
            Job.idempotency_key == idempotency_key,
        )
    )
    if existing is not None:
        if (
            existing.investigation_id == investigation.id
            and existing.module_version_id == version.id
            and existing.input_parameters == payload.input_parameters
            and existing.priority == payload.priority
            and existing.deadline_at == payload.deadline_at
        ):
            return _serialize(existing)
        raise HTTPException(status_code=409, detail="Idempotency-Key già utilizzata con una richiesta differente.")

    # Serializza la verifica quote per organizzazione bloccando la riga padre.
    organization = db.scalar(
        select(Organization).where(
            Organization.id == investigation.organization_id,
            Organization.installation_id == actor.installation_id,
            Organization.status == "active",
        ).with_for_update()
    )
    if organization is None:
        raise HTTPException(status_code=404, detail="Organizzazione non trovata.")

    quota = db.scalar(
        select(OrganizationQuota).where(
            OrganizationQuota.organization_id == investigation.organization_id,
            OrganizationQuota.installation_id == actor.installation_id,
        )
    )
    limits = {
        "max_queued_jobs": quota.max_queued_jobs if quota else 100,
        "max_jobs_per_day": quota.max_jobs_per_day if quota else 1000,
    }
    now = _now()
    queued_count = db.scalar(
        select(func.count()).select_from(Job).where(
            Job.organization_id == investigation.organization_id,
            Job.installation_id == actor.installation_id,
            Job.status == "queued",
            (Job.deadline_at.is_(None)) | (Job.deadline_at > now),
        )
    ) or 0
    daily_count = db.scalar(
        select(func.count()).select_from(Job).where(
            Job.organization_id == investigation.organization_id,
            Job.installation_id == actor.installation_id,
            Job.created_at >= now.replace(hour=0, minute=0, second=0, microsecond=0),
        )
    ) or 0
    if queued_count >= limits["max_queued_jobs"]:
        raise HTTPException(status_code=429, detail="Quota di job in coda dell'organizzazione raggiunta.")
    if daily_count >= limits["max_jobs_per_day"]:
        raise HTTPException(status_code=429, detail="Quota giornaliera di job dell'organizzazione raggiunta.")

    job = Job(
        id=uuid4(),
        investigation_id=investigation.id,
        organization_id=investigation.organization_id,
        installation_id=actor.installation_id,
        module_version_id=version.id,
        assigned_worker_id=None,
        requested_by_reference=str(actor.user_id),
        idempotency_key=idempotency_key,
        status="queued",
        classification_level=investigation.classification_level,
        input_parameters=payload.input_parameters,
        attempt_count=0,
        priority=payload.priority,
        deadline_at=payload.deadline_at,
        timeout_seconds=version.timeout_seconds,
        next_attempt_at=now,
        completed_at=None,
    )
    db.add(job)
    try:
        db.flush()
        _activity(db, investigation, str(actor.user_id), "job.created", {
            "job_id": str(job.id),
            "module_key": definition.module_key,
            "module_version": version.version,
            "classification_level": job.classification_level,
        })
        # Outbox nella stessa transazione: il job non può essere committato
        # senza il relativo evento durevole di dispatch.
        enqueue_event(
            db,
            installation_id=actor.installation_id,
            event_type="job.created",
            aggregate_type="job",
            aggregate_id=job.id,
            payload={
                "job_id": str(job.id),
                "investigation_id": str(investigation.id),
                "module_key": definition.module_key,
                "module_version": version.version,
                "classification_level": job.classification_level,
                "priority": job.priority,
                "deadline_at": job.deadline_at.isoformat() if job.deadline_at else None,
            },
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = db.scalar(
            select(Job).where(
                Job.installation_id == actor.installation_id,
                Job.idempotency_key == idempotency_key,
            )
        )
        if existing and existing.investigation_id == investigation.id and existing.module_version_id == version.id and existing.input_parameters == payload.input_parameters and existing.priority == payload.priority and existing.deadline_at == payload.deadline_at:
            return _serialize(existing)
        raise HTTPException(status_code=409, detail="Conflitto sulla chiave di idempotenza.")
    db.refresh(job)
    return _serialize(job)


@router.get("/api/v1/investigations/{investigation_id}/jobs")
def list_jobs(
    investigation_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "job.read")
    rows = db.scalars(
        select(Job).where(
            Job.investigation_id == investigation.id,
            Job.installation_id == actor.installation_id,
        ).order_by(Job.created_at.desc()).limit(200)
    ).all()
    return [_serialize(item) for item in rows]


@router.get("/api/v1/jobs/{job_id}")
def get_job(
    job_id: UUID,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    from app.models import JobAttempt
    job, _ = _resolve_job(db, actor, job_id)
    result = _serialize(job)
    attempt = db.scalar(
        select(JobAttempt).where(
            JobAttempt.job_id == job.id,
            JobAttempt.installation_id == actor.installation_id,
        ).order_by(JobAttempt.attempt_number.desc())
    )
    result["latest_attempt"] = None
    if attempt is not None:
        result["latest_attempt"] = {
            "attempt_number": attempt.attempt_number,
            "status": attempt.status,
            "error_code": attempt.error_code,
            "output_hash": attempt.output_hash,
            "output": attempt.output_metadata.get("output") if attempt.status == "succeeded" else None,
            "started_at": attempt.started_at,
            "completed_at": attempt.completed_at,
        }
    return result


@router.post("/api/v1/jobs/{job_id}/cancel")
def cancel_job(
    job_id: UUID,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    job, _ = _resolve_job(db, actor, job_id)
    investigation, _ = _authorized_investigation(db, actor, str(job.investigation_id), "job.cancel")
    if job.status in {"succeeded", "failed", "timed_out", "cancelled", "dead_letter"}:
        raise HTTPException(status_code=409, detail="Il job è già in stato terminale.")
    if job.status not in {"queued", "assigned"}:
        raise HTTPException(status_code=409, detail="Un job già in esecuzione non può essere annullato da questa API.")
    from app.models import JobAttempt, Worker
    now = _now()
    attempt = db.scalar(
        select(JobAttempt).where(
            JobAttempt.job_id == job.id,
            JobAttempt.installation_id == actor.installation_id,
            JobAttempt.status == "assigned",
        ).order_by(JobAttempt.attempt_number.desc()).with_for_update()
    )
    if attempt is not None:
        attempt.status = "cancelled"
        attempt.completed_at = now
        worker = db.get(Worker, attempt.worker_id)
        if worker and worker.status == "busy":
            worker.status = "online"
    job.status = "cancelled"
    job.completed_at = now
    _activity(db, investigation, str(actor.user_id), "job.cancelled", {"job_id": str(job.id)})
    db.commit()
    db.refresh(job)
    return _serialize(job)


@router.post("/api/v1/jobs/{job_id}/promote-indicator", status_code=201)
def promote_indicator_result(
    job_id: UUID,
    payload: PromoteIndicatorRequest,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Promuove esplicitamente un risultato normalizzato nel Knowledge Graph."""
    job, _ = _resolve_job(db, actor, job_id)
    investigation, _ = _authorized_investigation(
        db, actor, str(job.investigation_id), "graph.edit"
    )
    # Serializza le promozioni della stessa indagine prima del controllo duplicati.
    investigation = db.scalar(
        select(Investigation).where(
            Investigation.id == investigation.id,
            Investigation.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if investigation is None:
        raise HTTPException(status_code=404, detail="Indagine non disponibile.")
    if job.status != "succeeded":
        raise HTTPException(status_code=409, detail="È possibile promuovere soltanto job completati.")

    version = db.get(ModuleVersion, job.module_version_id)
    if version is None:
        raise HTTPException(status_code=409, detail="Versione del modulo non disponibile.")
    module = db.get(ModuleDefinition, version.module_id)
    if module is None or module.module_key != "fixture.indicator_normalize":
        raise HTTPException(status_code=422, detail="Il job non proviene dal normalizzatore di indicatori.")

    attempt = db.scalar(
        select(JobAttempt).where(
            JobAttempt.job_id == job.id,
            JobAttempt.installation_id == actor.installation_id,
            JobAttempt.status == "succeeded",
        ).order_by(JobAttempt.attempt_number.desc())
    )
    if attempt is None:
        raise HTTPException(status_code=409, detail="Tentativo completato non disponibile.")
    output = (attempt.output_metadata or {}).get("output")
    if not isinstance(output, dict):
        raise HTTPException(status_code=409, detail="Output del job non disponibile.")
    try:
        validate_payload(version.manifest["output_schema"], output)
    except (JsonSchemaValidationError, KeyError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=409, detail="Output non conforme allo schema del modulo.") from exc

    indicator_type = output.get("indicator_type")
    normalized_value = output.get("normalized_value")
    original_hash = output.get("original_value_sha256")
    metadata = output.get("metadata")
    if (
        indicator_type not in {"ip", "domain", "email", "url", "username"}
        or not isinstance(normalized_value, str)
        or not normalized_value
        or len(normalized_value) > 1024
        or not isinstance(original_hash, str)
        or len(original_hash) != 64
        or any(ch not in "0123456789abcdef" for ch in original_hash)
        or not isinstance(metadata, dict)
    ):
        raise HTTPException(status_code=409, detail="Output normalizzato incompleto o non valido.")

    duplicate = db.scalar(
        select(Identifier).where(
            Identifier.investigation_id == investigation.id,
            Identifier.installation_id == actor.installation_id,
            Identifier.identifier_type == indicator_type,
            Identifier.normalized_value == normalized_value,
        ).limit(1)
    )
    if duplicate is not None:
        raise HTTPException(
            status_code=409,
            detail={
                "message": "Indicatore già presente nell'indagine; nessuna entità duplicata è stata creata.",
                "entity_id": str(duplicate.entity_id),
                "identifier_id": str(duplicate.id),
            },
        )

    display_label = (
        payload.display_label.strip()
        if payload.display_label is not None
        else f"{indicator_type}: {normalized_value}"
    )
    if not display_label:
        raise HTTPException(status_code=422, detail="Etichetta entità non valida.")

    entity = Entity(
        id=uuid4(),
        investigation_id=investigation.id,
        organization_id=investigation.organization_id,
        installation_id=actor.installation_id,
        entity_type=indicator_type,
        display_label=display_label,
        resolution_status="under_review",
        version=1,
    )
    identifier = Identifier(
        id=uuid4(),
        entity_id=entity.id,
        investigation_id=investigation.id,
        installation_id=actor.installation_id,
        identifier_type=indicator_type,
        value=normalized_value,
        normalized_value=normalized_value,
        provenance_reference=f"job:{job.id}:attempt:{attempt.attempt_number}",
    )
    provenance = EntityAttribute(
        id=uuid4(),
        entity_id=entity.id,
        investigation_id=investigation.id,
        installation_id=actor.installation_id,
        attribute_key="analysis_provenance",
        value={
            "job_id": str(job.id),
            "attempt_number": attempt.attempt_number,
            "module_key": module.module_key,
            "module_version": version.version,
            "output_sha256": attempt.output_hash,
            "original_value_sha256": original_hash,
            "normalization_metadata": metadata,
        },
        provenance_reference=f"job:{job.id}:attempt:{attempt.attempt_number}",
    )
    db.add_all([entity, identifier, provenance])
    observation_id = None
    if payload.evidence_id is not None:
        evidence = db.scalar(
            select(Evidence).where(
                Evidence.id == payload.evidence_id,
                Evidence.investigation_id == investigation.id,
                Evidence.installation_id == actor.installation_id,
            )
        )
        if evidence is None:
            raise HTTPException(status_code=404, detail="Evidenza non trovata nell'indagine.")
        _evidence_context(db, actor, str(evidence.id), "evidence.read")
        observation = Observation(
            id=uuid4(),
            entity_id=entity.id,
            evidence_id=evidence.id,
            investigation_id=investigation.id,
            installation_id=actor.installation_id,
            observation_kind="suggestion",
            source_reference=f"job:{job.id}:attempt:{attempt.attempt_number}",
            observed_at=_now(),
            confidence=payload.observation_confidence,
            value={
                "indicator_type": indicator_type,
                "normalized_value": normalized_value,
                "original_value_sha256": original_hash,
                "module_key": module.module_key,
                "module_version": version.version,
                "output_sha256": attempt.output_hash,
            },
        )
        db.add(observation)
        observation_id = str(observation.id)

    _activity(db, investigation, str(actor.user_id), "graph.indicator.promoted", {
        "job_id": str(job.id),
        "attempt_number": attempt.attempt_number,
        "entity_id": str(entity.id),
        "identifier_type": indicator_type,
        "original_value_sha256": original_hash,
        "evidence_id": str(payload.evidence_id) if payload.evidence_id else None,
        "observation_id": observation_id,
    })
    db.commit()
    return {
        "entity_id": str(entity.id),
        "identifier_id": str(identifier.id),
        "observation_id": observation_id,
        "indicator_type": indicator_type,
        "normalized_value": normalized_value,
        "resolution_status": "under_review",
        "provenance_reference": identifier.provenance_reference,
    }

