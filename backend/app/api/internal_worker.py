"""API interne per autenticazione worker, heartbeat e lifecycle job."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jsonschema import ValidationError as JsonSchemaValidationError
from app.modules.schema_validation import validate_payload
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.v1.dependencies import get_db
from app.models import (
    Job,
    JobAttempt,
    Investigation,
    Installation,
    ModuleDefinition,
    ModuleVersion,
    Organization,
    OrganizationQuota,
    SecurityAuditEvent,
    Worker,
    WorkerCredential,
)
from app.security.classification import parse_level
from app.security.tokens import hash_session_token
from app.security.audit_chain import lock_installation_audit_chain


router = APIRouter(prefix="/internal/v1/worker", tags=["Worker internal"])
bearer = HTTPBearer(auto_error=False)
MAX_OUTPUT_BYTES = 256 * 1024
MAX_ATTEMPTS = 3


@dataclass(frozen=True)
class CurrentWorker:
    id: UUID
    installation_id: UUID
    worker: Worker


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _retry_delay_seconds(attempt_number: int) -> int:
    """Backoff esponenziale limitato per i retry dei job."""
    if attempt_number < 1:
        raise ValueError("attempt_number deve essere almeno 1")
    return min(2 ** attempt_number, 300)


def _effective_data_region(
    investigation_region: str | None,
    organization_region: str | None,
    installation_region: str | None,
) -> str | None:
    """Risoluzione della regione: indagine, organizzazione, installazione."""
    for value in (investigation_region, organization_region, installation_region):
        if value is not None:
            normalized = value.strip().lower()
            if not normalized:
                raise ValueError("DATA_REGION_INVALID")
            return normalized
    return None


def _module_manifest_hash_is_valid(manifest: object, expected_hash: object) -> bool:
    """Verifica l'integrità del manifest persistito prima di assegnare un job."""
    if not isinstance(manifest, dict) or not isinstance(expected_hash, str):
        return False
    if len(expected_hash) != 64:
        return False
    try:
        canonical = json.dumps(
            manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        )
    except (TypeError, ValueError):
        return False
    actual_hash = sha256(canonical.encode("utf-8")).hexdigest()
    return actual_hash == expected_hash


def _worker_compatible_with_job(job: Job, manifest: dict, worker: Worker) -> bool:
    """Valuta in modo fail-closed capacità, versione e limiti del worker."""
    if not isinstance(manifest, dict) or not isinstance(worker.capabilities, dict):
        return False
    if worker.status != "online":
        return False
    try:
        job_level = parse_level(job.classification_level)
        worker_clearance = parse_level(worker.capabilities.get("max_classification", "internal"))
        module_clearance = parse_level(manifest.get("max_classification", "internal"))
    except (ValueError, TypeError):
        return False

    required = manifest.get("required_capabilities", [])
    sources = manifest.get("sources", [])
    compatible_versions = manifest.get("compatible_worker_versions", [])
    allowed_regions = manifest.get("allowed_regions", [])
    if not isinstance(required, list) or not all(isinstance(item, str) for item in required):
        return False
    if not isinstance(sources, list) or not all(isinstance(item, dict) for item in sources):
        return False
    if not isinstance(compatible_versions, list) or not all(isinstance(item, str) for item in compatible_versions):
        return False
    if not isinstance(allowed_regions, list) or not all(isinstance(item, str) and item.strip() for item in allowed_regions):
        return False
    available = worker.capabilities.get("capabilities", [])
    if not isinstance(available, list) or not all(isinstance(item, str) for item in available):
        return False
    isolation_required = manifest.get("isolation_required", False)
    if not isinstance(isolation_required, bool):
        return False
    # Un modulo che richiede isolamento container può essere assegnato
    # soltanto a worker che dichiarano esplicitamente il runtime disponibile.
    if isolation_required and "module_container_runtime" not in available:
        return False
    try:
        minimum_cpu = int(manifest.get("minimum_cpu", 1))
        minimum_memory = int(manifest.get("minimum_memory_mb", 256))
    except (TypeError, ValueError):
        return False
    if minimum_cpu < 1 or minimum_memory < 1:
        return False
    if worker.worker_version not in compatible_versions:
        return False
    # Le region sono identificatori case-insensitive: normalizzarle evita
    # che differenze innocue di maiuscole/spazi blocchino un worker compatibile.
    worker_region = worker.region.strip().lower() if isinstance(worker.region, str) else ""
    normalized_regions = {item.strip().lower() for item in allowed_regions}
    if allowed_regions and (not worker_region or worker_region not in normalized_regions):
        return False
    if not set(required).issubset(set(available)):
        return False
    if worker.capacity_cpu < minimum_cpu or worker.capacity_memory_mb < minimum_memory:
        return False
    if job.timeout_seconds > 60:
        return False
    if job_level > worker_clearance or job_level > module_clearance:
        return False
    if manifest.get("network_policy") != "none":
        return False
    if any(source.get("source_type") != "local_fixture" for source in sources):
        return False
    return True


def get_current_worker(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> CurrentWorker:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Credenziale worker richiesta.")
    try:
        digest = hash_session_token(credentials.credentials)
    except ValueError:
        raise HTTPException(status_code=401, detail="Credenziale worker non valida.")

    requested_installation_id = db.info.get("mosaic.requested_installation_id")
    now = _now()
    pair = db.execute(
        select(WorkerCredential, Worker)
        .join(Worker, Worker.id == WorkerCredential.worker_id)
        .where(WorkerCredential.token_hash == digest)
    ).first()
    if pair is None:
        raise HTTPException(status_code=401, detail="Credenziale worker non valida.")
    credential, worker = pair
    if (
        credential.revoked_at is not None
        or (credential.expires_at is not None and credential.expires_at <= now)
        or worker.revoked_at is not None
        or worker.status in {"revoked", "quarantined"}
        or requested_installation_id is None
        or worker.installation_id != requested_installation_id
    ):
        raise HTTPException(status_code=401, detail="Credenziale worker revocata o scaduta.")
    if worker.installation_id != credential.installation_id:
        raise HTTPException(status_code=403, detail="Scope worker non coerente.")
    return CurrentWorker(id=worker.id, installation_id=worker.installation_id, worker=worker)


class JobOutput(BaseModel):
    output: dict


class JobFailure(BaseModel):
    error_code: str = Field(min_length=1, max_length=120, pattern="^[A-Z0-9_.-]+$")


def _audit(
    db: Session,
    worker: CurrentWorker,
    action: str,
    job_id: UUID,
    details: dict,
    *,
    actor_type: str = "worker",
    source: str = "worker-api",
) -> None:
    now = _now()
    lock_installation_audit_chain(db, worker.installation_id)
    previous = db.scalar(
        select(SecurityAuditEvent)
        .where(SecurityAuditEvent.installation_id == worker.installation_id)
        .order_by(SecurityAuditEvent.occurred_at.desc(), SecurityAuditEvent.id.desc())
        .limit(1)
        .with_for_update()
    )
    previous_hash = previous.event_hash if previous else None
    event_id = uuid4()
    body = {
        "event_id": str(event_id),
        "installation_id": str(worker.installation_id),
        "actor_type": actor_type,
        "actor_reference": str(worker.id),
        "action": action,
        "resource_type": "job",
        "resource_id": str(job_id),
        "result": "success",
        "details": details,
        "occurred_at": now.isoformat(),
        "previous_hash": previous_hash,
    }
    event_hash = sha256(
        (previous_hash or "").encode("ascii")
        + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    db.add(SecurityAuditEvent(
        id=event_id,
        installation_id=worker.installation_id,
        actor_type=actor_type,
        actor_reference=str(worker.id),
        action=action,
        resource_type="job",
        resource_id=job_id,
        result="success",
        reason=None,
        source=source,
        correlation_id=None,
        policy_version="worker-jobs-1",
        occurred_at=now,
        previous_hash=previous_hash,
        event_hash=event_hash,
        details=details,
    ))


def _active_attempt(db: Session, job_id: UUID, worker: CurrentWorker, attempt_id: UUID) -> tuple[Job, JobAttempt]:
    # Il lease di esecuzione è legato anche alla freschezza dell'heartbeat:
    # un worker scaduto non può completare/fallire un job prima che il monitor
    # abbia terminato il recupero delle assegnazioni (che è volutamente batch).
    db.refresh(worker.worker)
    if (
        worker.worker.status != "busy"
        or _is_heartbeat_stale(worker.worker.last_heartbeat_at, _now(), LEASE_TIMEOUT)
    ):
        raise HTTPException(status_code=409, detail="Lease worker scaduto o non attivo.")

    job = db.scalar(
        select(Job).where(
            Job.id == job_id,
            Job.installation_id == worker.installation_id,
            Job.assigned_worker_id == worker.id,
        ).with_for_update()
    )
    if job is None:
        raise HTTPException(status_code=404, detail="Job non trovato per questo worker.")
    attempt = db.scalar(
        select(JobAttempt).where(
            JobAttempt.job_id == job.id,
            JobAttempt.installation_id == worker.installation_id,
            JobAttempt.worker_id == worker.id,
            JobAttempt.status.in_({"assigned", "running"}),
        ).order_by(JobAttempt.attempt_number.desc()).with_for_update()
    )
    if attempt is None or attempt.id != attempt_id:
        raise HTTPException(status_code=409, detail="Lease del job non valido o superato.")
    return job, attempt

LEASE_TIMEOUT = timedelta(seconds=120)


def _is_heartbeat_stale(last_heartbeat_at: datetime | None, now: datetime, timeout: timedelta) -> bool:
    """True se l'heartbeat manca o è strettamente più vecchio della soglia."""
    if timeout.total_seconds() <= 0:
        raise ValueError("timeout deve essere positivo")
    return last_heartbeat_at is None or last_heartbeat_at < now - timeout



def _mark_stale_workers_offline(
    db: Session,
    installation_id: UUID,
    now: datetime,
    observer: CurrentWorker,
    *,
    audit_actor_type: str = "worker",
    audit_source: str = "worker-monitor",
) -> int:
    """Rileva worker senza heartbeat recente e ne registra il cambio di stato."""
    cutoff = now - LEASE_TIMEOUT
    stale_workers = db.scalars(
        select(Worker)
        .where(
            Worker.installation_id == installation_id,
            Worker.status.in_({"online", "busy", "degraded"}),
            (Worker.last_heartbeat_at.is_(None)) | (Worker.last_heartbeat_at < cutoff),
        )
        .order_by(Worker.id.asc())
        .limit(100)
        .with_for_update(skip_locked=True)
    ).all()

    for stale in stale_workers:
        previous_status = stale.status
        stale.status = "offline"
        lock_installation_audit_chain(db, installation_id)
        previous = db.scalar(
            select(SecurityAuditEvent)
            .where(SecurityAuditEvent.installation_id == installation_id)
            .order_by(SecurityAuditEvent.occurred_at.desc(), SecurityAuditEvent.id.desc())
            .limit(1)
            .with_for_update()
        )
        previous_hash = previous.event_hash if previous else None
        event_id = uuid4()
        details = {
            "previous_status": previous_status,
            "last_heartbeat_at": stale.last_heartbeat_at.isoformat() if stale.last_heartbeat_at else None,
            "timeout_seconds": int(LEASE_TIMEOUT.total_seconds()),
        }
        body = {
            "event_id": str(event_id),
            "installation_id": str(installation_id),
            "actor_type": audit_actor_type,
            "actor_reference": str(observer.id),
            "action": "worker.heartbeat.expired",
            "resource_type": "worker",
            "resource_id": str(stale.id),
            "result": "success",
            "details": details,
            "occurred_at": now.isoformat(),
            "previous_hash": previous_hash,
        }
        digest = sha256(
            (previous_hash or "").encode("ascii")
            + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        db.add(SecurityAuditEvent(
            id=event_id,
            installation_id=installation_id,
            actor_type=audit_actor_type,
            actor_reference=str(observer.id),
            action="worker.heartbeat.expired",
            resource_type="worker",
            resource_id=stale.id,
            result="success",
            reason=None,
            source=audit_source,
            correlation_id=None,
            policy_version="worker-monitor-1",
            occurred_at=now,
            previous_hash=previous_hash,
            event_hash=digest,
            details=details,
        ))
    return len(stale_workers)


def _recover_stale_jobs(
    db: Session,
    installation_id: UUID,
    now: datetime,
    observer: CurrentWorker | None = None,
    *,
    audit_actor_type: str = "worker",
    audit_source: str = "worker-api",
) -> int:
    """Recupera lease scadute e registra il tentativo come timed_out.

    Il runtime demo è locale e deve inviare heartbeat almeno ogni 120 secondi.
    Un worker revocato/quarantinato/offline perde immediatamente l'assegnazione.
    """
    cutoff = now - LEASE_TIMEOUT
    rows = db.execute(
        select(Job, Worker)
        .join(
            Worker,
            (Worker.id == Job.assigned_worker_id)
            & (Worker.installation_id == Job.installation_id),
        )
        .where(
            Job.installation_id == installation_id,
            Job.status.in_({"assigned", "running"}),
            (
                Worker.last_heartbeat_at.is_(None)
                | (Worker.last_heartbeat_at < cutoff)
                | Worker.status.in_({"revoked", "offline", "quarantined"})
            ),
        )
        .order_by(
            Job.priority.desc(),
            Job.deadline_at.asc().nullslast(),
            Job.created_at.asc(),
            Job.id.asc(),
        )
        .limit(100)
        .with_for_update(of=Job, skip_locked=True)
    ).all()

    recovered = 0
    for job, stale_worker in rows:
        attempt = db.scalar(
            select(JobAttempt).where(
                JobAttempt.job_id == job.id,
                JobAttempt.installation_id == installation_id,
                JobAttempt.worker_id == stale_worker.id,
                JobAttempt.status.in_({"assigned", "running"}),
            ).order_by(JobAttempt.attempt_number.desc()).with_for_update()
        )
        if attempt is not None:
            attempt.status = "timed_out"
            attempt.completed_at = now
            attempt.error_code = "WORKER_HEARTBEAT_TIMEOUT"

        stale_worker.status = "offline"
        if job.attempt_count >= MAX_ATTEMPTS:
            job.status = "dead_letter"
            job.completed_at = now
        else:
            job.status = "queued"
            job.assigned_worker_id = None
            job.next_attempt_at = now + timedelta(seconds=min(2 ** job.attempt_count, 60))

        audit_actor = observer or CurrentWorker(
            id=stale_worker.id,
            installation_id=installation_id,
            worker=stale_worker,
        )
        _audit(db, audit_actor, "worker.job.lease_expired", job.id, {
            "previous_worker_id": str(stale_worker.id),
            "attempt_number": attempt.attempt_number if attempt else job.attempt_count,
            "attempt_id": str(attempt.id) if attempt else None,
            "next_status": job.status,
        }, actor_type=audit_actor_type, source=audit_source)
        recovered += 1
    return recovered



def _queued_job_deadline_filter(now: datetime):
    """Esclude dal claim i job senza più tempo utile per l'esecuzione."""
    return (Job.deadline_at.is_(None)) | (Job.deadline_at > now)


def _expire_queued_jobs(
    db: Session,
    installation_id: UUID,
    now: datetime,
    observer: CurrentWorker,
) -> int:
    """Chiude i job ancora in coda la cui scadenza è stata superata."""
    expired = db.scalars(
        select(Job)
        .where(
            Job.installation_id == installation_id,
            Job.status == "queued",
            Job.deadline_at.is_not(None),
            Job.deadline_at <= now,
        )
        .order_by(Job.deadline_at.asc(), Job.id.asc())
        .limit(500)
        .with_for_update(skip_locked=True)
    ).all()

    for job in expired:
        job.status = "timed_out"
        job.completed_at = now
        job.next_attempt_at = None
        _audit(
            db,
            observer,
            "worker.job.deadline_expired",
            job.id,
            {
                "deadline_at": job.deadline_at.isoformat(),
                "expired_while": "queued",
            },
            actor_type="service",
            source="job-deadline-monitor",
        )
    return len(expired)


@router.post("/heartbeat")
def heartbeat(
    worker: CurrentWorker = Depends(get_current_worker),
    db: Session = Depends(get_db),
):
    now = _now()
    db.refresh(worker.worker)

    # Prima di aggiornare il timestamp, verifica se questo stesso worker era
    # già scaduto: altrimenti una riconnessione tardiva potrebbe rinnovare la
    # lease prima che il monitor recuperi i job rimasti assegnati.
    own_heartbeat_stale = _is_heartbeat_stale(
        worker.worker.last_heartbeat_at, now, LEASE_TIMEOUT
    )
    recovered_jobs = 0
    if own_heartbeat_stale:
        recovered_jobs += _recover_stale_jobs(
            db, worker.installation_id, now, worker
        )

    if worker.worker.status not in {"revoked", "quarantined"}:
        if worker.worker.status != "busy" or own_heartbeat_stale:
            worker.worker.status = "online"
        worker.worker.last_heartbeat_at = now
        # Il monitor successivo deve leggere lo stato appena rinnovato, non
        # i valori precedenti ancora presenti nel database (autoflush è off).
        db.flush()

    # Il monitor gira ad ogni heartbeat: non richiede una chiamata manuale
    # dell'amministratore. L'ultimo worker vivo individua gli altri nodi scaduti.
    offline_count = _mark_stale_workers_offline(db, worker.installation_id, now, worker)
    recovered_jobs += _recover_stale_jobs(db, worker.installation_id, now, worker)
    expired_jobs = _expire_queued_jobs(db, worker.installation_id, now, worker)
    db.commit()
    return {
        "worker_id": str(worker.id),
        "status": worker.worker.status,
        "server_time": now,
        "monitor": {
            "workers_marked_offline": offline_count,
            "jobs_recovered": recovered_jobs,
            "queued_jobs_expired": expired_jobs,
            "heartbeat_timeout_seconds": int(LEASE_TIMEOUT.total_seconds()),
        },
    }


@router.post("/jobs/next")
def claim_next_job(
    worker: CurrentWorker = Depends(get_current_worker),
    db: Session = Depends(get_db),
):
    now = _now()
    db.refresh(worker.worker)
    offline_count = _mark_stale_workers_offline(db, worker.installation_id, now, worker)
    recovered = _recover_stale_jobs(db, worker.installation_id, now)
    expired = _expire_queued_jobs(db, worker.installation_id, now, worker)
    if worker.worker.status in {"revoked", "quarantined", "offline"}:
        if offline_count or recovered or expired:
            db.commit()
        raise HTTPException(status_code=403, detail="Worker non abilitato all'esecuzione.")
    if worker.worker.status == "busy":
        if offline_count or recovered or expired:
            db.commit()
        return {"job": None, "reason": "worker_busy"}

    candidates = db.execute(
        select(Job, ModuleVersion, ModuleDefinition)
        .join(ModuleVersion, ModuleVersion.id == Job.module_version_id)
        .join(ModuleDefinition, ModuleDefinition.id == ModuleVersion.module_id)
        .where(
            Job.installation_id == worker.installation_id,
            Job.status == "queued",
            (Job.next_attempt_at.is_(None)) | (Job.next_attempt_at <= now),
            # La deadline va applicata anche alla selezione: il monitor tratta
            # al massimo 500 scadenze per ciclo, quindi non basta affidarsi
            # soltanto a _expire_queued_jobs prima del claim.
            _queued_job_deadline_filter(now),
            ModuleVersion.status == "active",
            ModuleDefinition.status == "active",
        )
        .order_by(
            Job.priority.desc(),
            Job.deadline_at.asc().nullslast(),
            Job.created_at.asc(),
            Job.id.asc(),
        )
        .limit(100)
        .with_for_update(of=Job, skip_locked=True)
    ).all()

    integrity_failures = 0
    for job, module_version, module_definition in candidates:
        # Serializza i claim della stessa organizzazione prima di contare i job attivi.
        organization = db.scalar(
            select(Organization).where(
                Organization.id == job.organization_id,
                Organization.installation_id == worker.installation_id,
                Organization.status == "active",
            ).with_for_update()
        )
        if organization is None:
            continue
        quota = db.scalar(
            select(OrganizationQuota).where(
                OrganizationQuota.organization_id == job.organization_id,
                OrganizationQuota.installation_id == worker.installation_id,
            )
        )
        concurrent_limit = quota.max_concurrent_jobs if quota else 10
        active_count = db.scalar(
            select(func.count()).select_from(Job).where(
                Job.organization_id == job.organization_id,
                Job.installation_id == worker.installation_id,
                Job.status.in_(("assigned", "running")),
            )
        ) or 0
        if active_count >= concurrent_limit:
            continue

        manifest = module_version.manifest
        if not _module_manifest_hash_is_valid(manifest, module_version.manifest_hash):
            # Un manifest alterato o non serializzabile non deve mai raggiungere un worker.
            job.status = "dead_letter"
            job.completed_at = now
            job.assigned_worker_id = None
            job.next_attempt_at = None
            _audit(db, worker, "module.manifest_integrity_failed", job.id, {
                "module_key": module_definition.module_key,
                "module_version": module_version.version,
                "module_version_id": str(module_version.id),
            }, actor_type="service", source="module-integrity-check")
            integrity_failures += 1
            continue
        investigation_region = db.scalar(
            select(Investigation.data_region).where(
                Investigation.id == job.investigation_id,
                Investigation.organization_id == job.organization_id,
                Investigation.installation_id == job.installation_id,
            )
        )
        installation_region = db.scalar(
            select(Installation.data_region).where(Installation.id == job.installation_id)
        )
        try:
            required_region = _effective_data_region(
                investigation_region,
                organization.data_region,
                installation_region,
            )
        except (AttributeError, ValueError):
            continue
        if required_region is not None and worker.worker.region.strip().lower() != required_region:
            continue
        if not _worker_compatible_with_job(job, manifest, worker.worker):
            continue

        attempt_number = job.attempt_count + 1
        attempt = JobAttempt(
            id=uuid4(),
            job_id=job.id,
            worker_id=worker.id,
            installation_id=worker.installation_id,
            attempt_number=attempt_number,
            status="assigned",
            assigned_at=now,
            started_at=None,
            completed_at=None,
            error_code=None,
            output_hash=None,
            output_metadata={},
        )
        db.add(attempt)
        job.assigned_worker_id = worker.id
        job.attempt_count = attempt_number
        job.status = "assigned"
        worker.worker.status = "busy"
        worker.worker.last_heartbeat_at = now
        _audit(db, worker, "worker.job.assigned", job.id, {
            "module_key": module_definition.module_key,
            "module_version": module_version.version,
            "attempt_number": attempt_number,
            "attempt_id": str(attempt.id),
        })
        db.commit()
        return {
            "job": {
                "id": str(job.id),
                "module_key": module_definition.module_key,
                "module_version": module_version.version,
                "input_parameters": job.input_parameters,
                "timeout_seconds": job.timeout_seconds,
                "isolation_required": bool(manifest.get("isolation_required", False)),
                "attempt_number": attempt_number,
                "attempt_id": str(attempt.id),
            }
        }

    if offline_count or recovered or expired or integrity_failures:
        db.commit()
    return {"job": None, "reason": "no_compatible_job"}


@router.post("/jobs/{job_id}/start")
def start_job(
    job_id: UUID,
    attempt_id: UUID = Header(alias="X-MOSAIC-Attempt-ID"),
    worker: CurrentWorker = Depends(get_current_worker),
    db: Session = Depends(get_db),
):
    job, attempt = _active_attempt(db, job_id, worker, attempt_id)
    if job.status == "running" and attempt.status == "running":
        return {"job_id": str(job.id), "status": "running", "started_at": attempt.started_at}
    if job.status != "assigned" or attempt.status != "assigned":
        raise HTTPException(status_code=409, detail="Transizione a running non consentita.")
    now = _now()
    job.status = "running"
    attempt.status = "running"
    attempt.started_at = now
    _audit(db, worker, "worker.job.started", job.id, {
        "attempt_number": attempt.attempt_number,
        "attempt_id": str(attempt.id),
    })
    db.commit()
    return {"job_id": str(job.id), "status": "running", "started_at": now}


@router.post("/jobs/{job_id}/complete")
def complete_job(
    job_id: UUID,
    payload: JobOutput,
    attempt_id: UUID = Header(alias="X-MOSAIC-Attempt-ID"),
    worker: CurrentWorker = Depends(get_current_worker),
    db: Session = Depends(get_db),
):
    job, attempt = _active_attempt(db, job_id, worker, attempt_id)
    if job.status != "running" or attempt.status != "running":
        raise HTTPException(status_code=409, detail="Il job non è in esecuzione.")
    version = db.get(ModuleVersion, job.module_version_id)
    if version is None or version.status != "active":
        raise HTTPException(status_code=409, detail="La versione del modulo è stata revocata durante il job.")

    serialized = json.dumps(payload.output, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if len(serialized.encode("utf-8")) > MAX_OUTPUT_BYTES:
        raise HTTPException(status_code=413, detail="Output oltre 256 KB.")
    try:
        validate_payload(version.manifest["output_schema"], payload.output)
    except JsonSchemaValidationError as exc:
        raise HTTPException(status_code=422, detail=f"Output non conforme allo schema: {exc.message}") from exc
    except (KeyError, TypeError) as exc:
        raise HTTPException(status_code=422, detail="Schema output del modulo non valido.") from exc

    now = _now()
    digest = sha256(serialized.encode("utf-8")).hexdigest()
    attempt.status = "succeeded"
    attempt.completed_at = now
    attempt.output_hash = digest
    attempt.output_metadata = {"output": payload.output, "schema_version": "1"}
    job.status = "succeeded"
    job.completed_at = now
    worker.worker.status = "online"
    worker.worker.last_heartbeat_at = now
    _audit(db, worker, "worker.job.completed", job.id, {
        "attempt_number": attempt.attempt_number,
        "attempt_id": str(attempt.id),
        "output_hash": digest,
    })
    db.commit()
    return {"job_id": str(job.id), "status": "succeeded", "output_hash": digest}


@router.post("/jobs/{job_id}/fail")
def fail_job(
    job_id: UUID,
    payload: JobFailure,
    attempt_id: UUID = Header(alias="X-MOSAIC-Attempt-ID"),
    worker: CurrentWorker = Depends(get_current_worker),
    db: Session = Depends(get_db),
):
    job, attempt = _active_attempt(db, job_id, worker, attempt_id)
    now = _now()
    attempt.status = "failed"
    attempt.completed_at = now
    attempt.error_code = payload.error_code
    if job.attempt_count >= MAX_ATTEMPTS:
        job.status = "dead_letter"
        job.completed_at = now
    else:
        # Backoff esponenziale: evita cicli di retry aggressivi quando un modulo
        # fallisce ripetutamente. Il tentativo resta tracciato in JobAttempt.
        retry_delay_seconds = _retry_delay_seconds(attempt.attempt_number)
        job.status = "queued"
        job.assigned_worker_id = None
        job.next_attempt_at = now + timedelta(seconds=retry_delay_seconds)
    worker.worker.status = "online"
    worker.worker.last_heartbeat_at = now
    _audit(db, worker, "worker.job.failed", job.id, {
        "attempt_number": attempt.attempt_number,
        "attempt_id": str(attempt.id),
        "error_code": payload.error_code,
        "terminal": job.status == "dead_letter",
        "retry_at": job.next_attempt_at.isoformat() if job.next_attempt_at else None,
    })
    db.commit()
    return {
        "job_id": str(job.id),
        "status": job.status,
        "next_attempt_at": job.next_attempt_at,
    }
