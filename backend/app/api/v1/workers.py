"""Provisioning e consultazione worker registrati."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.models import SecurityAuditEvent, Worker, WorkerCredential
from app.security.tokens import create_session_token, hash_session_token
from app.security.audit_chain import lock_installation_audit_chain


router = APIRouter(prefix="/api/v1/workers", tags=["Workers"])


class WorkerCreate(BaseModel):
    worker_name: str = Field(min_length=2, max_length=160)
    worker_version: str = Field(min_length=1, max_length=80)
    region: str = Field(min_length=2, max_length=80)
    capabilities: dict = Field(default_factory=dict)
    capacity_cpu: int = Field(default=1, ge=0, le=256)
    capacity_memory_mb: int = Field(default=512, ge=0, le=1_048_576)
    credential_ttl_days: int = Field(default=90, ge=1, le=365)


def _require_manager(actor: CurrentActor) -> None:
    if not actor.mfa_verified:
        raise HTTPException(status_code=403, detail="MFA richiesta per la gestione dei worker.")
    if not any(item.role_code.lower() in {"owner", "admin"} for item in actor.memberships):
        raise HTTPException(status_code=403, detail="Solo Owner o Admin possono gestire i worker.")



def _require_owner(actor: CurrentActor) -> None:
    if not actor.mfa_verified:
        raise HTTPException(status_code=403, detail="MFA richiesta per la quarantena dei worker.")
    if not any(item.role_code.lower() == "owner" and item.status == "active" for item in actor.memberships):
        raise HTTPException(status_code=403, detail="Solo un Owner attivo può modificare la quarantena.")


def _audit(db: Session, actor: CurrentActor, action: str, resource_id: str, details: dict) -> None:
    now = datetime.now(timezone.utc)
    lock_installation_audit_chain(db, actor.installation_id)
    previous = db.scalar(
        select(SecurityAuditEvent)
        .where(SecurityAuditEvent.installation_id == actor.installation_id)
        .order_by(SecurityAuditEvent.occurred_at.desc(), SecurityAuditEvent.id.desc())
        .limit(1)
        .with_for_update()
    )
    previous_hash = previous.event_hash if previous else None
    event_id = uuid4()
    body = {
        "event_id": str(event_id),
        "installation_id": str(actor.installation_id),
        "actor_type": "user",
        "actor_reference": str(actor.user_id),
        "action": action,
        "resource_type": "worker",
        "resource_id": resource_id,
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
        installation_id=actor.installation_id,
        actor_type="user",
        actor_reference=str(actor.user_id),
        action=action,
        resource_type="worker",
        resource_id=__import__("uuid").UUID(resource_id),
        result="success",
        reason=None,
        source="api",
        correlation_id=None,
        policy_version="worker-registry-1",
        occurred_at=now,
        previous_hash=previous_hash,
        event_hash=digest,
        details=details,
    ))


@router.post("", status_code=201)
def register_worker(
    payload: WorkerCreate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_manager(actor)
    capabilities = payload.capabilities
    if not isinstance(capabilities.get("capabilities", []), list):
        raise HTTPException(status_code=422, detail="capabilities.capabilities deve essere una lista.")
    max_classification = capabilities.get("max_classification", "internal")
    if max_classification not in {"public", "internal", "confidential", "highly_confidential"}:
        raise HTTPException(status_code=422, detail="max_classification non valida.")

    existing = db.scalar(
        select(Worker).where(
            Worker.installation_id == actor.installation_id,
            Worker.worker_name == payload.worker_name,
        )
    )
    if existing is not None:
        raise HTTPException(status_code=409, detail="Esiste già un worker con questo nome nell'installazione.")

    now = datetime.now(timezone.utc)
    raw_token = create_session_token()
    worker = Worker(
        id=uuid4(),
        installation_id=actor.installation_id,
        worker_name=payload.worker_name,
        worker_version=payload.worker_version,
        region=payload.region,
        status="registered",
        capabilities=capabilities,
        capacity_cpu=payload.capacity_cpu,
        capacity_memory_mb=payload.capacity_memory_mb,
        last_heartbeat_at=None,
        revoked_at=None,
    )
    db.add(worker)
    db.flush()
    credential = WorkerCredential(
        id=uuid4(),
        worker_id=worker.id,
        installation_id=actor.installation_id,
        token_hash=hash_session_token(raw_token),
        created_at=now,
        expires_at=now + timedelta(days=payload.credential_ttl_days),
        revoked_at=None,
    )
    db.add(credential)
    _audit(db, actor, "worker.registered", str(worker.id), {
        "worker_name": worker.worker_name,
        "worker_version": worker.worker_version,
        "region": worker.region,
        "capabilities": capabilities,
    })
    db.commit()
    return {
        "worker": {
            "id": str(worker.id),
            "name": worker.worker_name,
            "version": worker.worker_version,
            "region": worker.region,
            "status": worker.status,
        },
        "credential": {
            "token": raw_token,
            "expires_at": credential.expires_at,
            "warning": "Il token è mostrato una sola volta. Conservalo in un secret manager sul worker.",
        },
    }


@router.get("")
def list_workers(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_manager(actor)
    rows = db.scalars(
        select(Worker).where(
            Worker.installation_id == actor.installation_id
        ).order_by(Worker.created_at.desc())
    ).all()
    return [
        {
            "id": str(item.id),
            "name": item.worker_name,
            "version": item.worker_version,
            "region": item.region,
            "status": item.status,
            "capabilities": item.capabilities,
            "capacity_cpu": item.capacity_cpu,
            "capacity_memory_mb": item.capacity_memory_mb,
            "last_heartbeat_at": item.last_heartbeat_at,
            "revoked_at": item.revoked_at,
        }
        for item in rows
    ]


class WorkerCredentialRotation(BaseModel):
    credential_ttl_days: int = Field(default=90, ge=1, le=365)


@router.post("/{worker_id}/credentials/rotate")
def rotate_worker_credential(
    worker_id: str,
    payload: WorkerCredentialRotation,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Ruota la credenziale: revoca tutte le precedenti e mostra il nuovo token una volta."""
    _require_manager(actor)
    worker = db.scalar(
        select(Worker).where(
            Worker.id == worker_id,
            Worker.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if worker is None:
        raise HTTPException(status_code=404, detail="Worker non trovato.")
    if worker.status in {"revoked", "quarantined"} or worker.revoked_at is not None:
        raise HTTPException(status_code=409, detail="Worker revocato o in quarantena: non è possibile ruotare la credenziale.")
    now = datetime.now(timezone.utc)
    credentials = db.scalars(
        select(WorkerCredential).where(
            WorkerCredential.worker_id == worker.id,
            WorkerCredential.installation_id == actor.installation_id,
            WorkerCredential.revoked_at.is_(None),
        ).with_for_update()
    ).all()
    for credential in credentials:
        credential.revoked_at = now
    raw_token = create_session_token()
    replacement = WorkerCredential(
        id=uuid4(),
        worker_id=worker.id,
        installation_id=actor.installation_id,
        token_hash=hash_session_token(raw_token),
        created_at=now,
        expires_at=now + timedelta(days=payload.credential_ttl_days),
        revoked_at=None,
    )
    db.add(replacement)
    _audit(db, actor, "worker.credential.rotated", str(worker.id), {
        "revoked_credentials": len(credentials),
        "credential_ttl_days": payload.credential_ttl_days,
    })
    db.commit()
    return {
        "worker_id": str(worker.id),
        "revoked_credentials": len(credentials),
        "credential": {
            "token": raw_token,
            "expires_at": replacement.expires_at,
            "warning": "Il token è mostrato una sola volta. Aggiorna il secret manager del worker.",
        },
    }


@router.post("/{worker_id}/revoke")
def revoke_worker(
    worker_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_manager(actor)
    worker = db.scalar(
        select(Worker).where(
            Worker.id == worker_id,
            Worker.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if worker is None:
        raise HTTPException(status_code=404, detail="Worker non trovato.")
    now = datetime.now(timezone.utc)
    worker.status = "revoked"
    worker.revoked_at = now
    credentials = db.scalars(
        select(WorkerCredential).where(
            WorkerCredential.worker_id == worker.id,
            WorkerCredential.installation_id == actor.installation_id,
            WorkerCredential.revoked_at.is_(None),
        ).with_for_update()
    ).all()
    for credential in credentials:
        credential.revoked_at = now
    _audit(db, actor, "worker.revoked", str(worker.id), {"revoked_credentials": len(credentials)})
    db.commit()
    return {"worker_id": str(worker.id), "status": "revoked", "revoked_credentials": len(credentials)}



@router.post("/{worker_id}/quarantine")
def quarantine_worker(
    worker_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Isola un worker sospetto senza cancellare la sua identità o le prove."""
    _require_owner(actor)
    worker = db.scalar(
        select(Worker).where(
            Worker.id == worker_id,
            Worker.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if worker is None:
        raise HTTPException(status_code=404, detail="Worker non trovato.")
    if worker.status == "revoked" or worker.revoked_at is not None:
        raise HTTPException(status_code=409, detail="Un worker revocato non può essere messo in quarantena.")
    if worker.status == "quarantined":
        raise HTTPException(status_code=409, detail="Worker già in quarantena.")
    previous_status = worker.status
    worker.status = "quarantined"
    _audit(db, actor, "worker.quarantined", str(worker.id), {
        "previous_status": previous_status,
        "credentials_preserved_but_blocked": True,
    })
    db.commit()
    return {
        "worker_id": str(worker.id),
        "status": "quarantined",
        "credentials_revoked": False,
        "note": "Le credenziali sono conservate ma l'autenticazione worker le rifiuta finché dura la quarantena.",
    }


@router.post("/{worker_id}/release-quarantine")
def release_worker_quarantine(
    worker_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Rimuove la quarantena con controllo Owner+MFA; il worker deve poi inviare heartbeat."""
    _require_owner(actor)
    worker = db.scalar(
        select(Worker).where(
            Worker.id == worker_id,
            Worker.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if worker is None:
        raise HTTPException(status_code=404, detail="Worker non trovato.")
    if worker.status != "quarantined" or worker.revoked_at is not None:
        raise HTTPException(status_code=409, detail="Il worker non è in quarantena o è stato revocato.")
    worker.status = "registered"
    worker.last_heartbeat_at = None
    _audit(db, actor, "worker.quarantine.released", str(worker.id), {
        "requires_fresh_heartbeat": True,
    })
    db.commit()
    return {
        "worker_id": str(worker.id),
        "status": "registered",
        "requires_fresh_heartbeat": True,
    }
