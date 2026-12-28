"""Acquisizione, verifica integrità, provenienza e download delle evidenze.

Filesystem è previsto per sviluppo; il provider S3-compatible versionato è
supportato tramite configurazione. Object Lock/WORM e retention restano da
configurare e verificare sul provider, non sono simulati dall'API.
"""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
import logging
import os
import re
from pathlib import Path
from urllib.parse import quote
from uuid import UUID, uuid4
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field, field_validator
from fastapi.responses import Response, StreamingResponse
from sqlalchemy import select, text
from sqlalchemy.orm import Session, aliased

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.models import (
    CustodyEvent,
    Evidence,
    EvidenceAcquisition,
    EvidenceAnnotation,
    EvidenceFile,
    EvidenceTransformation,
    EvidenceStorageWriteIntent,
    EvidenceValidation,
)
from app.security.classification import level_name, most_restrictive
from app.security.security_audit import append_resource_access_event
from app.storage.evidence import get_evidence_storage
from app.security.authorization import (
    PolicyDecision,
    Principal,
    ResourceContext,
    evaluate,
)


router = APIRouter(tags=["Evidence"])
MAX_UPLOAD_BYTES = 25 * 1024 * 1024
CHUNK_BYTES = 1024 * 1024


class EvidenceTransformRequest(BaseModel):
    tool_name: str = Field(min_length=1, max_length=120)
    configuration: dict
    notes: str = Field(default="", max_length=5000)


class EvidenceStorageRecoveryRequest(BaseModel):
    storage_version_id: str | None = Field(default=None, max_length=1024)
    confirmation: Literal["ADOPT_VERIFIED_ORPHAN"]
    notes: str = Field(min_length=10, max_length=2000)

    @field_validator("storage_version_id")
    @classmethod
    def validate_storage_version_id(cls, value):
        if value is not None and (
            not value.strip()
            or any(ord(character) < 32 or ord(character) == 127 for character in value)
        ):
            raise ValueError("storage_version_id non valido.")
        return value.strip() if value is not None else None

    @field_validator("notes")
    @classmethod
    def validate_recovery_notes(cls, value):
        normalized = value.strip()
        if len(normalized) < 10:
            raise ValueError("La motivazione deve contenere almeno 10 caratteri non vuoti.")
        return normalized




def _now() -> datetime:
    return datetime.now(timezone.utc)


logger = logging.getLogger(__name__)


def _staging_path(file_id: UUID) -> Path:
    configured = os.environ.get("MOSAIC_EVIDENCE_STAGING_DIR", "").strip()
    root = Path(configured) if configured else Path(os.environ.get("TMPDIR", "/tmp")) / "mosaic-evidence-staging"
    root.mkdir(parents=True, exist_ok=True)
    return root / f"{file_id}.uploading"


def _storage_or_503(backend_name: str | None = None):
    try:
        return get_evidence_storage(backend_name)
    except Exception as exc:
        logger.exception("Configurazione/provider storage evidenze non disponibile")
        raise HTTPException(
            status_code=503,
            detail="Storage evidenze non configurato o non disponibile.",
        ) from exc


def _require_storage_recovery_owner(actor: CurrentActor) -> None:
    if not actor.mfa_verified:
        raise HTTPException(status_code=403, detail="MFA richiesta per il recupero dei file orfani.")
    if not any(
        item.role_code.lower() == "owner" and item.status == "active"
        for item in actor.memberships
    ):
        raise HTTPException(status_code=403, detail="Solo un Owner attivo può recuperare file orfani.")


def _verify_storage_intent_transform(intent: EvidenceStorageWriteIntent) -> None:
    """Fail closed se l'intento non descrive l'unico runner builtin attualmente recuperabile."""
    from app.evidence_transform_runner import TEXT_NORMALIZE_TOOL, TEXT_NORMALIZE_VERSION

    if (
        intent.tool_name != TEXT_NORMALIZE_TOOL
        or intent.tool_version != TEXT_NORMALIZE_VERSION
        or intent.execution_attestation != "docker_allowlisted_no_network_readonly_root"
        or not re.fullmatch(r"sha256:[a-f0-9]{64}", intent.runner_image_digest or "")
        or not re.fullmatch(r"[a-f0-9]{64}", intent.configuration_sha256 or "")
    ):
        raise HTTPException(
            status_code=409,
            detail="L'intento non corrisponde a una trasformazione builtin verificabile.",
        )


def _verify_storage_object_content(
    storage,
    *,
    storage_backend: str,
    storage_key: str,
    expected_sha256: str,
    expected_size_bytes: int,
    version_id: str | None,
    reference_id: str,
) -> dict:
    if (
        not isinstance(expected_size_bytes, int)
        or expected_size_bytes < 0
        or expected_size_bytes > MAX_UPLOAD_BYTES
        or not re.fullmatch(r"[a-f0-9]{64}", expected_sha256 or "")
    ):
        raise HTTPException(status_code=409, detail="Metadati attesi dell'oggetto non validi o oltre il limite consentito.")
    if storage_backend == "filesystem" and version_id is not None:
        raise HTTPException(status_code=422, detail="Il filesystem non supporta version ID.")
    if storage_backend == "s3" and (
        not version_id or not version_id.strip() or version_id.strip().lower() == "null"
    ):
        raise HTTPException(status_code=422, detail="Per S3 è obbligatorio il VersionId esatto.")
    exact_version_id = version_id.strip() if version_id is not None else None
    try:
        if not storage.exists(storage_key, exact_version_id):
            raise HTTPException(status_code=409, detail="L'oggetto indicato non è presente nello storage.")
        digest = sha256()
        total_size = 0
        for chunk in storage.iter_chunks(
            storage_key,
            exact_version_id,
            chunk_bytes=CHUNK_BYTES,
        ):
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise TypeError("Lo storage provider deve restituire chunk binari.")
            total_size += len(chunk)
            if total_size > expected_size_bytes:
                raise HTTPException(status_code=409, detail="L'oggetto supera la dimensione prevista.")
            digest.update(chunk)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Verifica del contenuto storage fallita per %s", reference_id)
        raise HTTPException(status_code=503, detail="Impossibile verificare il contenuto nello storage.") from exc

    actual_hash = digest.hexdigest()
    if total_size != expected_size_bytes or actual_hash != expected_sha256:
        raise HTTPException(
            status_code=409,
            detail={
                "message": "Il contenuto non corrisponde ai metadati attesi; registrazione rifiutata.",
                "expected_sha256": expected_sha256,
                "actual_sha256": actual_hash,
                "expected_size_bytes": expected_size_bytes,
                "actual_size_bytes": total_size,
            },
        )
    return {"sha256": actual_hash, "size_bytes": total_size}


def _verify_storage_intent_object(storage, intent: EvidenceStorageWriteIntent, version_id: str | None) -> dict:
    return _verify_storage_object_content(
        storage,
        storage_backend=intent.storage_backend,
        storage_key=intent.storage_key,
        expected_sha256=intent.expected_sha256,
        expected_size_bytes=intent.expected_size_bytes,
        version_id=version_id,
        reference_id=f"write intent {intent.id}",
    )

def _verify_stored_file_integrity(storage, evidence_file: EvidenceFile) -> None:
    """Ricalcola SHA-256 e dimensione dei byte sorgente prima di creare un derivato."""
    expected_hash = (evidence_file.content_hash or "").lower()
    expected_size = evidence_file.size_bytes
    if (
        evidence_file.hash_algorithm.lower() != "sha256"
        or not re.fullmatch(r"[a-f0-9]{64}", expected_hash)
        or not isinstance(expected_size, int)
        or expected_size < 0
    ):
        raise HTTPException(
            status_code=409,
            detail="Metadati di integrità del file sorgente non validi.",
        )

    digest = sha256()
    actual_size = 0
    try:
        for chunk in storage.iter_chunks(
            evidence_file.storage_key,
            evidence_file.storage_version_id,
            chunk_bytes=CHUNK_BYTES,
        ):
            actual_size += len(chunk)
            if actual_size > expected_size:
                raise HTTPException(
                    status_code=409,
                    detail="Dimensione del file sorgente diversa da quella registrata.",
                )
            digest.update(chunk)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception(
            "Lettura per verifica integrità fallita per evidence file %s",
            evidence_file.id,
        )
        raise HTTPException(
            status_code=503,
            detail="Impossibile verificare l'integrità del file sorgente nello storage.",
        ) from exc

    if actual_size != expected_size or digest.hexdigest() != expected_hash:
        raise HTTPException(
            status_code=409,
            detail="Integrità del file sorgente non verificata: SHA-256 o dimensione non corrispondente.",
        )



def _read_verified_evidence_file(storage, evidence_file: EvidenceFile) -> bytes:
    """Legge una versione esatta e ne verifica dimensione e SHA-256 prima del download."""
    expected_hash = (evidence_file.content_hash or "").lower()
    expected_size = evidence_file.size_bytes
    if (
        (evidence_file.hash_algorithm or "").lower() != "sha256"
        or not re.fullmatch(r"[a-f0-9]{64}", expected_hash)
        or not isinstance(expected_size, int)
        or expected_size < 0
        or expected_size > MAX_UPLOAD_BYTES
    ):
        raise HTTPException(
            status_code=409,
            detail="Metadati di integrità o dimensione del file non validi: download bloccato.",
        )

    try:
        if not storage.exists(evidence_file.storage_key, evidence_file.storage_version_id):
            raise HTTPException(status_code=404, detail="File non presente nello storage.")
        digest = sha256()
        chunks: list[bytes] = []
        total_size = 0
        for chunk in storage.iter_chunks(
            evidence_file.storage_key,
            evidence_file.storage_version_id,
            chunk_bytes=CHUNK_BYTES,
        ):
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise TypeError("Lo storage provider deve restituire chunk binari.")
            value = bytes(chunk)
            total_size += len(value)
            if total_size > expected_size or total_size > MAX_UPLOAD_BYTES:
                raise HTTPException(
                    status_code=409,
                    detail="Dimensione del file diversa da quella registrata: download bloccato.",
                )
            digest.update(value)
            chunks.append(value)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Verifica del download fallita per evidence file %s", evidence_file.id)
        raise HTTPException(
            status_code=503,
            detail="Impossibile verificare il contenuto del file nello storage.",
        ) from exc

    if total_size != expected_size or digest.hexdigest() != expected_hash:
        raise HTTPException(
            status_code=409,
            detail="Integrità del file non verificata: SHA-256 o dimensione non corrispondente; download bloccato.",
        )
    return b"".join(chunks)

def _custody_chain_tip_statement(evidence: Evidence):
    """Seleziona la foglia della catena, indipendentemente da timestamp e UUID."""
    successor = aliased(CustodyEvent)
    return (
        select(CustodyEvent)
        .where(
            CustodyEvent.evidence_id == evidence.id,
            CustodyEvent.installation_id == evidence.installation_id,
            ~select(successor.id)
            .where(
                successor.evidence_id == CustodyEvent.evidence_id,
                successor.installation_id == CustodyEvent.installation_id,
                successor.previous_hash == CustodyEvent.event_hash,
            )
            .exists(),
        )
        .with_for_update()
    )


def _custody_event(
    db: Session,
    evidence: Evidence,
    actor_id: str,
    event_type: str,
    details: dict,
) -> None:
    # Serializza gli eventi della stessa evidenza prima di calcolare l'hash chain.
    db.scalar(
        select(Evidence)
        .where(Evidence.id == evidence.id)
        .with_for_update()
    )
    existing_events = db.scalars(
        select(CustodyEvent).where(
            CustodyEvent.evidence_id == evidence.id,
            CustodyEvent.installation_id == evidence.installation_id,
        )
    ).all()
    ordered_events, links_valid = _order_custody_events(existing_events)
    if not links_valid or not _custody_chain_integrity(ordered_events, evidence.id):
        raise RuntimeError("Custody chain integrity check failed; refusing to append an event.")
    previous = ordered_events[-1] if ordered_events else None
    now = _now()
    previous_hash = previous.event_hash if previous else None
    event_id = uuid4()
    body = {
        "event_id": str(event_id),
        "evidence_id": str(evidence.id),
        "actor_reference": actor_id,
        "event_type": event_type,
        "details": details,
        "occurred_at": now.isoformat(),
        "previous_hash": previous_hash,
    }
    digest = sha256(
        (previous_hash or "").encode("ascii")
        + json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    db.add(CustodyEvent(
        id=event_id,
        evidence_id=evidence.id,
        installation_id=evidence.installation_id,
        actor_type="user",
        actor_reference=actor_id,
        event_type=event_type,
        occurred_at=now,
        details=details,
        previous_hash=previous_hash,
        event_hash=digest,
    ))


def _evidence_context(db: Session, actor: CurrentActor, evidence_id: str, action: str) -> Evidence:
    evidence = db.scalar(
        select(Evidence).where(
            Evidence.id == evidence_id,
            Evidence.installation_id == actor.installation_id,
        )
    )
    if evidence is None:
        raise HTTPException(status_code=404, detail="Evidenza non trovata.")
    from app.models import Investigation
    investigation = db.get(Investigation, evidence.investigation_id)
    if investigation is None or investigation.installation_id != actor.installation_id:
        raise HTTPException(status_code=404, detail="Evidenza non trovata.")

    # La classificazione effettiva non può essere inferiore a quella dell'indagine.
    effective_classification = level_name(
        most_restrictive(evidence.classification_level, investigation.classification_level)
    )

    # Riutilizza la decisione completa dell'indagine: include membership diretta,
    # grant team e condivisione esplicita cross-organizzazione, senza scorciatoie.
    from app.api.v1.investigations import _authorized_investigation
    from app.models import InvestigationOrganizationShare, Membership

    _, participant = _authorized_investigation(
        db, actor, str(evidence.investigation_id), action
    )
    now = _now()
    organization_membership = next(
        (
            item for item in actor.memberships
            if item.organization_id == evidence.organization_id
            and item.status == "active"
            and (item.expires_at is None or item.expires_at > now)
        ),
        None,
    )
    effective_clearance = (
        organization_membership.clearance_level if organization_membership is not None else None
    )
    if effective_clearance is None:
        shared_clearance = db.execute(
            select(Membership.clearance_level)
            .join(
                InvestigationOrganizationShare,
                (InvestigationOrganizationShare.destination_organization_id == Membership.organization_id)
                & (InvestigationOrganizationShare.installation_id == Membership.installation_id),
            )
            .where(
                InvestigationOrganizationShare.investigation_id == evidence.investigation_id,
                InvestigationOrganizationShare.source_organization_id == evidence.organization_id,
                InvestigationOrganizationShare.installation_id == actor.installation_id,
                InvestigationOrganizationShare.status == "active",
                (InvestigationOrganizationShare.expires_at.is_(None))
                | (InvestigationOrganizationShare.expires_at > now),
                Membership.user_id == actor.user_id,
                Membership.status == "active",
                (Membership.expires_at.is_(None)) | (Membership.expires_at > now),
            )
            .limit(1)
        ).scalar_one_or_none()
        effective_clearance = shared_clearance
    if effective_clearance is None:
        raise HTTPException(status_code=404, detail="Evidenza non trovata.")
    principal = Principal(
        user_id=actor.user_id,
        installation_id=actor.installation_id,
        organization_ids=frozenset(item.organization_id for item in actor.memberships)
        | {evidence.organization_id},
        investigation_roles=frozenset({participant.role_code}),
        active=True,
        mfa_verified=actor.mfa_verified,
        clearance=effective_clearance,
    )
    resource = ResourceContext(
        installation_id=evidence.installation_id,
        organization_id=evidence.organization_id,
        resource_type="evidence",
        resource_id=evidence.id,
        classification_level=effective_classification,
        owner_user_id=None,
        investigation_id=evidence.investigation_id,
    )
    result = evaluate(principal, resource, action, now=now)
    if result.decision == PolicyDecision.INDETERMINATE:
        raise HTTPException(status_code=503, detail="Decisione autorizzativa non determinabile.")
    if result.decision != PolicyDecision.ALLOW:
        raise HTTPException(status_code=403, detail="Operazione non autorizzata.")
    return evidence


@router.post("/api/v1/investigations/{investigation_id}/evidence", status_code=201)
async def upload_evidence(
    investigation_id: str,
    file: UploadFile = File(...),
    notes: str = Form(default="", max_length=5000),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    from app.api.v1.investigations import _authorized_investigation

    investigation, _ = _authorized_investigation(db, actor, investigation_id, "evidence.upload")
    original_name = (file.filename or "evidence.bin").replace("\\", "/").split("/")[-1]
    if not original_name or len(original_name) > 255:
        raise HTTPException(status_code=400, detail="Nome file non valido.")

    if any(ord(character) < 32 or ord(character) == 127 for character in original_name):
        raise HTTPException(status_code=400, detail="Il nome file contiene caratteri di controllo.")

    evidence_id = uuid4()
    acquisition_id = uuid4()
    file_id = uuid4()
    now = _now()
    storage_key = f"{actor.installation_id}/{investigation.id}/{file_id}.bin"
    temporary_path = _staging_path(file_id)
    storage = _storage_or_503()
    stored_object = None
    digest = sha256()
    size = 0

    try:
        with temporary_path.open("xb") as destination:
            while chunk := await file.read(CHUNK_BYTES):
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="Il file supera il limite di 25 MB.")
                digest.update(chunk)
                destination.write(chunk)
            destination.flush()
            os.fsync(destination.fileno())

        try:
            stored_object = storage.store_file(
                temporary_path,
                storage_key,
                content_type=file.content_type,
                sha256_hex=digest.hexdigest(),
            )
        except Exception as exc:
            logger.exception("Upload storage fallito per evidence file %s", file_id)
            raise HTTPException(
                status_code=503,
                detail="Storage evidenze temporaneamente non disponibile.",
            ) from exc

        # Verifica i byte realmente persistiti prima di creare il record
        # dell'originale: il digest dello staging non prova quello dello storage.
        _verify_storage_object_content(
            storage,
            storage_backend=storage.backend_name,
            storage_key=storage_key,
            expected_sha256=digest.hexdigest(),
            expected_size_bytes=size,
            version_id=stored_object.version_id,
            reference_id=f"original evidence {file_id}",
        )

        record = Evidence(
            id=evidence_id,
            investigation_id=investigation.id,
            organization_id=investigation.organization_id,
            installation_id=actor.installation_id,
            title=original_name,
            description=notes,
            status="acquired",
            classification_level=investigation.classification_level,
            version=1,
        )
        db.add(record)
        db.flush()
        db.add(EvidenceAcquisition(
            id=acquisition_id,
            evidence_id=evidence_id,
            installation_id=actor.installation_id,
            source_name="manual_upload",
            method="desktop_or_web_upload",
            acquired_at=now,
            status="completed",
            parameters={},
        ))
        db.add(EvidenceFile(
            id=file_id,
            evidence_id=evidence_id,
            acquisition_id=acquisition_id,
            installation_id=actor.installation_id,
            original_file_id=None,
            file_role="original",
            version=1,
            storage_key=storage_key,
            storage_backend=storage.backend_name,
            storage_version_id=stored_object.version_id,
            original_filename=original_name,
            media_type=file.content_type,
            size_bytes=size,
            content_hash=digest.hexdigest(),
            hash_algorithm="sha256",
            created_at=now,
        ))
        _custody_event(db, record, str(actor.user_id), "evidence_acquired", {
            "source": "manual_upload",
            "filename": original_name,
            "size_bytes": size,
            "hash_algorithm": "sha256",
            "content_hash": digest.hexdigest(),
            "storage_backend": storage.backend_name,
            "storage_version_id": stored_object.version_id,
        })
        db.commit()
    except Exception:
        temporary_path.unlink(missing_ok=True)
        if stored_object is not None:
            # Il ruolo runtime non dispone di DeleteObjectVersion: gli oggetti
            # senza record DB vanno riconciliati da un processo amministrativo
            # separato, non cancellati dall'API che gestisce le evidenze.
            logger.error(
                "Evidence object uploaded but DB transaction failed; reconciliation required: backend=%s key=%s version_id=%s",
                storage.backend_name,
                storage_key,
                stored_object.version_id,
            )
        raise
    finally:
        temporary_path.unlink(missing_ok=True)
        await file.close()

    return {
        "id": str(evidence_id),
        "investigation_id": str(investigation.id),
        "filename": original_name,
        "size_bytes": size,
        "sha256": digest.hexdigest(),
        "status": "acquired",
        "classification_level": investigation.classification_level,
    }


@router.post(
    "/api/v1/evidence/{evidence_id}/files/{source_file_id}/derivatives",
    status_code=201,
)
async def create_evidence_derivative(
    evidence_id: str,
    source_file_id: str,
    file: UploadFile = File(...),
    tool_name: str = Form(..., min_length=1, max_length=120),
    tool_version: str = Form(..., min_length=1, max_length=80),
    configuration_sha256: str = Form(..., min_length=64, max_length=64),
    notes: str = Form(default="", max_length=5000),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Registra un output derivato fornito dall'analista, senza modificare l'originale.

    L'API conserva la relazione di lineage e i metadati dichiarati; non esegue
    né certifica autonomamente il programma di trasformazione indicato.
    """
    evidence = _evidence_context(db, actor, evidence_id, "evidence.upload")
    source = db.scalar(
        select(EvidenceFile).where(
            EvidenceFile.id == source_file_id,
            EvidenceFile.evidence_id == evidence.id,
            EvidenceFile.installation_id == actor.installation_id,
        )
    )
    if source is None:
        raise HTTPException(status_code=404, detail="File sorgente non trovato.")
    if source.file_role not in {"original", "normalized", "derivative"}:
        raise HTTPException(status_code=409, detail="Ruolo del file sorgente non valido.")
    root_original_id = source.id if source.file_role == "original" else source.original_file_id
    if root_original_id is None:
        raise HTTPException(status_code=409, detail="Lineage del file sorgente incompleta.")
    if source.hash_algorithm.lower() != "sha256" or not re.fullmatch(
        r"[a-fA-F0-9]{64}", source.content_hash or ""
    ):
        raise HTTPException(status_code=409, detail="Hash SHA-256 del sorgente non valido.")
    if not tool_name.strip() or not tool_version.strip():
        raise HTTPException(status_code=422, detail="Nome e versione dello strumento sono obbligatori.")
    source_storage = _storage_or_503(source.storage_backend)
    try:
        if not source_storage.exists(source.storage_key, source.storage_version_id):
            raise HTTPException(status_code=409, detail="Il file sorgente non è presente nello storage.")
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Verifica del file sorgente fallita per %s", source.id)
        raise HTTPException(status_code=503, detail="Storage sorgente temporaneamente non disponibile.") from exc
    _verify_stored_file_integrity(source_storage, source)
    if not re.fullmatch(r"[a-fA-F0-9]{64}", configuration_sha256):
        raise HTTPException(status_code=422, detail="configuration_sha256 deve essere SHA-256 esadecimale.")
    original_name = (file.filename or "derivative.bin").replace("\\", "/").split("/")[-1]
    if not original_name or len(original_name) > 255 or any(
        ord(character) < 32 or ord(character) == 127 for character in original_name
    ):
        raise HTTPException(status_code=400, detail="Nome file derivato non valido.")

    derivative_id = uuid4()
    now = _now()
    storage_key = f"{actor.installation_id}/{evidence.investigation_id}/{derivative_id}.bin"
    temporary_path = _staging_path(derivative_id)
    storage = _storage_or_503(source.storage_backend)
    stored_object = None
    digest = sha256()
    size = 0

    try:
        with temporary_path.open("xb") as destination:
            while chunk := await file.read(CHUNK_BYTES):
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="Il file derivato supera il limite di 25 MB.")
                digest.update(chunk)
                destination.write(chunk)
            destination.flush()
            os.fsync(destination.fileno())
        try:
            stored_object = storage.store_file(
                temporary_path,
                storage_key,
                content_type=file.content_type,
                sha256_hex=digest.hexdigest(),
            )
        except Exception as exc:
            logger.exception("Storage del derivato fallito per evidence file %s", derivative_id)
            raise HTTPException(status_code=503, detail="Storage evidenze temporaneamente non disponibile.") from exc

        # Verifica i byte realmente persistiti, usando il VersionId restituito
        # dal provider; nessun record viene creato se lo storage non coincide.
        verified_output = _verify_storage_object_content(
            storage,
            storage_backend=storage.backend_name,
            storage_key=storage_key,
            expected_sha256=digest.hexdigest(),
            expected_size_bytes=size,
            version_id=stored_object.version_id,
            reference_id=f"manual derivative {derivative_id}",
        )

        db.scalar(
            select(Evidence).where(
                Evidence.id == evidence.id,
                Evidence.installation_id == actor.installation_id,
            ).with_for_update()
        )
        previous_versions = db.scalars(
            select(EvidenceFile).where(
                EvidenceFile.evidence_id == evidence.id,
                EvidenceFile.installation_id == actor.installation_id,
                EvidenceFile.file_role == "derivative",
            )
        ).all()
        next_version = max((item.version for item in previous_versions), default=0) + 1
        db.add(EvidenceFile(
            id=derivative_id,
            evidence_id=evidence.id,
            acquisition_id=source.acquisition_id,
            installation_id=actor.installation_id,
            original_file_id=root_original_id,
            file_role="derivative",
            version=next_version,
            storage_key=storage_key,
            storage_backend=storage.backend_name,
            storage_version_id=stored_object.version_id,
            original_filename=original_name,
            media_type=file.content_type,
            size_bytes=size,
            content_hash=verified_output["sha256"],
            hash_algorithm="sha256",
            created_at=now,
        ))
        db.flush()
        db.add(EvidenceTransformation(
            evidence_id=evidence.id,
            installation_id=actor.installation_id,
            input_file_id=source.id,
            output_file_id=derivative_id,
            tool_name=tool_name.strip(),
            tool_version=tool_version.strip(),
            configuration_sha256=configuration_sha256.lower(),
            notes=notes.strip(),
            actor_reference=str(actor.user_id),
            created_at=now,
        ))
        _custody_event(db, evidence, str(actor.user_id), "evidence_derivative_created", {
            "source_file_id": str(source.id),
            "source_sha256": source.content_hash.lower(),
            "derivative_file_id": str(derivative_id),
            "derivative_sha256": verified_output["sha256"],
            "derivative_size_bytes": verified_output["size_bytes"],
            "tool_name": tool_name.strip(),
            "tool_version": tool_version.strip(),
            "configuration_sha256": configuration_sha256.lower(),
            "notes": notes.strip(),
            "transformation_execution": "externally_performed_and_actor_declared",
        })
        append_resource_access_event(
            db,
            installation_id=actor.installation_id,
            actor_user_id=actor.user_id,
            action="evidence.derivative.create",
            resource_type="evidence",
            resource_id=evidence.id,
            details={
                "source_file_id": str(source.id),
                "derivative_file_id": str(derivative_id),
                "source_sha256": source.content_hash.lower(),
                "derivative_sha256": digest.hexdigest(),
                "tool_name": tool_name.strip(),
                "tool_version": tool_version.strip(),
                "configuration_sha256": configuration_sha256.lower(),
            },
        )
        db.commit()
    except Exception:
        db.rollback()
        temporary_path.unlink(missing_ok=True)
        if stored_object is not None:
            logger.error(
                "Derivative object uploaded but DB transaction failed; reconciliation required: backend=%s key=%s version_id=%s",
                storage.backend_name, storage_key, stored_object.version_id,
            )
        raise
    finally:
        temporary_path.unlink(missing_ok=True)
        await file.close()

    return {
        "id": str(derivative_id),
        "evidence_id": str(evidence.id),
        "source_file_id": str(source.id),
        "file_role": "derivative",
        "version": next_version,
        "filename": original_name,
        "size_bytes": verified_output["size_bytes"],
        "sha256": verified_output["sha256"],
        "tool_name": tool_name.strip(),
        "tool_version": tool_version.strip(),
        "configuration_sha256": configuration_sha256.lower(),
        "transformation_execution": "externally_performed_and_actor_declared",
    }



@router.get("/api/v1/evidence/storage-write-intents/recovery-candidates")
def list_evidence_storage_recovery_candidates(
    limit: int = Query(default=50, ge=1, le=100),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Elenca intenti non ancora adottati visibili all'Owner; non ispeziona né muta lo storage."""
    _require_storage_recovery_owner(actor)
    rows = db.scalars(
        select(EvidenceStorageWriteIntent)
        .outerjoin(
            EvidenceFile,
            EvidenceFile.id == EvidenceStorageWriteIntent.output_file_id,
        )
        .where(
            EvidenceStorageWriteIntent.installation_id == actor.installation_id,
            EvidenceFile.id.is_(None),
        )
        .order_by(
            EvidenceStorageWriteIntent.created_at.desc(),
            EvidenceStorageWriteIntent.id.desc(),
        )
        .limit(limit)
    ).all()

    candidates = []
    for intent in rows:
        try:
            _evidence_context(db, actor, str(intent.evidence_id), "evidence.upload")
        except HTTPException as exc:
            if exc.status_code in {403, 404}:
                continue
            raise
        candidates.append({
            "intent_id": str(intent.id),
            "evidence_id": str(intent.evidence_id),
            "source_file_id": str(intent.source_file_id),
            "output_file_id": str(intent.output_file_id),
            "storage_backend": intent.storage_backend,
            "storage_key": intent.storage_key,
            "expected_sha256": intent.expected_sha256,
            "expected_size_bytes": intent.expected_size_bytes,
            "tool_name": intent.tool_name,
            "tool_version": intent.tool_version,
            "created_at": intent.created_at,
            "status": "requires_manual_storage_verification",
        })
    return {
        "installation_id": str(actor.installation_id),
        "count": len(candidates),
        "read_only": True,
        "candidates": candidates,
    }


@router.post(
    "/api/v1/evidence/storage-write-intents/{intent_id}/recover",
    status_code=201,
)
def recover_evidence_storage_write_intent(
    intent_id: UUID,
    payload: EvidenceStorageRecoveryRequest,
    response: Response,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Adotta manualmente un oggetto orfano solo dopo verifica completa del contenuto."""
    _require_storage_recovery_owner(actor)
    intent = db.scalar(
        select(EvidenceStorageWriteIntent).where(
            EvidenceStorageWriteIntent.id == intent_id,
            EvidenceStorageWriteIntent.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if intent is None:
        raise HTTPException(status_code=404, detail="Intento di scrittura non trovato.")

    evidence = _evidence_context(db, actor, str(intent.evidence_id), "evidence.upload")
    expected_storage_key = (
        f"{actor.installation_id}/{evidence.investigation_id}/{intent.output_file_id}.bin"
    )
    if intent.storage_key != expected_storage_key:
        raise HTTPException(status_code=409, detail="Storage key dell'intento non conforme al percorso tenant previsto.")
    source = db.scalar(
        select(EvidenceFile).where(
            EvidenceFile.id == intent.source_file_id,
            EvidenceFile.evidence_id == evidence.id,
            EvidenceFile.installation_id == actor.installation_id,
        )
    )
    if source is None:
        raise HTTPException(status_code=409, detail="Il file sorgente dell'intento non è più disponibile.")
    if source.storage_backend != intent.storage_backend:
        raise HTTPException(status_code=409, detail="Provider sorgente e intento non coerenti.")
    _verify_storage_intent_transform(intent)
    if source.file_role not in {"original", "normalized", "derivative"}:
        raise HTTPException(status_code=409, detail="Ruolo del file sorgente non valido.")
    root_original_id = source.id if source.file_role == "original" else source.original_file_id
    if root_original_id is None:
        raise HTTPException(status_code=409, detail="Lineage del file sorgente incompleta.")

    existing_output = db.scalar(
        select(EvidenceFile).where(
            EvidenceFile.id == intent.output_file_id,
            EvidenceFile.installation_id == actor.installation_id,
        )
    )
    existing_transformation = db.scalar(
        select(EvidenceTransformation).where(
            EvidenceTransformation.write_intent_id == intent.id,
            EvidenceTransformation.installation_id == actor.installation_id,
        )
    )
    if existing_output is not None or existing_transformation is not None:
        if existing_output is None or existing_transformation is None:
            raise HTTPException(status_code=409, detail="L'intento risulta adottato solo parzialmente; revisione amministrativa necessaria.")
        expected_file_fields = (
            existing_output.evidence_id == evidence.id
            and existing_output.original_file_id == root_original_id
            and existing_output.storage_backend == intent.storage_backend
            and existing_output.storage_key == intent.storage_key
            and existing_output.storage_version_id == payload.storage_version_id
            and existing_output.content_hash == intent.expected_sha256
            and existing_output.size_bytes == intent.expected_size_bytes
            and existing_output.file_role == "derivative"
        )
        expected_transformation_fields = (
            existing_transformation.evidence_id == evidence.id
            and existing_transformation.input_file_id == source.id
            and existing_transformation.output_file_id == intent.output_file_id
            and existing_transformation.tool_name == intent.tool_name
            and existing_transformation.tool_version == intent.tool_version
            and existing_transformation.configuration_sha256 == intent.configuration_sha256
            and existing_transformation.execution_attestation == intent.execution_attestation
            and existing_transformation.runner_image_digest == intent.runner_image_digest
        )
        if not (expected_file_fields and expected_transformation_fields):
            raise HTTPException(status_code=409, detail="I record associati all'intento non corrispondono: recupero bloccato.")
        storage = _storage_or_503(intent.storage_backend)
        _verify_stored_file_integrity(storage, source)
        verified_existing = _verify_storage_intent_object(
            storage,
            intent,
            payload.storage_version_id,
        )
        if (
            verified_existing["sha256"] != existing_output.content_hash
            or verified_existing["size_bytes"] != existing_output.size_bytes
        ):
            raise HTTPException(status_code=409, detail="Il file già adottato non supera la verifica d'integrità.")
        custody_events = db.scalars(
            select(CustodyEvent).where(
                CustodyEvent.evidence_id == evidence.id,
                CustodyEvent.installation_id == actor.installation_id,
            )
        ).all()
        expected_custody_details = {
            "source_file_id": str(source.id),
            "source_sha256": source.content_hash.lower(),
            "storage_backend": intent.storage_backend,
            "storage_key": intent.storage_key,
            "storage_version_id": payload.storage_version_id,
            "sha256": intent.expected_sha256,
            "size_bytes": intent.expected_size_bytes,
            "tool_name": intent.tool_name,
            "tool_version": intent.tool_version,
            "configuration_sha256": intent.configuration_sha256,
            "execution_attestation": intent.execution_attestation,
            "runner_image_digest": intent.runner_image_digest,
            "recovery_method": "manual_owner_adoption_after_digest_and_size_verification",
        }
        if not _verify_recovery_custody_record(
            custody_events,
            evidence.id,
            intent.id,
            existing_output.id,
            expected_custody_details,
        ):
            raise HTTPException(
                status_code=409,
                detail="La catena di custodia non documenta in modo integro questo intento; revisione amministrativa necessaria.",
            )
        response.status_code = 200
        return {
            "id": str(existing_output.id),
            "evidence_id": str(existing_output.evidence_id),
            "source_file_id": str(source.id),
            "write_intent_id": str(intent.id),
            "file_role": "derivative",
            "version": existing_output.version,
            "storage_backend": existing_output.storage_backend,
            "storage_key": existing_output.storage_key,
            "storage_version_id": existing_output.storage_version_id,
            "sha256": verified_existing["sha256"],
            "size_bytes": verified_existing["size_bytes"],
            "recovered": True,
            "idempotent_replay": True,
        }

    storage = _storage_or_503(intent.storage_backend)
    _verify_stored_file_integrity(storage, source)
    verified = _verify_storage_intent_object(
        storage,
        intent,
        payload.storage_version_id,
    )

    # Lock condiviso con gli endpoint di creazione derivati: evita versioni duplicate.
    db.scalar(
        select(Evidence).where(
            Evidence.id == evidence.id,
            Evidence.installation_id == actor.installation_id,
        ).with_for_update()
    )
    duplicate_storage_reference = db.scalar(
        select(EvidenceFile.id).where(
            EvidenceFile.storage_backend == intent.storage_backend,
            EvidenceFile.storage_key == intent.storage_key,
            EvidenceFile.storage_version_id == payload.storage_version_id,
        )
    )
    if duplicate_storage_reference is not None:
        raise HTTPException(status_code=409, detail="Questa versione storage è già referenziata da un file evidenza.")

    derivative_versions = db.scalars(
        select(EvidenceFile.version).where(
            EvidenceFile.evidence_id == evidence.id,
            EvidenceFile.installation_id == actor.installation_id,
            EvidenceFile.file_role == "derivative",
        )
    ).all()
    next_version = max(derivative_versions, default=0) + 1
    now = _now()
    filename = f"{Path(source.original_filename).stem[:220] or 'evidence'}.normalized.txt"
    recovery_note = payload.notes.strip()

    try:
        db.add(EvidenceFile(
            id=intent.output_file_id,
            evidence_id=evidence.id,
            acquisition_id=source.acquisition_id,
            installation_id=actor.installation_id,
            original_file_id=root_original_id,
            file_role="derivative",
            version=next_version,
            storage_key=intent.storage_key,
            storage_backend=intent.storage_backend,
            storage_version_id=payload.storage_version_id,
            original_filename=filename,
            media_type="text/plain; charset=utf-8",
            size_bytes=verified["size_bytes"],
            content_hash=verified["sha256"],
            hash_algorithm="sha256",
            created_at=now,
        ))
        db.flush()
        db.add(EvidenceTransformation(
            evidence_id=evidence.id,
            installation_id=actor.installation_id,
            input_file_id=source.id,
            output_file_id=intent.output_file_id,
            tool_name=intent.tool_name,
            tool_version=intent.tool_version,
            configuration_sha256=intent.configuration_sha256,
            execution_attestation=intent.execution_attestation,
            runner_image_digest=intent.runner_image_digest,
            write_intent_id=intent.id,
            notes=(intent.notes + "\nRecupero manuale: " + recovery_note).strip(),
            actor_reference=str(actor.user_id),
            created_at=now,
        ))
        _custody_event(db, evidence, str(actor.user_id), "evidence_derivative_recovered", {
            "write_intent_id": str(intent.id),
            "source_file_id": str(source.id),
            "source_sha256": source.content_hash.lower(),
            "derivative_file_id": str(intent.output_file_id),
            "storage_backend": intent.storage_backend,
            "storage_key": intent.storage_key,
            "storage_version_id": payload.storage_version_id,
            "sha256": verified["sha256"],
            "size_bytes": verified["size_bytes"],
            "tool_name": intent.tool_name,
            "tool_version": intent.tool_version,
            "configuration_sha256": intent.configuration_sha256,
            "execution_attestation": intent.execution_attestation,
            "runner_image_digest": intent.runner_image_digest,
            "recovery_method": "manual_owner_adoption_after_digest_and_size_verification",
            "recovery_notes": recovery_note,
        })
        append_resource_access_event(
            db,
            installation_id=actor.installation_id,
            actor_user_id=actor.user_id,
            action="evidence.derivative.recover",
            resource_type="evidence",
            resource_id=evidence.id,
            details={
                "write_intent_id": str(intent.id),
                "derivative_file_id": str(intent.output_file_id),
                "storage_backend": intent.storage_backend,
                "storage_key": intent.storage_key,
                "storage_version_id": payload.storage_version_id,
                "sha256": verified["sha256"],
                "size_bytes": verified["size_bytes"],
            },
        )
        db.commit()
    except HTTPException:
        db.rollback()
        raise
    except Exception as exc:
        db.rollback()
        logger.exception("Recupero storage intent fallito: %s", intent.id)
        raise HTTPException(status_code=503, detail="Registrazione del recupero non riuscita; nessun oggetto è stato modificato.") from exc

    return {
        "id": str(intent.output_file_id),
        "evidence_id": str(evidence.id),
        "source_file_id": str(source.id),
        "write_intent_id": str(intent.id),
        "file_role": "derivative",
        "version": next_version,
        "storage_backend": intent.storage_backend,
        "storage_key": intent.storage_key,
        "storage_version_id": payload.storage_version_id,
        "sha256": verified["sha256"],
        "size_bytes": verified["size_bytes"],
        "recovered": True,
    }


@router.post(
    "/api/v1/evidence/{evidence_id}/files/{source_file_id}/transform",
    status_code=201,
)
def execute_evidence_transformation(
    evidence_id: str,
    source_file_id: str,
    payload: EvidenceTransformRequest,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Esegue una trasformazione allowlistata nel container dedicato e registra il derivato.

    L'immagine deve essere configurata con digest SHA-256; non sono accettati
    tag mobili o tool/command forniti dall'utente.
    """
    from app.evidence_transform_container_runner import run_evidence_transform_in_container

    evidence = _evidence_context(db, actor, evidence_id, "evidence.upload")
    source = db.scalar(
        select(EvidenceFile).where(
            EvidenceFile.id == source_file_id,
            EvidenceFile.evidence_id == evidence.id,
            EvidenceFile.installation_id == actor.installation_id,
        )
    )
    if source is None:
        raise HTTPException(status_code=404, detail="File sorgente non trovato.")
    if source.file_role not in {"original", "normalized", "derivative"}:
        raise HTTPException(status_code=409, detail="Ruolo del file sorgente non valido.")
    root_original_id = source.id if source.file_role == "original" else source.original_file_id
    if root_original_id is None:
        raise HTTPException(status_code=409, detail="Lineage del file sorgente incompleta.")
    if source.size_bytes > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Il file sorgente supera il limite di 25 MB.")
    image = os.environ.get("MOSAIC_EVIDENCE_TRANSFORM_IMAGE", "").strip()
    if not image:
        raise HTTPException(
            status_code=503,
            detail="Runner container delle trasformazioni non configurato.",
        )

    storage = _storage_or_503(source.storage_backend)
    try:
        if not storage.exists(source.storage_key, source.storage_version_id):
            raise HTTPException(status_code=409, detail="Il file sorgente non è presente nello storage.")
        _verify_stored_file_integrity(storage, source)
        source_parts = []
        source_size = 0
        for chunk in storage.iter_chunks(
            source.storage_key,
            source.storage_version_id,
            chunk_bytes=CHUNK_BYTES,
        ):
            source_size += len(chunk)
            if source_size > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Il file sorgente supera il limite di 25 MB.")
            source_parts.append(chunk)
        if source_size != source.size_bytes:
            raise HTTPException(status_code=409, detail="Dimensione sorgente non coerente con i metadati.")
        source_bytes = b"".join(source_parts)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Lettura del file sorgente per trasformazione fallita: %s", source.id)
        raise HTTPException(status_code=503, detail="Impossibile leggere il file sorgente.") from exc

    try:
        result = run_evidence_transform_in_container(
            payload.tool_name,
            source_bytes,
            payload.configuration,
            image=image,
        )
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="Tempo massimo della trasformazione superato.") from exc
    except ValueError as exc:
        code = str(exc)
        status = 409 if "DIGEST_MISMATCH" in code else 422
        raise HTTPException(status_code=status, detail="Richiesta di trasformazione non valida o integrità non verificata.") from exc
    except RuntimeError as exc:
        logger.exception("Runner container trasformazione non disponibile per evidence %s", evidence.id)
        raise HTTPException(status_code=503, detail="Runner container delle trasformazioni non disponibile.") from exc

    if result.source_sha256 != source.content_hash.lower():
        raise HTTPException(status_code=409, detail="Hash sorgente cambiato durante la trasformazione.")
    if len(result.output_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Il file derivato supera il limite di 25 MB.")

    derivative_id = uuid4()
    now = _now()
    storage_key = f"{actor.installation_id}/{evidence.investigation_id}/{derivative_id}.bin"
    temporary_path = _staging_path(derivative_id)
    stored_object = None
    output_digest = sha256(result.output_bytes).hexdigest()
    filename = f"{Path(source.original_filename).stem[:220] or 'evidence'}.normalized.txt"

    # Scrive prima un'intenzione durevole e immutabile. Se il processo si
    # interrompe dopo l'upload ma prima del commit finale, il reconciler può
    # associare la versione orfana a questa operazione senza dedurre il tool
    # dal solo nome del file.
    write_intent = EvidenceStorageWriteIntent(
        evidence_id=evidence.id,
        installation_id=actor.installation_id,
        source_file_id=source.id,
        output_file_id=derivative_id,
        storage_backend=storage.backend_name,
        storage_key=storage_key,
        expected_sha256=output_digest,
        expected_size_bytes=len(result.output_bytes),
        tool_name=result.tool_name,
        tool_version=result.tool_version,
        configuration_sha256=result.configuration_sha256,
        execution_attestation=result.execution_attestation,
        runner_image_digest=image.rsplit("@", 1)[1],
        actor_reference=str(actor.user_id),
        notes=payload.notes.strip(),
        created_at=now,
    )
    db.add(write_intent)
    try:
        db.flush()
        db.commit()
        # get_db usa un tenant context SET LOCAL: ripristinarlo nella nuova
        # transazione aperta dopo il commit dell'intento.
        db.execute(
            text("SELECT set_config('mosaic.installation_id', :scope, true)"),
            {"scope": str(actor.installation_id)},
        )
    except Exception as exc:
        db.rollback()
        logger.exception("Registrazione durevole dell'intento di storage fallita")
        raise HTTPException(
            status_code=503,
            detail="Impossibile registrare in modo durevole l'operazione di trasformazione.",
        ) from exc

    try:
        with temporary_path.open("xb") as destination:
            destination.write(result.output_bytes)
            destination.flush()
            os.fsync(destination.fileno())
        try:
            stored_object = storage.store_file(
                temporary_path,
                storage_key,
                content_type="text/plain; charset=utf-8",
                sha256_hex=output_digest,
            )
        except Exception as exc:
            logger.exception("Persistenza del derivato trasformato fallita: %s", derivative_id)
            raise HTTPException(status_code=503, detail="Storage evidenze temporaneamente non disponibile.") from exc

        # Verifica i byte effettivamente leggibili dalla versione appena scritta,
        # prima di creare il riferimento nel database. Per S3 usa il VersionId
        # restituito dal PUT, mai la versione corrente implicita della key.
        verified_object = _verify_storage_intent_object(
            storage,
            write_intent,
            stored_object.version_id,
        )
        if (
            verified_object["sha256"] != output_digest
            or verified_object["size_bytes"] != len(result.output_bytes)
        ):
            raise HTTPException(
                status_code=409,
                detail="La verifica post-upload del derivato non corrisponde all'output prodotto.",
            )

        # Stesso ordine di lock del recupero manuale: prima l'intento,
        # poi l'evidenza. Serializza la finalizzazione con l'adozione Owner.
        locked_intent = db.scalar(
            select(EvidenceStorageWriteIntent)
            .where(
                EvidenceStorageWriteIntent.id == write_intent.id,
                EvidenceStorageWriteIntent.installation_id == actor.installation_id,
            )
            .with_for_update()
        )
        if locked_intent is None:
            raise HTTPException(status_code=409, detail="Intento di scrittura non più disponibile.")
        already_recovered = db.scalar(
            select(EvidenceFile.id).where(
                EvidenceFile.id == derivative_id,
                EvidenceFile.installation_id == actor.installation_id,
            )
        )
        if already_recovered is not None:
            raise HTTPException(status_code=409, detail="Il derivato è già stato adottato tramite recupero.")

        db.scalar(
            select(Evidence).where(
                Evidence.id == evidence.id,
                Evidence.installation_id == actor.installation_id,
            ).with_for_update()
        )
        previous_versions = db.scalars(
            select(EvidenceFile).where(
                EvidenceFile.evidence_id == evidence.id,
                EvidenceFile.installation_id == actor.installation_id,
                EvidenceFile.file_role == "derivative",
            )
        ).all()
        next_version = max((item.version for item in previous_versions), default=0) + 1
        db.add(EvidenceFile(
            id=derivative_id,
            evidence_id=evidence.id,
            acquisition_id=source.acquisition_id,
            installation_id=actor.installation_id,
            original_file_id=source.id if source.file_role == "original" else source.original_file_id,
            file_role="derivative",
            version=next_version,
            storage_key=storage_key,
            storage_backend=storage.backend_name,
            storage_version_id=stored_object.version_id,
            original_filename=filename,
            media_type="text/plain; charset=utf-8",
            size_bytes=len(result.output_bytes),
            content_hash=output_digest,
            hash_algorithm="sha256",
            created_at=now,
        ))
        db.flush()
        db.add(EvidenceTransformation(
            evidence_id=evidence.id,
            installation_id=actor.installation_id,
            input_file_id=source.id,
            output_file_id=derivative_id,
            tool_name=result.tool_name,
            tool_version=result.tool_version,
            configuration_sha256=result.configuration_sha256,
            execution_attestation=result.execution_attestation,
            runner_image_digest=image.rsplit('@', 1)[1],
            write_intent_id=write_intent.id,
            notes=payload.notes.strip(),
            actor_reference=str(actor.user_id),
            created_at=now,
        ))
        _custody_event(db, evidence, str(actor.user_id), "evidence_derivative_created", {
            "source_file_id": str(source.id),
            "source_sha256": result.source_sha256,
            "derivative_file_id": str(derivative_id),
            "derivative_sha256": output_digest,
            "derivative_size_bytes": len(result.output_bytes),
            "tool_name": result.tool_name,
            "tool_version": result.tool_version,
            "configuration_sha256": result.configuration_sha256,
            "execution_attestation": result.execution_attestation,
            "runner_image_digest": image.rsplit("@", 1)[1],
            "notes": payload.notes.strip(),
        })
        append_resource_access_event(
            db,
            installation_id=actor.installation_id,
            actor_user_id=actor.user_id,
            action="evidence.derivative.execute",
            resource_type="evidence",
            resource_id=evidence.id,
            details={
                "source_file_id": str(source.id),
                "derivative_file_id": str(derivative_id),
                "source_sha256": result.source_sha256,
                "derivative_sha256": output_digest,
                "tool_name": result.tool_name,
                "tool_version": result.tool_version,
                "execution_attestation": result.execution_attestation,
                "runner_image_digest": image.rsplit("@", 1)[1],
            },
        )
        db.commit()
    except Exception:
        db.rollback()
        temporary_path.unlink(missing_ok=True)
        if stored_object is not None:
            logger.error(
                "Transformed evidence object uploaded but DB transaction failed; reconciliation required: backend=%s key=%s version_id=%s",
                storage.backend_name, storage_key, stored_object.version_id,
            )
        raise
    finally:
        temporary_path.unlink(missing_ok=True)

    return {
        "id": str(derivative_id),
        "evidence_id": str(evidence.id),
        "source_file_id": str(source.id),
        "file_role": "derivative",
        "version": next_version,
        "filename": filename,
        "size_bytes": len(result.output_bytes),
        "sha256": output_digest,
        "tool_name": result.tool_name,
        "tool_version": result.tool_version,
        "configuration_sha256": result.configuration_sha256,
        "execution_attestation": result.execution_attestation,
        "runner_image_digest": image.rsplit("@", 1)[1],
    }


@router.get("/api/v1/investigations/{investigation_id}/evidence")
def list_evidence(
    investigation_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    from app.api.v1.investigations import _authorized_investigation

    investigation, _ = _authorized_investigation(db, actor, investigation_id, "evidence.read")
    rows = db.scalars(
        select(Evidence).where(
            Evidence.investigation_id == investigation_id,
            Evidence.installation_id == actor.installation_id,
        ).order_by(Evidence.created_at.desc())
    ).all()
    visible_rows = []
    effective_levels = {}
    from app.models import Investigation
    from app.security.classification import level_name, most_restrictive
    for item in rows:
        try:
            _evidence_context(db, actor, str(item.id), "evidence.read")
        except HTTPException as exc:
            if exc.status_code in {403, 404}:
                continue
            raise
        investigation = db.get(Investigation, item.investigation_id)
        effective_levels[item.id] = level_name(
            most_restrictive(item.classification_level, investigation.classification_level)
        )
        visible_rows.append(item)
    rows = visible_rows
    evidence_ids = [item.id for item in rows]
    files = db.scalars(
        select(EvidenceFile).where(
            EvidenceFile.evidence_id.in_(evidence_ids) if evidence_ids else False,
            EvidenceFile.installation_id == actor.installation_id,
            EvidenceFile.file_role == "original",
        )
    ).all()
    original_by_evidence = {item.evidence_id: item for item in files}
    response_rows = [
        {
            "id": str(item.id),
            "title": item.title,
            "description": item.description,
            "status": item.status,
            "classification_level": effective_levels[item.id],
            "version": item.version,
            "created_at": item.created_at,
            "filename": original_by_evidence[item.id].original_filename if item.id in original_by_evidence else None,
            "size_bytes": original_by_evidence[item.id].size_bytes if item.id in original_by_evidence else None,
            "storage_backend": original_by_evidence[item.id].storage_backend if item.id in original_by_evidence else None,
            "sha256": original_by_evidence[item.id].content_hash if item.id in original_by_evidence else None,
        }
        for item in rows
    ]
    append_resource_access_event(
        db,
        installation_id=actor.installation_id,
        actor_user_id=actor.user_id,
        action="evidence.list",
        resource_type="investigation",
        resource_id=investigation.id,
        details={
            "returned_count": len(response_rows),
            "evidence_ids": [item["id"] for item in response_rows],
        },
    )
    db.commit()
    return response_rows


@router.post("/api/v1/evidence/{evidence_id}/verify")
def verify_evidence(
    evidence_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    evidence = _evidence_context(db, actor, evidence_id, "evidence.verify")
    evidence_file = db.scalar(
        select(EvidenceFile).where(
            EvidenceFile.evidence_id == evidence.id,
            EvidenceFile.installation_id == actor.installation_id,
            EvidenceFile.file_role == "original",
        )
    )
    if evidence_file is None:
        raise HTTPException(status_code=404, detail="File originale non trovato.")
    storage = _storage_or_503(evidence_file.storage_backend)
    try:
        object_exists = storage.exists(evidence_file.storage_key, evidence_file.storage_version_id)
    except Exception as exc:
        logger.exception("Controllo esistenza storage fallito per evidenza %s", evidence.id)
        raise HTTPException(status_code=503, detail="Storage evidenze temporaneamente non disponibile.") from exc
    if not object_exists:
        raise HTTPException(status_code=404, detail="File non presente nello storage.")

    digest = sha256()
    try:
        for chunk in storage.iter_chunks(
            evidence_file.storage_key,
            evidence_file.storage_version_id,
            chunk_bytes=CHUNK_BYTES,
        ):
            digest.update(chunk)
    except Exception as exc:
        logger.exception("Lettura storage fallita durante verifica evidenza %s", evidence.id)
        raise HTTPException(status_code=503, detail="Storage evidenze temporaneamente non disponibile.") from exc
    actual = digest.hexdigest()
    matches = actual == evidence_file.content_hash
    now = _now()
    evidence.status = "verified" if matches else "untrusted"
    evidence.version += 1
    append_resource_access_event(
        db,
        installation_id=actor.installation_id,
        actor_user_id=actor.user_id,
        action="evidence.integrity_check",
        resource_type="evidence",
        resource_id=evidence.id,
        details={
            "evidence_file_id": str(evidence_file.id),
            "algorithm": evidence_file.hash_algorithm,
            "result": "match" if matches else "mismatch",
            "storage_backend": evidence_file.storage_backend,
            "storage_version_id": evidence_file.storage_version_id,
        },
        occurred_at=now,
    )
    db.add(EvidenceValidation(
        id=uuid4(),
        evidence_id=evidence.id,
        installation_id=actor.installation_id,
        validator_reference=str(actor.user_id),
        method="sha256_recalculation",
        validation_status="verified" if matches else "untrusted",
        validated_at=now,
        notes="Il digest coincide." if matches else "Il digest non coincide.",
    ))
    _custody_event(db, evidence, str(actor.user_id), "integrity_verified" if matches else "integrity_mismatch", {
        "expected_hash": evidence_file.content_hash,
        "computed_hash": actual,
        "algorithm": evidence_file.hash_algorithm,
        "matches": matches,
        "storage_backend": evidence_file.storage_backend,
        "storage_version_id": evidence_file.storage_version_id,
    })
    db.commit()
    return {
        "evidence_id": str(evidence.id),
        "stored_hash": evidence_file.content_hash,
        "computed_hash": actual,
        "matches": matches,
        "status": evidence.status,
        "note": "La corrispondenza hash verifica l'integrità dei byte, non l'autenticità della fonte.",
    }


def _order_custody_events(events: list) -> tuple[list, bool]:
    """Ricostruisce l'ordine tramite previous_hash, non tramite timestamp o UUID."""
    if not events:
        return [], True

    by_previous: dict[str | None, list] = {}
    hashes: set[str] = set()
    for event in events:
        if event.event_hash in hashes:
            return [], False
        hashes.add(event.event_hash)
        by_previous.setdefault(event.previous_hash, []).append(event)

    roots = by_previous.get(None, [])
    if len(roots) != 1:
        return [], False

    ordered = []
    current = roots[0]
    visited: set[str] = set()
    while current is not None:
        if current.event_hash in visited:
            return [], False
        visited.add(current.event_hash)
        ordered.append(current)
        successors = by_previous.get(current.event_hash, [])
        if len(successors) > 1:
            return [], False
        current = successors[0] if successors else None

    if len(ordered) != len(events):
        return [], False
    return ordered, True


def _custody_chain_integrity(events: list, evidence_id: UUID) -> bool:
    """Verifica collegamenti e hash della catena; non certifica veridicità o completezza."""
    previous_hash = None
    for event in events:
        if event.previous_hash != previous_hash:
            return False
        body = {
            "event_id": str(event.id),
            "evidence_id": str(evidence_id),
            "actor_reference": event.actor_reference,
            "event_type": event.event_type,
            "details": event.details,
            "occurred_at": event.occurred_at.isoformat(),
            "previous_hash": event.previous_hash,
        }
        digest = sha256(
            (previous_hash or "").encode("ascii")
            + json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        ).hexdigest()
        if digest != event.event_hash:
            return False
        previous_hash = event.event_hash
    return True



def _verify_recovery_custody_record(
    events: list,
    evidence_id: UUID,
    intent_id: UUID,
    output_file_id: UUID,
    expected_details: dict | None = None,
) -> bool:
    """Require one hash-chain-valid event whose immutable details match the adopted records."""
    ordered, links_valid = _order_custody_events(events)
    if not links_valid or not _custody_chain_integrity(ordered, evidence_id):
        return False
    matches = [
        event for event in ordered
        if event.event_type == "evidence_derivative_recovered"
        and isinstance(event.details, dict)
        and event.details.get("write_intent_id") == str(intent_id)
        and event.details.get("derivative_file_id") == str(output_file_id)
    ]
    if len(matches) != 1:
        return False
    details = matches[0].details
    if expected_details is None:
        return True
    return all(details.get(key) == value for key, value in expected_details.items())

def _transformation_lineage_integrity(files: list, transformations: list) -> dict:
    """Checks file references, scope, root originals and transformation graph consistency."""
    issues: list[dict] = []
    grouped_files: dict[str, list] = {}
    for item in files:
        grouped_files.setdefault(str(item.id), []).append(item)
    for file_id, records in grouped_files.items():
        if len(records) != 1:
            issues.append({"code": "duplicate_file_id", "file_id": file_id})

    # Ambiguous identifiers are deliberately excluded instead of silently choosing a row.
    by_id = {
        file_id: records[0]
        for file_id, records in grouped_files.items()
        if len(records) == 1
    }
    grouped_transformations: dict[str, list] = {}
    for item in transformations:
        grouped_transformations.setdefault(str(item.id), []).append(item)
    for transformation_id, records in grouped_transformations.items():
        if len(records) != 1:
            issues.append({
                "code": "duplicate_transformation_id",
                "transformation_id": transformation_id,
            })

    output_to_transformation: dict[str, object] = {}
    adjacency: dict[str, list[str]] = {}
    indegree: dict[str, int] = {file_id: 0 for file_id in by_id}

    for transformation in transformations:
        transformation_id = str(transformation.id)
        input_id = str(transformation.input_file_id)
        output_id = str(transformation.output_file_id)
        if input_id == output_id:
            issues.append({"code": "self_link", "transformation_id": transformation_id})
            continue
        if input_id not in by_id or output_id not in by_id:
            issues.append({"code": "missing_file_reference", "transformation_id": transformation_id})
            continue

        source = by_id[input_id]
        output = by_id[output_id]
        if (
            str(getattr(transformation, "evidence_id", None)) != str(getattr(source, "evidence_id", None))
            or str(getattr(transformation, "evidence_id", None)) != str(getattr(output, "evidence_id", None))
            or str(getattr(transformation, "installation_id", None)) != str(getattr(source, "installation_id", None))
            or str(getattr(transformation, "installation_id", None)) != str(getattr(output, "installation_id", None))
        ):
            issues.append({
                "code": "transformation_scope_mismatch",
                "transformation_id": transformation_id,
            })

        if output_id in output_to_transformation:
            issues.append({"code": "duplicate_output", "file_id": output_id})
        else:
            output_to_transformation[output_id] = transformation
        adjacency.setdefault(input_id, []).append(output_id)
        indegree[output_id] = indegree.get(output_id, 0) + 1

        if output.file_role not in {"derivative", "normalized"}:
            issues.append({"code": "output_role_not_derived", "file_id": output_id})

        if source.file_role == "original":
            root_original_id = str(source.id)
        else:
            root_original_id = str(source.original_file_id) if source.original_file_id else None

        root_original = by_id.get(root_original_id) if root_original_id else None
        if (
            root_original is None
            or root_original.file_role != "original"
            or str(getattr(root_original, "evidence_id", None)) != str(getattr(source, "evidence_id", None))
            or str(getattr(root_original, "installation_id", None)) != str(getattr(source, "installation_id", None))
            or str(output.original_file_id) != root_original_id
        ):
            issues.append({"code": "original_reference_mismatch", "file_id": output_id})

        if not re.fullmatch(r"[a-fA-F0-9]{64}", source.content_hash or ""):
            issues.append({"code": "invalid_input_sha256", "file_id": input_id})
        if not re.fullmatch(r"[a-fA-F0-9]{64}", output.content_hash or ""):
            issues.append({"code": "invalid_output_sha256", "file_id": output_id})
        if not re.fullmatch(r"[a-fA-F0-9]{64}", transformation.configuration_sha256 or ""):
            issues.append({
                "code": "invalid_configuration_sha256",
                "transformation_id": transformation_id,
            })

    for item in files:
        file_id = str(item.id)
        if item.file_role == "original":
            if item.original_file_id is not None:
                issues.append({"code": "original_file_has_parent", "file_id": file_id})
        elif item.file_role in {"derivative", "normalized"}:
            if file_id not in output_to_transformation:
                issues.append({"code": "derived_file_without_transformation", "file_id": file_id})
            root_id = str(item.original_file_id) if item.original_file_id else None
            root = by_id.get(root_id) if root_id else None
            if (
                root is None
                or root.file_role != "original"
                or str(getattr(root, "evidence_id", None)) != str(getattr(item, "evidence_id", None))
                or str(getattr(root, "installation_id", None)) != str(getattr(item, "installation_id", None))
            ):
                issues.append({"code": "missing_or_invalid_root_original", "file_id": file_id})
        else:
            issues.append({"code": "unknown_file_role", "file_id": file_id})

    # Kahn's algorithm detects cycles without recursive calls or stack-depth risk.
    queue = [file_id for file_id, degree in indegree.items() if degree == 0]
    processed = 0
    while queue:
        node = queue.pop()
        processed += 1
        for child in adjacency.get(node, []):
            indegree[child] -= 1
            if indegree[child] == 0:
                queue.append(child)
    if processed != len(indegree):
        for file_id, degree in indegree.items():
            if degree > 0:
                issues.append({"code": "lineage_cycle", "file_id": file_id})

    return {
        "valid": not issues,
        "file_count": len(files),
        "transformation_count": len(transformations),
        "issues": issues,
        "meaning": "Verifica coerenza dei riferimenti, scope, file originali e grafo delle trasformazioni; non ricalcola i byte né certifica l'esecuzione dello strumento.",
    }


class EvidenceAnnotationCreate(BaseModel):
    annotation_type: str = Field(pattern=r"^(fact|interpretation|opinion)$")
    content: str = Field(min_length=1, max_length=12000)

    @field_validator("content")
    @classmethod
    def content_must_not_be_blank(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("L'annotazione non può essere vuota.")
        return normalized


@router.get("/api/v1/evidence/{evidence_id}/annotations")
def list_evidence_annotations(
    evidence_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    evidence = _evidence_context(db, actor, evidence_id, "evidence.read")
    rows = db.scalars(
        select(EvidenceAnnotation)
        .where(
            EvidenceAnnotation.evidence_id == evidence.id,
            EvidenceAnnotation.installation_id == actor.installation_id,
        )
        .order_by(EvidenceAnnotation.created_at, EvidenceAnnotation.id)
    ).all()
    append_resource_access_event(
        db,
        installation_id=actor.installation_id,
        actor_user_id=actor.user_id,
        action="evidence.annotations.read",
        resource_type="evidence",
        resource_id=evidence.id,
        details={"annotation_count": len(rows)},
    )
    db.commit()
    return [
        {
            "id": str(row.id),
            "annotation_type": row.annotation_type,
            "content": row.content,
            "actor_reference": row.actor_reference,
            "created_at": row.created_at,
        }
        for row in rows
    ]


@router.post("/api/v1/evidence/{evidence_id}/annotations", status_code=201)
def create_evidence_annotation(
    evidence_id: str,
    payload: EvidenceAnnotationCreate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    evidence = _evidence_context(db, actor, evidence_id, "evidence.annotate")
    annotation = EvidenceAnnotation(
        id=uuid4(),
        evidence_id=evidence.id,
        installation_id=actor.installation_id,
        actor_reference=str(actor.user_id),
        annotation_type=payload.annotation_type,
        content=payload.content.strip(),
    )
    if not annotation.content:
        raise HTTPException(status_code=422, detail="L'annotazione non può essere vuota.")
    db.add(annotation)
    _custody_event(
        db,
        evidence,
        str(actor.user_id),
        "annotation.added",
        {
            "annotation_id": str(annotation.id),
            "annotation_type": annotation.annotation_type,
            "content_sha256": sha256(annotation.content.encode("utf-8")).hexdigest(),
        },
    )
    append_resource_access_event(
        db,
        installation_id=actor.installation_id,
        actor_user_id=actor.user_id,
        action="evidence.annotation.create",
        resource_type="evidence",
        resource_id=evidence.id,
        details={
            "annotation_id": str(annotation.id),
            "annotation_type": annotation.annotation_type,
        },
    )
    db.commit()
    db.refresh(annotation)
    return {
        "id": str(annotation.id),
        "annotation_type": annotation.annotation_type,
        "content": annotation.content,
        "actor_reference": annotation.actor_reference,
        "created_at": annotation.created_at,
    }


@router.get("/api/v1/evidence/{evidence_id}/provenance")
def get_evidence_provenance(
    evidence_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    evidence = _evidence_context(db, actor, evidence_id, "evidence.read")
    acquisitions = db.scalars(
        select(EvidenceAcquisition)
        .where(
            EvidenceAcquisition.evidence_id == evidence.id,
            EvidenceAcquisition.installation_id == actor.installation_id,
        )
        .order_by(EvidenceAcquisition.acquired_at, EvidenceAcquisition.id)
    ).all()
    files = db.scalars(
        select(EvidenceFile)
        .where(
            EvidenceFile.evidence_id == evidence.id,
            EvidenceFile.installation_id == actor.installation_id,
        )
        .order_by(EvidenceFile.created_at, EvidenceFile.id)
    ).all()
    transformations = db.scalars(
        select(EvidenceTransformation)
        .where(
            EvidenceTransformation.evidence_id == evidence.id,
            EvidenceTransformation.installation_id == actor.installation_id,
        )
        .order_by(EvidenceTransformation.created_at, EvidenceTransformation.id)
    ).all()
    transformation_integrity = _transformation_lineage_integrity(files, transformations)
    stored_events = db.scalars(
        select(CustodyEvent)
        .where(
            CustodyEvent.evidence_id == evidence.id,
            CustodyEvent.installation_id == actor.installation_id,
        )
    ).all()
    ordered_events, links_valid = _order_custody_events(stored_events)
    chain_valid = links_valid and _custody_chain_integrity(ordered_events, evidence.id)
    # Preserve invalid raw records for forensic visibility; never present them as ordered.
    events = ordered_events if chain_valid else stored_events
    validations = db.scalars(
        select(EvidenceValidation)
        .where(
            EvidenceValidation.evidence_id == evidence.id,
            EvidenceValidation.installation_id == actor.installation_id,
        )
        .order_by(EvidenceValidation.validated_at, EvidenceValidation.id)
    ).all()
    append_resource_access_event(
        db,
        installation_id=actor.installation_id,
        actor_user_id=actor.user_id,
        action="evidence.provenance.read",
        resource_type="evidence",
        resource_id=evidence.id,
        details={"acquisition_count": len(acquisitions), "file_count": len(files), "transformation_count": len(transformations), "transformation_lineage_valid": transformation_integrity["valid"], "custody_event_count": len(stored_events), "custody_chain_valid": chain_valid},
    )
    db.commit()
    return {
        "evidence_id": str(evidence.id),
        "status": evidence.status,
        "classification_level": evidence.classification_level,
        "transformation_lineage_integrity": transformation_integrity,
        "custody_chain_integrity": {
            "valid": chain_valid,
            "event_count": len(stored_events),
            "meaning": "Verifica coerenza crittografica degli eventi registrati; non prova autenticità della fonte, veridicità o completezza.",
        },
        "acquisitions": [
            {
                "id": str(item.id),
                "source_name": item.source_name,
                "source_record_id": item.source_record_id,
                "method": item.method,
                "module_id": item.module_id,
                "module_version": item.module_version,
                "worker_reference": item.worker_reference,
                "acquired_at": item.acquired_at,
                "status": item.status,
                "parameters": item.parameters,
            } for item in acquisitions
        ],
        "files": [
            {
                "id": str(item.id),
                "file_role": item.file_role,
                "original_file_id": str(item.original_file_id) if item.original_file_id else None,
                "version": item.version,
                "storage_backend": item.storage_backend,
                "storage_version_id": item.storage_version_id,
                "original_filename": item.original_filename,
                "media_type": item.media_type,
                "size_bytes": item.size_bytes,
                "hash_algorithm": item.hash_algorithm,
                "content_hash": item.content_hash,
                "created_at": item.created_at,
            } for item in files
        ],
        "transformations": [
            {
                "id": str(item.id),
                "input_file_id": str(item.input_file_id),
                "output_file_id": str(item.output_file_id),
                "tool_name": item.tool_name,
                "tool_version": item.tool_version,
                "configuration_sha256": item.configuration_sha256,
                "notes": item.notes,
                "actor_reference": item.actor_reference,
                "created_at": item.created_at,
                "execution_attestation": item.execution_attestation,
                "runner_image_digest": item.runner_image_digest,
                "write_intent_id": str(item.write_intent_id) if item.write_intent_id else None,
            } for item in transformations
        ],
        "validations": [
            {
                "id": str(item.id),
                "validator_reference": item.validator_reference,
                "method": item.method,
                "status": item.validation_status,
                "validated_at": item.validated_at,
                "notes": item.notes,
            } for item in validations
        ],
        "custody_events": [
            {
                "id": str(item.id),
                "actor_type": item.actor_type,
                "actor_reference": item.actor_reference,
                "event_type": item.event_type,
                "occurred_at": item.occurred_at,
                "details": item.details,
                "previous_hash": item.previous_hash,
                "event_hash": item.event_hash,
            } for item in events
        ],
    }


@router.get("/api/v1/evidence/{evidence_id}/files/{file_id}/download")
def download_evidence_file(
    evidence_id: str,
    file_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Scarica una specifica versione/file (originale o derivato) senza ambiguità."""
    evidence = _evidence_context(db, actor, evidence_id, "evidence.download")
    evidence_file = db.scalar(
        select(EvidenceFile).where(
            EvidenceFile.id == file_id,
            EvidenceFile.evidence_id == evidence.id,
            EvidenceFile.installation_id == actor.installation_id,
        )
    )
    if evidence_file is None:
        raise HTTPException(status_code=404, detail="File evidenza non trovato.")
    storage = _storage_or_503(evidence_file.storage_backend)
    verified_content = _read_verified_evidence_file(storage, evidence_file)

    append_resource_access_event(
        db,
        installation_id=actor.installation_id,
        actor_user_id=actor.user_id,
        action="evidence.file.download",
        resource_type="evidence_file",
        resource_id=evidence_file.id,
        details={
            "evidence_id": str(evidence.id),
            "file_role": evidence_file.file_role,
            "version": evidence_file.version,
            "content_hash": evidence_file.content_hash,
            "storage_backend": evidence_file.storage_backend,
            "storage_version_id": evidence_file.storage_version_id,
        },
    )
    db.commit()
    encoded_filename = quote(evidence_file.original_filename, safe="")
    return Response(
        content=verified_content,
        media_type=evidence_file.media_type or "application/octet-stream",
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{encoded_filename}",
            "X-Content-SHA256": evidence_file.content_hash.lower(),
            "Content-Length": str(len(verified_content)),
        },
    )


@router.get("/api/v1/evidence/{evidence_id}/download")
def download_evidence(
    evidence_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    evidence = _evidence_context(db, actor, evidence_id, "evidence.download")
    evidence_file = db.scalar(
        select(EvidenceFile).where(
            EvidenceFile.evidence_id == evidence.id,
            EvidenceFile.installation_id == actor.installation_id,
            EvidenceFile.file_role == "original",
        )
    )
    if evidence_file is None:
        raise HTTPException(status_code=404, detail="File originale non trovato.")
    storage = _storage_or_503(evidence_file.storage_backend)
    verified_content = _read_verified_evidence_file(storage, evidence_file)
    append_resource_access_event(
        db,
        installation_id=actor.installation_id,
        actor_user_id=actor.user_id,
        action="evidence.download",
        resource_type="evidence_file",
        resource_id=evidence_file.id,
        details={
            "evidence_id": str(evidence.id),
            "filename": evidence_file.original_filename,
            "size_bytes": evidence_file.size_bytes,
            "hash_algorithm": evidence_file.hash_algorithm,
            "content_hash": evidence_file.content_hash,
            "storage_backend": evidence_file.storage_backend,
            "storage_version_id": evidence_file.storage_version_id,
        },
    )
    from app.api.v1.investigations import _authorized_investigation, _activity
    investigation, _ = _authorized_investigation(
        db, actor, str(evidence.investigation_id), "investigation.read"
    )
    _activity(
        db,
        investigation,
        str(actor.user_id),
        "evidence.downloaded",
        {"evidence_id": str(evidence.id), "evidence_file_id": str(evidence_file.id)},
    )
    db.commit()
    encoded_filename = quote(evidence_file.original_filename, safe="")
    return Response(
        content=verified_content,
        media_type=evidence_file.media_type or "application/octet-stream",
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{encoded_filename}",
            "X-Content-SHA256": evidence_file.content_hash.lower(),
            "Content-Length": str(len(verified_content)),
        },
    )
