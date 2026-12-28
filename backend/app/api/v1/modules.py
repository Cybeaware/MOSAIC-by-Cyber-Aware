"""Catalogo moduli, registrazione versioni e pubblicazione controllata."""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from jsonschema import SchemaError
from app.modules.schema_validation import check_schema
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.models import ModuleDefinition, ModuleVersion


router = APIRouter(prefix="/api/v1/modules", tags=["Modules"])


def _require_manager(actor: CurrentActor) -> None:
    if not actor.mfa_verified:
        raise HTTPException(status_code=403, detail="MFA richiesta per la gestione dei moduli.")
    if not any(item.role_code.lower() in {"owner", "admin"} for item in actor.memberships):
        raise HTTPException(status_code=403, detail="Solo Owner o Admin possono gestire il catalogo moduli.")


def _validate_json_schema(schema: dict, label: str) -> None:
    try:
        check_schema(schema, label)
    except (SchemaError, ValueError) as exc:
        message = getattr(exc, "message", str(exc))
        raise HTTPException(status_code=422, detail=f"JSON Schema {label} non valido: {message}") from exc


def _manifest_hash_matches(manifest: object, expected_hash: object) -> bool:
    """Confronta l'hash canonico persistito senza accettare JSON non deterministico."""
    if not isinstance(manifest, dict) or not isinstance(expected_hash, str) or len(expected_hash) != 64:
        return False
    try:
        canonical = json.dumps(
            manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        )
    except (TypeError, ValueError):
        return False
    return sha256(canonical.encode("utf-8")).hexdigest() == expected_hash


def _serialize(definition: ModuleDefinition, version: ModuleVersion | None = None) -> dict:
    item = {
        "id": str(definition.id),
        "module_key": definition.module_key,
        "display_name": definition.display_name,
        "category": definition.category,
        "description": definition.description,
        "status": definition.status,
    }
    if version is not None:
        item["version"] = version.version
        item["version_id"] = str(version.id)
        item["version_status"] = version.status
        item["manifest_hash"] = version.manifest_hash
        item["timeout_seconds"] = version.timeout_seconds
        item["published_at"] = version.published_at
    return item


@router.get("")
def list_modules(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    manager = actor.mfa_verified and any(
        item.role_code.lower() in {"owner", "admin"} for item in actor.memberships
    )
    query = (
        select(ModuleDefinition, ModuleVersion)
        .join(ModuleVersion, ModuleVersion.module_id == ModuleDefinition.id)
        .where(ModuleDefinition.status == "active", ModuleVersion.status == "active")
        .order_by(ModuleDefinition.module_key, ModuleVersion.published_at.desc())
    )
    if manager:
        query = (
            select(ModuleDefinition, ModuleVersion)
            .join(ModuleVersion, ModuleVersion.module_id == ModuleDefinition.id)
            .where(
                ModuleDefinition.status != "revoked",
                ModuleVersion.status != "revoked",
            )
            .order_by(ModuleDefinition.module_key, ModuleVersion.published_at.desc())
        )
    rows = db.execute(query).all()
    return [_serialize(definition, version) for definition, version in rows]


@router.post("", status_code=201)
def register_module(
    payload: dict,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_manager(actor)
    from app.modules.manifest import ModuleManifest

    try:
        manifest = ModuleManifest.model_validate(payload)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Manifest non valido: {exc}") from exc

    _validate_json_schema(manifest.parameters_schema, "dei parametri")
    _validate_json_schema(manifest.output_schema, "dell'output")
    if manifest.timeout_seconds > 60:
        raise HTTPException(
            status_code=422,
            detail="Il runtime worker alpha richiede timeout_seconds <= 60; heartbeat lease di 120 secondi.",
        )

    # Il runtime alpha esegue soltanto moduli locali di test e non effettua
    # richieste di rete. Altre sorgenti possono essere registrate come bozza
    # in futuro, ma non vengono pubblicate da questo endpoint alpha.
    if any(source.source_type != "local_fixture" for source in manifest.sources):
        raise HTTPException(
            status_code=422,
            detail="Nell'alpha sono ammessi solo moduli local_fixture e fonti sintetiche.",
        )
    if manifest.network_policy != "none":
        raise HTTPException(status_code=422, detail="L'alpha non abilita egress di rete per i moduli.")

    definition = db.scalar(
        select(ModuleDefinition).where(ModuleDefinition.module_key == manifest.module_key)
    )
    if definition is None:
        definition = ModuleDefinition(
            id=uuid4(),
            module_key=manifest.module_key,
            display_name=manifest.module_key.replace(".", " ").replace("_", " ").title(),
            category=manifest.category,
            description=manifest.description,
            status="draft",
        )
        db.add(definition)
        db.flush()
    elif definition.status == "revoked":
        raise HTTPException(status_code=409, detail="Il modulo è revocato e non può ricevere nuove versioni.")

    existing = db.scalar(
        select(ModuleVersion).where(
            ModuleVersion.module_id == definition.id,
            ModuleVersion.version == manifest.version,
        )
    )
    if existing is not None:
        raise HTTPException(status_code=409, detail="La versione del modulo esiste già.")

    manifest_dict = manifest.model_dump(mode="json")
    canonical = json.dumps(manifest_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    version = ModuleVersion(
        id=uuid4(),
        module_id=definition.id,
        version=manifest.version,
        manifest=manifest_dict,
        manifest_hash=sha256(canonical.encode("utf-8")).hexdigest(),
        signature=None,
        license_expression=manifest.license_expression,
        terms_reference=manifest.terms_reference,
        timeout_seconds=manifest.timeout_seconds,
        status="draft",
    )
    db.add(version)
    db.commit()
    db.refresh(definition)
    db.refresh(version)
    return _serialize(definition, version)


@router.post("/{module_key}/{version}/publish")
def publish_module(
    module_key: str,
    version: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_manager(actor)
    definition = db.scalar(
        select(ModuleDefinition).where(ModuleDefinition.module_key == module_key).with_for_update()
    )
    if definition is None or definition.status == "revoked":
        raise HTTPException(status_code=404, detail="Modulo non trovato o revocato.")
    module_version = db.scalar(
        select(ModuleVersion).where(
            ModuleVersion.module_id == definition.id,
            ModuleVersion.version == version,
        ).with_for_update()
    )
    if module_version is None or module_version.status == "revoked":
        raise HTTPException(status_code=404, detail="Versione non trovata o revocata.")

    if not _manifest_hash_matches(module_version.manifest, module_version.manifest_hash):
        raise HTTPException(
            status_code=409,
            detail="Integrità del manifest non verificata: pubblicazione bloccata.",
        )

    from app.modules.manifest import ModuleManifest
    try:
        manifest = ModuleManifest.model_validate(module_version.manifest)
    except Exception as exc:
        raise HTTPException(status_code=422, detail="Manifest salvato non più valido.") from exc

    if manifest.timeout_seconds > 60:
        raise HTTPException(status_code=422, detail="Il runtime worker alpha richiede timeout_seconds <= 60.")
    if any(source.source_type != "local_fixture" for source in manifest.sources):
        raise HTTPException(status_code=422, detail="L'alpha pubblica esclusivamente moduli local_fixture.")
    if manifest.network_policy != "none":
        raise HTTPException(status_code=422, detail="Egress di rete non disponibile nel runtime alpha.")

    now = datetime.now(timezone.utc)
    module_version.status = "active"
    module_version.published_at = now
    definition.status = "active"
    definition.updated_at = now
    db.commit()
    return _serialize(definition, module_version)


@router.post("/{module_key}/{version}/revoke")
def revoke_module_version(
    module_key: str,
    version: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Revoca una singola versione senza disattivare le altre versioni attive."""
    _require_manager(actor)
    definition = db.scalar(
        select(ModuleDefinition).where(ModuleDefinition.module_key == module_key).with_for_update()
    )
    if definition is None or definition.status == "revoked":
        raise HTTPException(status_code=404, detail="Modulo non trovato o già revocato.")
    module_version = db.scalar(
        select(ModuleVersion).where(
            ModuleVersion.module_id == definition.id,
            ModuleVersion.version == version,
        ).with_for_update()
    )
    if module_version is None:
        raise HTTPException(status_code=404, detail="Versione non trovata.")

    if module_version.status != "revoked":
        now = datetime.now(timezone.utc)
        module_version.status = "revoked"
        module_version.revoked_at = now
        remaining_active = db.scalar(
            select(ModuleVersion.id).where(
                ModuleVersion.module_id == definition.id,
                ModuleVersion.status == "active",
                ModuleVersion.id != module_version.id,
            ).limit(1)
        )
        if remaining_active is None:
            definition.status = "draft"
            definition.updated_at = now
        db.commit()
    return {
        "module_key": module_key,
        "version": version,
        "status": module_version.status,
        "module_status": definition.status,
    }


@router.post("/{module_key}/revoke")
def revoke_module(
    module_key: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_manager(actor)
    definition = db.scalar(
        select(ModuleDefinition).where(ModuleDefinition.module_key == module_key).with_for_update()
    )
    if definition is None:
        raise HTTPException(status_code=404, detail="Modulo non trovato.")
    now = datetime.now(timezone.utc)
    definition.status = "revoked"
    versions = db.scalars(
        select(ModuleVersion).where(ModuleVersion.module_id == definition.id).with_for_update()
    ).all()
    for version in versions:
        version.status = "revoked"
        version.revoked_at = now
    db.commit()
    return {"module_key": module_key, "status": "revoked", "revoked_versions": len(versions)}
