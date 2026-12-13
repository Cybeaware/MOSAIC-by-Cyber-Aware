"""Inserisce moduli fixture locali per test non invasivi."""
from __future__ import annotations

from hashlib import sha256
import json
from uuid import uuid4

from sqlalchemy import select

from app.db.session import SessionLocal
from app.models import ModuleDefinition, ModuleVersion
from app.modules.url_inspect import MANIFEST as URL_INSPECT_MANIFEST\nfrom app.modules.indicator_normalize import MANIFEST as INDICATOR_NORMALIZE_MANIFEST


MANIFEST = {
    "module_key": "fixture.text_metrics",
    "version": "1.0.0",
    "category": "synthetic_fixture",
    "description": "Calcola metriche basilari su una stringa sintetica locale; non effettua richieste di rete.",
    "sources": [{
        "source_key": "local_synthetic_input",
        "source_type": "local_fixture",
        "terms_reference": "synthetic-only; input fornito localmente dall'operatore",
        "access_method": "local_fixture",
    }],
    "required_permissions": ["analysis.execute"],
    "required_capabilities": ["python3"],
    "parameters_schema": {
        "type": "object",
        "properties": {"text": {"type": "string", "maxLength": 50000}},
        "required": ["text"],
        "additionalProperties": False,
    },
    "output_schema": {
        "type": "object",
        "properties": {
            "character_count": {"type": "integer", "minimum": 0},
            "word_count": {"type": "integer", "minimum": 0},
            "line_count": {"type": "integer", "minimum": 0},
            "sha256": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
        },
        "required": ["character_count", "word_count", "line_count", "sha256"],
        "additionalProperties": False,
    },
    "max_classification": "internal",
    "compatible_worker_versions": ["1.0"],
    "minimum_cpu": 1,
    "minimum_memory_mb": 64,
    "timeout_seconds": 30,
    "network_policy": "none",
    "network_allowlist": [],
    "license_expression": "Internal-Demo-Only",
    "license_reference": "repository://MOSAIC/demo-module",
    "terms_reference": "Solo input sintetico fornito localmente; nessuna fonte esterna.",
    "requires_auth_bypass": False,
    "requires_unauthorized_access": False,
    "includes_persistence": False,
    "includes_malware": False,
    "includes_exfiltration": False,
}

MANIFESTS = (MANIFEST, URL_INSPECT_MANIFEST, INDICATOR_NORMALIZE_MANIFEST)


def _seed_manifest(db, manifest: dict) -> None:
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = sha256(canonical.encode("utf-8")).hexdigest()
    definition = db.scalar(
        select(ModuleDefinition).where(ModuleDefinition.module_key == manifest["module_key"])
    )
    if definition is None:
        definition = ModuleDefinition(
            id=uuid4(),
            module_key=manifest["module_key"],
            display_name=manifest["module_key"].replace(".", " ").replace("_", " ").title(),
            category=manifest["category"],
            description=manifest["description"],
            status="active",
        )
        db.add(definition)
        db.flush()
    else:
        definition.status = "active"
        definition.category = manifest["category"]
        definition.description = manifest["description"]

    version = db.scalar(
        select(ModuleVersion).where(
            ModuleVersion.module_id == definition.id,
            ModuleVersion.version == manifest["version"],
        )
    )
    if version is None:
        db.add(ModuleVersion(
            id=uuid4(),
            module_id=definition.id,
            version=manifest["version"],
            manifest=manifest,
            manifest_hash=digest,
            signature=None,
            license_expression=manifest["license_expression"],
            terms_reference=manifest["terms_reference"],
            timeout_seconds=manifest["timeout_seconds"],
            status="active",
        ))
    else:
        version.manifest = manifest
        version.manifest_hash = digest
        version.status = "active"


def main() -> None:
    with SessionLocal.begin() as db:
        for manifest in MANIFESTS:
            _seed_manifest(db, manifest)
    print("Moduli fixture.text_metrics, fixture.url_inspect e fixture.indicator_normalize disponibili (nessuna rete).")


if __name__ == "__main__":
    main()
