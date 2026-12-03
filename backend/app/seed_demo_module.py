"""Inserisce il modulo fixture.text_metrics per test locali non invasivi."""
from __future__ import annotations

from hashlib import sha256
import json
from uuid import uuid4

from sqlalchemy import select

from app.db.session import SessionLocal
from app.models import ModuleDefinition, ModuleVersion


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


def main() -> None:
    canonical = json.dumps(MANIFEST, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = sha256(canonical.encode("utf-8")).hexdigest()
    with SessionLocal.begin() as db:
        definition = db.scalar(
            select(ModuleDefinition).where(ModuleDefinition.module_key == MANIFEST["module_key"])
        )
        if definition is None:
            definition = ModuleDefinition(
                id=uuid4(),
                module_key=MANIFEST["module_key"],
                display_name="Text Metrics (Synthetic)",
                category=MANIFEST["category"],
                description=MANIFEST["description"],
                status="active",
            )
            db.add(definition)
            db.flush()
        version = db.scalar(
            select(ModuleVersion).where(
                ModuleVersion.module_id == definition.id,
                ModuleVersion.version == MANIFEST["version"],
            )
        )
        if version is None:
            db.add(ModuleVersion(
                id=uuid4(),
                module_id=definition.id,
                version=MANIFEST["version"],
                manifest=MANIFEST,
                manifest_hash=digest,
                signature=None,
                license_expression=MANIFEST["license_expression"],
                terms_reference=MANIFEST["terms_reference"],
                timeout_seconds=MANIFEST["timeout_seconds"],
                status="active",
            ))
        else:
            version.manifest = MANIFEST
            version.manifest_hash = digest
            version.status = "active"
        db.flush()
    print("Modulo fixture.text_metrics@1.0.0 disponibile (solo elaborazione locale, nessuna rete).")


if __name__ == "__main__":
    main()
