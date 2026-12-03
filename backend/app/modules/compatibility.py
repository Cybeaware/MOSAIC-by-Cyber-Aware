"""Controlli deterministici di compatibilità worker/job."""
from __future__ import annotations

from dataclasses import dataclass
from typing import FrozenSet
from uuid import UUID

from app.modules.manifest import ModuleManifest
from app.security.classification import parse_level


@dataclass(frozen=True)
class WorkerProfile:
    worker_id: UUID
    installation_id: UUID
    version: str
    region: str
    status: str
    capabilities: FrozenSet[str]
    cpu_capacity: int
    memory_capacity_mb: int


@dataclass(frozen=True)
class CompatibilityResult:
    allowed: bool
    reasons: tuple[str, ...]


def assess_worker_compatibility(
    worker: WorkerProfile,
    installation_id: UUID,
    region: str,
    required_classification: str,
    manifest: ModuleManifest,
) -> CompatibilityResult:
    reasons: list[str] = []
    if worker.installation_id != installation_id:
        reasons.append("worker di un'altra installazione")
    if worker.status != "online":
        reasons.append("worker non online")
    if worker.version not in manifest.compatible_worker_versions:
        reasons.append("versione worker non compatibile")
    if worker.region != region:
        reasons.append("regione worker non compatibile")
    if not set(manifest.required_capabilities).issubset(worker.capabilities):
        reasons.append("capability richieste non disponibili")
    if worker.cpu_capacity < manifest.minimum_cpu:
        reasons.append("capacità CPU insufficiente")
    if worker.memory_capacity_mb < manifest.minimum_memory_mb:
        reasons.append("memoria insufficiente")
    try:
        job_level = parse_level(required_classification)
        worker_clearance = parse_level(manifest.max_classification)
        if job_level > worker_clearance:
            reasons.append("classificazione del job oltre il massimo consentito dal modulo")
    except ValueError:
        reasons.append("classificazione non riconosciuta")
    if manifest.network_policy == "allowlist" and "restricted_egress" not in worker.capabilities:
        reasons.append("worker privo di egress ristretto")
    return CompatibilityResult(allowed=not reasons, reasons=tuple(reasons))
