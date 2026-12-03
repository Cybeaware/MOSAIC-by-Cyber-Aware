"""Verifica interna delle hash-chain append-only MOSAIC.

Questa verifica rileva discontinuità e alterazioni rispetto alla catena
registrata. Non dimostra completezza storica o autenticità delle fonti e
non sostituisce checkpoint firmati/ancorati esternamente.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from typing import Callable, Iterable, Any


@dataclass(frozen=True)
class ChainFinding:
    code: str
    event_id: str | None
    description: str


@dataclass(frozen=True)
class ChainVerification:
    event_count: int
    verified_count: int
    is_valid: bool
    findings: tuple[ChainFinding, ...]
    first_event_id: str | None
    last_event_id: str | None
    terminal_hash: str | None


def verify_hash_chain(
    rows: Iterable[Any],
    body_builder: Callable[[Any], dict],
    *,
    ensure_ascii: bool | Callable[[Any], bool] = True,
) -> ChainVerification:
    """Ricalcola digest e struttura di una catena con un solo genesis.

    Gli eventi sono collegati da previous_hash; l'ordine del risultato non
    dipende da timestamp o UUID. I link duplicati, mancanti o ciclici sono
    riportati come anomalie.
    """
    items = list(rows)
    if not items:
        return ChainVerification(0, 0, True, (), None, None, None)

    findings: list[ChainFinding] = []
    by_hash: dict[str, Any] = {}
    children: dict[str | None, list[Any]] = {}

    for item in items:
        event_id = str(getattr(item, "id", ""))
        digest = str(getattr(item, "event_hash", "") or "")
        if not digest:
            findings.append(ChainFinding("missing_event_hash", event_id, "Evento senza digest."))
        elif digest in by_hash:
            findings.append(ChainFinding("duplicate_event_hash", event_id, "Digest duplicato nella stessa catena."))
        else:
            by_hash[digest] = item
        children.setdefault(getattr(item, "previous_hash", None), []).append(item)

    roots = children.get(None, [])
    if len(roots) != 1:
        findings.append(ChainFinding(
            "invalid_genesis_count",
            None,
            f"Atteso un solo evento iniziale; trovati {len(roots)}.",
        ))

    # Verifica di ogni digest indipendentemente dalla struttura dei link.
    digest_ok: set[str] = set()
    for item in items:
        event_id = str(getattr(item, "id", ""))
        stored_hash = str(getattr(item, "event_hash", "") or "")
        previous_hash = getattr(item, "previous_hash", None)
        try:
            body = body_builder(item)
            ascii_mode = ensure_ascii(item) if callable(ensure_ascii) else ensure_ascii
            encoded = json.dumps(
                body,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=ascii_mode,
            ).encode("utf-8")
            expected = sha256(
                (previous_hash or "").encode("ascii") + encoded
            ).hexdigest()
        except Exception:
            findings.append(ChainFinding(
                "event_reconstruction_failed",
                event_id,
                "Impossibile ricostruire il contenuto canonico dell'evento.",
            ))
            continue
        if expected != stored_hash:
            findings.append(ChainFinding(
                "event_hash_mismatch",
                event_id,
                "Il digest ricalcolato non coincide con quello memorizzato.",
            ))
        else:
            digest_ok.add(stored_hash)

    # Segue i previous_hash dal genesis per rilevare buchi, fork e cicli.
    visited: set[str] = set()
    ordered: list[Any] = []
    if len(roots) == 1:
        current = roots[0]
        while current is not None:
            current_hash = str(getattr(current, "event_hash", "") or "")
            current_id = str(getattr(current, "id", ""))
            if current_hash in visited:
                findings.append(ChainFinding("cycle_detected", current_id, "Rilevato un ciclo nella catena."))
                break
            visited.add(current_hash)
            ordered.append(current)
            successors = children.get(current_hash, [])
            if len(successors) > 1:
                findings.append(ChainFinding("chain_fork", current_id, "Più eventi discendono dallo stesso digest."))
                break
            current = successors[0] if successors else None

    if len(visited) != len(items):
        findings.append(ChainFinding(
            "disconnected_events",
            None,
            f"{len(items) - len(visited)} eventi non sono raggiungibili dal genesis.",
        ))

    verified_count = sum(
        1 for item in ordered
        if str(getattr(item, "event_hash", "") or "") in digest_ok
    )
    terminal_hash = str(getattr(ordered[-1], "event_hash", "") or "") if ordered else None
    return ChainVerification(
        event_count=len(items),
        verified_count=verified_count,
        is_valid=not findings and len(visited) == len(items) and verified_count == len(items),
        findings=tuple(findings),
        first_event_id=str(getattr(ordered[0], "id", "")) if ordered else None,
        last_event_id=str(getattr(ordered[-1], "id", "")) if ordered else None,
        terminal_hash=terminal_hash,
    )


def investigation_activity_body(item) -> dict:
    return {
        "event_id": str(item.id),
        "investigation_id": str(item.investigation_id),
        "actor_reference": item.actor_reference,
        "action": item.action,
        "details": item.details,
        "occurred_at": item.occurred_at.isoformat(),
        "previous_hash": item.previous_hash,
    }


def custody_event_body(item) -> dict:
    return {
        "event_id": str(item.id),
        "evidence_id": str(item.evidence_id),
        "actor_reference": item.actor_reference,
        "event_type": item.event_type,
        "details": item.details,
        "occurred_at": item.occurred_at.isoformat(),
        "previous_hash": item.previous_hash,
    }


def security_audit_body(item) -> dict:
    """Ricostruisce i formati audit scritti dall'API alpha."""
    if item.source == "worker-api":
        return {
            "event_id": str(item.id),
            "installation_id": str(item.installation_id),
            "actor_type": item.actor_type,
            "actor_reference": item.actor_reference,
            "action": item.action,
            "resource_type": item.resource_type,
            "resource_id": str(item.resource_id),
            "result": item.result,
            "details": item.details,
            "occurred_at": item.occurred_at.isoformat(),
            "previous_hash": item.previous_hash,
        }
    if item.source == "api" and item.policy_version == "resource-access-1":
        return {
            "event_id": str(item.id),
            "installation_id": str(item.installation_id),
            "actor_type": item.actor_type,
            "actor_reference": item.actor_reference,
            "action": item.action,
            "resource_type": item.resource_type,
            "resource_id": str(item.resource_id),
            "result": item.result,
            "details": item.details,
            "occurred_at": item.occurred_at.isoformat(),
            "previous_hash": item.previous_hash,
        }
    if item.source == "api" and item.policy_version == "worker-registry-1":
        return {
            "event_id": str(item.id),
            "installation_id": str(item.installation_id),
            "actor_type": item.actor_type,
            "actor_reference": item.actor_reference,
            "action": item.action,
            "resource_type": item.resource_type,
            "resource_id": str(item.resource_id),
            "result": item.result,
            "details": item.details,
            "occurred_at": item.occurred_at.isoformat(),
            "previous_hash": item.previous_hash,
        }
    if item.source == "api" and item.policy_version == "membership-clearance-1":
        return {
            "event_id": str(item.id),
            "installation_id": str(item.installation_id),
            "actor_type": item.actor_type,
            "actor_reference": item.actor_reference,
            "action": item.action,
            "resource_type": item.resource_type,
            "resource_id": str(item.resource_id) if item.resource_id else None,
            "result": item.result,
            "reason": item.reason,
            "source": item.source,
            "occurred_at": item.occurred_at.isoformat(),
            "previous_hash": item.previous_hash,
            "details": item.details,
        }
    if item.source == "api" and item.resource_type is None:
        return {
            "event_id": str(item.id),
            "installation_id": str(item.installation_id),
            "actor_type": item.actor_type,
            "actor_reference": item.actor_reference,
            "action": item.action,
            "result": item.result,
            "reason": item.reason,
            "source": item.source,
            "occurred_at": item.occurred_at.isoformat(),
            "previous_hash": item.previous_hash,
        }
    raise ValueError("Formato security audit non riconosciuto.")


def security_audit_ensure_ascii(item) -> bool:
    # Auth events usano json.dumps predefinito; workers e membership usano False.
    return item.source == "api" and item.policy_version is None and item.resource_type is None
