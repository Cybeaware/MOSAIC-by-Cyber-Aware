"""Valutazione RBAC + ABAC lato server, deny-by-default."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import FrozenSet
from uuid import UUID

from app.security.classification import ClassificationLevel, parse_level


class PolicyDecision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    INDETERMINATE = "indeterminate"


@dataclass(frozen=True)
class Principal:
    user_id: UUID
    installation_id: UUID
    organization_ids: FrozenSet[UUID]
    investigation_roles: FrozenSet[str]
    active: bool
    mfa_verified: bool
    clearance: str = "internal"
    membership_expires_at: datetime | None = None
    session_expires_at: datetime | None = None
    session_revoked: bool = False


@dataclass(frozen=True)
class ResourceContext:
    installation_id: UUID
    organization_id: UUID
    resource_type: str
    resource_id: UUID
    classification_level: str = "internal"
    owner_user_id: UUID | None = None
    investigation_id: UUID | None = None


@dataclass(frozen=True)
class PolicyResult:
    decision: PolicyDecision
    reason: str
    policy_version: str = "baseline-1"


# Capability matrix is deliberately explicit. Unknown roles/actions never inherit.
# graph.verify is intentionally present only in the Owner capability set.
_ROLE_ACTIONS = {
    "owner": frozenset({
        "investigation.read", "investigation.update", "investigation.close",
        "investigation.delete_permanent", "investigation.transfer_owner",
        "participant.manage", "analysis.execute", "evidence.read", "evidence.upload",
        "evidence.annotate", "evidence.verify", "evidence.download",
        "graph.read", "graph.edit", "graph.merge", "graph.verify",
        "report.generate", "report.export",
        "classification.raise", "classification.request_declassification",
        "classification.approve_declassification", "audit.read",
        "module.manage", "worker.manage", "worker.read", "job.read", "job.cancel",
    }),
    "admin": frozenset({
        "investigation.read", "investigation.update", "investigation.close",
        "participant.manage", "analysis.execute", "evidence.read", "evidence.upload",
        "evidence.annotate", "evidence.verify", "evidence.download",
        "graph.read", "graph.edit", "report.generate", "report.export",
        "classification.raise", "classification.request_declassification",
        "classification.approve_declassification", "audit.read",
        "module.manage", "worker.manage", "worker.read", "job.read", "job.cancel",
    }),
    "operator": frozenset({
        "investigation.read", "analysis.execute", "evidence.read", "evidence.upload",
        "evidence.annotate", "evidence.verify", "evidence.download",
        "graph.read", "graph.edit", "report.generate",
        "classification.raise", "classification.request_declassification",
        "job.read", "job.cancel",
    }),
    "viewer": frozenset({
        "investigation.read", "evidence.read", "graph.read", "report.read", "job.read",
    }),
}


def evaluate(
    principal: Principal | None,
    resource: ResourceContext | None,
    action: str,
    *,
    now: datetime | None = None,
    explicit_deny: bool = False,
) -> PolicyResult:
    """Valuta le condizioni base e restituisce allow/deny/indeterminate.

    L'assenza del motore/contesto non equivale mai ad autorizzazione.
    """
    if principal is None or resource is None or not action:
        return PolicyResult(PolicyDecision.INDETERMINATE, "Contesto di policy incompleto.")

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        return PolicyResult(PolicyDecision.INDETERMINATE, "Timestamp di valutazione senza fuso orario.")

    if explicit_deny:
        return PolicyResult(PolicyDecision.DENY, "Una regola esplicita di diniego prevale.")
    if not principal.active or principal.session_revoked:
        return PolicyResult(PolicyDecision.DENY, "Identità o sessione non attiva.")
    if principal.session_expires_at is not None and principal.session_expires_at <= current:
        return PolicyResult(PolicyDecision.DENY, "Sessione scaduta.")
    if principal.membership_expires_at is not None and principal.membership_expires_at <= current:
        return PolicyResult(PolicyDecision.DENY, "Appartenenza scaduta.")
    if principal.installation_id != resource.installation_id:
        return PolicyResult(PolicyDecision.DENY, "Installazione non corrispondente.")
    if resource.organization_id not in principal.organization_ids:
        return PolicyResult(PolicyDecision.DENY, "Organizzazione fuori dallo scope dell'utente.")

    try:
        required = parse_level(resource.classification_level)
        clearance = parse_level(principal.clearance)
    except ValueError:
        return PolicyResult(PolicyDecision.INDETERMINATE, "Classificazione o clearance non riconosciuta.")

    if clearance < required:
        return PolicyResult(PolicyDecision.DENY, "Clearance insufficiente.")

    roles = {role.lower() for role in principal.investigation_roles}
    allowed_actions: set[str] = set()
    for role in roles:
        allowed_actions.update(_ROLE_ACTIONS.get(role, ()))

    if roles.intersection({"owner", "admin"}) and not principal.mfa_verified:
        return PolicyResult(PolicyDecision.DENY, "MFA obbligatoria per Owner e Admin.")

    if action not in allowed_actions:
        return PolicyResult(PolicyDecision.DENY, "Nessuna regola esplicita concede questa azione.")

    if action in {"investigation.transfer_owner", "investigation.delete_permanent"}:
        if "owner" not in roles:
            return PolicyResult(PolicyDecision.DENY, "Solo Owner può eseguire questa operazione.")
        if resource.owner_user_id != principal.user_id:
            return PolicyResult(PolicyDecision.DENY, "Il soggetto non coincide con il proprietario registrato.")
    if action == "participant.manage" and not roles.intersection({"owner", "admin"}):
        return PolicyResult(PolicyDecision.DENY, "Gestione partecipanti non consentita.")

    return PolicyResult(PolicyDecision.ALLOW, "Consentito da ruolo e attributi verificati.")
