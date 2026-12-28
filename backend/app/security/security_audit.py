"""Writer condiviso per eventi security audit con riferimenti risorsa."""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import SecurityAuditEvent
from app.security.audit_chain import lock_installation_audit_chain


def append_resource_access_event(
    db: Session,
    *,
    installation_id: UUID,
    actor_user_id: UUID,
    action: str,
    resource_type: str,
    resource_id: UUID,
    details: dict | None = None,
    occurred_at: datetime | None = None,
) -> SecurityAuditEvent:
    """Scrive accessi/letture server-side nella catena security audit.

    Il payload segue il formato resource-access-1; non include segreti,
    contenuto del file o credenziali. Il chiamante mantiene la transazione.
    """
    if not action or not resource_type:
        raise ValueError("Action e resource_type sono obbligatori.")
    lock_installation_audit_chain(db, installation_id)
    previous = db.scalar(
        select(SecurityAuditEvent)
        .where(SecurityAuditEvent.installation_id == installation_id)
        .order_by(SecurityAuditEvent.occurred_at.desc(), SecurityAuditEvent.id.desc())
        .limit(1)
        .with_for_update()
    )
    now = occurred_at or datetime.now(timezone.utc)
    previous_hash = previous.event_hash if previous else None
    event_id = uuid4()
    safe_details = details or {}
    body = {
        "event_id": str(event_id),
        "installation_id": str(installation_id),
        "actor_type": "user",
        "actor_reference": str(actor_user_id),
        "action": action,
        "resource_type": resource_type,
        "resource_id": str(resource_id),
        "result": "success",
        "details": safe_details,
        "occurred_at": now.isoformat(),
        "previous_hash": previous_hash,
    }
    digest = sha256(
        (previous_hash or "").encode("ascii")
        + json.dumps(
            body,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    item = SecurityAuditEvent(
        id=event_id,
        installation_id=installation_id,
        actor_type="user",
        actor_reference=str(actor_user_id),
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        result="success",
        reason=None,
        source="api",
        correlation_id=None,
        policy_version="resource-access-1",
        occurred_at=now,
        previous_hash=previous_hash,
        event_hash=digest,
        details=safe_details,
    )
    db.add(item)
    return item
