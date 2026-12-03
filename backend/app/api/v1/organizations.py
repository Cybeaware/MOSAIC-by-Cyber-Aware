"""Endpoint organizzazioni e gestione membership/clearance ABAC."""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.models import Membership, Organization, SecurityAuditEvent, TeamMembership
from app.security.audit_chain import lock_installation_audit_chain
from app.security.classification import parse_level


router = APIRouter(prefix="/api/v1/organizations", tags=["Organizations"])


class ClearanceUpdate(BaseModel):
    clearance_level: str = Field(pattern="^(public|internal|confidential|highly_confidential)$")
    reason: str = Field(min_length=8, max_length=2000)


class MembershipUpdate(BaseModel):
    role_code: str | None = Field(default=None, pattern="^(admin|operator|viewer)$")
    status: str | None = Field(default=None, pattern="^(active|suspended|revoked)$")
    expires_at: datetime | None = None
    reason: str = Field(min_length=8, max_length=2000)

    @field_validator("expires_at")
    @classmethod
    def validate_expiry_timezone(cls, value):
        if value is not None and value.tzinfo is None:
            raise ValueError("La scadenza deve includere il fuso orario.")
        return value


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _organization_admin(actor: CurrentActor, organization_id: UUID) -> Membership:
    membership = next(
        (item for item in actor.memberships if item.organization_id == organization_id),
        None,
    )
    if membership is None or membership.status != "active":
        raise HTTPException(status_code=404, detail="Organizzazione non trovata.")
    if not actor.mfa_verified:
        raise HTTPException(status_code=403, detail="MFA richiesta per la gestione delle clearance.")
    if membership.role_code.lower() not in {"owner", "admin"}:
        raise HTTPException(status_code=403, detail="Solo Owner/Admin possono gestire le clearance.")
    return membership


def _append_security_event(
    db: Session,
    actor: CurrentActor,
    action: str,
    resource_id: UUID,
    details: dict,
    reason: str,
    resource_type: str = "organization_membership",
) -> None:
    lock_installation_audit_chain(db, actor.installation_id)
    previous = db.scalar(
        select(SecurityAuditEvent)
        .where(SecurityAuditEvent.installation_id == actor.installation_id)
        .order_by(SecurityAuditEvent.occurred_at.desc(), SecurityAuditEvent.id.desc())
        .limit(1)
        .with_for_update()
    )
    now = _now()
    previous_hash = previous.event_hash if previous else None
    event_id = uuid4()
    body = {
        "event_id": str(event_id),
        "installation_id": str(actor.installation_id),
        "actor_type": "user",
        "actor_reference": str(actor.user_id),
        "action": action,
        "resource_type": resource_type,
        "resource_id": str(resource_id),
        "result": "success",
        "reason": reason,
        "source": "api",
        "occurred_at": now.isoformat(),
        "previous_hash": previous_hash,
        "details": details,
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
        resource_type=resource_type,
        resource_id=resource_id,
        result="success",
        reason=reason,
        source="api",
        correlation_id=None,
        policy_version="membership-clearance-1",
        occurred_at=now,
        previous_hash=previous_hash,
        event_hash=digest,
        details=details,
    ))


@router.get("")
def list_organizations(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    organization_ids = {item.organization_id for item in actor.memberships}
    if not organization_ids:
        return []
    rows = db.execute(
        select(Organization, Membership)
        .join(
            Membership,
            (Membership.organization_id == Organization.id)
            & (Membership.installation_id == Organization.installation_id),
        )
        .where(
            Organization.id.in_(organization_ids),
            Organization.installation_id == actor.installation_id,
            Organization.status == "active",
            Membership.user_id == actor.user_id,
            Membership.status == "active",
        )
        .order_by(Organization.name)
    ).all()
    return [
        {
            "id": str(org.id),
            "name": org.name,
            "slug": org.slug,
            "role": membership.role_code,
            "clearance_level": membership.clearance_level,
        }
        for org, membership in rows
    ]


@router.get("/{organization_id}/memberships")
def list_memberships(
    organization_id: UUID,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _organization_admin(actor, organization_id)
    rows = db.scalars(
        select(Membership).where(
            Membership.organization_id == organization_id,
            Membership.installation_id == actor.installation_id,
        ).order_by(Membership.created_at)
    ).all()
    return [
        {
            "user_id": str(item.user_id),
            "role_code": item.role_code,
            "clearance_level": item.clearance_level,
            "expires_at": item.expires_at,
            "status": item.status,
        }
        for item in rows
    ]


@router.patch("/{organization_id}/memberships/{user_id}/clearance")
def update_membership_clearance(
    organization_id: UUID,
    user_id: UUID,
    payload: ClearanceUpdate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    grantor = _organization_admin(actor, organization_id)
    if user_id == actor.user_id:
        raise HTTPException(status_code=403, detail="Non puoi modificare la tua stessa clearance.")
    target = db.scalar(
        select(Membership).where(
            Membership.organization_id == organization_id,
            Membership.installation_id == actor.installation_id,
            Membership.user_id == user_id,
            Membership.identity_installation_id == actor.installation_id,
        ).with_for_update()
    )
    if target is None or target.status != "active":
        raise HTTPException(status_code=404, detail="Membership attiva non trovata.")
    requested = parse_level(payload.clearance_level)
    grantor_clearance = parse_level(grantor.clearance_level)
    if requested > grantor_clearance:
        raise HTTPException(
            status_code=403,
            detail="Non puoi concedere una clearance superiore alla tua clearance effettiva.",
        )
    previous = target.clearance_level
    if previous == payload.clearance_level:
        raise HTTPException(status_code=409, detail="La clearance è già impostata a questo livello.")
    target.clearance_level = payload.clearance_level
    _append_security_event(
        db,
        actor,
        "organization.membership.clearance_updated",
        target.id,
        {
            "organization_id": str(organization_id),
            "target_user_id": str(user_id),
            "previous_clearance": previous,
            "new_clearance": payload.clearance_level,
            "grantor_clearance": grantor.clearance_level,
        },
        payload.reason,
    )
    db.commit()
    db.refresh(target)
    return {
        "organization_id": str(organization_id),
        "user_id": str(user_id),
        "clearance_level": target.clearance_level,
        "updated_by": str(actor.user_id),
    }


@router.patch("/{organization_id}/memberships/{user_id}")
def update_membership(
    organization_id: UUID,
    user_id: UUID,
    payload: MembershipUpdate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    grantor = _organization_admin(actor, organization_id)
    if user_id == actor.user_id:
        raise HTTPException(status_code=403, detail="Non puoi modificare la tua stessa membership.")
    target = db.scalar(
        select(Membership).where(
            Membership.organization_id == organization_id,
            Membership.installation_id == actor.installation_id,
            Membership.identity_installation_id == actor.installation_id,
            Membership.user_id == user_id,
        ).with_for_update()
    )
    if target is None:
        raise HTTPException(status_code=404, detail="Membership non trovata.")
    if target.role_code.lower() == "owner":
        raise HTTPException(status_code=403, detail="La membership Owner non può essere modificata da questo endpoint.")
    changes = payload.model_dump(exclude={"reason"}, exclude_unset=True)
    if target.status == "invited" and changes.get("status") == "active":
        raise HTTPException(status_code=409, detail="Una membership invitata deve essere attivata accettando l'invito.")
    if target.status == "revoked" and changes.get("status") == "active":
        raise HTTPException(status_code=409, detail="Una membership revocata richiede un nuovo invito organizzativo.")
    if not changes:
        raise HTTPException(status_code=422, detail="Nessuna modifica indicata.")
    if grantor.role_code.lower() != "owner" and target.role_code.lower() == "admin":
        raise HTTPException(status_code=403, detail="Solo Owner può modificare una membership Admin.")
    if grantor.role_code.lower() != "owner" and changes.get("role_code") == "admin":
        raise HTTPException(status_code=403, detail="Solo Owner può assegnare il ruolo Admin.")
    if "expires_at" in changes and changes["expires_at"] is not None and changes["expires_at"] <= _now():
        raise HTTPException(status_code=422, detail="La scadenza deve essere futura.")
    previous = {
        "role_code": target.role_code,
        "status": target.status,
        "expires_at": target.expires_at.isoformat() if target.expires_at else None,
    }
    for key, value in changes.items():
        setattr(target, key, value)

    affected_team_memberships = 0
    if target.status in {"suspended", "revoked"}:
        team_rows = db.scalars(
            select(TeamMembership).where(
                TeamMembership.organization_id == organization_id,
                TeamMembership.installation_id == actor.installation_id,
                TeamMembership.user_id == user_id,
                TeamMembership.status == "active",
            ).with_for_update()
        ).all()
        for team_membership in team_rows:
            team_membership.status = target.status
            affected_team_memberships += 1

    _append_security_event(
        db,
        actor,
        "organization.membership.updated",
        target.id,
        {
            "organization_id": str(organization_id),
            "target_user_id": str(user_id),
            "previous": previous,
            "team_memberships_revoked_or_suspended": affected_team_memberships,
            "new": {
                "role_code": target.role_code,
                "status": target.status,
                "expires_at": target.expires_at.isoformat() if target.expires_at else None,
            },
        },
        payload.reason,
        resource_type="organization_membership",
    )
    db.commit()
    db.refresh(target)
    return {
        "organization_id": str(organization_id),
        "user_id": str(user_id),
        "role_code": target.role_code,
        "status": target.status,
        "expires_at": target.expires_at,
    }
