"""Endpoint investigations: query, create e aggiornamento autorizzato."""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
from types import SimpleNamespace
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select, exists
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.models import (
    Investigation,
    InvestigationActivity,
    InvestigationParticipant,
    Membership,
    InvestigationTeam,
    Team,
    TeamMembership,
    InvestigationOrganizationShare,
    Organization,
)
from app.security.classification import parse_level
from app.security.authorization import (
    PolicyDecision,
    Principal,
    ResourceContext,
    evaluate,
)


router = APIRouter(prefix="/api/v1/investigations", tags=["Investigations"])


class InvestigationCreate(BaseModel):
    organization_id: str
    title: str = Field(min_length=2, max_length=180)
    description: str = Field(default="", max_length=10000)
    autonomy_mode: str = Field(default="manual", pattern="^(manual|assisted|automatic)$")


class InvestigationUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=2, max_length=180)
    description: str | None = Field(default=None, max_length=10000)
    status: str | None = Field(default=None, pattern="^(open|in_progress|closed|archived)$")
    autonomy_mode: str | None = Field(default=None, pattern="^(manual|assisted|automatic)$")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _activity(
    db: Session,
    investigation: Investigation,
    actor_id: str,
    action: str,
    details: dict,
) -> None:
    # Serializza gli eventi della stessa indagine prima di calcolare l'hash chain.
    db.scalar(
        select(Investigation)
        .where(Investigation.id == investigation.id)
        .with_for_update()
    )
    previous = db.scalar(
        select(InvestigationActivity)
        .where(InvestigationActivity.investigation_id == investigation.id)
        .order_by(InvestigationActivity.occurred_at.desc(), InvestigationActivity.id.desc())
        .limit(1)
        .with_for_update()
    )
    now = _now()
    previous_hash = previous.event_hash if previous else None
    event_id = uuid4()
    body = {
        "event_id": str(event_id),
        "investigation_id": str(investigation.id),
        "actor_reference": actor_id,
        "action": action,
        "details": details,
        "occurred_at": now.isoformat(),
        "previous_hash": previous_hash,
    }
    digest = sha256(
        (previous_hash or "").encode("ascii")
        + json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    db.add(InvestigationActivity(
        id=event_id,
        investigation_id=investigation.id,
        organization_id=investigation.organization_id,
        installation_id=investigation.installation_id,
        actor_type="user",
        actor_reference=actor_id,
        action=action,
        resource_type="investigation",
        resource_id=investigation.id,
        result="success",
        occurred_at=now,
        details=details,
        previous_hash=previous_hash,
        event_hash=digest,
    ))


def _authorized_investigation(
    db: Session,
    actor: CurrentActor,
    investigation_id: str,
    action: str,
) -> tuple[Investigation, InvestigationParticipant]:
    investigation = db.scalar(
        select(Investigation).where(
            Investigation.id == investigation_id,
            Investigation.installation_id == actor.installation_id,
            Investigation.deleted_at.is_(None),
        )
    )
    if investigation is None:
        raise HTTPException(status_code=404, detail="Indagine non trovata.")

    now = _now()
    direct_participant = db.scalar(
        select(InvestigationParticipant).where(
            InvestigationParticipant.investigation_id == investigation.id,
            InvestigationParticipant.user_id == actor.user_id,
        )
    )
    if direct_participant is not None:
        if direct_participant.status != "active" or (
            direct_participant.expires_at is not None and direct_participant.expires_at <= now
        ):
            raise HTTPException(status_code=404, detail="Indagine non trovata.")
        participant_role = direct_participant.role_code
    else:
        # Accesso ereditato solo da un grant esplicito Owner/Admin al team,
        # con membership team e membership organizzativa entrambe attive.
        participant_role = db.scalar(
            select(InvestigationTeam.role_code)
            .join(
                Team,
                (Team.id == InvestigationTeam.team_id)
                & (Team.organization_id == InvestigationTeam.organization_id)
                & (Team.installation_id == InvestigationTeam.installation_id),
            )
            .join(
                TeamMembership,
                (TeamMembership.team_id == Team.id)
                & (TeamMembership.organization_id == Team.organization_id)
                & (TeamMembership.installation_id == Team.installation_id),
            )
            .join(
                Membership,
                (Membership.organization_id == TeamMembership.organization_id)
                & (Membership.user_id == TeamMembership.user_id)
                & (Membership.installation_id == TeamMembership.installation_id)
                & (Membership.identity_installation_id == TeamMembership.identity_installation_id),
            )
            .where(
                InvestigationTeam.investigation_id == investigation.id,
                InvestigationTeam.installation_id == actor.installation_id,
                InvestigationTeam.status == "active",
                (InvestigationTeam.expires_at.is_(None)) | (InvestigationTeam.expires_at > now),
                Team.status == "active",
                TeamMembership.user_id == actor.user_id,
                TeamMembership.status == "active",
                (TeamMembership.expires_at.is_(None)) | (TeamMembership.expires_at > now),
                Membership.status == "active",
                (Membership.expires_at.is_(None)) | (Membership.expires_at > now),
            )
            .limit(1)
        )
    external_share_clearance = None
    if participant_role is None:
        # Condivisione organizzativa esplicita, limitata alla stessa installazione.
        external_share = db.execute(
            select(InvestigationOrganizationShare.role_code, Membership.clearance_level)
            .join(
                Membership,
                (Membership.organization_id == InvestigationOrganizationShare.destination_organization_id)
                & (Membership.installation_id == InvestigationOrganizationShare.installation_id)
                & (Membership.identity_installation_id == InvestigationOrganizationShare.installation_id)
                & (Membership.user_id == actor.user_id),
            )
            .join(
                Organization,
                (Organization.id == Membership.organization_id)
                & (Organization.installation_id == Membership.installation_id),
            )
            .where(
                InvestigationOrganizationShare.investigation_id == investigation.id,
                InvestigationOrganizationShare.installation_id == actor.installation_id,
                InvestigationOrganizationShare.status == "active",
                (InvestigationOrganizationShare.expires_at.is_(None)) | (InvestigationOrganizationShare.expires_at > now),
                Membership.status == "active",
                (Membership.expires_at.is_(None)) | (Membership.expires_at > now),
                Organization.status == "active",
            )
            .limit(1)
        ).first()
        if external_share is None:
            raise HTTPException(status_code=404, detail="Indagine non trovata.")
        participant_role, external_share_clearance = external_share

    organization_membership = next(
        (
            item for item in actor.memberships
            if item.organization_id == investigation.organization_id
            and item.status == "active"
            and (item.expires_at is None or item.expires_at > now)
        ),
        None,
    )
    if external_share_clearance is not None:
        # Per una condivisione cross-org si applica la clearance del destinatario,
        # non quella eventualmente diversa dell'organizzazione proprietaria.
        effective_clearance = external_share_clearance
        principal_organization_ids = frozenset(
            set(m.organization_id for m in actor.memberships) | {investigation.organization_id}
        )
    elif organization_membership is not None:
        effective_clearance = organization_membership.clearance_level
        principal_organization_ids = frozenset(m.organization_id for m in actor.memberships)
    else:
        raise HTTPException(status_code=404, detail="Indagine non trovata.")
    participant = SimpleNamespace(role_code=participant_role)
    principal = Principal(
        user_id=actor.user_id,
        installation_id=actor.installation_id,
        organization_ids=principal_organization_ids,
        investigation_roles=frozenset({participant.role_code}),
        active=True,
        mfa_verified=actor.mfa_verified,
        clearance=effective_clearance,
    )
    resource = ResourceContext(
        installation_id=investigation.installation_id,
        organization_id=investigation.organization_id,
        resource_type="investigation",
        resource_id=investigation.id,
        classification_level=investigation.classification_level,
        owner_user_id=investigation.owner_user_id,
        investigation_id=investigation.id,
    )
    result = evaluate(principal, resource, action, now=now)
    if result.decision == PolicyDecision.INDETERMINATE:
        raise HTTPException(status_code=503, detail="Decisione autorizzativa non determinabile.")
    if result.decision != PolicyDecision.ALLOW:
        raise HTTPException(status_code=403, detail="Operazione non autorizzata.")
    return investigation, participant


def _serialize(item: Investigation, role: str | None = None) -> dict:
    return {
        "id": str(item.id),
        "organization_id": str(item.organization_id),
        "title": item.title,
        "description": item.description,
        "status": item.status,
        "autonomy_mode": item.autonomy_mode,
        "classification_level": item.classification_level,
        "version": item.version,
        "created_at": item.created_at,
        "role": role,
    }


@router.get("")
def list_investigations(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    now = _now()
    memberships = {item.organization_id: item for item in actor.memberships}
    if not memberships:
        return []
    rows = db.execute(
        select(Investigation, InvestigationParticipant.role_code)
        .join(
            InvestigationParticipant,
            InvestigationParticipant.investigation_id == Investigation.id,
        )
        .where(
            Investigation.installation_id == actor.installation_id,
            Investigation.deleted_at.is_(None),
            InvestigationParticipant.user_id == actor.user_id,
            InvestigationParticipant.status == "active",
            (InvestigationParticipant.expires_at.is_(None))
            | (InvestigationParticipant.expires_at > now),
            Investigation.organization_id.in_(list(memberships.keys())),
        )
        .order_by(Investigation.updated_at.desc())
    ).all()
    visible_by_id = {item.id: _serialize(item, role) for item, role in rows}
    # Aggiunge le indagini accessibili tramite grant espliciti ai team.
    team_rows = db.execute(
        select(Investigation, InvestigationTeam.role_code)
        .join(
            InvestigationTeam,
            (InvestigationTeam.investigation_id == Investigation.id)
            & (InvestigationTeam.organization_id == Investigation.organization_id)
            & (InvestigationTeam.installation_id == Investigation.installation_id),
        )
        .join(
            Team,
            (Team.id == InvestigationTeam.team_id)
            & (Team.organization_id == InvestigationTeam.organization_id)
            & (Team.installation_id == InvestigationTeam.installation_id),
        )
        .join(
            TeamMembership,
            (TeamMembership.team_id == Team.id)
            & (TeamMembership.organization_id == Team.organization_id)
            & (TeamMembership.installation_id == Team.installation_id),
        )
        .join(
            Membership,
            (Membership.organization_id == TeamMembership.organization_id)
            & (Membership.user_id == TeamMembership.user_id)
            & (Membership.installation_id == TeamMembership.installation_id)
            & (Membership.identity_installation_id == TeamMembership.identity_installation_id),
        )
        .where(
            Investigation.installation_id == actor.installation_id,
            Investigation.deleted_at.is_(None),
            Investigation.organization_id.in_(list(memberships.keys())),
            InvestigationTeam.status == "active",
            (InvestigationTeam.expires_at.is_(None)) | (InvestigationTeam.expires_at > now),
            Team.status == "active",
            TeamMembership.user_id == actor.user_id,
            ~exists().where(
                InvestigationParticipant.investigation_id == Investigation.id,
                InvestigationParticipant.user_id == actor.user_id,
            ),
            TeamMembership.status == "active",
            (TeamMembership.expires_at.is_(None)) | (TeamMembership.expires_at > now),
            Membership.status == "active",
            (Membership.expires_at.is_(None)) | (Membership.expires_at > now),
        )
        .order_by(Investigation.updated_at.desc())
    ).all()
    candidates = []
    seen_ids = set()
    for item, role in list(rows) + list(team_rows):
        if item.id in seen_ids:
            continue
        seen_ids.add(item.id)
        candidates.append((item, memberships.get(item.organization_id), role))

    # Condivisioni cross-organizzazione esplicite: il destinatario deve avere
    # una membership attiva nell'organizzazione destinataria della condivisione.
    shared_rows = db.execute(
        select(
            Investigation,
            InvestigationOrganizationShare.role_code,
            Membership.clearance_level,
            Membership.organization_id,
        )
        .join(
            InvestigationOrganizationShare,
            (InvestigationOrganizationShare.investigation_id == Investigation.id)
            & (InvestigationOrganizationShare.source_organization_id == Investigation.organization_id)
            & (InvestigationOrganizationShare.installation_id == Investigation.installation_id),
        )
        .join(
            Membership,
            (Membership.organization_id == InvestigationOrganizationShare.destination_organization_id)
            & (Membership.installation_id == InvestigationOrganizationShare.installation_id)
            & (Membership.identity_installation_id == InvestigationOrganizationShare.installation_id)
            & (Membership.user_id == actor.user_id),
        )
        .join(
            Organization,
            (Organization.id == Membership.organization_id)
            & (Organization.installation_id == Membership.installation_id),
        )
        .where(
            Investigation.installation_id == actor.installation_id,
            Investigation.deleted_at.is_(None),
            InvestigationOrganizationShare.status == "active",
            (InvestigationOrganizationShare.expires_at.is_(None))
            | (InvestigationOrganizationShare.expires_at > now),
            Membership.status == "active",
            (Membership.expires_at.is_(None)) | (Membership.expires_at > now),
            Organization.status == "active",
            ~exists().where(
                InvestigationParticipant.investigation_id == Investigation.id,
                InvestigationParticipant.user_id == actor.user_id,
            ),
        )
        .order_by(Investigation.updated_at.desc())
    ).all()
    for item, role, clearance, destination_org_id in shared_rows:
        if item.id in seen_ids:
            continue
        seen_ids.add(item.id)
        membership = memberships.get(destination_org_id)
        if membership is None:
            membership = SimpleNamespace(
                organization_id=destination_org_id,
                status="active",
                expires_at=None,
                clearance_level=clearance,
            )
        candidates.append((item, membership, role))

    visible = []
    for item, membership, role in candidates:
        if membership is None or membership.status != "active":
            continue
        if membership.expires_at is not None and membership.expires_at <= now:
            continue
        try:
            if parse_level(membership.clearance_level) < parse_level(item.classification_level):
                continue
        except ValueError:
            continue
        visible.append(_serialize(item, role))
    return visible



@router.post("", status_code=201)
def create_investigation(
    payload: InvestigationCreate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    try:
        organization_id = __import__("uuid").UUID(payload.organization_id)
    except ValueError:
        raise HTTPException(status_code=422, detail="organization_id non valido.")

    membership = next(
        (
            item for item in actor.memberships
            if item.organization_id == organization_id
            and item.role_code.lower() in {"owner", "admin"}
        ),
        None,
    )
    if membership is None:
        raise HTTPException(status_code=403, detail="Non disponi dei permessi per creare indagini in questa organizzazione.")

    now = _now()
    item = Investigation(
        organization_id=organization_id,
        installation_id=actor.installation_id,
        owner_user_id=actor.user_id,
        identity_installation_id=actor.installation_id,
        title=payload.title,
        description=payload.description,
        status="open",
        autonomy_mode=payload.autonomy_mode,
        classification_level="internal",
        version=1,
    )
    db.add(item)
    db.flush()
    participant = InvestigationParticipant(
        investigation_id=item.id,
        organization_id=organization_id,
        installation_id=actor.installation_id,
        user_id=actor.user_id,
        identity_installation_id=actor.installation_id,
        role_code="owner",
        status="active",
        joined_at=now,
    )
    db.add(participant)
    _activity(db, item, str(actor.user_id), "investigation.created", {
        "autonomy_mode": payload.autonomy_mode,
        "classification_level": "internal",
    })
    db.commit()
    db.refresh(item)
    return _serialize(item, "owner")


@router.get("/{investigation_id}")
def get_investigation(
    investigation_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    item, participant = _authorized_investigation(db, actor, investigation_id, "investigation.read")
    return _serialize(item, participant.role_code)


@router.patch("/{investigation_id}")
def update_investigation(
    investigation_id: str,
    payload: InvestigationUpdate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    item, _ = _authorized_investigation(db, actor, investigation_id, "investigation.update")
    changes = payload.model_dump(exclude_unset=True, exclude_none=True)
    if not changes:
        raise HTTPException(status_code=400, detail="Nessuna modifica indicata.")
    for key, value in changes.items():
        setattr(item, key, value)
    item.version += 1
    item.updated_at = _now()
    _activity(db, item, str(actor.user_id), "investigation.updated", changes)
    db.commit()
    db.refresh(item)
    return _serialize(item)


@router.post("/{investigation_id}/close")
def close_investigation(
    investigation_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    item, _ = _authorized_investigation(db, actor, investigation_id, "investigation.close")
    if item.status == "closed":
        return _serialize(item)
    item.status = "closed"
    item.version += 1
    item.updated_at = _now()
    _activity(db, item, str(actor.user_id), "investigation.closed", {})
    db.commit()
    db.refresh(item)
    return _serialize(item)
