"""Gestione team/unità gerarchiche e appartenenze organizzative."""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4
import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.api.v1.organizations import _append_security_event, _organization_admin
from app.models import Membership, Team, TeamMembership


router = APIRouter(prefix="/api/v1/organizations/{organization_id}/teams", tags=["Teams"])


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.strip().lower()).strip("-")
    if not slug:
        raise HTTPException(status_code=422, detail="Nome team non valido.")
    return slug[:80]


class TeamCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    description: str = Field(default="", max_length=2000)
    parent_team_id: UUID | None = None


class TeamUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=160)
    description: str | None = Field(default=None, max_length=2000)
    status: str | None = Field(default=None, pattern="^(active|archived)$")
    reason: str = Field(min_length=8, max_length=2000)


class TeamMemberAdd(BaseModel):
    user_id: UUID
    role_code: str = Field(default="member", pattern="^(lead|member)$")
    expires_at: datetime | None = None

    @field_validator("expires_at")
    @classmethod
    def validate_expiry(cls, value):
        if value is not None and value.tzinfo is None:
            raise ValueError("La scadenza deve includere il fuso orario.")
        return value


class TeamMemberUpdate(BaseModel):
    role_code: str | None = Field(default=None, pattern="^(lead|member)$")
    status: str | None = Field(default=None, pattern="^(active|suspended|revoked)$")
    expires_at: datetime | None = None
    reason: str = Field(min_length=8, max_length=2000)

    @field_validator("expires_at")
    @classmethod
    def validate_expiry(cls, value):
        if value is not None and value.tzinfo is None:
            raise ValueError("La scadenza deve includere il fuso orario.")
        return value


def _team(db: Session, actor: CurrentActor, organization_id: UUID, team_id: UUID, lock=False) -> Team:
    query = select(Team).where(
        Team.id == team_id,
        Team.organization_id == organization_id,
        Team.installation_id == actor.installation_id,
    )
    if lock:
        query = query.with_for_update()
    team = db.scalar(query)
    if team is None:
        raise HTTPException(status_code=404, detail="Team non trovato.")
    return team


def _validate_parent(db: Session, actor: CurrentActor, organization_id: UUID, parent_id: UUID | None):
    if parent_id is None:
        return
    parent = _team(db, actor, organization_id, parent_id)
    if parent.status != "active":
        raise HTTPException(status_code=409, detail="Il team padre non è attivo.")


@router.get("")
def list_teams(
    organization_id: UUID,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    membership = next((m for m in actor.memberships if m.organization_id == organization_id), None)
    if membership is None or membership.status != "active":
        raise HTTPException(status_code=404, detail="Organizzazione non trovata.")
    rows = db.scalars(
        select(Team).where(
            Team.organization_id == organization_id,
            Team.installation_id == actor.installation_id,
            Team.status == "active",
        ).order_by(Team.name)
    ).all()
    return [
        {
            "id": str(t.id),
            "name": t.name,
            "slug": t.slug,
            "description": t.description,
            "parent_team_id": str(t.parent_team_id) if t.parent_team_id else None,
            "status": t.status,
        }
        for t in rows
    ]


@router.post("", status_code=201)
def create_team(
    organization_id: UUID,
    payload: TeamCreate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _organization_admin(actor, organization_id)
    _validate_parent(db, actor, organization_id, payload.parent_team_id)
    slug = _slugify(payload.name)
    duplicate = db.scalar(
        select(Team.id).where(
            Team.organization_id == organization_id,
            Team.installation_id == actor.installation_id,
            Team.slug == slug,
        ).limit(1)
    )
    if duplicate is not None:
        raise HTTPException(status_code=409, detail="Esiste già un team con questo nome.")

    team = Team(
        id=uuid4(),
        organization_id=organization_id,
        installation_id=actor.installation_id,
        parent_team_id=payload.parent_team_id,
        name=payload.name.strip(),
        slug=slug,
        description=payload.description.strip(),
        status="active",
    )
    db.add(team)
    _append_security_event(
        db, actor, "organization.team.created", team.id,
        {"organization_id": str(organization_id), "name": team.name,
         "parent_team_id": str(team.parent_team_id) if team.parent_team_id else None},
        "Creazione team", resource_type="organization_team",
    )
    db.commit()
    return {"id": str(team.id), "name": team.name, "slug": team.slug, "status": team.status}


@router.patch("/{team_id}")
def update_team(
    organization_id: UUID,
    team_id: UUID,
    payload: TeamUpdate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _organization_admin(actor, organization_id)
    team = _team(db, actor, organization_id, team_id, lock=True)
    previous = {"name": team.name, "description": team.description, "status": team.status}
    changes = payload.model_dump(exclude={"reason"}, exclude_unset=True)
    if not changes:
        raise HTTPException(status_code=422, detail="Nessuna modifica indicata.")
    if "name" in changes and changes["name"] is not None:
        new_name = changes["name"].strip()
        new_slug = _slugify(new_name)
        duplicate = db.scalar(
            select(Team.id).where(
                Team.organization_id == organization_id,
                Team.installation_id == actor.installation_id,
                Team.slug == new_slug,
                Team.id != team.id,
            ).limit(1)
        )
        if duplicate is not None:
            raise HTTPException(status_code=409, detail="Esiste già un team con questo nome.")
        team.name = new_name
        team.slug = new_slug
    if "description" in changes and changes["description"] is not None:
        team.description = changes["description"].strip()
    if "status" in changes and changes["status"] is not None:
        if changes["status"] == "archived":
            active_children = db.scalar(
                select(Team.id).where(
                    Team.parent_team_id == team.id,
                    Team.organization_id == organization_id,
                    Team.installation_id == actor.installation_id,
                    Team.status == "active",
                ).limit(1)
            )
            if active_children is not None:
                raise HTTPException(status_code=409, detail="Archivia prima i team figli.")
            members = db.scalars(
                select(TeamMembership).where(
                    TeamMembership.team_id == team.id,
                    TeamMembership.status == "active",
                ).with_for_update()
            ).all()
            for item in members:
                item.status = "suspended"
        team.status = changes["status"]
    _append_security_event(
        db, actor, "organization.team.updated", team.id,
        {"previous": previous, "new": {"name": team.name, "description": team.description, "status": team.status}},
        payload.reason, resource_type="organization_team",
    )
    db.commit()
    return {"id": str(team.id), "name": team.name, "slug": team.slug, "status": team.status}


@router.get("/{team_id}/members")
def list_team_members(
    organization_id: UUID,
    team_id: UUID,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    membership = next((m for m in actor.memberships if m.organization_id == organization_id), None)
    if membership is None or membership.status != "active":
        raise HTTPException(status_code=404, detail="Organizzazione non trovata.")
    _team(db, actor, organization_id, team_id)
    now = _now()
    rows = db.scalars(
        select(TeamMembership)
        .join(
            Membership,
            (Membership.organization_id == TeamMembership.organization_id)
            & (Membership.user_id == TeamMembership.user_id)
            & (Membership.installation_id == TeamMembership.installation_id)
            & (Membership.identity_installation_id == TeamMembership.identity_installation_id),
        )
        .where(
            TeamMembership.team_id == team_id,
            TeamMembership.organization_id == organization_id,
            TeamMembership.installation_id == actor.installation_id,
            TeamMembership.status == "active",
            (TeamMembership.expires_at.is_(None)) | (TeamMembership.expires_at > now),
            Membership.status == "active",
            (Membership.expires_at.is_(None)) | (Membership.expires_at > now),
        ).order_by(TeamMembership.created_at)
    ).all()
    return [
        {"user_id": str(m.user_id), "role_code": m.role_code, "status": m.status, "expires_at": m.expires_at}
        for m in rows
    ]


@router.post("/{team_id}/members", status_code=201)
def add_team_member(
    organization_id: UUID,
    team_id: UUID,
    payload: TeamMemberAdd,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _organization_admin(actor, organization_id)
    team = _team(db, actor, organization_id, team_id, lock=True)
    if team.status != "active":
        raise HTTPException(status_code=409, detail="Non puoi aggiungere membri a un team archiviato.")
    now = _now()
    if payload.expires_at is not None and payload.expires_at <= now:
        raise HTTPException(status_code=422, detail="La scadenza deve essere futura.")
    organization_member = db.scalar(
        select(Membership).where(
            Membership.organization_id == organization_id,
            Membership.installation_id == actor.installation_id,
            Membership.identity_installation_id == actor.installation_id,
            Membership.user_id == payload.user_id,
            Membership.status == "active",
            (Membership.expires_at.is_(None)) | (Membership.expires_at > now),
        )
    )
    if organization_member is None:
        raise HTTPException(status_code=404, detail="L'utente non è un membro attivo dell'organizzazione.")
    existing = db.scalar(
        select(TeamMembership).where(
            TeamMembership.team_id == team_id,
            TeamMembership.user_id == payload.user_id,
        ).with_for_update()
    )
    if existing is not None and existing.status == "active" and (existing.expires_at is None or existing.expires_at > now):
        raise HTTPException(status_code=409, detail="L'utente è già membro attivo del team.")
    if existing is None:
        existing = TeamMembership(
            id=uuid4(), team_id=team.id, organization_id=organization_id,
            installation_id=actor.installation_id, user_id=payload.user_id,
            identity_installation_id=actor.installation_id, role_code=payload.role_code,
            status="active", expires_at=payload.expires_at,
        )
        db.add(existing)
    else:
        existing.role_code = payload.role_code
        existing.status = "active"
        existing.expires_at = payload.expires_at
    _append_security_event(
        db, actor, "organization.team.member_added", existing.id,
        {"team_id": str(team.id), "user_id": str(payload.user_id), "role_code": payload.role_code,
         "expires_at": payload.expires_at.isoformat() if payload.expires_at else None},
        "Aggiunta membro al team", resource_type="team_membership",
    )
    db.commit()
    return {"team_id": str(team.id), "user_id": str(payload.user_id), "role_code": existing.role_code, "status": existing.status}


@router.patch("/{team_id}/members/{user_id}")
def update_team_member(
    organization_id: UUID,
    team_id: UUID,
    user_id: UUID,
    payload: TeamMemberUpdate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _organization_admin(actor, organization_id)
    team = _team(db, actor, organization_id, team_id, lock=True)
    member = db.scalar(
        select(TeamMembership).where(
            TeamMembership.team_id == team_id,
            TeamMembership.organization_id == organization_id,
            TeamMembership.installation_id == actor.installation_id,
            TeamMembership.user_id == user_id,
        ).with_for_update()
    )
    if member is None:
        raise HTTPException(status_code=404, detail="Appartenenza al team non trovata.")
    previous = {"role_code": member.role_code, "status": member.status, "expires_at": member.expires_at.isoformat() if member.expires_at else None}
    changes = payload.model_dump(exclude={"reason"}, exclude_unset=True)
    if not changes:
        raise HTTPException(status_code=422, detail="Nessuna modifica indicata.")
    if team.status != "active" and changes.get("status") == "active":
        raise HTTPException(status_code=409, detail="Non puoi riattivare membri in un team archiviato.")
    if "expires_at" in changes and changes["expires_at"] is not None and changes["expires_at"] <= _now():
        raise HTTPException(status_code=422, detail="La scadenza deve essere futura.")
    for key, value in changes.items():
        setattr(member, key, value)
    _append_security_event(
        db, actor, "organization.team.member_updated", member.id,
        {"team_id": str(team_id), "user_id": str(user_id), "previous": previous,
         "new": {"role_code": member.role_code, "status": member.status,
                 "expires_at": member.expires_at.isoformat() if member.expires_at else None}},
        payload.reason, resource_type="team_membership",
    )
    db.commit()
    return {"team_id": str(team_id), "user_id": str(user_id), "role_code": member.role_code, "status": member.status}
