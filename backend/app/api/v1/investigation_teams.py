"""Grant espliciti di accesso alle indagini tramite team organizzativi."""
from __future__ import annotations
from datetime import datetime, timezone
from uuid import UUID, uuid4
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.api.v1.investigations import _activity, _authorized_investigation
from app.models import InvestigationTeam, Team

router = APIRouter(tags=["Investigation Teams"])

class TeamGrantCreate(BaseModel):
    team_id: UUID
    role_code: str = Field(default="viewer", pattern="^(operator|viewer)$")
    expires_at: datetime | None = None
    @field_validator("expires_at")
    @classmethod
    def validate_expiry(cls, value):
        if value is not None and value.tzinfo is None:
            raise ValueError("La scadenza deve includere il fuso orario.")
        return value

def _now():
    return datetime.now(timezone.utc)

@router.get("/api/v1/investigations/{investigation_id}/teams")
def list_investigation_teams(investigation_id: str, actor: CurrentActor = Depends(get_current_actor), db: Session = Depends(get_db)):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "participant.manage")
    rows = db.execute(
        select(InvestigationTeam, Team.name)
        .join(Team, (Team.id == InvestigationTeam.team_id) & (Team.organization_id == InvestigationTeam.organization_id) & (Team.installation_id == InvestigationTeam.installation_id))
        .where(InvestigationTeam.investigation_id == investigation.id, InvestigationTeam.installation_id == actor.installation_id)
        .order_by(Team.name)
    ).all()
    return [{"team_id": str(grant.team_id), "team_name": name, "role_code": grant.role_code, "status": grant.status, "expires_at": grant.expires_at} for grant, name in rows]

@router.post("/api/v1/investigations/{investigation_id}/teams", status_code=201)
def grant_investigation_team(investigation_id: str, payload: TeamGrantCreate, actor: CurrentActor = Depends(get_current_actor), db: Session = Depends(get_db)):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "participant.manage")
    now = _now()
    if payload.expires_at is not None and payload.expires_at <= now:
        raise HTTPException(status_code=422, detail="La scadenza deve essere futura.")
    team = db.scalar(select(Team).where(
        Team.id == payload.team_id,
        Team.organization_id == investigation.organization_id,
        Team.installation_id == actor.installation_id,
        Team.status == "active",
    ).with_for_update())
    if team is None:
        raise HTTPException(status_code=404, detail="Team attivo non trovato nell'organizzazione dell'indagine.")
    grant = db.scalar(select(InvestigationTeam).where(
        InvestigationTeam.investigation_id == investigation.id,
        InvestigationTeam.team_id == team.id,
    ).with_for_update())
    if grant is not None and grant.status == "active" and (grant.expires_at is None or grant.expires_at > now):
        raise HTTPException(status_code=409, detail="Il team ha già accesso all'indagine.")
    if grant is None:
        grant = InvestigationTeam(id=uuid4(), investigation_id=investigation.id, team_id=team.id,
            organization_id=investigation.organization_id, installation_id=actor.installation_id,
            role_code=payload.role_code, status="active", expires_at=payload.expires_at)
        db.add(grant)
    else:
        grant.role_code, grant.status, grant.expires_at = payload.role_code, "active", payload.expires_at
    _activity(db, investigation, str(actor.user_id), "investigation.team_granted", {
        "team_id": str(team.id), "team_name": team.name, "role_code": grant.role_code,
        "expires_at": grant.expires_at.isoformat() if grant.expires_at else None,
    })
    db.commit()
    return {"team_id": str(team.id), "team_name": team.name, "role_code": grant.role_code, "status": grant.status, "expires_at": grant.expires_at}

@router.delete("/api/v1/investigations/{investigation_id}/teams/{team_id}")
def revoke_investigation_team(investigation_id: str, team_id: UUID, actor: CurrentActor = Depends(get_current_actor), db: Session = Depends(get_db)):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "participant.manage")
    grant = db.scalar(select(InvestigationTeam).where(
        InvestigationTeam.investigation_id == investigation.id,
        InvestigationTeam.team_id == team_id,
        InvestigationTeam.installation_id == actor.installation_id,
    ).with_for_update())
    if grant is None:
        raise HTTPException(status_code=404, detail="Condivisione con il team non trovata.")
    if grant.status == "revoked":
        return {"team_id": str(team_id), "status": "revoked"}
    grant.status = "revoked"
    _activity(db, investigation, str(actor.user_id), "investigation.team_access_revoked", {"team_id": str(team_id)})
    db.commit()
    return {"team_id": str(team_id), "status": "revoked"}
