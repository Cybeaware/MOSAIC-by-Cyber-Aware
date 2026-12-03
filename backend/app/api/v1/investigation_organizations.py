"""Condivisione esplicita di indagini con altre organizzazioni della stessa installazione."""
from __future__ import annotations
from datetime import datetime, timezone
from uuid import UUID, uuid4
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.api.v1.investigations import _activity, _authorized_investigation
from app.models import InvestigationOrganizationShare, Organization

router = APIRouter(tags=["Investigation Organization Sharing"])

class OrganizationShareCreate(BaseModel):
    destination_organization_id: UUID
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

@router.get("/api/v1/investigations/{investigation_id}/organizations")
def list_investigation_organization_shares(investigation_id: str, actor: CurrentActor = Depends(get_current_actor), db: Session = Depends(get_db)):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "participant.manage")
    rows = db.execute(
        select(InvestigationOrganizationShare, Organization.name)
        .join(Organization, (Organization.id == InvestigationOrganizationShare.destination_organization_id) & (Organization.installation_id == InvestigationOrganizationShare.installation_id))
        .where(InvestigationOrganizationShare.investigation_id == investigation.id, InvestigationOrganizationShare.installation_id == actor.installation_id)
        .order_by(Organization.name)
    ).all()
    return [{"organization_id": str(grant.destination_organization_id), "organization_name": name, "role_code": grant.role_code, "status": grant.status, "expires_at": grant.expires_at} for grant, name in rows]

@router.post("/api/v1/investigations/{investigation_id}/organizations", status_code=201)
def grant_investigation_organization(investigation_id: str, payload: OrganizationShareCreate, actor: CurrentActor = Depends(get_current_actor), db: Session = Depends(get_db)):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "participant.manage")
    now = _now()
    if payload.expires_at is not None and payload.expires_at <= now:
        raise HTTPException(status_code=422, detail="La scadenza deve essere futura.")
    if payload.destination_organization_id == investigation.organization_id:
        raise HTTPException(status_code=409, detail="L'organizzazione proprietaria non può essere destinataria della condivisione.")
    destination = db.scalar(select(Organization).where(
        Organization.id == payload.destination_organization_id,
        Organization.installation_id == actor.installation_id,
        Organization.status == "active",
    ).with_for_update())
    if destination is None:
        raise HTTPException(status_code=404, detail="Organizzazione destinataria non trovata nell'installazione corrente.")
    grant = db.scalar(select(InvestigationOrganizationShare).where(
        InvestigationOrganizationShare.investigation_id == investigation.id,
        InvestigationOrganizationShare.destination_organization_id == destination.id,
    ).with_for_update())
    if grant is not None and grant.status == "active" and (grant.expires_at is None or grant.expires_at > now):
        raise HTTPException(status_code=409, detail="L'organizzazione ha già accesso all'indagine.")
    if grant is None:
        grant = InvestigationOrganizationShare(
            id=uuid4(), investigation_id=investigation.id,
            source_organization_id=investigation.organization_id,
            destination_organization_id=destination.id, installation_id=actor.installation_id,
            role_code=payload.role_code, status="active", expires_at=payload.expires_at,
        )
        db.add(grant)
    else:
        grant.role_code, grant.status, grant.expires_at = payload.role_code, "active", payload.expires_at
    _activity(db, investigation, str(actor.user_id), "investigation.organization_granted", {
        "destination_organization_id": str(destination.id), "destination_organization_name": destination.name,
        "role_code": grant.role_code, "expires_at": grant.expires_at.isoformat() if grant.expires_at else None,
    })
    db.commit()
    return {"organization_id": str(destination.id), "organization_name": destination.name, "role_code": grant.role_code, "status": grant.status, "expires_at": grant.expires_at}

@router.delete("/api/v1/investigations/{investigation_id}/organizations/{organization_id}")
def revoke_investigation_organization(investigation_id: str, organization_id: UUID, actor: CurrentActor = Depends(get_current_actor), db: Session = Depends(get_db)):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "participant.manage")
    grant = db.scalar(select(InvestigationOrganizationShare).where(
        InvestigationOrganizationShare.investigation_id == investigation.id,
        InvestigationOrganizationShare.destination_organization_id == organization_id,
        InvestigationOrganizationShare.installation_id == actor.installation_id,
    ).with_for_update())
    if grant is None:
        raise HTTPException(status_code=404, detail="Condivisione organizzativa non trovata.")
    if grant.status == "revoked":
        return {"organization_id": str(organization_id), "status": "revoked"}
    grant.status = "revoked"
    _activity(db, investigation, str(actor.user_id), "investigation.organization_access_revoked", {"destination_organization_id": str(organization_id)})
    db.commit()
    return {"organization_id": str(organization_id), "status": "revoked"}
