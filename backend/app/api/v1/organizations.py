"""Endpoint organizzazioni autenticati."""
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.models import Organization


router = APIRouter(prefix="/api/v1/organizations", tags=["Organizations"])


@router.get("")
def list_organizations(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    organization_ids = {item.organization_id for item in actor.memberships}
    if not organization_ids:
        return []
    rows = db.scalars(
        select(Organization).where(
            Organization.id.in_(organization_ids),
            Organization.installation_id == actor.installation_id,
            Organization.status == "active",
        ).order_by(Organization.name)
    ).all()
    return [
        {"id": str(item.id), "name": item.name, "slug": item.slug}
        for item in rows
    ]
