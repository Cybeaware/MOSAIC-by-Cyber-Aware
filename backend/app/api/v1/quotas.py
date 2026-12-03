"""API per quote operative configurabili a livello organizzazione."""
from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.api.v1.organizations import _append_security_event
from app.models import Organization, OrganizationQuota


router = APIRouter(prefix="/api/v1/organizations", tags=["Organization quotas"])

DEFAULT_QUOTAS = {
    "max_queued_jobs": 100,
    "max_concurrent_jobs": 10,
    "max_jobs_per_day": 1000,
    "max_worker_cpu": 64,
    "max_worker_memory_mb": 262144,
}


class QuotaUpdate(BaseModel):
    max_queued_jobs: int = Field(ge=1, le=100000)
    max_concurrent_jobs: int = Field(ge=1, le=10000)
    max_jobs_per_day: int = Field(ge=1, le=10000000)
    max_worker_cpu: int = Field(ge=1, le=100000)
    max_worker_memory_mb: int = Field(ge=256, le=1099511627776)
    reason: str = Field(min_length=8, max_length=2000)


def _require_quota_admin(actor: CurrentActor, organization_id: UUID):
    membership = next(
        (item for item in actor.memberships if item.organization_id == organization_id),
        None,
    )
    if membership is None or membership.status != "active":
        raise HTTPException(status_code=404, detail="Organizzazione non trovata.")
    if membership.role_code.lower() not in {"owner", "admin"} or not actor.mfa_verified:
        raise HTTPException(status_code=403, detail="Owner/Admin con MFA richiesti.")
    return membership


def _serialize(organization_id: UUID, quota: OrganizationQuota | None) -> dict:
    values = DEFAULT_QUOTAS if quota is None else {
        key: getattr(quota, key) for key in DEFAULT_QUOTAS
    }
    return {
        "organization_id": str(organization_id),
        "source": "defaults" if quota is None else "organization_override",
        **values,
    }


@router.get("/{organization_id}/quotas")
def get_organization_quotas(
    organization_id: UUID,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_quota_admin(actor, organization_id)
    organization = db.scalar(
        select(Organization).where(
            Organization.id == organization_id,
            Organization.installation_id == actor.installation_id,
            Organization.status == "active",
        )
    )
    if organization is None:
        raise HTTPException(status_code=404, detail="Organizzazione non trovata.")
    quota = db.scalar(
        select(OrganizationQuota).where(
            OrganizationQuota.organization_id == organization_id,
            OrganizationQuota.installation_id == actor.installation_id,
        )
    )
    return _serialize(organization_id, quota)


@router.put("/{organization_id}/quotas")
def update_organization_quotas(
    organization_id: UUID,
    payload: QuotaUpdate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _require_quota_admin(actor, organization_id)
    organization = db.scalar(
        select(Organization).where(
            Organization.id == organization_id,
            Organization.installation_id == actor.installation_id,
            Organization.status == "active",
        ).with_for_update()
    )
    if organization is None:
        raise HTTPException(status_code=404, detail="Organizzazione non trovata.")

    quota = db.scalar(
        select(OrganizationQuota).where(
            OrganizationQuota.organization_id == organization_id,
            OrganizationQuota.installation_id == actor.installation_id,
        ).with_for_update()
    )
    previous_values = (
        {key: getattr(quota, key) for key in DEFAULT_QUOTAS}
        if quota is not None else dict(DEFAULT_QUOTAS)
    )
    values = payload.model_dump(exclude={"reason"})
    if quota is None:
        quota = OrganizationQuota(
            organization_id=organization_id,
            installation_id=actor.installation_id,
            **values,
        )
        db.add(quota)
    else:
        for key, value in values.items():
            setattr(quota, key, value)

    _append_security_event(
        db,
        actor,
        "organization.quotas.updated",
        organization_id,
        {"previous": previous_values, "new": values},
        payload.reason,
        resource_type="organization_quota",
    )
    db.commit()
    db.refresh(quota)
    return _serialize(organization_id, quota)
