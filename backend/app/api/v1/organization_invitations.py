"""Inviti organizzativi espliciti, monouso, scoped e revocabili."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.api.v1.organizations import _append_security_event, _organization_admin
from app.models import Membership, Organization, OrganizationInvitation, User, UserEmail
from app.security.tokens import create_session_token, hash_session_token
from app.operations.outbox import enqueue_event
from app.security.email_delivery import (
    EmailDeliveryError,
    encrypt_email_outbox_token,
    validate_email_delivery_configuration,
)


router = APIRouter(tags=["Organization invitations"])


def _now() -> datetime:
    return datetime.now(timezone.utc)


class OrganizationInvitationCreate(BaseModel):
    email: EmailStr
    role_code: str = Field(pattern="^(admin|operator|viewer)$")
    expires_at: datetime

    @field_validator("expires_at")
    @classmethod
    def validate_expiry(cls, value):
        if value.tzinfo is None:
            raise ValueError("La scadenza deve includere il fuso orario.")
        return value


class OrganizationInvitationAccept(BaseModel):
    token: str = Field(min_length=30, max_length=512)


class OrganizationInvitationQueuedResponse(BaseModel):
    invitation_id: UUID
    organization_id: UUID
    invited_user_id: UUID
    role_code: Literal["admin", "operator", "viewer"]
    expires_at: datetime
    delivery_status: Literal["queued"]


@router.post(
    "/api/v1/organizations/{organization_id}/invitations",
    status_code=201,
    response_model=OrganizationInvitationQueuedResponse,
)
def create_organization_invitation(
    organization_id: UUID,
    payload: OrganizationInvitationCreate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    sponsor = _organization_admin(actor, organization_id)
    organization = db.scalar(
        select(Organization).where(
            Organization.id == organization_id,
            Organization.installation_id == actor.installation_id,
            Organization.status == "active",
        ).with_for_update()
    )
    if organization is None:
        raise HTTPException(status_code=404, detail="Organizzazione non trovata.")
    now = _now()
    if payload.expires_at <= now:
        raise HTTPException(status_code=422, detail="La scadenza deve essere futura.")
    if sponsor.role_code.lower() != "owner" and payload.role_code == "admin":
        raise HTTPException(status_code=403, detail="Solo Owner può invitare un nuovo Admin.")

    normalized_email = str(payload.email).strip().lower()
    target = db.execute(
        select(UserEmail, User)
        .join(
            User,
            (User.id == UserEmail.user_id)
            & (User.identity_installation_id == UserEmail.identity_installation_id),
        )
        .where(
            UserEmail.identity_installation_id == actor.installation_id,
            UserEmail.normalized_email == normalized_email,
            UserEmail.verified_at.is_not(None),
            User.status == "active",
        )
    ).first()
    if target is None:
        raise HTTPException(
            status_code=404,
            detail="Identità non trovata: l'invito organizzativo alpha richiede un account già registrato e verificato nella stessa installazione.",
        )
    _, invited_user = target
    if invited_user.id == actor.user_id:
        raise HTTPException(status_code=409, detail="Non puoi invitare te stesso.")

    membership = db.scalar(
        select(Membership).where(
            Membership.organization_id == organization_id,
            Membership.installation_id == actor.installation_id,
            Membership.identity_installation_id == actor.installation_id,
            Membership.user_id == invited_user.id,
        ).with_for_update()
    )
    if membership is not None and membership.status == "active" and (
        membership.expires_at is None or membership.expires_at > now
    ):
        raise HTTPException(status_code=409, detail="L'utente è già membro attivo dell'organizzazione.")

    expired_pending = db.scalars(
        select(OrganizationInvitation).where(
            OrganizationInvitation.organization_id == organization_id,
            OrganizationInvitation.installation_id == actor.installation_id,
            OrganizationInvitation.invited_user_id == invited_user.id,
            OrganizationInvitation.status == "pending",
            OrganizationInvitation.expires_at <= now,
        ).with_for_update()
    ).all()
    for old_invitation in expired_pending:
        old_invitation.status = "expired"

    pending = db.scalar(
        select(OrganizationInvitation).where(
            OrganizationInvitation.organization_id == organization_id,
            OrganizationInvitation.installation_id == actor.installation_id,
            OrganizationInvitation.invited_user_id == invited_user.id,
            OrganizationInvitation.status == "pending",
            OrganizationInvitation.expires_at > now,
        ).with_for_update()
    )
    if pending is not None:
        raise HTTPException(status_code=409, detail="Esiste già un invito pendente per questo utente.")

    try:
        validate_email_delivery_configuration()
    except EmailDeliveryError as exc:
        raise HTTPException(status_code=503, detail="Servizio email non configurato per gli inviti.") from exc

    raw_token = create_session_token()
    invitation = OrganizationInvitation(
        id=uuid4(),
        organization_id=organization_id,
        installation_id=actor.installation_id,
        identity_installation_id=actor.installation_id,
        invited_user_id=invited_user.id,
        invited_by_user_id=actor.user_id,
        role_code=payload.role_code,
        token_hash=hash_session_token(raw_token),
        status="pending",
        created_at=now,
        expires_at=payload.expires_at,
        accepted_at=None,
        revoked_at=None,
    )
    db.add(invitation)
    try:
        encrypted_token = encrypt_email_outbox_token(
            token=raw_token,
            installation_id=str(actor.installation_id),
            invitation_id=str(invitation.id),
        )
    except EmailDeliveryError as exc:
        raise HTTPException(status_code=503, detail="Cifratura sicura della coda email non configurata.") from exc
    enqueue_event(
        db,
        installation_id=actor.installation_id,
        event_type="organization.invitation.email_requested",
        aggregate_type="organization_invitation",
        aggregate_id=invitation.id,
        event_key=f"organization-invitation-email:{invitation.id}",
        payload={
            "invitation_id": str(invitation.id),
            "invited_user_id": str(invited_user.id),
            "encrypted_token": encrypted_token,
        },
    )
    _append_security_event(
        db, actor, "organization.invitation.created", invitation.id,
        {"organization_id": str(organization_id), "invited_user_id": str(invited_user.id),
         "role_code": payload.role_code, "expires_at": payload.expires_at.isoformat(),
         "delivery": "queued"},
        "Invito organizzativo creato e email accodata", resource_type="organization_invitation",
    )
    db.commit()
    return {
        "invitation_id": str(invitation.id),
        "organization_id": str(organization_id),
        "invited_user_id": str(invited_user.id),
        "role_code": invitation.role_code,
        "expires_at": invitation.expires_at,
        "delivery_status": "queued",
    }


@router.get("/api/v1/organizations/{organization_id}/invitations")
def list_organization_invitations(
    organization_id: UUID,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _organization_admin(actor, organization_id)
    rows = db.scalars(
        select(OrganizationInvitation).where(
            OrganizationInvitation.organization_id == organization_id,
            OrganizationInvitation.installation_id == actor.installation_id,
        ).order_by(OrganizationInvitation.created_at.desc())
    ).all()
    return [
        {"id": str(item.id), "invited_user_id": str(item.invited_user_id),
         "role_code": item.role_code, "status": item.status, "created_at": item.created_at,
         "expires_at": item.expires_at, "accepted_at": item.accepted_at, "revoked_at": item.revoked_at}
        for item in rows
    ]


@router.post("/api/v1/organizations/{organization_id}/invitations/{invitation_id}/revoke")
def revoke_organization_invitation(
    organization_id: UUID,
    invitation_id: UUID,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    _organization_admin(actor, organization_id)
    invitation = db.scalar(
        select(OrganizationInvitation).where(
            OrganizationInvitation.id == invitation_id,
            OrganizationInvitation.organization_id == organization_id,
            OrganizationInvitation.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if invitation is None:
        raise HTTPException(status_code=404, detail="Invito non trovato.")
    if invitation.status != "pending":
        raise HTTPException(status_code=409, detail="Solo inviti pendenti possono essere revocati.")
    invitation.status = "revoked"
    invitation.revoked_at = _now()
    _append_security_event(
        db, actor, "organization.invitation.revoked", invitation.id,
        {"organization_id": str(organization_id), "invited_user_id": str(invitation.invited_user_id)},
        "Invito organizzativo revocato", resource_type="organization_invitation",
    )
    db.commit()
    return {"invitation_id": str(invitation.id), "status": invitation.status}


@router.post("/api/v1/organizations/invitations/accept")
def accept_organization_invitation(
    payload: OrganizationInvitationAccept,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    now = _now()
    invitation = db.scalar(
        select(OrganizationInvitation).where(
            OrganizationInvitation.token_hash == hash_session_token(payload.token),
            OrganizationInvitation.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if invitation is None or invitation.invited_user_id != actor.user_id:
        raise HTTPException(status_code=404, detail="Invito non trovato.")
    if invitation.status != "pending":
        raise HTTPException(status_code=409, detail="Invito non più valido.")
    if invitation.expires_at <= now:
        invitation.status = "expired"
        db.commit()
        raise HTTPException(status_code=410, detail="Invito scaduto.")

    membership = db.scalar(
        select(Membership).where(
            Membership.organization_id == invitation.organization_id,
            Membership.installation_id == actor.installation_id,
            Membership.identity_installation_id == actor.installation_id,
            Membership.user_id == actor.user_id,
        ).with_for_update()
    )
    if membership is None:
        membership = Membership(
            id=uuid4(),
            organization_id=invitation.organization_id,
            installation_id=actor.installation_id,
            user_id=actor.user_id,
            identity_installation_id=actor.installation_id,
            role_code=invitation.role_code,
            clearance_level="internal",
            status="active",
            expires_at=invitation.expires_at,
        )
        db.add(membership)
    else:
        if membership.status == "active" and (membership.expires_at is None or membership.expires_at > now):
            raise HTTPException(status_code=409, detail="Sei già membro attivo dell'organizzazione.")
        membership.role_code = invitation.role_code
        membership.status = "active"
        membership.expires_at = invitation.expires_at
    invitation.status = "accepted"
    invitation.accepted_at = now
    _append_security_event(
        db, actor, "organization.invitation.accepted", invitation.id,
        {"organization_id": str(invitation.organization_id), "membership_id": str(membership.id),
         "role_code": invitation.role_code},
        "Invito organizzativo accettato", resource_type="organization_invitation",
    )
    db.commit()
    return {
        "organization_id": str(invitation.organization_id),
        "membership_id": str(membership.id),
        "role_code": membership.role_code,
        "status": membership.status,
        "expires_at": membership.expires_at,
    }
