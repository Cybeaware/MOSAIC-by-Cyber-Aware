"""Collaborazione investigativa: partecipanti, inviti monouso e trasferimento Owner."""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.api.v1.investigations import _activity, _authorized_investigation
from app.models import (
    InvestigationInvitation,
    InvestigationParticipant,
    Membership,
    User,
    UserEmail,
)
from app.security.tokens import create_session_token, hash_session_token


router = APIRouter(tags=["Collaboration"])


class InvitationCreate(BaseModel):
    email: EmailStr
    role_code: str = Field(pattern="^(admin|operator|viewer)$")
    expires_at: datetime


class ParticipantUpdate(BaseModel):
    role_code: str | None = Field(default=None, pattern="^(admin|operator|viewer)$")
    expires_at: datetime | None = None
    status: str | None = Field(default=None, pattern="^(active|suspended|revoked)$")


class OwnershipTransfer(BaseModel):
    new_owner_user_id: UUID


class InvitationAccept(BaseModel):
    token: str = Field(min_length=30, max_length=512)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _manager_investigation(
    db: Session,
    actor: CurrentActor,
    investigation_id: str,
):
    return _authorized_investigation(db, actor, investigation_id, "participant.manage")


@router.get("/api/v1/investigations/{investigation_id}/participants")
def list_participants(
    investigation_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(db, actor, investigation_id, "investigation.read")
    rows = db.execute(
        select(InvestigationParticipant, User)
        .join(
            User,
            (User.id == InvestigationParticipant.user_id)
            & (User.identity_installation_id == InvestigationParticipant.identity_installation_id),
        )
        .where(
            InvestigationParticipant.investigation_id == investigation.id,
            InvestigationParticipant.installation_id == actor.installation_id,
        )
        .order_by(InvestigationParticipant.created_at)
    ).all()
    return [
        {
            "user_id": str(participant.user_id),
            "display_name": user.display_name,
            "role_code": participant.role_code,
            "status": participant.status,
            "expires_at": participant.expires_at,
            "joined_at": participant.joined_at,
        }
        for participant, user in rows
    ]


@router.post("/api/v1/investigations/{investigation_id}/invitations", status_code=201)
def create_invitation(
    investigation_id: str,
    payload: InvitationCreate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _manager_investigation(db, actor, investigation_id)
    now = _now()
    if payload.expires_at.tzinfo is None or payload.expires_at <= now:
        raise HTTPException(status_code=422, detail="La scadenza deve essere futura e includere il fuso orario.")

    normalized_email = str(payload.email).strip().lower()
    target = db.execute(
        select(UserEmail, User, Membership)
        .join(
            User,
            (User.id == UserEmail.user_id)
            & (User.identity_installation_id == UserEmail.identity_installation_id),
        )
        .join(
            Membership,
            (Membership.user_id == User.id)
            & (Membership.identity_installation_id == User.identity_installation_id),
        )
        .where(
            UserEmail.identity_installation_id == actor.installation_id,
            UserEmail.normalized_email == normalized_email,
            UserEmail.verified_at.is_not(None),
            User.status == "active",
            Membership.organization_id == investigation.organization_id,
            Membership.installation_id == actor.installation_id,
            Membership.status == "active",
            (Membership.expires_at.is_(None)) | (Membership.expires_at > now),
        )
    ).first()
    if target is None:
        raise HTTPException(
            status_code=404,
            detail="Utente non trovato o non membro attivo dell'organizzazione dell'indagine.",
        )
    _, invited_user, _ = target
    if invited_user.id == actor.user_id:
        raise HTTPException(status_code=409, detail="Non puoi invitare te stesso.")

    participant = db.scalar(
        select(InvestigationParticipant).where(
            InvestigationParticipant.investigation_id == investigation.id,
            InvestigationParticipant.user_id == invited_user.id,
        ).with_for_update()
    )
    if participant is not None and participant.status in {"active", "invited", "suspended"}:
        raise HTTPException(status_code=409, detail="L'utente è già partecipante o ha un invito non concluso.")

    raw_token = create_session_token()
    invitation = InvestigationInvitation(
        id=uuid4(),
        investigation_id=investigation.id,
        organization_id=investigation.organization_id,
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
    if participant is None:
        participant = InvestigationParticipant(
            id=uuid4(),
            investigation_id=investigation.id,
            organization_id=investigation.organization_id,
            installation_id=actor.installation_id,
            user_id=invited_user.id,
            identity_installation_id=actor.installation_id,
            role_code=payload.role_code,
            status="invited",
            expires_at=payload.expires_at,
            joined_at=None,
        )
        db.add(participant)
    else:
        participant.role_code = payload.role_code
        participant.status = "invited"
        participant.expires_at = payload.expires_at
        participant.joined_at = None
    db.add(invitation)
    _activity(db, investigation, str(actor.user_id), "participant.invited", {
        "invitation_id": str(invitation.id),
        "invited_user_id": str(invited_user.id),
        "role_code": payload.role_code,
        "expires_at": payload.expires_at.isoformat(),
    })
    db.commit()
    return {
        "invitation_id": str(invitation.id),
        "invited_user_id": str(invited_user.id),
        "role_code": payload.role_code,
        "expires_at": invitation.expires_at,
        "token": raw_token,
        "warning": "Il token è mostrato una sola volta. Trasmettilo al destinatario tramite un canale sicuro.",
    }


@router.post("/api/v1/invitations/accept")
def accept_invitation(
    payload: InvitationAccept,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    now = _now()
    token_hash = hash_session_token(payload.token)
    invitation = db.scalar(
        select(InvestigationInvitation).where(
            InvestigationInvitation.token_hash == token_hash,
            InvestigationInvitation.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if invitation is None or invitation.invited_user_id != actor.user_id:
        raise HTTPException(status_code=404, detail="Invito non trovato.")
    if invitation.status != "pending" or invitation.revoked_at is not None:
        raise HTTPException(status_code=409, detail="Invito non più valido.")
    if invitation.expires_at <= now:
        invitation.status = "expired"
        db.commit()
        raise HTTPException(status_code=410, detail="Invito scaduto.")

    membership = db.scalar(
        select(Membership).where(
            Membership.organization_id == invitation.organization_id,
            Membership.user_id == actor.user_id,
            Membership.installation_id == actor.installation_id,
            Membership.identity_installation_id == actor.installation_id,
            Membership.status == "active",
            (Membership.expires_at.is_(None)) | (Membership.expires_at > now),
        )
    )
    if membership is None:
        raise HTTPException(status_code=403, detail="Appartenenza organizzativa non più valida.")

    participant = db.scalar(
        select(InvestigationParticipant).where(
            InvestigationParticipant.investigation_id == invitation.investigation_id,
            InvestigationParticipant.user_id == actor.user_id,
            InvestigationParticipant.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if participant is None or participant.status != "invited":
        raise HTTPException(status_code=409, detail="Stato partecipante non coerente con l'invito.")
    participant.status = "active"
    participant.role_code = invitation.role_code
    participant.joined_at = now
    participant.expires_at = invitation.expires_at
    invitation.status = "accepted"
    invitation.accepted_at = now

    from app.models import Investigation
    investigation = db.get(Investigation, invitation.investigation_id)
    if investigation is not None:
        _activity(db, investigation, str(actor.user_id), "participant.invitation_accepted", {
            "invitation_id": str(invitation.id),
            "role_code": invitation.role_code,
        })
    db.commit()
    return {
        "invitation_id": str(invitation.id),
        "investigation_id": str(invitation.investigation_id),
        "role_code": invitation.role_code,
        "status": "active",
        "expires_at": invitation.expires_at,
    }


@router.get("/api/v1/investigations/{investigation_id}/invitations")
def list_invitations(
    investigation_id: str,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _manager_investigation(db, actor, investigation_id)
    rows = db.scalars(
        select(InvestigationInvitation).where(
            InvestigationInvitation.investigation_id == investigation.id,
            InvestigationInvitation.installation_id == actor.installation_id,
        ).order_by(InvestigationInvitation.created_at.desc())
    ).all()
    return [
        {
            "id": str(item.id),
            "invited_user_id": str(item.invited_user_id),
            "role_code": item.role_code,
            "status": item.status,
            "created_at": item.created_at,
            "expires_at": item.expires_at,
            "accepted_at": item.accepted_at,
            "revoked_at": item.revoked_at,
        }
        for item in rows
    ]


@router.post("/api/v1/investigations/{investigation_id}/invitations/{invitation_id}/revoke")
def revoke_invitation(
    investigation_id: str,
    invitation_id: UUID,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _manager_investigation(db, actor, investigation_id)
    invitation = db.scalar(
        select(InvestigationInvitation).where(
            InvestigationInvitation.id == invitation_id,
            InvestigationInvitation.investigation_id == investigation.id,
            InvestigationInvitation.installation_id == actor.installation_id,
        ).with_for_update()
    )
    if invitation is None:
        raise HTTPException(status_code=404, detail="Invito non trovato.")
    if invitation.status != "pending":
        raise HTTPException(status_code=409, detail="Solo inviti pendenti possono essere revocati.")
    now = _now()
    invitation.status = "revoked"
    invitation.revoked_at = now
    participant = db.scalar(
        select(InvestigationParticipant).where(
            InvestigationParticipant.investigation_id == investigation.id,
            InvestigationParticipant.user_id == invitation.invited_user_id,
        ).with_for_update()
    )
    if participant is not None and participant.status == "invited":
        participant.status = "revoked"
    _activity(db, investigation, str(actor.user_id), "participant.invitation_revoked", {
        "invitation_id": str(invitation.id),
        "invited_user_id": str(invitation.invited_user_id),
    })
    db.commit()
    return {"invitation_id": str(invitation.id), "status": "revoked"}


@router.patch("/api/v1/investigations/{investigation_id}/participants/{user_id}")
def update_participant(
    investigation_id: str,
    user_id: UUID,
    payload: ParticipantUpdate,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, requester = _manager_investigation(db, actor, investigation_id)
    participant = db.scalar(
        select(InvestigationParticipant).where(
            InvestigationParticipant.investigation_id == investigation.id,
            InvestigationParticipant.user_id == user_id,
        ).with_for_update()
    )
    if participant is None:
        raise HTTPException(status_code=404, detail="Partecipante non trovato.")
    if participant.role_code == "owner":
        raise HTTPException(status_code=409, detail="L'Owner può essere sostituito solo tramite trasferimento proprietà.")
    if participant.status == "invited":
        raise HTTPException(status_code=409, detail="Modifica o revoca l'invito pendente tramite gli endpoint inviti.")
    if participant.status == "revoked":
        raise HTTPException(status_code=409, detail="Un partecipante revocato deve ricevere un nuovo invito.")
    if requester.role_code != "owner" and payload.role_code == "admin":
        raise HTTPException(status_code=403, detail="Solo l'Owner può assegnare il ruolo Admin.")
    changes = payload.model_dump(exclude_unset=True, exclude_none=True)
    if not changes:
        raise HTTPException(status_code=400, detail="Nessuna modifica indicata.")
    if "expires_at" in changes and changes["expires_at"] is not None:
        if changes["expires_at"].tzinfo is None or changes["expires_at"] <= _now():
            raise HTTPException(status_code=422, detail="La scadenza deve essere futura e includere il fuso orario.")
    for key, value in changes.items():
        setattr(participant, key, value)
    if participant.status == "active" and participant.joined_at is None:
        raise HTTPException(status_code=409, detail="Un invito deve essere accettato dal destinatario.")
    _activity(db, investigation, str(actor.user_id), "participant.updated", {
        "target_user_id": str(user_id),
        "changes": {key: value.isoformat() if isinstance(value, datetime) else value for key, value in changes.items()},
    })
    db.commit()
    return {
        "user_id": str(participant.user_id),
        "role_code": participant.role_code,
        "status": participant.status,
        "expires_at": participant.expires_at,
    }


@router.post("/api/v1/investigations/{investigation_id}/transfer-ownership")
def transfer_ownership(
    investigation_id: str,
    payload: OwnershipTransfer,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    investigation, _ = _authorized_investigation(
        db, actor, investigation_id, "investigation.transfer_owner"
    )
    # Serializza i trasferimenti concorrenti e blocca la riga del proprietario attuale.
    from app.models import Investigation
    investigation = db.scalar(
        select(Investigation).where(
            Investigation.id == investigation.id,
            Investigation.installation_id == actor.installation_id,
        ).with_for_update()
    )
    current_owner = db.scalar(
        select(InvestigationParticipant).where(
            InvestigationParticipant.investigation_id == investigation.id,
            InvestigationParticipant.user_id == actor.user_id,
            InvestigationParticipant.role_code == "owner",
            InvestigationParticipant.status == "active",
        ).with_for_update()
    )
    if current_owner is None or investigation.owner_user_id != actor.user_id:
        raise HTTPException(status_code=409, detail="Ownership non coerente; trasferimento bloccato.")
    if payload.new_owner_user_id == actor.user_id:
        raise HTTPException(status_code=409, detail="L'utente indicato è già proprietario.")
    now = _now()
    target = db.scalar(
        select(InvestigationParticipant)
        .join(
            Membership,
            (Membership.organization_id == InvestigationParticipant.organization_id)
            & (Membership.user_id == InvestigationParticipant.user_id)
            & (Membership.installation_id == InvestigationParticipant.installation_id)
            & (Membership.identity_installation_id == InvestigationParticipant.identity_installation_id),
        )
        .where(
            InvestigationParticipant.investigation_id == investigation.id,
            InvestigationParticipant.user_id == payload.new_owner_user_id,
            InvestigationParticipant.status == "active",
            InvestigationParticipant.role_code.in_({"admin", "operator", "viewer"}),
            (InvestigationParticipant.expires_at.is_(None))
            | (InvestigationParticipant.expires_at > now),
            Membership.status == "active",
            (Membership.expires_at.is_(None)) | (Membership.expires_at > now),
        ).with_for_update(of=InvestigationParticipant)
    )
    if target is None:
        raise HTTPException(status_code=404, detail="Il nuovo proprietario deve essere un partecipante attivo.")
    current_owner.role_code = "admin"
    # Il vincolo parziale uq_investigation_single_active_owner è immediato.
    # Demotion + flush devono precedere la promozione del nuovo proprietario.
    db.flush()
    target.role_code = "owner"
    investigation.owner_user_id = target.user_id
    investigation.version += 1
    investigation.updated_at = _now()
    _activity(db, investigation, str(actor.user_id), "investigation.ownership_transferred", {
        "previous_owner_user_id": str(actor.user_id),
        "new_owner_user_id": str(target.user_id),
    })
    db.commit()
    return {
        "investigation_id": str(investigation.id),
        "previous_owner_user_id": str(actor.user_id),
        "new_owner_user_id": str(target.user_id),
        "status": "transferred",
    }
