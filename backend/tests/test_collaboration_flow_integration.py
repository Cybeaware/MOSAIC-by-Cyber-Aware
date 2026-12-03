"""Test d'integrazione PostgreSQL del flusso invito → accettazione → ownership."""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import delete, select, text

from app.api.v1.collaboration import (
    InvitationAccept,
    InvitationCreate,
    OwnershipTransfer,
    accept_invitation,
    create_invitation,
    transfer_ownership,
)
from app.api.v1.dependencies import CurrentActor
from app.db.session import SessionLocal
from app.models import (
    Installation,
    Investigation,
    InvestigationActivity,
    InvestigationInvitation,
    InvestigationParticipant,
    Membership,
    Organization,
    User,
    UserEmail,
)


@pytest.mark.skipif(
    not os.environ.get("MOSAIC_DATABASE_URL"),
    reason="Richiede PostgreSQL migrato (abilitato nella CI).",
)
def test_invitation_acceptance_and_owner_transfer_are_atomic_and_scoped():
    installation_id = uuid4()
    organization_id = uuid4()
    owner_user_id = uuid4()
    analyst_user_id = uuid4()
    investigation_id = uuid4()
    now = datetime.now(timezone.utc)

    with SessionLocal() as db:
        db.execute(
            text("SELECT set_config('mosaic.installation_id', :scope, false)"),
            {"scope": str(installation_id)},
        )
        try:
            installation = Installation(
                id=installation_id,
                name="Collaboration integration test",
                deployment_profile="self_hosted",
                status="active",
            )
            db.add(installation)
            db.flush()

            organization = Organization(
                id=organization_id,
                installation_id=installation_id,
                name="Collaboration Test Org",
                slug=f"collab-{str(organization_id)[:8]}",
                status="active",
            )
            owner = User(
                id=owner_user_id,
                identity_installation_id=installation_id,
                display_name="Test Owner",
                status="active",
            )
            analyst = User(
                id=analyst_user_id,
                identity_installation_id=installation_id,
                display_name="Test Analyst",
                status="active",
            )
            db.add_all([organization, owner, analyst])
            db.flush()

            owner_email = UserEmail(
                user_id=owner_user_id,
                identity_installation_id=installation_id,
                email=f"owner-{owner_user_id}@mosaic-platform.com",
                normalized_email=f"owner-{owner_user_id}@mosaic-platform.com",
                verified_at=now,
            )
            analyst_email = UserEmail(
                user_id=analyst_user_id,
                identity_installation_id=installation_id,
                email=f"analyst-{analyst_user_id}@mosaic-platform.com",
                normalized_email=f"analyst-{analyst_user_id}@mosaic-platform.com",
                verified_at=now,
            )
            owner_membership = Membership(
                organization_id=organization_id,
                installation_id=installation_id,
                user_id=owner_user_id,
                identity_installation_id=installation_id,
                role_code="owner",
                status="active",
            )
            analyst_membership = Membership(
                organization_id=organization_id,
                installation_id=installation_id,
                user_id=analyst_user_id,
                identity_installation_id=installation_id,
                role_code="operator",
                status="active",
            )
            db.add_all([owner_email, analyst_email, owner_membership, analyst_membership])
            db.flush()

            investigation = Investigation(
                id=investigation_id,
                organization_id=organization_id,
                installation_id=installation_id,
                owner_user_id=owner_user_id,
                identity_installation_id=installation_id,
                title="Invitation flow test",
                description="Synthetic integration fixture",
                status="open",
                autonomy_mode="manual",
                classification_level="internal",
                version=1,
            )
            owner_participant = InvestigationParticipant(
                id=uuid4(),
                investigation_id=investigation_id,
                organization_id=organization_id,
                installation_id=installation_id,
                user_id=owner_user_id,
                identity_installation_id=installation_id,
                role_code="owner",
                status="active",
                joined_at=now,
            )
            db.add_all([investigation, owner_participant])
            db.commit()

            owner_actor = CurrentActor(
                user_id=owner_user_id,
                installation_id=installation_id,
                session_id=uuid4(),
                mfa_verified=True,
                memberships=(owner_membership,),
            )
            analyst_actor = CurrentActor(
                user_id=analyst_user_id,
                installation_id=installation_id,
                session_id=uuid4(),
                mfa_verified=False,
                memberships=(analyst_membership,),
            )

            created = create_invitation(
                str(investigation_id),
                InvitationCreate(
                    email=analyst_email.email,
                    role_code="operator",
                    expires_at=now + timedelta(hours=12),
                ),
                owner_actor,
                db,
            )
            assert created["token"]
            invitation_before_accept = db.scalar(
                select(InvestigationInvitation).where(
                    InvestigationInvitation.id == created["invitation_id"]
                )
            )
            assert invitation_before_accept.token_hash != created["token"]
            assert not hasattr(invitation_before_accept, "token")

            accepted = accept_invitation(
                InvitationAccept(token=created["token"]),
                analyst_actor,
                db,
            )
            assert accepted["status"] == "active"
            assert accepted["role_code"] == "operator"

            invitation_row = db.get(InvestigationInvitation, UUID(created["invitation_id"]))
            assert invitation_row.status == "accepted"
            assert invitation_row.token_hash
            assert invitation_row.token_hash != created["token"]

            transferred = transfer_ownership(
                str(investigation_id),
                OwnershipTransfer(new_owner_user_id=analyst_user_id),
                owner_actor,
                db,
            )
            assert transferred["new_owner_user_id"] == str(analyst_user_id)

            db.refresh(investigation)
            db.refresh(owner_participant)
            analyst_participant = db.scalar(
                select(InvestigationParticipant).where(
                    InvestigationParticipant.investigation_id == investigation_id,
                    InvestigationParticipant.user_id == analyst_user_id,
                )
            )
            assert investigation.owner_user_id == analyst_user_id
            assert owner_participant.role_code == "admin"
            assert analyst_participant.role_code == "owner"

            with pytest.raises(HTTPException) as replay_error:
                accept_invitation(
                    InvitationAccept(token=created["token"]),
                    analyst_actor,
                    db,
                )
            assert replay_error.value.status_code == 409
            db.rollback()
        finally:
            # La cleanup viene eseguita con il contesto dell'installazione di test.
            db.rollback()
            db.execute(
                delete(InvestigationActivity).where(
                    InvestigationActivity.investigation_id == investigation_id
                )
            )
            db.execute(
                delete(InvestigationInvitation).where(
                    InvestigationInvitation.investigation_id == investigation_id
                )
            )
            db.execute(
                delete(InvestigationParticipant).where(
                    InvestigationParticipant.investigation_id == investigation_id
                )
            )
            db.execute(delete(Investigation).where(Investigation.id == investigation_id))
            db.execute(
                delete(Membership).where(Membership.organization_id == organization_id)
            )
            db.execute(
                delete(UserEmail).where(
                    UserEmail.identity_installation_id == installation_id
                )
            )
            db.execute(delete(User).where(User.identity_installation_id == installation_id))
            db.execute(delete(Organization).where(Organization.id == organization_id))
            db.execute(delete(Installation).where(Installation.id == installation_id))
            db.commit()
