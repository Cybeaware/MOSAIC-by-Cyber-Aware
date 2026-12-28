"""Contratti per il ciclo di vita degli inviti organizzativi."""
from datetime import datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.api.v1.organization_invitations import OrganizationInvitationCreate, OrganizationInvitationAccept
from app.postgres_main import app


def test_organization_invitation_routes_are_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/organizations/{organization_id}/invitations" in paths
    assert "/api/v1/organizations/{organization_id}/invitations/{invitation_id}/revoke" in paths
    assert "/api/v1/organizations/invitations/accept" in paths


def test_organization_invitation_requires_timezone_aware_expiry():
    with pytest.raises(ValidationError):
        OrganizationInvitationCreate(email="analyst@mosaic-platform.com", role_code="viewer", expires_at=datetime(2030, 1, 1))
    valid = OrganizationInvitationCreate(
        email="analyst@mosaic-platform.com",
        role_code="viewer",
        expires_at=datetime.fromisoformat("2030-01-01T00:00:00+00:00"),
    )
    assert valid.expires_at.tzinfo is not None


def test_organization_invitation_cannot_grant_owner_role():
    with pytest.raises(ValidationError):
        OrganizationInvitationCreate(
            email="analyst@mosaic-platform.com",
            role_code="owner",
            expires_at=datetime.fromisoformat("2030-01-01T00:00:00+00:00"),
        )


def test_accept_payload_requires_a_nontrivial_token():
    with pytest.raises(ValidationError):
        OrganizationInvitationAccept(token="short")
    assert len(OrganizationInvitationAccept(token="x" * 40).token) == 40


def test_organization_invitation_response_schema_never_exposes_bearer_token():
    schema = app.openapi()["components"]["schemas"]["OrganizationInvitationQueuedResponse"]
    properties = schema["properties"]
    assert set(properties) == {
        "invitation_id", "organization_id", "invited_user_id",
        "role_code", "expires_at", "delivery_status",
    }
    assert "token" not in properties
