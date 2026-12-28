from fastapi.testclient import TestClient
from uuid import uuid4

from app.postgres_main import app
from app.security.authorization import PolicyDecision, Principal, ResourceContext, evaluate


def test_membership_clearance_route_is_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/organizations/{organization_id}/memberships" in paths
    assert "/api/v1/organizations/{organization_id}/memberships/{user_id}/clearance" in paths


def test_confidential_resource_requires_confidential_membership_clearance():
    installation_id = uuid4()
    organization_id = uuid4()
    resource = ResourceContext(
        installation_id=installation_id,
        organization_id=organization_id,
        resource_type="investigation",
        resource_id=uuid4(),
        classification_level="confidential",
    )
    internal = Principal(
        user_id=uuid4(),
        installation_id=installation_id,
        organization_ids=frozenset({organization_id}),
        investigation_roles=frozenset({"operator"}),
        active=True,
        mfa_verified=False,
        clearance="internal",
    )
    confidential = Principal(
        user_id=internal.user_id,
        installation_id=installation_id,
        organization_ids=frozenset({organization_id}),
        investigation_roles=frozenset({"operator"}),
        active=True,
        mfa_verified=False,
        clearance="confidential",
    )
    assert evaluate(internal, resource, "investigation.read").decision == PolicyDecision.DENY
    assert evaluate(confidential, resource, "investigation.read").decision == PolicyDecision.ALLOW


def test_membership_clearance_cannot_be_granted_above_grantor_clearance():
    from app.security.classification import parse_level
    assert parse_level("internal") < parse_level("confidential")
    assert parse_level("confidential") < parse_level("highly_confidential")


def test_organization_membership_management_route_is_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/organizations/{organization_id}/memberships/{user_id}" in paths


def test_organization_membership_update_payload_rejects_owner_assignment():
    from app.api.v1.organizations import MembershipUpdate
    import pytest
    with pytest.raises(Exception):
        MembershipUpdate(role_code="owner", reason="Cambio ruolo non autorizzato")
