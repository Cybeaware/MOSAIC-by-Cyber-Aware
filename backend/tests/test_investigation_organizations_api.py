from fastapi.testclient import TestClient
from uuid import uuid4
from pydantic import ValidationError
from app.postgres_main import app

def test_investigation_organization_share_routes_are_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/investigations/{investigation_id}/organizations" in paths
    assert "/api/v1/investigations/{investigation_id}/organizations/{organization_id}" in paths

def test_organization_share_requires_authenticated_actor():
    response = TestClient(app).post(
        f"/api/v1/investigations/{uuid4()}/organizations",
        headers={"X-MOSAIC-Installation-ID": str(uuid4())},
        json={"destination_organization_id": str(uuid4()), "role_code": "viewer"},
    )
    assert response.status_code == 401

def test_organization_share_model_is_installation_scoped():
    from app.models import InvestigationOrganizationShare
    assert InvestigationOrganizationShare.__table__.schema == "investigations"
    assert "source_organization_id" in InvestigationOrganizationShare.__table__.c
    assert "destination_organization_id" in InvestigationOrganizationShare.__table__.c
    assert any(c.name == "uq_investigation_org_share_destination" for c in InvestigationOrganizationShare.__table__.constraints)

def test_organization_share_roles_cannot_grant_admin():
    from app.api.v1.investigation_organizations import OrganizationShareCreate
    OrganizationShareCreate(destination_organization_id=uuid4(), role_code="viewer")
    OrganizationShareCreate(destination_organization_id=uuid4(), role_code="operator")
    try:
        OrganizationShareCreate(destination_organization_id=uuid4(), role_code="admin")
    except ValidationError:
        pass
    else:
        raise AssertionError("La condivisione organizzativa non deve concedere privilegi amministrativi.")
