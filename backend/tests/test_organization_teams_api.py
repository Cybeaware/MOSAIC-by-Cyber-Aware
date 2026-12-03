"""Test di contratto per team gerarchici e gestione membership."""
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.api.v1.teams import TeamCreate, TeamMemberAdd, TeamMemberUpdate, _slugify
from app.postgres_main import app


def test_team_api_routes_are_registered():
    paths = app.openapi()["paths"]
    assert "/api/v1/organizations/{organization_id}/teams" in paths
    assert "/api/v1/organizations/{organization_id}/teams/{team_id}" in paths
    assert "/api/v1/organizations/{organization_id}/teams/{team_id}/members" in paths
    assert "/api/v1/organizations/{organization_id}/teams/{team_id}/members/{user_id}" in paths


def test_team_name_slug_is_normalized():
    assert _slugify("Threat Intelligence & Research") == "threat-intelligence-research"
    with pytest.raises(Exception):
        _slugify(" !!! ")


def test_team_create_validates_name_and_parent():
    parent = uuid4()
    payload = TeamCreate(name="Cyber Research", parent_team_id=parent)
    assert payload.parent_team_id == parent
    with pytest.raises(ValidationError):
        TeamCreate(name="x")


def test_team_member_expiry_must_be_timezone_aware():
    with pytest.raises(ValidationError):
        TeamMemberAdd(user_id=uuid4(), expires_at=datetime(2030, 1, 1))
    valid = TeamMemberAdd(user_id=uuid4(), expires_at=datetime(2030, 1, 1, tzinfo=timezone.utc))
    assert valid.expires_at.tzinfo is not None


def test_team_member_update_requires_reason_and_valid_role():
    with pytest.raises(ValidationError):
        TeamMemberUpdate(role_code="owner", reason="Motivazione valida")
    update = TeamMemberUpdate(status="revoked", reason="Revoca approvata")
    assert update.status == "revoked"
