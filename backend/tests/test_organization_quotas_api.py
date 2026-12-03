"""Contratti API per le quote organizzative."""
from uuid import uuid4
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.api.v1.quotas import (
    DEFAULT_QUOTAS,
    QuotaUpdate,
    _require_quota_admin,
    _serialize,
)
from app.api.v1.dependencies import CurrentActor


def test_default_quotas_are_explicit_and_operational_only():
    assert DEFAULT_QUOTAS == {
        "max_queued_jobs": 100,
        "max_concurrent_jobs": 10,
        "max_jobs_per_day": 1000,
    }
    result = _serialize(uuid4(), None)
    assert result["source"] == "defaults"
    assert result["max_queued_jobs"] == 100


def test_quota_payload_accepts_valid_limits():
    payload = QuotaUpdate(
        max_queued_jobs=200,
        max_concurrent_jobs=12,
        max_jobs_per_day=3000,
        reason="Adeguamento capacità organizzativa",
    )
    assert payload.max_concurrent_jobs == 12


@pytest.mark.parametrize(
    "field,value",
    [
        ("max_queued_jobs", 0),
        ("max_concurrent_jobs", 0),
        ("max_jobs_per_day", 0),
    ],
)
def test_quota_payload_rejects_non_positive_limits(field, value):
    values = {
        "max_queued_jobs": 100,
        "max_concurrent_jobs": 10,
        "max_jobs_per_day": 1000,
        "reason": "Motivazione valida per il test",
    }
    values[field] = value
    with pytest.raises(Exception):
        QuotaUpdate(**values)


def test_quota_admin_requires_active_owner_or_admin_and_mfa():
    organization_id = uuid4()
    actor = CurrentActor(
        user_id=uuid4(),
        installation_id=uuid4(),
        session_id=uuid4(),
        mfa_verified=False,
        memberships=(),
    )
    with pytest.raises(HTTPException) as exc:
        _require_quota_admin(actor, organization_id)
    assert exc.value.status_code == 404


def test_quota_admin_requires_owner_or_admin_and_verified_mfa():
    organization_id = uuid4()
    membership = SimpleNamespace(
        organization_id=organization_id,
        status="active",
        role_code="admin",
    )
    actor = CurrentActor(
        user_id=uuid4(),
        installation_id=uuid4(),
        session_id=uuid4(),
        mfa_verified=True,
        memberships=(membership,),
    )
    assert _require_quota_admin(actor, organization_id) is membership

    actor_without_mfa = CurrentActor(
        user_id=actor.user_id,
        installation_id=actor.installation_id,
        session_id=actor.session_id,
        mfa_verified=False,
        memberships=(membership,),
    )
    with pytest.raises(HTTPException) as exc:
        _require_quota_admin(actor_without_mfa, organization_id)
    assert exc.value.status_code == 403


def test_quota_routes_are_registered_in_postgresql_api():
    from app.postgres_main import app

    paths = {route.path for route in app.routes}
    assert "/api/v1/organizations/{organization_id}/quotas" in paths
