from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.operations.mfa_key_rotation import (
    _event_hash,
    _rotation_audit_body,
    rotate_batch,
)
from app.security.integrity import security_audit_body


def test_rotation_audit_body_is_reconstructable_by_chain_verifier():
    event_id = uuid4()
    installation_id = uuid4()
    occurred_at = datetime(2026, 12, 3, 21, 0, tzinfo=timezone.utc)
    previous_hash = "a" * 64
    body = _rotation_audit_body(event_id, installation_id, occurred_at, previous_hash)
    event = SimpleNamespace(
        id=event_id,
        installation_id=installation_id,
        actor_type="system",
        actor_reference="mfa-key-rotation",
        action="security.mfa_key_rotation",
        result="success",
        reason="Rotazione MFA completata per il batch richiesto.",
        source="api",
        resource_type=None,
        policy_version=None,
        occurred_at=occurred_at,
        previous_hash=previous_hash,
    )
    assert body == security_audit_body(event)
    assert len(_event_hash(body, previous_hash)) == 64


def test_rotation_requires_keyring(monkeypatch):
    monkeypatch.delenv("MOSAIC_MFA_KEYRING", raising=False)
    monkeypatch.delenv("MOSAIC_MFA_ACTIVE_KEY_ID", raising=False)
    with pytest.raises(RuntimeError, match="MOSAIC_MFA_KEYRING"):
        rotate_batch(uuid4(), apply=False)


@pytest.mark.parametrize("limit", [0, -1, 1001])
def test_rotation_rejects_unsafe_batch_limits(limit):
    with pytest.raises(ValueError):
        rotate_batch(uuid4(), apply=False, limit=limit)
