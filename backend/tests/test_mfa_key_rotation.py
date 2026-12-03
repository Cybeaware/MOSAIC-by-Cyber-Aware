from uuid import uuid4

import pytest

from app.operations.mfa_key_rotation import rotate_batch


def test_rotation_requires_keyring(monkeypatch):
    monkeypatch.delenv("MOSAIC_MFA_KEYRING", raising=False)
    monkeypatch.delenv("MOSAIC_MFA_ACTIVE_KEY_ID", raising=False)
    with pytest.raises(RuntimeError, match="MOSAIC_MFA_KEYRING"):
        rotate_batch(uuid4(), apply=False)


@pytest.mark.parametrize("limit", [0, -1, 1001])
def test_rotation_rejects_unsafe_batch_limits(limit):
    with pytest.raises(ValueError):
        rotate_batch(uuid4(), apply=False, limit=limit)
