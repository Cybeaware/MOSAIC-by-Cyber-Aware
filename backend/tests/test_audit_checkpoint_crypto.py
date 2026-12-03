from datetime import datetime, timezone
from hashlib import sha256
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.security.audit_checkpoint import (
    canonical_checkpoint_hash,
    checkpoint_payload,
    merkle_root,
    ordered_event_chain,
    sign_checkpoint,
    verify_checkpoint_signature,
)


def test_merkle_root_is_deterministic_and_sensitive_to_order():
    first = sha256(b"event-one").hexdigest()
    second = sha256(b"event-two").hexdigest()
    third = sha256(b"event-three").hexdigest()
    assert merkle_root([first, second, third]) == merkle_root([first, second, third])
    assert merkle_root([first, second, third]) != merkle_root([second, first, third])
    assert merkle_root([first]) != merkle_root([first, second])


def test_checkpoint_payload_hash_and_ed25519_signature_round_trip():
    private_key = Ed25519PrivateKey.generate()
    payload = checkpoint_payload(
        checkpoint_id=uuid4(),
        installation_id=uuid4(),
        sequence_number=1,
        first_event_id=uuid4(),
        last_event_id=uuid4(),
        event_count=2,
        root=merkle_root([
            sha256(b"first").hexdigest(),
            sha256(b"second").hexdigest(),
        ]),
        previous_checkpoint_hash=None,
        created_at=datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc),
    )
    checkpoint_hash = canonical_checkpoint_hash(payload)
    signature = sign_checkpoint(checkpoint_hash, private_key)
    assert verify_checkpoint_signature(checkpoint_hash, signature, private_key.public_key()) is True
    assert verify_checkpoint_signature("0" * 64, signature, private_key.public_key()) is False


def test_ordered_chain_uses_hash_links_not_input_order():
    first_id = uuid4()
    second_id = uuid4()
    first_hash = sha256(b"first").hexdigest()
    second_hash = sha256(b"second").hexdigest()
    first = SimpleNamespace(id=first_id, previous_hash=None, event_hash=first_hash)
    second = SimpleNamespace(id=second_id, previous_hash=first_hash, event_hash=second_hash)
    ordered = ordered_event_chain([second, first])
    assert [item.id for item in ordered] == [first_id, second_id]


def test_ordered_chain_fails_closed_for_forks():
    root_hash = sha256(b"root").hexdigest()
    root = SimpleNamespace(id=uuid4(), previous_hash=None, event_hash=root_hash)
    child_a = SimpleNamespace(id=uuid4(), previous_hash=root_hash, event_hash=sha256(b"a").hexdigest())
    child_b = SimpleNamespace(id=uuid4(), previous_hash=root_hash, event_hash=sha256(b"b").hexdigest())
    with pytest.raises(ValueError, match="Fork"):
        ordered_event_chain([root, child_a, child_b])


def test_merkle_root_rejects_empty_or_non_sha256_values():
    with pytest.raises(ValueError, match="vuoto"):
        merkle_root([])
    with pytest.raises(ValueError, match="SHA-256"):
        merkle_root(["abcd"])


def test_audit_keyring_selects_active_key_and_verifies_historical_signatures(monkeypatch):
    import base64
    import json
    from cryptography.hazmat.primitives import serialization
    from app.security.audit_checkpoint import (
        active_signing_key_id,
        load_signing_private_key,
        load_verification_public_key,
    )

    old_private = Ed25519PrivateKey.generate()
    new_private = Ed25519PrivateKey.generate()

    def private_encoded(key):
        raw = key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    def public_encoded(key):
        raw = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    monkeypatch.setenv(
        "MOSAIC_AUDIT_SIGNING_KEYRING",
        json.dumps({"audit-2026-01": private_encoded(old_private),
                    "audit-2026-02": private_encoded(new_private)}),
    )
    monkeypatch.setenv(
        "MOSAIC_AUDIT_VERIFY_KEYRING",
        json.dumps({"audit-2026-01": public_encoded(old_private),
                    "audit-2026-02": public_encoded(new_private)}),
    )
    monkeypatch.setenv("MOSAIC_AUDIT_ACTIVE_KEY_ID", "audit-2026-01")

    old_hash = sha256(b"old checkpoint").hexdigest()
    old_signature = sign_checkpoint(old_hash, load_signing_private_key(active_signing_key_id()))
    assert verify_checkpoint_signature(
        old_hash, old_signature, load_verification_public_key("audit-2026-01")
    )

    monkeypatch.setenv("MOSAIC_AUDIT_ACTIVE_KEY_ID", "audit-2026-02")
    new_hash = sha256(b"new checkpoint").hexdigest()
    new_signature = sign_checkpoint(new_hash, load_signing_private_key(active_signing_key_id()))
    assert verify_checkpoint_signature(
        new_hash, new_signature, load_verification_public_key("audit-2026-02")
    )
    assert verify_checkpoint_signature(
        old_hash, old_signature, load_verification_public_key("audit-2026-01")
    )


def test_audit_keyring_missing_historical_public_key_fails_closed(monkeypatch):
    import base64
    import json
    from cryptography.hazmat.primitives import serialization
    from app.security.audit_checkpoint import load_verification_public_key

    key = Ed25519PrivateKey.generate()
    public_raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    encoded = base64.urlsafe_b64encode(public_raw).decode("ascii").rstrip("=")
    monkeypatch.setenv("MOSAIC_AUDIT_VERIFY_KEYRING", json.dumps({"current": encoded}))
    with pytest.raises(RuntimeError, match="storica .* non disponibile"):
        load_verification_public_key("retired-key")


def test_legacy_checkpoint_verification_does_not_follow_active_keyring(monkeypatch):
    import base64
    import json
    from cryptography.hazmat.primitives import serialization
    from app.security.audit_checkpoint import (
        load_legacy_verification_public_key,
        load_verification_public_key,
    )

    legacy = Ed25519PrivateKey.generate()
    active = Ed25519PrivateKey.generate()

    def public_encoded(key):
        raw = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    monkeypatch.setenv("MOSAIC_AUDIT_KEY_ID", "default")
    monkeypatch.setenv("MOSAIC_AUDIT_VERIFY_KEY", public_encoded(legacy))
    monkeypatch.setenv(
        "MOSAIC_AUDIT_VERIFY_KEYRING",
        json.dumps({"new-key": public_encoded(active)}),
    )
    monkeypatch.setenv("MOSAIC_AUDIT_SIGNING_KEYRING", "{}")
    assert load_legacy_verification_public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ) == legacy.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    with pytest.raises(RuntimeError, match="storica .* non disponibile"):
        load_verification_public_key("default")
