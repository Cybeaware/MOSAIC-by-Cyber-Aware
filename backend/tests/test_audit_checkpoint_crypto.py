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
