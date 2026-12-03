"""Checkpoint Merkle + Ed25519 per le catene security audit.

La chiave privata deve arrivare da secret manager/KMS. Il codice non genera
chiavi automaticamente e non simula un timestamp authority esterno.
"""
from __future__ import annotations

import base64
from datetime import datetime
from hashlib import sha256
import json
import os
from typing import Iterable, Any
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def _decode_urlsafe(value: str) -> bytes:
    raw = value.strip()
    if not raw:
        raise ValueError("Chiave audit non configurata.")
    return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))


def load_signing_private_key() -> Ed25519PrivateKey:
    encoded = os.environ.get("MOSAIC_AUDIT_SIGNING_KEY", "").strip()
    if not encoded:
        raise RuntimeError("MOSAIC_AUDIT_SIGNING_KEY non configurata nel secret manager.")
    raw = _decode_urlsafe(encoded)
    if len(raw) != 32:
        raise RuntimeError("MOSAIC_AUDIT_SIGNING_KEY deve codificare esattamente 32 byte Ed25519.")
    return Ed25519PrivateKey.from_private_bytes(raw)


def load_verification_public_key() -> Ed25519PublicKey:
    encoded = os.environ.get("MOSAIC_AUDIT_VERIFY_KEY", "").strip()
    if encoded:
        raw = _decode_urlsafe(encoded)
        if len(raw) != 32:
            raise RuntimeError("MOSAIC_AUDIT_VERIFY_KEY deve codificare esattamente 32 byte Ed25519.")
        return Ed25519PublicKey.from_public_bytes(raw)
    return load_signing_private_key().public_key()


def public_key_base64url(private_key: Ed25519PrivateKey) -> str:
    return public_key_value_base64url(private_key.public_key())


def public_key_value_base64url(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def ordered_event_chain(rows: Iterable[Any]) -> list[Any]:
    items = list(rows)
    if not items:
        return []
    children: dict[str | None, list[Any]] = {}
    seen_hashes: set[str] = set()
    for item in items:
        digest = str(item.event_hash or "")
        if not digest or digest in seen_hashes:
            raise ValueError("Hash mancante o duplicato nella catena audit.")
        seen_hashes.add(digest)
        children.setdefault(item.previous_hash, []).append(item)
    roots = children.get(None, [])
    if len(roots) != 1:
        raise ValueError("La catena audit deve avere un solo evento genesis.")
    ordered: list[Any] = []
    visited: set[str] = set()
    current = roots[0]
    while current is not None:
        digest = str(current.event_hash)
        if digest in visited:
            raise ValueError("Ciclo rilevato nella catena audit.")
        visited.add(digest)
        ordered.append(current)
        successors = children.get(digest, [])
        if len(successors) > 1:
            raise ValueError("Fork rilevato nella catena audit.")
        current = successors[0] if successors else None
    if len(ordered) != len(items):
        raise ValueError("La catena contiene eventi disconnessi.")
    return ordered


def merkle_root(event_hashes: Iterable[str]) -> str:
    hashes = list(event_hashes)
    if not hashes:
        raise ValueError("Un checkpoint non può essere vuoto.")
    level: list[bytes] = []
    for value in hashes:
        try:
            digest = bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError("Formato event_hash non valido.") from exc
        if len(digest) != 32:
            raise ValueError("Gli event_hash devono essere SHA-256.")
        level.append(sha256(b"\x00" + digest).digest())
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        next_level = []
        for index in range(0, len(level), 2):
            next_level.append(sha256(b"\x01" + level[index] + level[index + 1]).digest())
        level = next_level
    return level[0].hex()


def checkpoint_payload(
    *,
    checkpoint_id: UUID,
    installation_id: UUID,
    sequence_number: int,
    first_event_id: UUID,
    last_event_id: UUID,
    event_count: int,
    root: str,
    previous_checkpoint_hash: str | None,
    created_at: datetime,
) -> dict:
    return {
        "checkpoint_id": str(checkpoint_id),
        "installation_id": str(installation_id),
        "sequence_number": sequence_number,
        "first_event_id": str(first_event_id),
        "last_event_id": str(last_event_id),
        "event_count": event_count,
        "merkle_root": root,
        "previous_checkpoint_hash": previous_checkpoint_hash,
        "created_at": created_at.isoformat(),
    }


def canonical_checkpoint_hash(payload: dict) -> str:
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return sha256(encoded).hexdigest()


def sign_checkpoint(checkpoint_hash: str, private_key: Ed25519PrivateKey | None = None) -> bytes:
    key = private_key or load_signing_private_key()
    digest = bytes.fromhex(checkpoint_hash)
    if len(digest) != 32:
        raise ValueError("Checkpoint hash non valido.")
    return key.sign(digest)


def verify_checkpoint_signature(
    checkpoint_hash: str,
    signature: bytes,
    public_key: Ed25519PublicKey | None = None,
) -> bool:
    key = public_key or load_verification_public_key()
    digest = bytes.fromhex(checkpoint_hash)
    if len(digest) != 32:
        return False
    try:
        key.verify(signature, digest)
        return True
    except (InvalidSignature, ValueError):
        return False
