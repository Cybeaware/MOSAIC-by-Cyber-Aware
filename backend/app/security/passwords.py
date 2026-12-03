"""Password hashing Argon2id.

Le password non vengono mai cifrate reversibilmente o registrate nei log.
"""
from __future__ import annotations

from functools import lru_cache

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError


_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


def validate_password_policy(password: str) -> None:
    if not isinstance(password, str) or len(password) < 12:
        raise ValueError("La password deve contenere almeno 12 caratteri.")
    if len(password) > 256:
        raise ValueError("La password supera la lunghezza massima consentita.")


def hash_password(password: str) -> str:
    validate_password_policy(password)
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError, TypeError):
        return False


@lru_cache(maxsize=1)
def dummy_password_hash() -> str:
    """Hash Argon2id fittizio per uniformare il costo dei login con email inesistente."""
    return _password_hasher.hash("MOSAIC-DUMMY-NOT-A-REAL-USER-SECRET")


def password_hash_needs_rehash(password_hash: str) -> bool:
    try:
        return _password_hasher.check_needs_rehash(password_hash)
    except (VerificationError, InvalidHashError, TypeError):
        return True
