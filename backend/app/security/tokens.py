"""Token di sessione ad alta entropia: solo il digest viene persistito."""
from __future__ import annotations

from hashlib import sha256
import secrets


def create_session_token() -> str:
    # 32 byte CSPRNG -> 256 bit di entropia.
    return secrets.token_urlsafe(32)


def hash_session_token(token: str) -> str:
    if not token or len(token) > 512:
        raise ValueError("Token non valido.")
    return sha256(token.encode("utf-8")).hexdigest()
