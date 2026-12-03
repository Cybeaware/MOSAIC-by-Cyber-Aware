"""Dipendenze API v1 con RLS e sessioni revocabili."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator
from uuid import UUID

from fastapi import Depends, Header, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.session import SessionLocal
from app.models import Membership, User, UserMfaMethod, UserSession
from app.security.tokens import hash_session_token


bearer_scheme = HTTPBearer(auto_error=False)


def session_matches_installation(session, requested_installation_id: UUID | None) -> bool:
    """Fail closed quando token e tenant richiesto non coincidono."""
    return bool(
        session is not None
        and requested_installation_id is not None
        and session.identity_installation_id == requested_installation_id
    )


@dataclass(frozen=True)
class CurrentActor:
    user_id: UUID
    installation_id: UUID
    session_id: UUID
    mfa_verified: bool
    memberships: tuple[Membership, ...]
    mfa_recovery_used: bool = False


def get_db(
    installation_id: UUID = Header(alias="X-MOSAIC-Installation-ID"),
) -> Iterator[Session]:
    """Apre una transazione con tenant context transaction-local.

    L'ID installazione viene validato come UUID; l'effettivo accesso è comunque
    subordinato alla sessione bearer e alle policy RLS/autorizzative.
    """
    db = SessionLocal()
    db.info["mosaic.requested_installation_id"] = installation_id
    try:
        from sqlalchemy import text

        db.execute(
            text("SELECT set_config('mosaic.installation_id', :installation_id, true)"),
            {"installation_id": str(installation_id)},
        )
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def get_current_actor(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> CurrentActor:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Autenticazione richiesta.", headers={"WWW-Authenticate": "Bearer"})

    try:
        token_digest = hash_session_token(credentials.credentials)
    except ValueError:
        raise HTTPException(status_code=401, detail="Sessione non valida.")

    requested_installation_id = db.info.get("mosaic.requested_installation_id")
    now = datetime.now(timezone.utc)
    session = db.scalar(
        select(UserSession).where(UserSession.token_hash == token_digest)
    )
    if (
        session is None
        or session.revoked_at is not None
        or session.expires_at <= now
        or not session_matches_installation(session, requested_installation_id)
    ):
        raise HTTPException(status_code=401, detail="Sessione non valida o scaduta.")

    user = db.scalar(
        select(User).where(
            User.id == session.user_id,
            User.identity_installation_id == session.identity_installation_id,
        )
    )
    if user is None or user.status != "active":
        raise HTTPException(status_code=401, detail="Identità non attiva.")

    memberships = tuple(
        db.scalars(
            select(Membership).where(
                Membership.user_id == user.id,
                Membership.identity_installation_id == session.identity_installation_id,
                Membership.installation_id == session.identity_installation_id,
                Membership.status == "active",
                (Membership.expires_at.is_(None)) | (Membership.expires_at > now),
            )
        ).all()
    )
    privileged = any(m.role_code.lower() in {"owner", "admin"} for m in memberships)
    if privileged:
        active_mfa = db.scalar(
            select(UserMfaMethod.id).where(
                UserMfaMethod.user_id == user.id,
                UserMfaMethod.identity_installation_id == session.identity_installation_id,
                UserMfaMethod.method_type == "totp",
                UserMfaMethod.status == "active",
                UserMfaMethod.verified_at.is_not(None),
            ).limit(1)
        )
        enrollment_paths = {
            "/api/v1/auth/mfa/totp/status",
            "/api/v1/auth/mfa/totp/enroll",
            "/api/v1/auth/mfa/totp/verify",
        }
        if active_mfa is None and request.url.path not in enrollment_paths:
            raise HTTPException(status_code=403, detail="MFA obbligatoria: completa la configurazione TOTP prima di usare MOSAIC.")
        if active_mfa is not None and not session.mfa_verified:
            raise HTTPException(status_code=403, detail="Sessione non verificata con MFA.")

    if session.mfa_recovery_used and request.url.path not in {
        "/api/v1/auth/mfa/totp/status",
        "/api/v1/auth/mfa/totp/enroll",
        "/api/v1/auth/mfa/totp/verify",
    }:
        raise HTTPException(status_code=403, detail="È stato usato un codice di recupero: sostituisci il dispositivo MFA prima di continuare.")

    session.last_used_at = now
    return CurrentActor(
        user_id=user.id,
        installation_id=session.identity_installation_id,
        session_id=session.id,
        mfa_verified=bool(session.mfa_verified),
        mfa_recovery_used=bool(session.mfa_recovery_used),
        memberships=memberships,
    )
