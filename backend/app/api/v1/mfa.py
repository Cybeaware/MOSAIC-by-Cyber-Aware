"""Enrollment e verifica MFA TOTP per account MOSAIC."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import os
import secrets
import pyotp
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.v1.auth import _audit
from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.models import UserMfaMethod, UserMfaRecoveryCode, UserRecoveryEvent, UserSession
from app.security.mfa import decrypt_totp_secret, encrypt_totp_secret, generate_totp_secret, verify_totp_once


router = APIRouter(prefix="/api/v1/auth/mfa/totp", tags=["Authentication / MFA"])
MAX_ENROLLMENT_ATTEMPTS = 8
ENROLLMENT_LOCK_DURATION = timedelta(minutes=15)


class VerifyTotpRequest(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")


def _aad(actor: CurrentActor) -> bytes:
    return f"{actor.installation_id}:{actor.user_id}:totp".encode("utf-8")


def _active_or_pending(db: Session, actor: CurrentActor) -> UserMfaMethod | None:
    return db.scalar(
        select(UserMfaMethod)
        .where(
            UserMfaMethod.user_id == actor.user_id,
            UserMfaMethod.identity_installation_id == actor.installation_id,
            UserMfaMethod.method_type == "totp",
        )
        .with_for_update()
    )


@router.get("/status")
def totp_status(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    method = _active_or_pending(db, actor)
    privileged = any(m.role_code.lower() in {"owner", "admin"} for m in actor.memberships)
    recovery_codes_remaining = db.scalar(
        select(func.count()).select_from(UserMfaRecoveryCode).where(
            UserMfaRecoveryCode.user_id == actor.user_id,
            UserMfaRecoveryCode.identity_installation_id == actor.installation_id,
            UserMfaRecoveryCode.used_at.is_(None),
            UserMfaRecoveryCode.revoked_at.is_(None),
        )
    ) or 0
    return {
        "configured": bool(method and method.status == "active" and method.verified_at is not None),
        "pending": bool(method and method.status == "pending"),
        "required": privileged,
        "session_mfa_verified": actor.mfa_verified,
        "recovery_codes_remaining": recovery_codes_remaining,
        "recovery_reenrollment_required": actor.mfa_recovery_used,
    }


@router.post("/enroll")
def enroll_totp(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    method = _active_or_pending(db, actor)
    now = datetime.now(timezone.utc)
    if method and method.status == "active" and method.verified_at is not None and not actor.mfa_recovery_used:
        raise HTTPException(status_code=409, detail="MFA TOTP è già configurata.")
    if method and method.locked_until is not None and method.locked_until > now:
        retry_after = max(1, int((method.locked_until - now).total_seconds()))
        return JSONResponse(
            status_code=429,
            content={"detail": "Configurazione MFA temporaneamente bloccata. Riprova più tardi."},
            headers={"Retry-After": str(retry_after)},
        )
    secret = generate_totp_secret()
    encoded_key = os.environ.get("MOSAIC_MFA_ENCRYPTION_KEY", "")
    try:
        encrypted = encrypt_totp_secret(secret, encoded_key, _aad(actor))
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    if method is None:
        method = UserMfaMethod(
            user_id=actor.user_id,
            identity_installation_id=actor.installation_id,
            method_type="totp",
            encrypted_secret=encrypted,
            verified_at=None,
            last_used_counter=None,
            status="pending",
        )
        db.add(method)
    else:
        method.encrypted_secret = encrypted
        method.verified_at = None
        method.last_used_counter = None
        method.status = "pending"
        if method.locked_until is not None and method.locked_until <= now:
            method.failed_attempts = 0
            method.locked_until = None

    _audit(
        db, actor.installation_id, str(actor.user_id), "auth.mfa_totp_enrollment_started",
        "success", "Configurazione TOTP avviata.", occurred_at=now,
    )
    db.flush()
    uri = pyotp.TOTP(secret).provisioning_uri(
        name=str(actor.user_id),
        issuer_name="MOSAIC by Cyber Aware",
    )
    # Il segreto in chiaro viene restituito una sola volta su richiesta autenticata.
    return {"status": "pending", "secret": secret, "otpauth_uri": uri}


@router.post("/verify")
def verify_totp_enrollment(
    payload: VerifyTotpRequest,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    method = _active_or_pending(db, actor)
    if method is None or method.status != "pending" or method.verified_at is not None:
        raise HTTPException(status_code=409, detail="Non esiste una configurazione TOTP in attesa di verifica.")
    now = datetime.now(timezone.utc)
    if method.locked_until is not None and method.locked_until <= now:
        method.failed_attempts = 0
        method.locked_until = None
    if method.locked_until is not None and method.locked_until > now:
        retry_after = max(1, int((method.locked_until - now).total_seconds()))
        return JSONResponse(
            status_code=429,
            content={"detail": "Verifica MFA temporaneamente bloccata. Riprova più tardi."},
            headers={"Retry-After": str(retry_after)},
        )

    encoded_key = os.environ.get("MOSAIC_MFA_ENCRYPTION_KEY", "")
    try:
        secret = decrypt_totp_secret(method.encrypted_secret, encoded_key, _aad(actor))
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail="Segreto MFA non disponibile; contattare l'amministratore.") from exc

    counter = verify_totp_once(secret, payload.code, method.last_used_counter, now=now)
    if counter is None:
        method.failed_attempts += 1
        if method.failed_attempts >= MAX_ENROLLMENT_ATTEMPTS:
            method.locked_until = now + ENROLLMENT_LOCK_DURATION
        _audit(
            db, actor.installation_id, str(actor.user_id), "auth.mfa_totp_enrollment",
            "failure", "Codice TOTP di verifica non valido o già utilizzato.", occurred_at=now,
        )
        db.flush()
        if method.locked_until is not None and method.locked_until > now:
            return JSONResponse(
                status_code=429,
                content={"detail": "Verifica MFA temporaneamente bloccata. Riprova più tardi."},
                headers={"Retry-After": str(int(ENROLLMENT_LOCK_DURATION.total_seconds()))},
            )
        return JSONResponse(status_code=401, content={"detail": "Codice TOTP non valido o già utilizzato."})

    method.failed_attempts = 0
    method.locked_until = None
    method.status = "active"
    method.verified_at = now
    method.last_used_counter = counter
    session = db.get(UserSession, actor.session_id)
    if session is None or session.revoked_at is not None or session.expires_at <= now:
        raise HTTPException(status_code=401, detail="Sessione non valida o scaduta.")
    session.mfa_verified = True
    session.mfa_recovery_used = False

    # I codici precedenti diventano inutilizzabili quando viene sostituito il fattore.
    previous_codes = db.scalars(
        select(UserMfaRecoveryCode).where(
            UserMfaRecoveryCode.user_id == actor.user_id,
            UserMfaRecoveryCode.identity_installation_id == actor.installation_id,
            UserMfaRecoveryCode.revoked_at.is_(None),
        ).with_for_update()
    ).all()
    for previous in previous_codes:
        previous.revoked_at = now
    if previous_codes:
        db.add(UserRecoveryEvent(
            user_id=actor.user_id,
            identity_installation_id=actor.installation_id,
            event_type="mfa_recovery_codes_revoked",
            occurred_at=now,
            actor_reference=str(actor.user_id),
            details=f"Revocati {len(previous_codes)} codici precedenti dopo sostituzione del fattore MFA.",
        ))

    recovery_codes = [secrets.token_urlsafe(18) for _ in range(10)]
    for recovery_code in recovery_codes:
        db.add(UserMfaRecoveryCode(
            user_id=actor.user_id,
            identity_installation_id=actor.installation_id,
            code_hash=sha256(recovery_code.encode("utf-8")).hexdigest(),
            created_at=now,
            used_at=None,
            revoked_at=None,
        ))

    db.add(UserRecoveryEvent(
        user_id=actor.user_id,
        identity_installation_id=actor.installation_id,
        event_type="mfa_recovery_codes_issued",
        occurred_at=now,
        actor_reference=str(actor.user_id),
        details="Generati 10 codici di recupero monouso; i valori in chiaro sono stati restituiti una sola volta.",
    ))
    _audit(
        db, actor.installation_id, str(actor.user_id), "auth.mfa_totp_enrollment",
        "success", "Configurazione TOTP verificata; codici di recupero monouso generati.", occurred_at=now,
    )
    db.flush()
    return {"status": "active", "mfa_verified": True, "recovery_codes": recovery_codes}
