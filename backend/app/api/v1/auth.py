"""Autenticazione, verifica identità e recupero account per MOSAIC API v1."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import logging
import secrets
import hashlib
import hmac
import json
import os
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr, Field, model_validator
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from app.api.v1.dependencies import CurrentActor, get_current_actor, get_db
from app.models import (
    AuthAttemptBucket,
    EmailActionToken,
    Membership,
    SecurityAuditEvent,
    User,
    UserCredential,
    UserEmail,
    UserMfaMethod,
    UserMfaRecoveryCode,
    UserRecoveryEvent,
    UserSession,
)
from app.security.mfa import decrypt_totp_secret, verify_totp_once
from app.security.passwords import dummy_password_hash, hash_password, validate_password_policy, verify_password
from app.security.tokens import create_session_token, hash_session_token
from app.security.audit_chain import lock_installation_audit_chain
from app.operations.outbox import enqueue_event
from app.security.email_delivery import (
    EmailDeliveryError,
    encrypt_email_outbox_token,
    validate_email_delivery_configuration,
)


router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])
MAX_AUTH_ATTEMPTS = 8
AUTH_WINDOW = timedelta(minutes=15)
AUTH_BLOCK = timedelta(minutes=15)
EMAIL_ACTION_TTL = timedelta(minutes=30)
logger = logging.getLogger(__name__)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)
    otp: str | None = Field(default=None, pattern=r"^\d{6}$")
    recovery_code: str | None = Field(default=None, min_length=20, max_length=64)

    @model_validator(mode="after")
    def require_single_mfa_factor(self):
        if self.otp and self.recovery_code:
            raise ValueError("Usa il codice TOTP oppure un codice di recupero, non entrambi.")
        return self





class RegisterRequest(BaseModel):
    email: EmailStr
    display_name: str = Field(min_length=2, max_length=160)
    password: str = Field(min_length=12, max_length=256)


class EmailTokenRequest(BaseModel):
    token: str = Field(min_length=30, max_length=128)


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(EmailTokenRequest):
    new_password: str = Field(min_length=12, max_length=256)


class ResendVerificationRequest(BaseModel):
    email: EmailStr


def _public_action_bucket(
    db: Session, installation_id: UUID, email_or_subject: str, remote_ip: str, now: datetime
) -> AuthAttemptBucket:
    try:
        key = _rate_limit_key(installation_id, email_or_subject, remote_ip)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return _auth_bucket(db, installation_id, key, now)


def _new_email_action_token(
    db: Session, user: User, installation_id: UUID, purpose: str, now: datetime
) -> str:
    previous = db.scalars(
        select(EmailActionToken).where(
            EmailActionToken.user_id == user.id,
            EmailActionToken.identity_installation_id == installation_id,
            EmailActionToken.purpose == purpose,
            EmailActionToken.used_at.is_(None),
            EmailActionToken.revoked_at.is_(None),
        ).with_for_update()
    ).all()
    for item in previous:
        item.revoked_at = now
    raw_token = secrets.token_urlsafe(32)
    db.add(EmailActionToken(
        user_id=user.id,
        identity_installation_id=installation_id,
        purpose=purpose,
        token_hash=sha256(raw_token.encode("utf-8")).hexdigest(),
        created_at=now,
        expires_at=now + EMAIL_ACTION_TTL,
        used_at=None,
        revoked_at=None,
    ))
    return raw_token


def _enqueue_account_action_email(
    db: Session, *, user: User, installation_id: UUID,
    purpose: str, raw_token: str, now: datetime,
) -> None:
    """Accoda l'email account nella transazione che crea il token monouso."""
    db.flush()
    token_hash = sha256(raw_token.encode("utf-8")).hexdigest()
    token_record = db.scalar(select(EmailActionToken).where(
        EmailActionToken.identity_installation_id == installation_id,
        EmailActionToken.user_id == user.id,
        EmailActionToken.purpose == purpose,
        EmailActionToken.token_hash == token_hash,
        EmailActionToken.used_at.is_(None),
        EmailActionToken.revoked_at.is_(None),
    ).with_for_update())
    if token_record is None:
        raise RuntimeError("Email action token non trovato dopo il flush.")
    try:
        encrypted_token = encrypt_email_outbox_token(
            token=raw_token, installation_id=str(installation_id),
            invitation_id=str(token_record.id), purpose="account-action",
        )
    except EmailDeliveryError as exc:
        raise HTTPException(status_code=503, detail="Cifratura coda email non disponibile.") from exc
    enqueue_event(
        db, installation_id=installation_id,
        event_type="account.action.email_requested",
        aggregate_type="email_action_token", aggregate_id=token_record.id,
        event_key=f"account-action-email:{token_record.id}",
        payload={"action_token_id": str(token_record.id), "user_id": str(user.id),
                 "purpose": purpose, "encrypted_token": encrypted_token},
        available_at=now,
    )


@router.post("/register", status_code=202)
def register(
    payload: RegisterRequest,
    request: Request,

    db: Session = Depends(get_db),
):
    """Crea un'identità pending; nessuna membership viene assegnata automaticamente."""
    installation_id = request.headers.get("X-MOSAIC-Installation-ID")
    try:
        installation_uuid = UUID(installation_id or "")
    except ValueError:
        raise HTTPException(status_code=400, detail="Header X-MOSAIC-Installation-ID mancante o non valido.")
    if os.environ.get("MOSAIC_REGISTRATION_ENABLED", "false").strip().lower() != "true":
        raise HTTPException(status_code=403, detail="La registrazione è disabilitata per questa installazione.")
    try:
        validate_email_delivery_configuration()
    except EmailDeliveryError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    try:
        validate_password_policy(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    now = _now()
    normalized = str(payload.email).strip().lower()
    remote_ip = request.client.host if request.client else "unknown"
    bucket = _public_action_bucket(db, installation_uuid, f"register:{normalized}", remote_ip, now)
    if bucket.blocked_until is not None and bucket.blocked_until > now:
        return {"message": "Se i dati sono idonei, riceverai un messaggio con le istruzioni."}
    bucket.attempts += 1
    if bucket.attempts >= MAX_AUTH_ATTEMPTS:
        bucket.blocked_until = now + AUTH_BLOCK

    existing = db.scalar(select(UserEmail.id).where(
        UserEmail.identity_installation_id == installation_uuid,
        UserEmail.normalized_email == normalized,
    ))
    if existing is not None:
        # Allinea il costo Argon2 al percorso di creazione per ridurre timing-based enumeration.
        verify_password(payload.password, dummy_password_hash())
        return {"message": "Se i dati sono idonei, riceverai un messaggio con le istruzioni."}

    user = User(
        id=uuid4(),
        identity_installation_id=installation_uuid,
        display_name=payload.display_name.strip(),
        status="pending",
    )
    email_row = UserEmail(
        id=uuid4(),
        user_id=user.id,
        identity_installation_id=installation_uuid,
        email=normalized,
        normalized_email=normalized,
        verified_at=None,
    )
    credential = UserCredential(
        id=uuid4(),
        user_id=user.id,
        identity_installation_id=installation_uuid,
        password_hash=hash_password(payload.password),
        password_changed_at=now,
        failed_attempts=0,
        locked_until=None,
    )
    db.add_all([user, email_row, credential])
    raw_token = _new_email_action_token(db, user, installation_uuid, "email_verification", now)
    _audit(db, installation_uuid, "anonymous", "auth.registration_requested", "success",
           "Creata identità pending in attesa di verifica email.", occurred_at=now)
    try:
        _enqueue_account_action_email(db, user=user, installation_id=installation_uuid,
                                      purpose="email_verification", raw_token=raw_token, now=now)
        db.commit()
    except IntegrityError:
        db.rollback()
        return {"message": "Se i dati sono idonei, riceverai un messaggio con le istruzioni."}
    except EmailDeliveryError as exc:
        db.rollback()
        raise HTTPException(status_code=503, detail="Cifratura coda email non disponibile.") from exc
    return {"message": "Se i dati sono idonei, riceverai un messaggio con le istruzioni."}


@router.post("/verify-email")
def verify_email(
    payload: EmailTokenRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    installation_id = request.headers.get("X-MOSAIC-Installation-ID")
    try:
        installation_uuid = UUID(installation_id or "")
    except ValueError:
        raise HTTPException(status_code=400, detail="Header X-MOSAIC-Installation-ID mancante o non valido.")
    now = _now()
    remote_ip = request.client.host if request.client else "unknown"
    bucket = _public_action_bucket(db, installation_uuid, f"verify:{sha256(payload.token.encode('utf-8')).hexdigest()}", remote_ip, now)
    if bucket.blocked_until is not None and bucket.blocked_until > now:
        raise HTTPException(status_code=429, detail="Verifiche temporaneamente limitate.")
    bucket.attempts += 1
    if bucket.attempts >= MAX_AUTH_ATTEMPTS:
        bucket.blocked_until = now + AUTH_BLOCK
    token_hash = sha256(payload.token.encode("utf-8")).hexdigest()
    item = db.scalar(select(EmailActionToken).where(
        EmailActionToken.identity_installation_id == installation_uuid,
        EmailActionToken.purpose == "email_verification",
        EmailActionToken.token_hash == token_hash,
        EmailActionToken.used_at.is_(None),
        EmailActionToken.revoked_at.is_(None),
        EmailActionToken.expires_at > now,
    ).with_for_update())
    if item is None:
        raise HTTPException(status_code=400, detail="Il collegamento non è valido o è scaduto.")
    user = db.scalar(select(User).where(
        User.id == item.user_id,
        User.identity_installation_id == installation_uuid,
    ).with_for_update())
    email_row = db.scalar(select(UserEmail).where(
        UserEmail.user_id == item.user_id,
        UserEmail.identity_installation_id == installation_uuid,
    ).with_for_update())
    if user is None or email_row is None or user.status not in {"pending", "active"}:
        raise HTTPException(status_code=400, detail="Il collegamento non è valido o è scaduto.")
    item.used_at = now
    email_row.verified_at = email_row.verified_at or now
    user.status = "active"
    _audit(db, installation_uuid, str(user.id), "auth.email_verified", "success",
           "Indirizzo email verificato; identità attivata.", occurred_at=now)
    db.flush()
    return {"status": "verified", "message": "Email verificata. Ora puoi accedere o accettare un invito organizzativo."}


@router.post("/resend-verification", status_code=202)
def resend_verification(
    payload: ResendVerificationRequest,
    request: Request,

    db: Session = Depends(get_db),
):
    installation_id = request.headers.get("X-MOSAIC-Installation-ID")
    try:
        installation_uuid = UUID(installation_id or "")
    except ValueError:
        raise HTTPException(status_code=400, detail="Header X-MOSAIC-Installation-ID mancante o non valido.")
    try:
        validate_email_delivery_configuration()
    except EmailDeliveryError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    now = _now()
    normalized = str(payload.email).strip().lower()
    remote_ip = request.client.host if request.client else "unknown"
    bucket = _public_action_bucket(db, installation_uuid, f"resend:{normalized}", remote_ip, now)
    if bucket.blocked_until is not None and bucket.blocked_until > now:
        return {"message": "Se l'account necessita di verifica, riceverai un messaggio."}
    bucket.attempts += 1
    if bucket.attempts >= MAX_AUTH_ATTEMPTS:
        bucket.blocked_until = now + AUTH_BLOCK
    pair = db.execute(
        select(UserEmail, User)
        .join(User, (User.id == UserEmail.user_id) & (User.identity_installation_id == UserEmail.identity_installation_id))
        .where(UserEmail.identity_installation_id == installation_uuid, UserEmail.normalized_email == normalized)
        .with_for_update()
    ).first()
    if pair and pair[0].verified_at is None and pair[1].status == "pending":
        raw_token = _new_email_action_token(db, pair[1], installation_uuid, "email_verification", now)
        _enqueue_account_action_email(db, user=pair[1], installation_id=installation_uuid,
                                      purpose="email_verification", raw_token=raw_token, now=now)
        db.commit()
    return {"message": "Se l'account necessita di verifica, riceverai un messaggio."}


@router.post("/password/forgot", status_code=202)
def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,

    db: Session = Depends(get_db),
):
    installation_id = request.headers.get("X-MOSAIC-Installation-ID")
    try:
        installation_uuid = UUID(installation_id or "")
    except ValueError:
        raise HTTPException(status_code=400, detail="Header X-MOSAIC-Installation-ID mancante o non valido.")
    try:
        validate_email_delivery_configuration()
    except EmailDeliveryError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    now = _now()
    normalized = str(payload.email).strip().lower()
    remote_ip = request.client.host if request.client else "unknown"
    bucket = _public_action_bucket(db, installation_uuid, f"password-reset:{normalized}", remote_ip, now)
    if bucket.blocked_until is not None and bucket.blocked_until > now:
        return {"message": "Se l'account esiste, riceverai le istruzioni per reimpostare la password."}
    bucket.attempts += 1
    if bucket.attempts >= MAX_AUTH_ATTEMPTS:
        bucket.blocked_until = now + AUTH_BLOCK
    pair = db.execute(
        select(UserEmail, User)
        .join(User, (User.id == UserEmail.user_id) & (User.identity_installation_id == UserEmail.identity_installation_id))
        .where(
            UserEmail.identity_installation_id == installation_uuid,
            UserEmail.normalized_email == normalized,
            UserEmail.verified_at.is_not(None),
            User.status == "active",
        ).with_for_update()
    ).first()
    if pair:
        raw_token = _new_email_action_token(db, pair[1], installation_uuid, "password_reset", now)
        _enqueue_account_action_email(db, user=pair[1], installation_id=installation_uuid,
                                      purpose="password_reset", raw_token=raw_token, now=now)
        db.commit()
    return {"message": "Se l'account esiste, riceverai le istruzioni per reimpostare la password."}


@router.post("/password/reset")
def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    installation_id = request.headers.get("X-MOSAIC-Installation-ID")
    try:
        installation_uuid = UUID(installation_id or "")
    except ValueError:
        raise HTTPException(status_code=400, detail="Header X-MOSAIC-Installation-ID mancante o non valido.")
    try:
        validate_password_policy(payload.new_password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    now = _now()
    remote_ip = request.client.host if request.client else "unknown"
    bucket = _public_action_bucket(db, installation_uuid, f"reset:{sha256(payload.token.encode('utf-8')).hexdigest()}", remote_ip, now)
    if bucket.blocked_until is not None and bucket.blocked_until > now:
        raise HTTPException(status_code=429, detail="Tentativi temporaneamente limitati.")
    bucket.attempts += 1
    if bucket.attempts >= MAX_AUTH_ATTEMPTS:
        bucket.blocked_until = now + AUTH_BLOCK
    token_hash = sha256(payload.token.encode("utf-8")).hexdigest()
    item = db.scalar(select(EmailActionToken).where(
        EmailActionToken.identity_installation_id == installation_uuid,
        EmailActionToken.purpose == "password_reset",
        EmailActionToken.token_hash == token_hash,
        EmailActionToken.used_at.is_(None),
        EmailActionToken.revoked_at.is_(None),
        EmailActionToken.expires_at > now,
    ).with_for_update())
    if item is None:
        raise HTTPException(status_code=400, detail="Il collegamento non è valido o è scaduto.")
    user = db.scalar(select(User).where(
        User.id == item.user_id,
        User.identity_installation_id == installation_uuid,
        User.status == "active",
    ).with_for_update())
    credential = db.scalar(select(UserCredential).where(
        UserCredential.user_id == item.user_id,
        UserCredential.identity_installation_id == installation_uuid,
    ).with_for_update())
    if user is None or credential is None:
        raise HTTPException(status_code=400, detail="Il collegamento non è valido o è scaduto.")
    if verify_password(payload.new_password, credential.password_hash):
        raise HTTPException(status_code=422, detail="La nuova password deve essere diversa da quella attuale.")
    credential.password_hash = hash_password(payload.new_password)
    credential.password_changed_at = now
    credential.failed_attempts = 0
    credential.locked_until = None
    item.used_at = now
    other_tokens = db.scalars(select(EmailActionToken).where(
        EmailActionToken.user_id == item.user_id,
        EmailActionToken.identity_installation_id == installation_uuid,
        EmailActionToken.purpose == "password_reset",
        EmailActionToken.id != item.id,
        EmailActionToken.used_at.is_(None),
        EmailActionToken.revoked_at.is_(None),
    ).with_for_update()).all()
    for other in other_tokens:
        other.revoked_at = now
    sessions = db.scalars(select(UserSession).where(
        UserSession.user_id == item.user_id,
        UserSession.identity_installation_id == installation_uuid,
        UserSession.revoked_at.is_(None),
        UserSession.expires_at > now,
    ).with_for_update()).all()
    for session in sessions:
        session.revoked_at = now
        session.revoke_reason = "password_reset"
    _audit(db, installation_uuid, str(user.id), "auth.password_reset", "success",
           "Password reimpostata tramite token email; sessioni attive revocate.", occurred_at=now)
    db.flush()
    return {"status": "password_reset", "reauthentication_required": True}


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _rate_limit_key(installation_id: UUID, email: str, remote_ip: str) -> str:
    pepper = os.environ.get("MOSAIC_AUTH_RATE_LIMIT_PEPPER", "")
    if len(pepper) < 32 or pepper.startswith("REPLACE_WITH"):
        raise RuntimeError("MOSAIC_AUTH_RATE_LIMIT_PEPPER deve contenere almeno 32 caratteri.")
    value = f"{installation_id}:{email.strip().lower()}:{remote_ip}".encode("utf-8")
    return hmac.new(pepper.encode("utf-8"), value, hashlib.sha256).hexdigest()


def _audit(
    db: Session,
    installation_id: UUID,
    actor_reference: str,
    action: str,
    result: str,
    reason: str,
    *,
    occurred_at: datetime,
) -> None:
    """Scrive un evento audit append-only con hash collegato al precedente."""
    lock_installation_audit_chain(db, installation_id)
    previous = db.scalar(
        select(SecurityAuditEvent)
        .where(SecurityAuditEvent.installation_id == installation_id)
        .order_by(SecurityAuditEvent.occurred_at.desc(), SecurityAuditEvent.id.desc())
        .limit(1)
        .with_for_update()
    )
    previous_hash = previous.event_hash if previous else None
    event_id = __import__("uuid").uuid4()
    body = {
        "event_id": str(event_id),
        "installation_id": str(installation_id),
        "actor_type": "user" if actor_reference != "anonymous" else "system",
        "actor_reference": actor_reference,
        "action": action,
        "result": result,
        "reason": reason,
        "source": "api",
        "occurred_at": occurred_at.isoformat(),
        "previous_hash": previous_hash,
    }
    event_hash = sha256(
        (previous_hash or "").encode("ascii") + json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    db.add(SecurityAuditEvent(
        id=event_id,
        installation_id=installation_id,
        actor_type=body["actor_type"],
        actor_reference=actor_reference,
        action=action,
        result=result,
        reason=reason,
        source="api",
        occurred_at=occurred_at,
        previous_hash=previous_hash,
        event_hash=event_hash,
        details={},
    ))


def _auth_bucket(db: Session, installation_id: UUID, key: str, now: datetime) -> AuthAttemptBucket:
    stmt = pg_insert(AuthAttemptBucket).values(
        installation_id=installation_id,
        subject_key_hash=key,
        window_started_at=now,
        attempts=0,
    ).on_conflict_do_nothing(
        index_elements=["installation_id", "subject_key_hash"]
    )
    db.execute(stmt)
    bucket = db.scalar(
        select(AuthAttemptBucket)
        .where(
            AuthAttemptBucket.installation_id == installation_id,
            AuthAttemptBucket.subject_key_hash == key,
        )
        .with_for_update()
    )
    if bucket is None:
        raise RuntimeError("Impossibile inizializzare il contatore dei tentativi.")
    if now - bucket.window_started_at > AUTH_WINDOW:
        bucket.window_started_at = now
        bucket.attempts = 0
        bucket.blocked_until = None
    return bucket


def _record_failure(
    db: Session,
    installation_id: UUID,
    bucket: AuthAttemptBucket,
    credential: UserCredential | None,
    now: datetime,
) -> None:
    bucket.attempts += 1
    if bucket.attempts >= MAX_AUTH_ATTEMPTS:
        bucket.blocked_until = now + AUTH_BLOCK
    if credential is not None:
        credential.failed_attempts += 1
        if credential.failed_attempts >= MAX_AUTH_ATTEMPTS:
            credential.locked_until = now + AUTH_BLOCK
    _audit(
        db, installation_id, "anonymous", "auth.login", "failure",
        "Credenziali non valide o accesso temporaneamente limitato.", occurred_at=now,
    )


@router.post("/login")
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    installation_id = request.headers.get("X-MOSAIC-Installation-ID")
    try:
        installation_uuid = UUID(installation_id or "")
    except ValueError:
        raise HTTPException(status_code=400, detail="Header X-MOSAIC-Installation-ID mancante o non valido.")

    now = _now()
    normalized_email = str(payload.email).strip().lower()
    remote_ip = request.client.host if request.client else "unknown"
    try:
        bucket_key = _rate_limit_key(installation_uuid, normalized_email, remote_ip)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc))

    bucket = _auth_bucket(db, installation_uuid, bucket_key, now)
    if bucket.blocked_until is not None and bucket.blocked_until > now:
        return JSONResponse(
            status_code=429,
            content={"detail": "Accesso temporaneamente limitato. Riprova più tardi."},
            headers={"Retry-After": str(max(1, int((bucket.blocked_until - now).total_seconds())))},
        )

    pair = db.execute(
        select(UserEmail, User)
        .join(
            User,
            (User.id == UserEmail.user_id)
            & (User.identity_installation_id == UserEmail.identity_installation_id),
        )
        .where(
            UserEmail.identity_installation_id == installation_uuid,
            UserEmail.normalized_email == normalized_email,
        )
    ).first()
    user = pair[1] if pair else None
    email_row = pair[0] if pair else None
    credential = (
        db.scalar(select(UserCredential).where(
            UserCredential.user_id == user.id,
            UserCredential.identity_installation_id == installation_uuid,
        ))
        if user else None
    )

    # Esegui sempre una verifica Argon2id, anche quando l'email non esiste
    # o non dispone di credenziale, così il tempo di risposta non rivela l'account.
    password_hash = credential.password_hash if credential is not None else dummy_password_hash()
    password_matches = verify_password(payload.password, password_hash)
    valid = bool(
        user
        and email_row
        and email_row.verified_at is not None
        and user.status == "active"
        and credential
        and (credential.locked_until is None or credential.locked_until <= now)
        and password_matches
    )
    if not valid:
        _record_failure(db, installation_uuid, bucket, credential, now)
        return JSONResponse(
            status_code=401,
            content={"detail": "Email o password non corretti, oppure account non attivo."},
        )

    memberships = db.scalars(
        select(Membership).where(
            Membership.user_id == user.id,
            Membership.identity_installation_id == installation_uuid,
            Membership.installation_id == installation_uuid,
            Membership.status == "active",
            (Membership.expires_at.is_(None)) | (Membership.expires_at > now),
        )
    ).all()
    privileged = any(m.role_code.lower() in {"owner", "admin"} for m in memberships)

    mfa_method = db.scalar(
        select(UserMfaMethod).where(
            UserMfaMethod.user_id == user.id,
            UserMfaMethod.identity_installation_id == installation_uuid,
            UserMfaMethod.method_type == "totp",
            UserMfaMethod.verified_at.is_not(None),
            UserMfaMethod.status == "active",
        ).with_for_update()
    )
    # Owner/Admin senza MFA ricevono una sessione limitata: dependencies.py
    # consente solo il completamento dell'enrollment TOTP, non le API operative.
    mfa_verified = False
    mfa_recovery_used = False
    if mfa_method is not None:
        if payload.recovery_code:
            recovery_digest = sha256(payload.recovery_code.encode("utf-8")).hexdigest()
            recovery = db.scalar(
                select(UserMfaRecoveryCode).where(
                    UserMfaRecoveryCode.user_id == user.id,
                    UserMfaRecoveryCode.identity_installation_id == installation_uuid,
                    UserMfaRecoveryCode.code_hash == recovery_digest,
                    UserMfaRecoveryCode.used_at.is_(None),
                    UserMfaRecoveryCode.revoked_at.is_(None),
                ).with_for_update()
            )
            if recovery is None:
                _record_failure(db, installation_uuid, bucket, credential, now)
                return JSONResponse(status_code=401, content={"detail": "Email, password o codice MFA non corretti."})
            recovery.used_at = now
            db.add(UserRecoveryEvent(
                user_id=user.id,
                identity_installation_id=installation_uuid,
                event_type="mfa_recovery_code_used",
                occurred_at=now,
                actor_reference=str(user.id),
                details="Codice monouso utilizzato per autenticazione e sostituzione del fattore MFA.",
            ))
            mfa_verified = True
            mfa_recovery_used = True
            _audit(
                db, installation_uuid, str(user.id), "auth.mfa_recovery_code_used",
                "success", "Codice di recupero MFA monouso utilizzato.", occurred_at=now,
            )
        elif payload.otp:
            encoded_key = os.environ.get("MOSAIC_MFA_ENCRYPTION_KEY", "")
            aad = f"{installation_uuid}:{user.id}:totp".encode("utf-8")
            secret = decrypt_totp_secret(mfa_method.encrypted_secret, encoded_key, aad)
            counter = verify_totp_once(secret, payload.otp, mfa_method.last_used_counter, now=now)
            if counter is None:
                _record_failure(db, installation_uuid, bucket, credential, now)
                return JSONResponse(status_code=401, content={"detail": "Email, password o codice MFA non corretti."})
            mfa_method.last_used_counter = counter
            mfa_verified = True
        else:
            _audit(db, installation_uuid, str(user.id), "auth.login", "denied", "Codice MFA o codice di recupero richiesto.", occurred_at=now)
            return JSONResponse(status_code=401, content={"detail": "Codice MFA o codice di recupero richiesto."})
    elif payload.recovery_code:
        _record_failure(db, installation_uuid, bucket, credential, now)
        return JSONResponse(status_code=401, content={"detail": "Email, password o codice MFA non corretti."})

    credential.failed_attempts = 0
    credential.locked_until = None
    bucket.attempts = 0
    bucket.blocked_until = None

    raw_token = create_session_token()
    try:
        ttl_minutes = int(os.environ.get("MOSAIC_SESSION_TTL_MINUTES", "480"))
    except ValueError:
        raise HTTPException(status_code=503, detail="MOSAIC_SESSION_TTL_MINUTES deve essere un numero intero.")
    if not 5 <= ttl_minutes <= 1440:
        raise HTTPException(status_code=503, detail="MOSAIC_SESSION_TTL_MINUTES deve essere compreso tra 5 e 1440.")
    expires_at = now + timedelta(minutes=ttl_minutes)
    session = UserSession(
        user_id=user.id,
        identity_installation_id=installation_uuid,
        token_hash=hash_session_token(raw_token),
        created_at=now,
        expires_at=expires_at,
        last_used_at=now,
        revoked_at=None,
        revoke_reason=None,
        mfa_verified=mfa_verified,
        mfa_recovery_used=mfa_recovery_used,
    )
    db.add(session)
    _audit(db, installation_uuid, str(user.id), "auth.login", "success", "Autenticazione completata.", occurred_at=now)
    db.flush()
    return {
        "access_token": raw_token,
        "token_type": "bearer",
        "expires_at": expires_at,
        "mfa_verified": session.mfa_verified,
        "mfa_recovery_used": session.mfa_recovery_used,
        "mfa_enrollment_required": bool(privileged and mfa_method is None),
        "user": {"id": str(user.id), "display_name": user.display_name, "email": email_row.email, "mfa_verified": session.mfa_verified, "mfa_recovery_used": session.mfa_recovery_used},
    }


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    """Cambia la password solo dopo verifica della credenziale corrente.

    Tutte le sessioni vengono revocate nella stessa transazione: l'utente
    dovrà autenticarsi nuovamente con la nuova password.
    """
    credential = db.scalar(
        select(UserCredential).where(
            UserCredential.user_id == actor.user_id,
            UserCredential.identity_installation_id == actor.installation_id,
        ).with_for_update()
    )
    if credential is None or not verify_password(payload.current_password, credential.password_hash):
        raise HTTPException(status_code=403, detail="Password attuale non corretta.")

    active_mfa = db.scalar(
        select(UserMfaMethod.id).where(
            UserMfaMethod.user_id == actor.user_id,
            UserMfaMethod.identity_installation_id == actor.installation_id,
            UserMfaMethod.status == "active",
            UserMfaMethod.verified_at.is_not(None),
        ).limit(1)
    )
    if active_mfa is not None and not actor.mfa_verified:
        raise HTTPException(status_code=403, detail="Per cambiare la password è richiesta una sessione verificata con MFA.")

    try:
        validate_password_policy(payload.new_password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if verify_password(payload.new_password, credential.password_hash):
        raise HTTPException(status_code=422, detail="La nuova password deve essere diversa da quella attuale.")

    now = _now()
    if verify_password(payload.new_password, credential.password_hash):
        raise HTTPException(status_code=422, detail="La nuova password deve essere diversa da quella attuale.")
    credential.password_hash = hash_password(payload.new_password)
    credential.password_changed_at = now
    credential.failed_attempts = 0
    credential.locked_until = None

    sessions = db.scalars(
        select(UserSession).where(
            UserSession.user_id == actor.user_id,
            UserSession.identity_installation_id == actor.installation_id,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
        ).with_for_update()
    ).all()
    for session in sessions:
        session.revoked_at = now
        session.revoke_reason = "password_changed"
    pending_reset_tokens = db.scalars(select(EmailActionToken).where(
        EmailActionToken.user_id == actor.user_id,
        EmailActionToken.identity_installation_id == actor.installation_id,
        EmailActionToken.purpose == "password_reset",
        EmailActionToken.used_at.is_(None),
        EmailActionToken.revoked_at.is_(None),
    ).with_for_update()).all()
    for reset_token in pending_reset_tokens:
        reset_token.revoked_at = now

    _audit(
        db, actor.installation_id, str(actor.user_id), "auth.password_changed", "success",
        "Password aggiornata; tutte le sessioni attive sono state revocate.", occurred_at=now,
    )
    db.flush()
    return {"status": "password_changed", "revoked_sessions": len(sessions), "reauthentication_required": True}


@router.get("/me")
def me(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    user = db.get(User, actor.user_id)
    return {
        "id": str(actor.user_id),
        "display_name": user.display_name,
        "mfa_verified": actor.mfa_verified,
        "mfa_recovery_used": actor.mfa_recovery_used,
        "memberships": [
            {
                "organization_id": str(m.organization_id),
                "role": m.role_code,
                "expires_at": m.expires_at,
            }
            for m in actor.memberships
        ],
    }


@router.post("/logout", status_code=204)
def logout(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    session = db.get(UserSession, actor.session_id)
    if session and session.revoked_at is None:
        session.revoked_at = _now()
        session.revoke_reason = "user_logout"
        _audit(db, actor.installation_id, str(actor.user_id), "auth.logout", "success", "Sessione revocata dall'utente.", occurred_at=_now())
    return None


@router.post("/logout-all", status_code=204)
def logout_all(
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    now = _now()
    sessions = db.scalars(
        select(UserSession).where(
            UserSession.user_id == actor.user_id,
            UserSession.identity_installation_id == actor.installation_id,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
        ).with_for_update()
    ).all()
    for item in sessions:
        item.revoked_at = now
        item.revoke_reason = "user_logout_all"
    _audit(db, actor.installation_id, str(actor.user_id), "auth.logout_all", "success", "Tutte le sessioni attive sono state revocate.", occurred_at=now)
    return None
