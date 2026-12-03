"""Provisioning locale iniziale MOSAIC.

Eseguire solo in un ambiente appena migrato e con un ruolo amministrativo DB.
La password e il seed MFA non vengono scritti su disco; il seed viene mostrato
una sola volta all'operatore per configurare la sua app authenticator.
"""
from __future__ import annotations

from datetime import datetime, timezone
from getpass import getpass
import os
import re
from uuid import uuid4

from sqlalchemy import select

from app.db.session import SessionLocal
from app.models import (
    Installation,
    Membership,
    Organization,
    User,
    UserCredential,
    UserEmail,
    UserMfaMethod,
)
from app.security.mfa import encrypt_totp_secret, generate_totp_secret
from app.security.passwords import hash_password
from app.security.classification import parse_level


def _slug(value: str) -> str:
    normalized = re.sub(r"[^a-z0-9]+", "-", value.strip().lower()).strip("-")
    if not normalized:
        raise ValueError("Nome organizzazione non valido.")
    return normalized[:80]


def main() -> None:
    print("MOSAIC — provisioning iniziale (ambiente controllato)")
    installation_name = input("Nome installazione [MOSAIC]: ").strip() or "MOSAIC"
    organization_name = input("Nome organizzazione [Cyber Aware]: ").strip() or "Cyber Aware"
    display_name = input("Nome proprietario: ").strip()
    email = input("Email proprietario: ").strip().lower()
    password = getpass("Password (minimo 12 caratteri): ")
    confirmation = getpass("Conferma password: ")
    if password != confirmation:
        raise SystemExit("Le password non coincidono.")
    password_hash = hash_password(password)

    encoded_key = os.environ.get("MOSAIC_MFA_ENCRYPTION_KEY", "")
    if not encoded_key and not os.environ.get("MOSAIC_MFA_KEYRING", "").strip():
        raise SystemExit("Configurare MOSAIC_MFA_ENCRYPTION_KEY legacy oppure MOSAIC_MFA_KEYRING tramite secret manager.")
    totp_secret = generate_totp_secret()
    bootstrap_clearance = os.environ.get("MOSAIC_BOOTSTRAP_OWNER_CLEARANCE", "internal").strip().lower()
    try:
        parse_level(bootstrap_clearance)
    except ValueError as exc:
        raise SystemExit("MOSAIC_BOOTSTRAP_OWNER_CLEARANCE non valida.") from exc

    now = datetime.now(timezone.utc)
    installation_id = uuid4()
    organization_id = uuid4()
    user_id = uuid4()
    with SessionLocal.begin() as db:
        existing = db.scalar(select(Installation.id).limit(1))
        if existing is not None:
            raise SystemExit(
                "Esiste già un'installazione. Il bootstrap iniziale è consentito solo su database vuoto."
            )

        db.add(Installation(
            id=installation_id,
            name=installation_name,
            deployment_profile=os.environ.get("MOSAIC_DEPLOYMENT_PROFILE", "self_hosted"),
            status="active",
        ))
        db.flush()
        db.add(Organization(
            id=organization_id,
            installation_id=installation_id,
            name=organization_name,
            slug=_slug(organization_name),
            status="active",
        ))
        db.add(User(
            id=user_id,
            identity_installation_id=installation_id,
            display_name=display_name or email,
            status="active",
        ))
        db.add(UserEmail(
            user_id=user_id,
            identity_installation_id=installation_id,
            email=email,
            normalized_email=email,
            verified_at=now,
        ))
        db.add(UserCredential(
            user_id=user_id,
            identity_installation_id=installation_id,
            password_hash=password_hash,
            password_changed_at=now,
            failed_attempts=0,
        ))
        aad = f"{installation_id}:{user_id}:totp".encode("utf-8")
        db.add(UserMfaMethod(
            user_id=user_id,
            identity_installation_id=installation_id,
            method_type="totp",
            encrypted_secret=encrypt_totp_secret(totp_secret, encoded_key, aad),
            verified_at=now,
            status="active",
        ))
        db.add(Membership(
            organization_id=organization_id,
            installation_id=installation_id,
            user_id=user_id,
            identity_installation_id=installation_id,
            role_code="owner",
            clearance_level=bootstrap_clearance,
            status="active",
        ))

    print("\nProvisioning completato.")
    print(f"Installation ID: {installation_id}")
    print(f"Organization ID: {organization_id}")
    print(f"Owner user ID: {user_id}")
    print(f"Owner organization clearance: {bootstrap_clearance}")
    print("\nConfigura subito una app authenticator con il seed TOTP mostrato qui sotto.")
    print(f"TOTP secret (mostrato una sola volta): {totp_secret}")
    print(
        "OTP URI: "
        f"otpauth://totp/MOSAIC:{email}?secret={totp_secret}&issuer=MOSAIC&algorithm=SHA1&digits=6&period=30"
    )
    print("\nConserva l'Installation ID nella configurazione locale del client.")
    print("Non condividere né registrare il seed MFA o la password nei log.")


if __name__ == "__main__":
    main()
