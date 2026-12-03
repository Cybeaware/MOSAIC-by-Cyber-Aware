"""Consegna email transazionale via SMTP STARTTLS.

Nessun fallback che esponga token nei log o nelle risposte API.
"""
from __future__ import annotations

from email.message import EmailMessage
from cryptography.exceptions import InvalidTag
from datetime import datetime, timezone
import base64
import json
import os
import smtplib
import ssl
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from urllib.parse import urlencode, urlsplit


class EmailDeliveryError(RuntimeError):
    """Configurazione o consegna email non disponibile."""


def _configuration() -> tuple[str, int, str, str, str, str]:
    host = os.environ.get("MOSAIC_EMAIL_SMTP_HOST", "").strip()
    username = os.environ.get("MOSAIC_EMAIL_SMTP_USERNAME", "").strip()
    password = os.environ.get("MOSAIC_EMAIL_SMTP_PASSWORD", "")
    sender = os.environ.get("MOSAIC_EMAIL_FROM", "").strip()
    public_url = os.environ.get("MOSAIC_PUBLIC_APP_URL", "").strip().rstrip("/")
    try:
        port = int(os.environ.get("MOSAIC_EMAIL_SMTP_PORT", "587"))
    except ValueError as exc:
        raise EmailDeliveryError("Porta SMTP non valida.") from exc
    if not host or not username or not password or not sender or not public_url:
        raise EmailDeliveryError("Provider email non configurato: completare le variabili SMTP e MOSAIC_PUBLIC_APP_URL.")
    if not 1 <= port <= 65535:
        raise EmailDeliveryError("Porta SMTP fuori intervallo.")
    parsed = urlsplit(public_url)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc:
        raise EmailDeliveryError("MOSAIC_PUBLIC_APP_URL deve essere un URL HTTP(S) assoluto.")
    if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1"}:
        raise EmailDeliveryError("MOSAIC_PUBLIC_APP_URL deve usare HTTPS fuori dallo sviluppo locale.")
    return host, port, username, password, sender, public_url


def validate_email_delivery_configuration() -> None:
    """Fail-fast prima di creare token quando il provider non è configurato."""
    _configuration()


def send_account_action_email(
    *,
    recipient: str,
    display_name: str,
    token: str,
    installation_id: str,
    purpose: str,
) -> None:
    if purpose not in {"email_verification", "password_reset"}:
        raise EmailDeliveryError("Tipo di email account non supportato.")
    host, port, username, password, sender, public_url = _configuration()
    action = "verify_email" if purpose == "email_verification" else "reset_password"
    action_url = f"{public_url}/#{urlencode({'mosaic_action': action, 'token': token, 'installation_id': installation_id})}"
    message = EmailMessage()
    message["Subject"] = (
        "Verifica il tuo indirizzo email MOSAIC"
        if purpose == "email_verification"
        else "Reimposta la password MOSAIC"
    )
    message["From"] = sender
    message["To"] = recipient
    if purpose == "email_verification":
        instruction = "Conferma il tuo indirizzo email aprendo questo collegamento:"
        expiry = "Il collegamento scade tra 30 minuti."
    else:
        instruction = "Per scegliere una nuova password apri questo collegamento:"
        expiry = "Il collegamento scade tra 30 minuti. Se non hai richiesto la modifica, ignora questa email."
    message.set_content(
        f"Ciao {display_name},\n\n{instruction}\n{action_url}\n\n{expiry}\n"
        "Se non hai richiesto questa operazione, puoi ignorare il messaggio.\n\nMOSAIC by Cyber Aware"
    )
    try:
        context = ssl.create_default_context()
        with smtplib.SMTP(host, port, timeout=10) as smtp:
            smtp.ehlo()
            smtp.starttls(context=context)
            smtp.ehlo()
            smtp.login(username, password)
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException) as exc:
        raise EmailDeliveryError("Il provider email non è riuscito a consegnare il messaggio.") from exc


def _email_outbox_keyring() -> tuple[str, dict[str, bytes]]:
    raw = os.environ.get("MOSAIC_EMAIL_OUTBOX_KEYRING", "").strip()
    active_id = os.environ.get("MOSAIC_EMAIL_OUTBOX_ACTIVE_KEY_ID", "").strip()
    if not raw or not active_id:
        raise EmailDeliveryError("Keyring cifratura Outbox email non configurato.")
    try:
        encoded = json.loads(raw)
        if not isinstance(encoded, dict) or active_id not in encoded:
            raise ValueError("active key missing")
        keys: dict[str, bytes] = {}
        for key_id, value in encoded.items():
            if not isinstance(key_id, str) or not key_id or len(key_id) > 80:
                raise ValueError("invalid key id")
            if not isinstance(value, str):
                raise ValueError("invalid key")
            decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
            if len(decoded) != 32:
                raise ValueError("invalid key length")
            keys[key_id] = decoded
        return active_id, keys
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise EmailDeliveryError("Keyring cifratura Outbox email non valido.") from exc


def encrypt_email_outbox_token(*, token: str, installation_id: str, invitation_id: str, purpose: str = "organization-invitation") -> dict[str, str]:
    """Cifra il bearer token prima di inserirlo nel payload persistente Outbox."""
    active_id, keys = _email_outbox_keyring()
    nonce = os.urandom(12)
    aad = f"{installation_id}:{invitation_id}:{purpose}:v1".encode("utf-8")
    ciphertext = AESGCM(keys[active_id]).encrypt(nonce, token.encode("utf-8"), aad)
    return {
        "key_id": active_id,
        "nonce": base64.urlsafe_b64encode(nonce).decode("ascii").rstrip("="),
        "ciphertext": base64.urlsafe_b64encode(ciphertext).decode("ascii").rstrip("="),
    }


def decrypt_email_outbox_token(
    *, envelope: dict[str, str], installation_id: str, invitation_id: str, purpose: str = "organization-invitation"
) -> str:
    """Decifra solo nel processo dispatcher; chiavi sconosciute causano fail-closed."""
    _, keys = _email_outbox_keyring()
    key_id = envelope.get("key_id", "")
    key = keys.get(key_id)
    if key is None:
        raise EmailDeliveryError("Chiave Outbox email non disponibile.")
    try:
        nonce_value = envelope["nonce"]
        ciphertext_value = envelope["ciphertext"]
        nonce = base64.urlsafe_b64decode(nonce_value + "=" * (-len(nonce_value) % 4))
        ciphertext = base64.urlsafe_b64decode(ciphertext_value + "=" * (-len(ciphertext_value) % 4))
        if len(nonce) != 12:
            raise ValueError("invalid nonce")
        aad = f"{installation_id}:{invitation_id}:{purpose}:v1".encode("utf-8")
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
        return plaintext.decode("utf-8")
    except (KeyError, ValueError, TypeError, UnicodeDecodeError, InvalidTag) as exc:
        raise EmailDeliveryError("Payload Outbox email cifrato non valido.") from exc


def send_organization_invitation_email(
    *,
    recipient: str,
    display_name: str,
    organization_name: str,
    role_code: str,
    token: str,
    installation_id: str,
    expires_at: datetime,
) -> None:
    if role_code not in {"admin", "operator", "viewer"}:
        raise EmailDeliveryError("Ruolo invito organizzativo non valido.")
    host, port, username, password, sender, public_url = _configuration()
    action_url = f"{public_url}/#{urlencode({'mosaic_action': 'accept_organization_invitation', 'token': token, 'installation_id': installation_id})}"
    role_labels = {"admin": "Amministratore", "operator": "Operatore", "viewer": "Visualizzatore"}
    message = EmailMessage()
    message["Subject"] = f"Invito a collaborare in {organization_name} su MOSAIC"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(
        f"Ciao {display_name},\n\n"
        f"Sei stato invitato a entrare nell'organizzazione \"{organization_name}\" "
        f"con il ruolo {role_labels[role_code]}.\n\n"
        f"Per accettare l'invito accedi a MOSAIC e apri questo collegamento:\n{action_url}\n\n"
        f"Il collegamento è monouso. Scadenza: {expires_at.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}. "
        "Se non riconosci l'invito, ignora questo messaggio.\n\nMOSAIC by Cyber Aware"
    )
    try:
        context = ssl.create_default_context()
        with smtplib.SMTP(host, port, timeout=10) as smtp:
            smtp.ehlo()
            smtp.starttls(context=context)
            smtp.ehlo()
            smtp.login(username, password)
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException) as exc:
        raise EmailDeliveryError("Il provider email non è riuscito a consegnare l'invito.") from exc
