"""Consegna email transazionale via SMTP STARTTLS.

Nessun fallback che esponga token nei log o nelle risposte API.
"""
from __future__ import annotations

from email.message import EmailMessage
import os
import smtplib
import ssl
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
