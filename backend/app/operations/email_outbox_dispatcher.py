"""Dispatcher durevole delle email di account e degli inviti organizzativi.

Esecuzione singola:
    python -m app.operations.email_outbox_dispatcher --installation-id <UUID>

Daemon:
    python -m app.operations.email_outbox_dispatcher --installation-id <UUID> --loop
"""
from __future__ import annotations

import argparse
import logging
import signal
import threading
from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import select

from app.db.session import tenant_session
from app.models import EmailActionToken, Organization, OrganizationInvitation, User, UserEmail
from app.operations.outbox import claim_outbox_batch, mark_outbox_published, retry_outbox_event
from app.security.email_delivery import decrypt_email_outbox_token, send_account_action_email, send_organization_invitation_email

logger = logging.getLogger("mosaic.email_outbox_dispatcher")
EVENT_TYPES = {"organization.invitation.email_requested", "account.action.email_requested"}
CONSUMER_ID = f"email-outbox:{uuid4()}"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def dispatch_once(installation_id: UUID, *, batch_size: int = 20) -> dict[str, int]:
    """Invia email invito/account da Outbox; claim e ACK/retry sono transazioni distinte."""
    if not 1 <= batch_size <= 100:
        raise ValueError("batch_size deve essere compreso tra 1 e 100.")

    with tenant_session(installation_id) as db:
        rows = claim_outbox_batch(
            db, installation_id=installation_id, dispatcher_id=CONSUMER_ID,
            batch_size=batch_size, event_types=EVENT_TYPES,
        )
        events = [
            {"id": row.id, "lease_token": row.lease_token,
             "event_type": row.event_type, "payload": dict(row.payload),
             "aggregate_id": row.aggregate_id}
            for row in rows
        ]

    sent = retried = dead_lettered = skipped = 0
    for event in events:
        try:
            payload = event["payload"]
            recipient = display_name = token = None
            if event["event_type"] == "organization.invitation.email_requested":
                invitation_id = UUID(str(payload["invitation_id"]))
                invited_user_id = UUID(str(payload["invited_user_id"]))
                if invitation_id != event["aggregate_id"]:
                    raise ValueError("INVITATION_AGGREGATE_MISMATCH")

                with tenant_session(installation_id) as db:
                    invitation = db.scalar(select(OrganizationInvitation).where(
                        OrganizationInvitation.id == invitation_id,
                        OrganizationInvitation.installation_id == installation_id,
                        OrganizationInvitation.invited_user_id == invited_user_id,
                    ))
                    if invitation is None or invitation.status != "pending" or invitation.expires_at <= _now():
                        acknowledged = mark_outbox_published(
                            db, installation_id=installation_id, event_id=event["id"],
                            lease_token=event["lease_token"],
                        )
                        if acknowledged:
                            skipped += 1
                        continue
                    user = db.scalar(select(User).where(
                        User.id == invited_user_id,
                        User.identity_installation_id == installation_id,
                        User.status == "active",
                    ))
                    email_row = db.scalar(select(UserEmail).where(
                        UserEmail.user_id == invited_user_id,
                        UserEmail.identity_installation_id == installation_id,
                        UserEmail.verified_at.is_not(None),
                    ))
                    organization = db.scalar(select(Organization).where(
                        Organization.id == invitation.organization_id,
                        Organization.installation_id == installation_id,
                        Organization.status == "active",
                    ))
                    if user is None or email_row is None or organization is None:
                        raise ValueError("INVITATION_RECIPIENT_OR_ORGANIZATION_UNAVAILABLE")
                    recipient = email_row.normalized_email
                    display_name = user.display_name
                    organization_name = organization.name
                    role_code = invitation.role_code
                    expires_at = invitation.expires_at

                token = decrypt_email_outbox_token(
                    envelope=payload["encrypted_token"],
                    installation_id=str(installation_id),
                    invitation_id=str(invitation_id),
                )
                send_organization_invitation_email(
                    recipient=recipient, display_name=display_name,
                    organization_name=organization_name, role_code=role_code,
                    token=token, installation_id=str(installation_id), expires_at=expires_at,
                )

            elif event["event_type"] == "account.action.email_requested":
                action_token_id = UUID(str(payload["action_token_id"]))
                user_id = UUID(str(payload["user_id"]))
                purpose = str(payload["purpose"])
                if action_token_id != event["aggregate_id"] or purpose not in {"email_verification", "password_reset"}:
                    raise ValueError("ACCOUNT_ACTION_AGGREGATE_OR_PURPOSE_INVALID")

                with tenant_session(installation_id) as db:
                    action_token = db.scalar(select(EmailActionToken).where(
                        EmailActionToken.id == action_token_id,
                        EmailActionToken.identity_installation_id == installation_id,
                        EmailActionToken.user_id == user_id,
                        EmailActionToken.purpose == purpose,
                    ))
                    if (
                        action_token is None or action_token.used_at is not None
                        or action_token.revoked_at is not None or action_token.expires_at <= _now()
                    ):
                        acknowledged = mark_outbox_published(
                            db, installation_id=installation_id, event_id=event["id"],
                            lease_token=event["lease_token"],
                        )
                        if acknowledged:
                            skipped += 1
                        continue
                    user = db.scalar(select(User).where(
                        User.id == user_id,
                        User.identity_installation_id == installation_id,
                    ))
                    email_row = db.scalar(select(UserEmail).where(
                        UserEmail.user_id == user_id,
                        UserEmail.identity_installation_id == installation_id,
                    ))
                    expected_status = "pending" if purpose == "email_verification" else "active"
                    if user is None or email_row is None or user.status != expected_status:
                        raise ValueError("ACCOUNT_ACTION_RECIPIENT_UNAVAILABLE")
                    if purpose == "email_verification" and email_row.verified_at is not None:
                        acknowledged = mark_outbox_published(
                            db, installation_id=installation_id, event_id=event["id"],
                            lease_token=event["lease_token"],
                        )
                        if acknowledged:
                            skipped += 1
                        continue
                    if purpose == "password_reset" and email_row.verified_at is None:
                        raise ValueError("PASSWORD_RESET_EMAIL_NOT_VERIFIED")
                    recipient = email_row.email
                    display_name = user.display_name

                token = decrypt_email_outbox_token(
                    envelope=payload["encrypted_token"],
                    installation_id=str(installation_id),
                    invitation_id=str(action_token_id),
                    purpose="account-action",
                )
                send_account_action_email(
                    recipient=recipient, display_name=display_name,
                    token=token, installation_id=str(installation_id), purpose=purpose,
                )
            else:
                raise ValueError("UNSUPPORTED_EMAIL_EVENT_TYPE")

            with tenant_session(installation_id) as db:
                acknowledged = mark_outbox_published(
                    db, installation_id=installation_id, event_id=event["id"],
                    lease_token=event["lease_token"],
                )
            if acknowledged:
                sent += 1
            else:
                retried += 1

        except Exception as exc:
            with tenant_session(installation_id) as db:
                state = retry_outbox_event(
                    db, installation_id=installation_id, event_id=event["id"],
                    lease_token=event["lease_token"],
                    error_code=f"EMAIL_{type(exc).__name__}",
                )
            if state == "dead_letter":
                dead_lettered += 1
            elif state == "pending":
                retried += 1
            else:
                skipped += 1

    return {"claimed": len(events), "sent": sent, "retried": retried,
            "dead_lettered": dead_lettered, "skipped": skipped}


def run_loop(
    installation_id: UUID, *, interval_seconds: int = 15,
    batch_size: int = 20, stop_event: threading.Event | None = None,
) -> None:
    if not 5 <= interval_seconds <= 300:
        raise ValueError("interval_seconds deve essere compreso tra 5 e 300.")
    stopping = stop_event or threading.Event()
    logger.info("Email outbox dispatcher avviato installation_id=%s", installation_id)
    while not stopping.is_set():
        try:
            result = dispatch_once(installation_id, batch_size=batch_size)
            if result["claimed"]:
                logger.info(
                    "Email outbox batch installation_id=%s claimed=%s sent=%s retried=%s dead_lettered=%s skipped=%s",
                    installation_id, result["claimed"], result["sent"],
                    result["retried"], result["dead_lettered"], result["skipped"],
                )
        except Exception as exc:
            logger.error("Email outbox dispatcher error installation_id=%s error_type=%s",
                         installation_id, type(exc).__name__)
        stopping.wait(interval_seconds)
    logger.info("Email outbox dispatcher arrestato installation_id=%s", installation_id)


def main() -> None:
    parser = argparse.ArgumentParser(description="MOSAIC durable email outbox dispatcher")
    parser.add_argument("--installation-id", required=True, type=UUID)
    parser.add_argument("--loop", action="store_true")
    parser.add_argument("--interval-seconds", type=int, default=15)
    parser.add_argument("--batch-size", type=int, default=20)
    args = parser.parse_args()
    if not 1 <= args.batch_size <= 100:
        parser.error("--batch-size deve essere compreso tra 1 e 100.")
    if args.loop:
        stopping = threading.Event()
        def request_stop(*_args) -> None:
            stopping.set()
        signal.signal(signal.SIGINT, request_stop)
        signal.signal(signal.SIGTERM, request_stop)
        run_loop(args.installation_id, interval_seconds=args.interval_seconds,
                 batch_size=args.batch_size, stop_event=stopping)
    else:
        print(dispatch_once(args.installation_id, batch_size=args.batch_size))


if __name__ == "__main__":
    main()
