"""Scheduler one-shot o daemon dei checkpoint audit per una singola installazione.

One-shot:
    python -m app.security.audit_checkpoint_scheduler

Daemon:
    python -m app.security.audit_checkpoint_scheduler --loop --interval-seconds 60

La funzione di dominio crea checkpoint solo quando è raggiunta la soglia
approvata/configurata nel servizio (5 minuti o 10.000 nuovi eventi).
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import threading
from uuid import UUID

from sqlalchemy import text

from app.db.session import SessionLocal
from app.security.audit_checkpoint_service import create_checkpoint_if_due


logger = logging.getLogger("mosaic.audit_checkpoint_scheduler")
DEFAULT_INTERVAL_SECONDS = 60
MIN_INTERVAL_SECONDS = 10
MAX_INTERVAL_SECONDS = 3600


def validate_interval_seconds(value: int) -> int:
    if not MIN_INTERVAL_SECONDS <= value <= MAX_INTERVAL_SECONDS:
        raise ValueError(
            f"Intervallo scheduler deve essere tra {MIN_INTERVAL_SECONDS} e {MAX_INTERVAL_SECONDS} secondi."
        )
    return value


def run_once(installation_id: UUID | None = None) -> dict:
    if installation_id is None:
        raw = os.environ.get("MOSAIC_AUDIT_INSTALLATION_ID", "").strip()
        if not raw:
            raise RuntimeError("MOSAIC_AUDIT_INSTALLATION_ID non configurato.")
        try:
            installation_id = UUID(raw)
        except ValueError as exc:
            raise RuntimeError("MOSAIC_AUDIT_INSTALLATION_ID non è un UUID valido.") from exc

    with SessionLocal.begin() as db:
        db.execute(
            text("SELECT set_config('mosaic.installation_id', :installation_id, true)"),
            {"installation_id": str(installation_id)},
        )
        item = create_checkpoint_if_due(db, installation_id)
        if item is None:
            return {
                "status": "not_due",
                "installation_id": str(installation_id),
                "reason": "No new events or time/event threshold not reached.",
            }
        return {
            "status": "created",
            "installation_id": str(installation_id),
            "checkpoint_id": str(item.id),
            "sequence_number": item.sequence_number,
            "event_count": item.event_count,
            "merkle_root": item.merkle_root,
            "checkpoint_hash": item.checkpoint_hash,
            "external_anchor_status": "not_anchored",
        }


def run_loop(
    installation_id: UUID,
    *,
    interval_seconds: int = DEFAULT_INTERVAL_SECONDS,
    stop_event: threading.Event | None = None,
) -> None:
    interval = validate_interval_seconds(interval_seconds)
    stopping = stop_event or threading.Event()
    logger.info(
        "Audit checkpoint scheduler avviato installation_id=%s interval_seconds=%s",
        installation_id,
        interval,
    )
    while not stopping.is_set():
        try:
            result = run_once(installation_id)
            logger.info(
                "Audit checkpoint scheduler status=%s installation_id=%s checkpoint_id=%s",
                result["status"],
                installation_id,
                result.get("checkpoint_id", "-"),
            )
        except Exception as exc:
            logger.error(
                "Audit checkpoint scheduler fallito installation_id=%s error_type=%s",
                installation_id,
                type(exc).__name__,
            )
        stopping.wait(interval)
    logger.info("Audit checkpoint scheduler arrestato installation_id=%s", installation_id)


def main() -> None:
    parser = argparse.ArgumentParser(description="MOSAIC audit checkpoint scheduler")
    parser.add_argument("--loop", action="store_true", help="Esegue il controllo periodicamente.")
    parser.add_argument(
        "--interval-seconds",
        type=int,
        default=DEFAULT_INTERVAL_SECONDS,
        help=f"Intervallo daemon ({MIN_INTERVAL_SECONDS}-{MAX_INTERVAL_SECONDS} secondi).",
    )
    args = parser.parse_args()
    if args.loop:
        validate_interval_seconds(args.interval_seconds)
        raw = os.environ.get("MOSAIC_AUDIT_INSTALLATION_ID", "").strip()
        if not raw:
            raise RuntimeError("MOSAIC_AUDIT_INSTALLATION_ID non configurato.")
        try:
            installation_id = UUID(raw)
        except ValueError as exc:
            raise RuntimeError("MOSAIC_AUDIT_INSTALLATION_ID non è un UUID valido.") from exc

        stopping = threading.Event()

        def request_stop(*_args) -> None:
            stopping.set()

        signal.signal(signal.SIGINT, request_stop)
        signal.signal(signal.SIGTERM, request_stop)
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
        run_loop(
            installation_id,
            interval_seconds=args.interval_seconds,
            stop_event=stopping,
        )
        return

    print(json.dumps(run_once(), sort_keys=True))


if __name__ == "__main__":
    main()
