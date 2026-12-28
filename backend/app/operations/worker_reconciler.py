"""Reconciler schedulabile per worker e job con lease scaduta.

Esecuzione singola:
    python -m app.operations.worker_reconciler --installation-id <UUID>

Daemon per una singola installazione:
    python -m app.operations.worker_reconciler --installation-id <UUID> --loop

Il processo non scopre installazioni né attraversa tenant: l'ID deve provenire
dalla configurazione controllata del deployment. Ogni ciclo usa una transazione
e un contesto RLS limitato alla sola installazione configurata.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import logging
import signal
import threading
from uuid import UUID, uuid4

from app.api.internal_worker import (
    CurrentWorker,
    LEASE_TIMEOUT,
    _mark_stale_workers_offline,
    _recover_stale_jobs,
    _expire_queued_jobs,
)
from app.db.session import tenant_session
from app.models import Worker


logger = logging.getLogger("mosaic.worker_reconciler")
DEFAULT_INTERVAL_SECONDS = 30
MAX_INTERVAL_SECONDS = 300


def validate_interval_seconds(value: int) -> int:
    if not 5 <= value <= MAX_INTERVAL_SECONDS:
        raise ValueError(f"Intervallo deve essere tra 5 e {MAX_INTERVAL_SECONDS} secondi.")
    return value


def reconcile_installation(installation_id: UUID) -> dict[str, int]:
    """Riconcilia un singolo tenant in una transazione atomica."""
    now = datetime.now(timezone.utc)
    with tenant_session(installation_id) as db:
        service_actor = CurrentWorker(
            id=uuid4(),
            installation_id=installation_id,
            worker=Worker(id=uuid4()),
        )
        offline = _mark_stale_workers_offline(
            db, installation_id, now, service_actor,
            audit_actor_type="service",
            audit_source="worker-reconciler",
        )
        recovered = _recover_stale_jobs(
            db, installation_id, now, service_actor,
            audit_actor_type="service",
            audit_source="worker-reconciler",
        )
        expired = _expire_queued_jobs(db, installation_id, now, service_actor)
        return {
            "workers_marked_offline": offline,
            "jobs_recovered": recovered,
            "queued_jobs_expired": expired,
            "lease_timeout_seconds": int(LEASE_TIMEOUT.total_seconds()),
        }


def run_loop(
    installation_id: UUID,
    *,
    interval_seconds: int = DEFAULT_INTERVAL_SECONDS,
    stop_event: threading.Event | None = None,
) -> None:
    """Esegue cicli periodici; errori temporanei non terminano il daemon."""
    interval = validate_interval_seconds(interval_seconds)
    stopping = stop_event or threading.Event()
    logger.info(
        "Worker reconciler avviato per installation_id=%s interval_seconds=%s",
        installation_id,
        interval,
    )
    while not stopping.is_set():
        try:
            result = reconcile_installation(installation_id)
            logger.info(
                "Riconciliazione completata installation_id=%s workers_offline=%s jobs_recovered=%s queued_jobs_expired=%s",
                installation_id,
                result["workers_marked_offline"],
                result["jobs_recovered"],
                result["queued_jobs_expired"],
            )
        except Exception as exc:
            # Non registrare DSN, query, payload o messaggi di eccezione potenzialmente sensibili.
            logger.error(
                "Riconciliazione fallita installation_id=%s error_type=%s",
                installation_id,
                type(exc).__name__,
            )
        stopping.wait(interval)
    logger.info("Worker reconciler arrestato per installation_id=%s", installation_id)


def main() -> None:
    parser = argparse.ArgumentParser(description="MOSAIC worker lease reconciler")
    parser.add_argument("--installation-id", required=True, type=UUID)
    parser.add_argument("--loop", action="store_true", help="Esegue il reconciler in modo continuativo.")
    parser.add_argument(
        "--interval-seconds",
        type=int,
        default=DEFAULT_INTERVAL_SECONDS,
        help=f"Intervallo daemon (5-{MAX_INTERVAL_SECONDS} secondi, default {DEFAULT_INTERVAL_SECONDS}).",
    )
    args = parser.parse_args()

    if args.loop:
        validate_interval_seconds(args.interval_seconds)
        stopping = threading.Event()

        def request_stop(*_args) -> None:
            stopping.set()

        signal.signal(signal.SIGINT, request_stop)
        signal.signal(signal.SIGTERM, request_stop)
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
        run_loop(
            args.installation_id,
            interval_seconds=args.interval_seconds,
            stop_event=stopping,
        )
        return

    result = reconcile_installation(args.installation_id)
    print(json.dumps({
        "status": "completed",
        "installation_id": str(args.installation_id),
        **result,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
