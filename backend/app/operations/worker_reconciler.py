"""Reconciler schedulabile per worker e job con lease scaduta.

Eseguire una volta per installazione da un processo di deployment/scheduler:
    python -m app.operations.worker_reconciler --installation-id <UUID>

Il processo non scopre installazioni né attraversa tenant: l'ID deve provenire
dalla configurazione controllata del deployment. Il contesto RLS è impostato
transaction-local da tenant_session.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from uuid import UUID, uuid4

from app.api.internal_worker import (
    CurrentWorker,
    LEASE_TIMEOUT,
    _mark_stale_workers_offline,
    _recover_stale_jobs,
)
from app.db.session import tenant_session
from app.models import Worker


def reconcile_installation(installation_id: UUID) -> dict[str, int]:
    """Riconcilia un singolo tenant in una transazione atomica."""
    now = datetime.now(timezone.utc)
    with tenant_session(installation_id) as db:
        # L'attore tecnico è identificato come servizio, non come utente/worker.
        # Le routine condivise lo usano soltanto come riferimento audit.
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
        return {
            "workers_marked_offline": offline,
            "jobs_recovered": recovered,
            "lease_timeout_seconds": int(LEASE_TIMEOUT.total_seconds()),
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="MOSAIC worker lease reconciler")
    parser.add_argument("--installation-id", required=True, type=UUID)
    args = parser.parse_args()
    result = reconcile_installation(args.installation_id)
    print(
        "MOSAIC_RECONCILIATION "
        f"installation_id={args.installation_id} "
        f"workers_marked_offline={result['workers_marked_offline']} "
        f"jobs_recovered={result['jobs_recovered']} "
        f"lease_timeout_seconds={result['lease_timeout_seconds']}"
    )


if __name__ == "__main__":
    main()
