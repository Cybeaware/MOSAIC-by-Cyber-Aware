"""Worker agent MOSAIC per moduli locali allowlist.

Avvio: python -m app.worker_agent
Richiede MOSAIC_WORKER_API_URL, MOSAIC_WORKER_INSTALLATION_ID e
MOSAIC_WORKER_TOKEN forniti dal secret manager. Nessun codice ricevuto dal
control plane viene eseguito: il worker invoca solo run_builtin allowlisted.
"""
from __future__ import annotations

import os
import signal
import sys
import time

import httpx

from app.modules.builtin import run_builtin


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Variabile {name} non configurata.")
    return value


def main() -> None:
    base_url = _required("MOSAIC_WORKER_API_URL").rstrip("/")
    installation_id = _required("MOSAIC_WORKER_INSTALLATION_ID")
    token = _required("MOSAIC_WORKER_TOKEN")
    poll_seconds = float(os.environ.get("MOSAIC_WORKER_POLL_SECONDS", "3"))
    if not 1 <= poll_seconds <= 60:
        raise RuntimeError("MOSAIC_WORKER_POLL_SECONDS deve essere compreso tra 1 e 60.")

    headers = {
        "Authorization": f"Bearer {token}",
        "X-MOSAIC-Installation-ID": installation_id,
    }
    stopping = False

    def stop(*_args):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    timeout = httpx.Timeout(20.0, connect=5.0)
    with httpx.Client(base_url=base_url, headers=headers, timeout=timeout) as client:
        while not stopping:
            try:
                client.post("/internal/v1/worker/heartbeat").raise_for_status()
                response = client.post("/internal/v1/worker/jobs/next")
                response.raise_for_status()
                job = response.json().get("job")
                if not job:
                    time.sleep(poll_seconds)
                    continue

                job_id = job["id"]
                try:
                    client.post(f"/internal/v1/worker/jobs/{job_id}/start").raise_for_status()
                    result = run_builtin(job["module_key"], job["input_parameters"])
                    client.post(
                        f"/internal/v1/worker/jobs/{job_id}/complete",
                        json={"output": result},
                    ).raise_for_status()
                    print(f"Job {job_id}: completato.")
                except Exception as exc:
                    code = str(exc).split(":", 1)[0].upper().replace(" ", "_")
                    safe_code = "".join(ch for ch in code if ch.isalnum() or ch in "_.-")[:120] or "WORKER_EXECUTION_ERROR"
                    try:
                        client.post(
                            f"/internal/v1/worker/jobs/{job_id}/fail",
                            json={"error_code": safe_code},
                        ).raise_for_status()
                    except Exception:
                        print(f"Job {job_id}: impossibile registrare l'errore.", file=sys.stderr)
                    print(f"Job {job_id}: esecuzione non riuscita ({safe_code}).", file=sys.stderr)
            except httpx.HTTPError as exc:
                print(f"Errore di comunicazione worker: {type(exc).__name__}", file=sys.stderr)
                time.sleep(min(poll_seconds * 2, 30))
    print("Worker MOSAIC arrestato.")


if __name__ == "__main__":
    main()
