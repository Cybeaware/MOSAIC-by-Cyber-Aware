"""Worker agent MOSAIC per moduli locali allowlist.

Avvio: python -m app.worker_agent
Le credenziali devono provenire da configurazione protetta/secret manager.
Il worker esegue esclusivamente moduli builtin esplicitamente allowlisted.
"""
from __future__ import annotations

import os
import random
import signal
import sys
import threading

import httpx

from app.modules.builtin import run_builtin


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Variabile {name} non configurata.")
    return value


def _retry_delay_seconds(
    attempt: int,
    *,
    base_seconds: float = 2.0,
    cap_seconds: float = 60.0,
    random_value: float | None = None,
) -> float:
    """Backoff esponenziale con jitter per evitare riconnessioni sincronizzate."""
    if attempt < 1:
        raise ValueError("attempt deve essere almeno 1")
    if base_seconds <= 0 or cap_seconds <= 0:
        raise ValueError("base_seconds e cap_seconds devono essere positivi")
    jitter = random.uniform(0.8, 1.2) if random_value is None else random_value
    if not 0.8 <= jitter <= 1.2:
        raise ValueError("random_value deve essere compreso tra 0.8 e 1.2")
    return min(base_seconds * (2 ** min(attempt - 1, 16)), cap_seconds) * jitter


def _safe_error_code(exc: Exception) -> str:
    """Non propagare messaggi/eccezioni che potrebbero contenere input sensibili."""
    if isinstance(exc, ValueError):
        return "MODULE_INPUT_OR_EXECUTION_ERROR"
    return f"MODULE_{type(exc).__name__.upper()}"[:120]


def _execute_job(client: httpx.Client, job: dict) -> None:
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
        code = _safe_error_code(exc)
        try:
            client.post(
                f"/internal/v1/worker/jobs/{job_id}/fail",
                json={"error_code": code},
            ).raise_for_status()
        except httpx.HTTPError:
            print(f"Job {job_id}: impossibile registrare l'errore.", file=sys.stderr)
        print(f"Job {job_id}: esecuzione non riuscita ({code}).", file=sys.stderr)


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
    stopping = threading.Event()

    def stop(*_args) -> None:
        stopping.set()

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    timeout = httpx.Timeout(20.0, connect=5.0)
    retry_attempt = 0
    with httpx.Client(base_url=base_url, headers=headers, timeout=timeout) as client:
        while not stopping.is_set():
            try:
                client.post("/internal/v1/worker/heartbeat").raise_for_status()
                response = client.post("/internal/v1/worker/jobs/next")
                response.raise_for_status()
                job = response.json().get("job")
                if job:
                    _execute_job(client, job)
                    retry_attempt = 0
                    continue
                retry_attempt = 0
                stopping.wait(poll_seconds)
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if status in {401, 403}:
                    print(
                        f"Worker disabilitato dal control plane (HTTP {status}); arresto.",
                        file=sys.stderr,
                    )
                    stopping.set()
                    break
                retry_attempt += 1
                delay = _retry_delay_seconds(retry_attempt)
                print(
                    f"Errore API worker HTTP {status}; nuovo tentativo tra {delay:.1f}s.",
                    file=sys.stderr,
                )
                stopping.wait(delay)
            except (httpx.TransportError, httpx.TimeoutException) as exc:
                retry_attempt += 1
                delay = _retry_delay_seconds(retry_attempt)
                print(
                    f"Errore di comunicazione worker: {type(exc).__name__}; "
                    f"nuovo tentativo tra {delay:.1f}s.",
                    file=sys.stderr,
                )
                stopping.wait(delay)
            except (ValueError, KeyError) as exc:
                retry_attempt += 1
                delay = _retry_delay_seconds(retry_attempt)
                print(
                    f"Risposta control plane non valida ({type(exc).__name__}); "
                    f"nuovo tentativo tra {delay:.1f}s.",
                    file=sys.stderr,
                )
                stopping.wait(delay)
    print("Worker MOSAIC arrestato.")


if __name__ == "__main__":
    main()
