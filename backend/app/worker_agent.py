"""Worker agent MOSAIC per moduli locali allowlist."""
from __future__ import annotations

import json
import multiprocessing
import os
import random
import signal
import subprocess
import sys
import threading
from uuid import uuid4

import httpx

from app.modules.builtin import run_builtin


MAX_MODULE_INPUT_BYTES = 1_048_576
MAX_MODULE_OUTPUT_BYTES = 1_048_576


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
    if isinstance(exc, TimeoutError):
        return "MODULE_EXECUTION_TIMEOUT"
    if isinstance(exc, ValueError):
        return "MODULE_INPUT_OR_EXECUTION_ERROR"
    return f"MODULE_{type(exc).__name__.upper()}"[:120]


def _heartbeat_loop(
    base_url: str,
    headers: dict[str, str],
    timeout: httpx.Timeout,
    interval_seconds: float,
    stop_event: threading.Event,
    fatal_error: list[str],
) -> None:
    """Mantiene vivo il lease durante moduli che richiedono più del timeout."""
    with httpx.Client(base_url=base_url, headers=headers, timeout=timeout) as heartbeat_client:
        while not stop_event.wait(interval_seconds):
            try:
                heartbeat_client.post("/internal/v1/worker/heartbeat").raise_for_status()
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code in {401, 403}:
                    fatal_error.append(f"HTTP_{exc.response.status_code}")
                    stop_event.set()
                    return
                print(
                    f"Heartbeat temporaneamente non riuscito (HTTP {exc.response.status_code}).",
                    file=sys.stderr,
                )
            except httpx.TransportError as exc:
                print(
                    f"Heartbeat temporaneamente non riuscito ({type(exc).__name__}).",
                    file=sys.stderr,
                )


def _run_builtin_process(module_key: str, input_parameters: dict, sender) -> None:
    """Esegue il modulo in un processo isolato e restituisce solo dati serializzabili."""
    try:
        output = run_builtin(module_key, input_parameters)
        if not isinstance(output, dict):
            raise ValueError("MODULE_OUTPUT_NOT_OBJECT")
        encoded = json.dumps(output, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > MAX_MODULE_OUTPUT_BYTES:
            raise ValueError("MODULE_OUTPUT_TOO_LARGE")
        sender.send({"ok": True, "output_json": encoded})
    except Exception as exc:
        sender.send({"ok": False, "error_type": type(exc).__name__})
    finally:
        sender.close()


def _run_builtin_in_container(module_key: str, input_parameters: dict, timeout_seconds: int) -> dict:
    """Esegue il modulo in un container effimero con cleanup anche in caso di timeout."""
    image = os.environ.get("MOSAIC_MODULE_RUNNER_IMAGE", "").strip()
    if not image:
        raise RuntimeError("MODULE_RUNNER_IMAGE_NOT_CONFIGURED")
    request = json.dumps(
        {"module_key": module_key, "input_parameters": input_parameters},
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")
    if len(request) > MAX_MODULE_INPUT_BYTES:
        raise ValueError("MODULE_INPUT_TOO_LARGE")

    # Il nome univoco consente al worker di rimuovere il container anche se il
    # client Docker viene terminato mentre il processo nel daemon è ancora attivo.
    container_name = f"mosaic-module-{uuid4().hex}"
    command = [
        "docker", "run", "--rm", "--name", container_name, "--pull=never",
        "--network=none", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--user=65532:65532",
        "--memory=128m", "--memory-swap=128m", "--cpus=1",
        "--pids-limit=64", "--ulimit=nofile=64:64",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m",
        "--log-driver=none",
        image,
    ]
    try:
        try:
            completed = subprocess.run(
                command,
                input=request,
                capture_output=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError("MODULE_EXECUTION_TIMEOUT") from exc
        except FileNotFoundError as exc:
            raise RuntimeError("CONTAINER_RUNTIME_NOT_AVAILABLE") from exc
        if completed.returncode != 0:
            raise RuntimeError("CONTAINER_MODULE_EXECUTION_FAILED")
        if len(completed.stdout) > MAX_MODULE_OUTPUT_BYTES:
            raise RuntimeError("MODULE_OUTPUT_TOO_LARGE")
        try:
            output = json.loads(completed.stdout)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("MODULE_OUTPUT_INVALID_JSON") from exc
        if not isinstance(output, dict):
            raise RuntimeError("MODULE_OUTPUT_NOT_OBJECT")
        return output
    finally:
        # --rm elimina i container terminati normalmente; rm -f copre invece
        # timeout/interruzioni del client lasciando al daemon un container vivo.
        try:
            cleanup = subprocess.run(
                ["docker", "rm", "--force", container_name],
                capture_output=True,
                timeout=5,
                check=False,
            )
            if cleanup.returncode != 0:
                print(
                    "Pulizia container modulo non riuscita "
                    f"(exit={cleanup.returncode}); verificare il runtime Docker del nodo.",
                    file=sys.stderr,
                )
        except subprocess.TimeoutExpired:
            # Il daemon può essere irraggiungibile: non mascherare l'errore
            # originale, ma rendere visibile la necessità di riconciliazione.
            print(
                "Pulizia container modulo in timeout; verificare i container MOSAIC residui.",
                file=sys.stderr,
            )
        except (OSError, subprocess.SubprocessError) as cleanup_error:
            print(
                "Pulizia container modulo non disponibile "
                f"({type(cleanup_error).__name__}); verificare il runtime Docker del nodo.",
                file=sys.stderr,
            )


def _run_builtin_with_timeout(module_key: str, input_parameters: dict, timeout_seconds: int) -> dict:
    """Applica un limite hard al modulo: un thread Python non può essere terminato in sicurezza."""
    if not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= 60:
        raise ValueError("JOB_TIMEOUT_OUT_OF_RANGE")
    if not isinstance(input_parameters, dict):
        raise ValueError("MODULE_INPUT_NOT_OBJECT")
    try:
        encoded_input = json.dumps(input_parameters, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise ValueError("MODULE_INPUT_NOT_SERIALIZABLE") from exc
    if len(encoded_input.encode("utf-8")) > MAX_MODULE_INPUT_BYTES:
        raise ValueError("MODULE_INPUT_TOO_LARGE")
    execution_mode = os.environ.get("MOSAIC_MODULE_EXECUTION_MODE", "process").strip().lower()
    if execution_mode == "container":
        return _run_builtin_in_container(module_key, input_parameters, timeout_seconds)
    if execution_mode != "process":
        raise RuntimeError("MODULE_EXECUTION_MODE_INVALID")
    context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    process = context.Process(
        target=_run_builtin_process,
        args=(module_key, input_parameters, sender),
        name="mosaic-module-execution",
        daemon=True,
    )
    process.start()
    sender.close()
    try:
        if not receiver.poll(timeout_seconds):
            process.terminate()
            process.join(timeout=2)
            if process.is_alive():
                process.kill()
                process.join(timeout=2)
            raise TimeoutError("MODULE_EXECUTION_TIMEOUT")
        try:
            response = receiver.recv()
        except EOFError as exc:
            raise RuntimeError("MODULE_PROCESS_EXITED_WITHOUT_RESULT") from exc
        process.join(timeout=2)
        if process.is_alive():
            process.terminate()
            process.join(timeout=2)
        if not response.get("ok"):
            raise RuntimeError(f"MODULE_{response.get('error_type', 'EXECUTION_ERROR').upper()}")
        output_json = response.get("output_json")
        if not isinstance(output_json, str):
            raise RuntimeError("MODULE_OUTPUT_NOT_OBJECT")
        if len(output_json.encode("utf-8")) > MAX_MODULE_OUTPUT_BYTES:
            raise RuntimeError("MODULE_OUTPUT_TOO_LARGE")
        output = json.loads(output_json)
        if not isinstance(output, dict):
            raise RuntimeError("MODULE_OUTPUT_NOT_OBJECT")
        return output
    finally:
        receiver.close()
        if process.is_alive():
            process.terminate()
            process.join(timeout=2)


def _validate_module_execution_policy(isolation_required: bool, execution_mode: str) -> None:
    """Blocca il fallback a processi locali quando il manifest richiede container."""
    if isolation_required and execution_mode != "container":
        raise RuntimeError("MODULE_CONTAINER_ISOLATION_REQUIRED")
    if execution_mode not in {"process", "container"}:
        raise RuntimeError("MODULE_EXECUTION_MODE_INVALID")


def _execute_job(
    client: httpx.Client,
    job: dict,
    *,
    base_url: str,
    headers: dict[str, str],
    timeout: httpx.Timeout,
    heartbeat_interval_seconds: float,
) -> None:
    job_id = job["id"]
    attempt_id = job["attempt_id"]
    attempt_headers = {"X-MOSAIC-Attempt-ID": attempt_id}
    heartbeat_stop = threading.Event()
    heartbeat_fatal: list[str] = []
    heartbeat_thread = threading.Thread(
        target=_heartbeat_loop,
        args=(
            base_url,
            headers,
            timeout,
            heartbeat_interval_seconds,
            heartbeat_stop,
            heartbeat_fatal,
        ),
        name=f"mosaic-heartbeat-{job_id}",
        daemon=True,
    )
    try:
        client.post(f"/internal/v1/worker/jobs/{job_id}/start", headers=attempt_headers).raise_for_status()
        heartbeat_thread.start()
        isolation_required = bool(job.get("isolation_required", False))
        execution_mode = os.environ.get("MOSAIC_MODULE_EXECUTION_MODE", "process").strip().lower()
        _validate_module_execution_policy(isolation_required, execution_mode)
        result = _run_builtin_with_timeout(
            job["module_key"],
            job["input_parameters"],
            job["timeout_seconds"],
        )
        heartbeat_stop.set()
        heartbeat_thread.join(timeout=timeout.connect or 5.0)
        if heartbeat_fatal:
            raise RuntimeError("WORKER_CREDENTIAL_REJECTED")
        client.post(
            f"/internal/v1/worker/jobs/{job_id}/complete",
            json={"output": result},
            headers=attempt_headers,
        ).raise_for_status()
        print(f"Job {job_id}: completato.")
    except Exception as exc:
        code = _safe_error_code(exc)
        try:
            client.post(
                f"/internal/v1/worker/jobs/{job_id}/fail",
                json={"error_code": code},
                headers=attempt_headers,
            ).raise_for_status()
        except httpx.HTTPError:
            print(f"Job {job_id}: impossibile registrare l'errore.", file=sys.stderr)
        print(f"Job {job_id}: esecuzione non riuscita ({code}).", file=sys.stderr)
    finally:
        heartbeat_stop.set()
        if heartbeat_thread.is_alive():
            heartbeat_thread.join(timeout=2.0)


def main() -> None:
    base_url = _required("MOSAIC_WORKER_API_URL").rstrip("/")
    installation_id = _required("MOSAIC_WORKER_INSTALLATION_ID")
    token = _required("MOSAIC_WORKER_TOKEN")
    poll_seconds = float(os.environ.get("MOSAIC_WORKER_POLL_SECONDS", "3"))
    heartbeat_interval = float(os.environ.get("MOSAIC_WORKER_HEARTBEAT_SECONDS", "30"))
    if not 1 <= poll_seconds <= 60:
        raise RuntimeError("MOSAIC_WORKER_POLL_SECONDS deve essere compreso tra 1 e 60.")
    if not 5 <= heartbeat_interval <= 60:
        raise RuntimeError("MOSAIC_WORKER_HEARTBEAT_SECONDS deve essere compreso tra 5 e 60.")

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
                    _execute_job(
                        client,
                        job,
                        base_url=base_url,
                        headers=headers,
                        timeout=timeout,
                        heartbeat_interval_seconds=heartbeat_interval,
                    )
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
            except httpx.TransportError as exc:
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
