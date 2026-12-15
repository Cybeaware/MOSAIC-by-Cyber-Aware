from __future__ import annotations

import pytest

from app.worker_agent import _retry_delay_seconds, _safe_error_code


def test_retry_delay_grows_exponentially_and_is_capped():
    assert _retry_delay_seconds(1, random_value=1.0) == 2.0
    assert _retry_delay_seconds(2, random_value=1.0) == 4.0
    assert _retry_delay_seconds(3, random_value=1.0) == 8.0
    assert _retry_delay_seconds(10, random_value=1.0) == 60.0


def test_retry_delay_applies_bounded_jitter():
    assert _retry_delay_seconds(1, random_value=0.8) == pytest.approx(1.6)
    assert _retry_delay_seconds(1, random_value=1.2) == pytest.approx(2.4)


@pytest.mark.parametrize("attempt", [0, -1])
def test_retry_delay_rejects_invalid_attempt(attempt):
    with pytest.raises(ValueError):
        _retry_delay_seconds(attempt)


def test_retry_delay_rejects_invalid_jitter():
    with pytest.raises(ValueError):
        _retry_delay_seconds(1, random_value=2.0)


def test_safe_error_code_never_includes_exception_message():
    secret_input = "https://private.example/path?token=do-not-log"
    code = _safe_error_code(ValueError(secret_input))
    assert code == "MODULE_INPUT_OR_EXECUTION_ERROR"
    assert secret_input not in code


def test_safe_error_code_uses_exception_type_only():
    code = _safe_error_code(RuntimeError("sensitive details"))
    assert code == "MODULE_RUNTIMEERROR"
    assert "sensitive details" not in code


@pytest.mark.parametrize("timeout_seconds", [0, -1, 61, 120])
def test_module_timeout_rejects_values_outside_server_policy(timeout_seconds):
    from app.worker_agent import _run_builtin_with_timeout

    with pytest.raises(ValueError, match="JOB_TIMEOUT_OUT_OF_RANGE"):
        _run_builtin_with_timeout("fixture.text_metrics", {"text": "safe"}, timeout_seconds)


def test_builtin_module_runs_in_isolated_process_with_result():
    from app.worker_agent import _run_builtin_with_timeout

    result = _run_builtin_with_timeout(
        "fixture.text_metrics",
        {"text": "MOSAIC worker"},
        10,
    )
    assert result["character_count"] == 13
    assert result["word_count"] == 2


def test_safe_error_code_distinguishes_module_timeout():
    assert _safe_error_code(TimeoutError("private details")) == "MODULE_EXECUTION_TIMEOUT"


def test_module_input_rejects_payload_over_one_megabyte_before_spawn():
    from app.worker_agent import _run_builtin_with_timeout

    oversized = {"text": "x" * (1_048_577)}
    with pytest.raises(ValueError, match="MODULE_INPUT_TOO_LARGE"):
        _run_builtin_with_timeout("fixture.text_metrics", oversized, 10)


def test_module_input_rejects_non_object_payload():
    from app.worker_agent import _run_builtin_with_timeout

    with pytest.raises(ValueError, match="MODULE_INPUT_NOT_OBJECT"):
        _run_builtin_with_timeout("fixture.text_metrics", ["not", "an", "object"], 10)


def test_container_runner_uses_restricted_docker_flags(monkeypatch):
    import json
    from types import SimpleNamespace
    import app.worker_agent as worker

    captured = {"calls": []}

    def fake_run(command, **kwargs):
        captured["calls"].append((command, kwargs))
        if command[1:3] == ["rm", "--force"]:
            return SimpleNamespace(returncode=0, stdout=b"")
        captured["command"] = command
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout=b'{"ok":true}')

    monkeypatch.setenv("MOSAIC_MODULE_RUNNER_IMAGE", "mosaic-module-runner:1.0.0")
    monkeypatch.setattr(worker.subprocess, "run", fake_run)
    result = worker._run_builtin_in_container("fixture.text_metrics", {"text": "safe"}, 5)

    command = captured["command"]
    assert result == {"ok": True}
    assert "--network=none" in command
    assert "--read-only" in command
    assert "--cap-drop=ALL" in command
    assert "--security-opt=no-new-privileges" in command
    assert "--pids-limit=64" in command
    assert "--pull=never" in command
    assert "--name" in command
    assert captured["kwargs"]["timeout"] == 5
    assert captured["calls"][-1][0][1:3] == ["rm", "--force"]
    assert captured["calls"][-1][0][3] == command[command.index("--name") + 1]
    request = json.loads(captured["kwargs"]["input"])
    assert request["module_key"] == "fixture.text_metrics"
    assert request["input_parameters"] == {"text": "safe"}
    assert "MOSAIC_WORKER_TOKEN" not in captured["kwargs"]["input"].decode()


def test_container_runner_forcibly_removes_container_after_timeout(monkeypatch):
    import subprocess
    import app.worker_agent as worker

    monkeypatch.setenv("MOSAIC_MODULE_RUNNER_IMAGE", "mosaic-module-runner:1.0.0")
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        if command[1] == "run":
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        return type("Result", (), {"returncode": 0, "stdout": b""})()

    monkeypatch.setattr(worker.subprocess, "run", fake_run)
    with pytest.raises(TimeoutError, match="MODULE_EXECUTION_TIMEOUT"):
        worker._run_builtin_in_container("fixture.text_metrics", {"text": "safe"}, 1)

    assert len(calls) == 2
    assert calls[1][1:3] == ["rm", "--force"]
    assert calls[1][3].startswith("mosaic-module-")


def test_container_runner_fails_closed_without_image(monkeypatch):
    import app.worker_agent as worker

    monkeypatch.delenv("MOSAIC_MODULE_RUNNER_IMAGE", raising=False)
    with pytest.raises(RuntimeError, match="MODULE_RUNNER_IMAGE_NOT_CONFIGURED"):
        worker._run_builtin_in_container("fixture.text_metrics", {"text": "safe"}, 5)


def test_container_runner_rejects_nonzero_exit(monkeypatch):
    from types import SimpleNamespace
    import app.worker_agent as worker

    monkeypatch.setenv("MOSAIC_MODULE_RUNNER_IMAGE", "mosaic-module-runner:1.0.0")
    monkeypatch.setattr(
        worker.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=5, stdout=b"", stderr=b"private"),
    )
    with pytest.raises(RuntimeError, match="CONTAINER_MODULE_EXECUTION_FAILED"):
        worker._run_builtin_in_container("fixture.text_metrics", {"text": "safe"}, 5)


def test_module_isolation_policy_requires_container():
    from app.worker_agent import _validate_module_execution_policy

    with pytest.raises(RuntimeError, match="MODULE_CONTAINER_ISOLATION_REQUIRED"):
        _validate_module_execution_policy(True, "process")
    _validate_module_execution_policy(True, "container")
    _validate_module_execution_policy(False, "process")


def test_module_isolation_policy_rejects_unknown_mode():
    from app.worker_agent import _validate_module_execution_policy

    with pytest.raises(RuntimeError, match="MODULE_EXECUTION_MODE_INVALID"):
        _validate_module_execution_policy(False, "unknown")

def test_container_cleanup_failure_is_reported_without_leaking_details(monkeypatch, capsys):
    from types import SimpleNamespace
    import app.worker_agent as worker

    monkeypatch.setenv("MOSAIC_MODULE_RUNNER_IMAGE", "mosaic-module-runner:1.0.0")

    def fake_run(command, **kwargs):
        if command[1] == "rm":
            return SimpleNamespace(returncode=1, stdout=b"", stderr=b"private daemon details")
        return SimpleNamespace(returncode=0, stdout=b'{"ok":true}', stderr=b"")

    monkeypatch.setattr(worker.subprocess, "run", fake_run)
    assert worker._run_builtin_in_container("fixture.text_metrics", {"text": "safe"}, 5) == {"ok": True}

    error_output = capsys.readouterr().err
    assert "Pulizia container modulo non riuscita" in error_output
    assert "private daemon details" not in error_output


def test_container_cleanup_timeout_is_reported_without_masking_module_result(monkeypatch, capsys):
    import subprocess
    from types import SimpleNamespace
    import app.worker_agent as worker

    monkeypatch.setenv("MOSAIC_MODULE_RUNNER_IMAGE", "mosaic-module-runner:1.0.0")

    def fake_run(command, **kwargs):
        if command[1] == "rm":
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        return SimpleNamespace(returncode=0, stdout=b'{"ok":true}', stderr=b"")

    monkeypatch.setattr(worker.subprocess, "run", fake_run)
    assert worker._run_builtin_in_container("fixture.text_metrics", {"text": "safe"}, 5) == {"ok": True}

    error_output = capsys.readouterr().err
    assert "Pulizia container modulo in timeout" in error_output
