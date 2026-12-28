from __future__ import annotations

from hashlib import sha256
import os

import pytest

from app.evidence_transform_container_runner import (
    _pinned_image,
    run_evidence_transform_in_container,
)
from app.evidence_transform_runner import TEXT_NORMALIZE_TOOL


def test_container_image_requires_digest_pin():
    with pytest.raises(ValueError, match="DIGEST_PINNED"):
        _pinned_image("mosaic-transform:latest")
    assert _pinned_image("registry.example/mosaic-transform@sha256:" + "a" * 64)


def test_container_runner_rejects_unallowlisted_tool_before_docker():
    with pytest.raises(ValueError, match="NOT_ALLOWLISTED"):
        run_evidence_transform_in_container(
            "arbitrary.tool",
            b"data",
            {},
            image="registry.example/mosaic-transform@sha256:" + "a" * 64,
        )


@pytest.mark.skipif(os.name != "posix", reason="Docker transform adapter is Linux-only")
def test_container_runner_fails_closed_when_docker_cli_is_missing(monkeypatch):
    import app.evidence_transform_container_runner as runner

    monkeypatch.setattr(runner.shutil, "which", lambda _: None)
    with pytest.raises(RuntimeError, match="DOCKER_CLI_UNAVAILABLE"):
        run_evidence_transform_in_container(
            TEXT_NORMALIZE_TOOL,
            b"hello",
            {"newline": "lf", "strip_utf8_bom": True},
            image="registry.example/mosaic-transform@sha256:" + "a" * 64,
        )


def test_container_runner_builds_restricted_docker_command_and_verifies_output(monkeypatch):
    import json
    from types import SimpleNamespace
    import app.evidence_transform_container_runner as runner

    source = b"first\\r\\nsecond\\r"
    configuration = {"newline": "lf", "strip_utf8_bom": True}
    output = b"first\\nsecond\\n"
    image = "registry.example/mosaic-transform@sha256:" + "b" * 64
    captured = {}

    monkeypatch.setattr(runner.shutil, "which", lambda _: "/usr/bin/docker")

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        output_mount = next(item for item in command if item.startswith("type=bind,src=") and ",dst=/output" in item)
        output_dir = output_mount.split("src=", 1)[1].split(",dst=", 1)[0]
        from pathlib import Path
        assert Path(output_dir).stat().st_mode & 0o777 == 0o777
        (Path(output_dir) / "output.bin").write_bytes(output)
        response = {
            "ok": True,
            "source_sha256": sha256(source).hexdigest(),
            "output_sha256": sha256(output).hexdigest(),
            "configuration_sha256": runner.canonical_configuration_sha256(configuration),
            "tool_name": TEXT_NORMALIZE_TOOL,
            "tool_version": "1.0.0",
            "execution_attestation": "docker_allowlisted_no_network_readonly_root",
        }
        return SimpleNamespace(returncode=0, stdout=json.dumps(response).encode(), stderr=b"")

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    result = run_evidence_transform_in_container(
        TEXT_NORMALIZE_TOOL, source, configuration, image=image
    )

    command = captured["command"]
    assert "--pull=never" in command
    assert "--network=none" in command
    assert "--read-only" in command
    assert "--cap-drop=ALL" in command
    assert "--security-opt=no-new-privileges" in command
    assert "--memory=128m" in command
    assert "--cpus=0.50" in command
    assert "--pids-limit=32" in command
    assert "--user=65532:65532" in command
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["stdin"] is runner.subprocess.DEVNULL
    assert result.output_bytes == output
    assert result.execution_attestation == "docker_allowlisted_no_network_readonly_root"



def test_container_runner_rejects_oversized_configuration_before_docker(monkeypatch):
    import app.evidence_transform_container_runner as runner

    monkeypatch.setattr(runner.shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(
        runner.subprocess,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("Docker must not start")),
    )
    with pytest.raises(ValueError, match="CONFIGURATION_TOO_LARGE"):
        run_evidence_transform_in_container(
            TEXT_NORMALIZE_TOOL,
            b"small",
            {"newline": "lf", "strip_utf8_bom": True, "extra": "x" * (70 * 1024)},
            image="registry.example/mosaic-transform@sha256:" + "c" * 64,
        )
