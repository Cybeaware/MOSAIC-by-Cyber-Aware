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
