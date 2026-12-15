from hashlib import sha256

import pytest

from app.modules.builtin import run_builtin


def test_text_metrics_returns_deterministic_counts_and_digest():
    value = "MOSAIC test\nforensics"
    result = run_builtin("fixture.text_metrics", {"text": value})

    assert result == {
        "character_count": len(value),
        "word_count": 3,
        "line_count": 2,
        "sha256": sha256(value.encode("utf-8")).hexdigest(),
    }


def test_url_inspect_is_available_through_builtin_allowlist():
    result = run_builtin(
        "fixture.url_inspect",
        {"url": "https://Example.COM:8443/path?token=secret"},
    )

    assert result["scheme"] == "https"
    assert result["hostname"] == "example.com"
    assert result["port"] == 8443
    assert result["query_parameter_names"] == ["token"]
    assert "secret" not in str(result)


def test_indicator_normalize_is_available_through_builtin_allowlist():
    result = run_builtin(
        "fixture.indicator_normalize",
        {"indicator_type": "domain", "value": "ExAmPle.COM"},
    )

    assert result["indicator_type"] == "domain"
    assert result["normalized_value"] == "example.com"
    assert result["display_value"] == "example.com"
    assert result["original_value_sha256"] == sha256(b"ExAmPle.COM").hexdigest()


def test_builtin_rejects_non_object_parameters():
    with pytest.raises(ValueError, match="INVALID_INPUT"):
        run_builtin("fixture.text_metrics", ["not", "an", "object"])


def test_builtin_rejects_unknown_module_key():
    with pytest.raises(ValueError, match="MODULE_NOT_ALLOWLISTED"):
        run_builtin("untrusted.module", {})


def test_url_inspect_rejects_missing_or_unexpected_parameters():
    with pytest.raises(Exception):
        run_builtin("fixture.url_inspect", {})
    with pytest.raises(Exception):
        run_builtin(
            "fixture.url_inspect",
            {"url": "https://example.com", "unexpected": True},
        )


def test_indicator_normalize_rejects_unexpected_parameters():
    with pytest.raises(Exception):
        run_builtin(
            "fixture.indicator_normalize",
            {
                "indicator_type": "domain",
                "value": "example.com",
                "unexpected": True,
            },
        )

