"""Test deterministici della politica di retry worker."""
import pytest

from app.api.internal_worker import _retry_delay_seconds


def test_retry_delay_grows_exponentially_and_is_bounded():
    assert [_retry_delay_seconds(n) for n in range(1, 7)] == [2, 4, 8, 16, 32, 64]
    assert _retry_delay_seconds(9) == 300
    assert _retry_delay_seconds(20) == 300


@pytest.mark.parametrize("attempt_number", [0, -1, -20])
def test_retry_delay_rejects_invalid_attempt_numbers(attempt_number):
    with pytest.raises(ValueError):
        _retry_delay_seconds(attempt_number)
