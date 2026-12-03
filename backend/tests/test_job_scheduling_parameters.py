"""Test dei parametri di priorità e scadenza dei job."""
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from app.api.v1.jobs import JobCreate


def test_job_priority_defaults_to_normal_and_deadline_is_optional():
    payload = JobCreate(module_key="synthetic.metrics", module_version="1.0")
    assert payload.priority == 0
    assert payload.deadline_at is None


@pytest.mark.parametrize("priority", [-1, 101])
def test_priority_out_of_range_is_rejected(priority):
    with pytest.raises(ValidationError):
        JobCreate(
            module_key="synthetic.metrics",
            module_version="1.0",
            priority=priority,
        )


def test_timezone_aware_deadline_is_accepted():
    deadline = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
    payload = JobCreate(
        module_key="synthetic.metrics",
        module_version="1.0",
        deadline_at=deadline,
    )
    assert payload.deadline_at == deadline


def test_naive_deadline_is_rejected():
    with pytest.raises(ValidationError):
        JobCreate(
            module_key="synthetic.metrics",
            module_version="1.0",
            deadline_at=datetime(2026, 12, 4, 12, 0),
        )
