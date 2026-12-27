# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The time a request may wait for the judgment locks, on a clock the test moves."""

from __future__ import annotations

import uuid
from typing import Any

import pytest

from core.config import security_check_ingest_lock_timeout_seconds
from services import finding_exception_service as service
from services.security_check_ingest_service import _JUDGMENT_LOCK_SQL

PROJECT = uuid.UUID(int=1)


class _Clock:
    """``time`` for the service, and a session whose locks take ``wait`` seconds."""

    def __init__(self, wait: float) -> None:
        self.now = 100.0
        self.wait = wait
        self.locks = 0
        self.limits: list[str] = []

    def monotonic(self) -> float:
        return self.now

    def execute(self, statement: Any, *_: Any) -> None:
        if statement is _JUDGMENT_LOCK_SQL:
            self.locks += 1
            self.now += self.wait
        else:
            values = statement.compile().params.values()
            self.limits += [v for v in values if str(v).endswith("ms")]


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Any:
    def make(wait: float) -> _Clock:
        made = _Clock(wait)
        monkeypatch.setattr(service, "time", made)
        return made

    return make


def test_calculating_between_the_locks_does_not_spend_the_wait(clock: Any) -> None:
    fake = clock(0.0)
    lock = service.deadline_locker(fake.now + 1)
    for check_type in ("container", "iac", "sast"):
        lock(fake, PROJECT, check_type)
        fake.now += 30
    assert fake.locks == 3


def test_the_locks_share_one_wait(clock: Any) -> None:
    fake = clock(0.25)
    lock = service.deadline_locker(fake.now + 1)
    for check_type in ("container", "dast", "iac", "sast"):
        lock(fake, PROJECT, check_type)
    with pytest.raises(service.LockBudgetSpent):
        lock(fake, PROJECT, "sca")
    assert fake.locks == 4
    # PostgreSQL is told what is left, not the whole limit each time.
    assert fake.limits == ["1000ms", "750ms", "500ms", "250ms"]


def test_an_approval_gives_up_before_a_waiting_upload_does() -> None:
    assert service.APPROVAL_HOLD_LIMIT_SECONDS < security_check_ingest_lock_timeout_seconds()


def test_a_wait_that_is_already_over_takes_no_lock(clock: Any) -> None:
    fake = clock(0.0)
    with pytest.raises(service.LockBudgetSpent):
        service.deadline_locker(fake.now)(fake, PROJECT, "sast")
    assert fake.locks == 0
