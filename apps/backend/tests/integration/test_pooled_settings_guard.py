# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The check that no test leaves a setting on a pooled connection.

``tests/conftest.py`` runs it after every test. These leave one on purpose and
ask the check themselves, which also takes the connection out of the pool."""

from __future__ import annotations

import pytest
from sqlalchemy import text

from core.db import get_sync_session_factory, sync_session_scope
from tests._db_required import migrate_to_head
from tests._pooled_settings import take_left_settings

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _run(statement: str) -> None:
    with sync_session_scope() as session:
        session.execute(text(statement))
        session.commit()


def _pids(count: int) -> set[int]:
    sessions = [get_sync_session_factory()() for _ in range(count)]
    try:
        return {s.scalar(text("SELECT pg_backend_pid()")) for s in sessions}
    finally:
        for s in sessions:
            s.close()


@pytest.mark.parametrize(
    ("statement", "left"),
    [
        ("SET TIME ZONE 'Asia/Seoul'", "TimeZone = Asia/Seoul"),
        ("SELECT set_config('lock_timeout', '7s', false)", "lock_timeout = 7000"),
        ("SET ROLE pg_monitor", "role = pg_monitor"),
    ],
)
def test_a_committed_setting_is_found_and_its_connection_closed(statement: str, left: str) -> None:
    _run(statement)
    assert take_left_settings() == [left]
    assert take_left_settings() == []
    with sync_session_scope() as session:
        assert session.scalar(text("SHOW TIME ZONE")) != "Asia/Seoul"


def test_it_is_found_on_any_connection_of_the_pool() -> None:
    before = _pids(3)
    assert len(before) == 3
    _run("SET TIME ZONE 'Asia/Seoul'")
    assert take_left_settings() == ["TimeZone = Asia/Seoul"]
    # The other two stay as they were.
    assert len(_pids(3) & before) == 2


@pytest.mark.parametrize(
    "statement",
    ["SET LOCAL TIME ZONE 'Asia/Seoul'", "SELECT set_config('lock_timeout', '7s', true)"],
)
def test_a_setting_of_the_transaction_is_not_reported(statement: str) -> None:
    _run(statement)
    assert take_left_settings() == []
