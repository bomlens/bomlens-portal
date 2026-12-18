# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0122 waits for no lock longer than 10 seconds, the enum step included.

``ALTER TYPE ... ADD VALUE`` runs in an autocommit block, outside the
revision's transaction, so the transaction's ``SET LOCAL lock_timeout`` does
not cover it. The upgrade is run against a recording ``op`` to pin the order
of what it sends.
"""

from __future__ import annotations

import importlib.util
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

_MIGRATION_PATH = (
    Path(__file__).resolve().parents[2] / "alembic" / "versions" / "0122_change_requests.py"
)


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("migration_0122_lock", _MIGRATION_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _RecordingOp:
    """Records each statement with whether it ran in the autocommit block."""

    def __init__(self) -> None:
        self.sent: list[tuple[bool, str]] = []
        self._autocommit = False

    def execute(self, statement: Any) -> None:
        self.sent.append((self._autocommit, str(statement)))

    def get_context(self) -> _RecordingOp:
        return self

    @contextmanager
    def autocommit_block(self) -> Iterator[None]:
        self._autocommit = True
        try:
            yield
        finally:
            self._autocommit = False

    def __getattr__(self, name: str) -> Any:
        # create_table, add_column and the rest: not what is pinned here.
        return lambda *args, **kwargs: None


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[tuple[bool, str]]:
    module = _load()
    recording = _RecordingOp()
    monkeypatch.setattr(module, "op", recording)
    module.upgrade()
    return recording.sent


def _index(sent: list[tuple[bool, str]], needle: str) -> int:
    return next(i for i, (_, sql) in enumerate(sent) if needle in sql)


def test_the_enum_step_has_a_lock_timeout_set_before_it(sent: list[tuple[bool, str]]) -> None:
    add_value = _index(sent, "ADD VALUE")
    autocommit, _ = sent[add_value]
    assert autocommit
    before = [
        sql for is_autocommit, sql in sent[:add_value] if is_autocommit and "lock_timeout" in sql
    ]
    assert before == ["SET lock_timeout = '10s'"]


def test_the_transaction_sets_its_own_and_the_upgrade_resets_it(
    sent: list[tuple[bool, str]],
) -> None:
    local = _index(sent, "SET LOCAL lock_timeout")
    assert not sent[local][0]
    assert local > _index(sent, "ADD VALUE")
    assert sent[-1] == (False, "RESET lock_timeout")
