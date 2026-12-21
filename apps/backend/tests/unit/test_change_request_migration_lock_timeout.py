# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0122 waits for no lock longer than 10 seconds, the enum step included.

``ALTER TYPE ... ADD VALUE`` runs inside the revision's transaction, so the
transaction's ``SET LOCAL lock_timeout`` covers it when it is set first. The
upgrade is run against a recording ``op`` to pin the order of what it sends.
That no revision leaves the transaction is ``test_migrations_keep_the_lock``.
"""

from __future__ import annotations

import importlib.util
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
    """Records each statement the upgrade executes."""

    def __init__(self) -> None:
        self.sent: list[str] = []

    def execute(self, statement: Any) -> None:
        self.sent.append(str(statement))

    def __getattr__(self, name: str) -> Any:
        # create_table, add_column and the rest: not what is pinned here.
        return lambda *args, **kwargs: None


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    module = _load()
    recording = _RecordingOp()
    monkeypatch.setattr(module, "op", recording)
    module.upgrade()
    return recording.sent


def test_the_lock_timeout_is_set_before_the_enum_step(sent: list[str]) -> None:
    assert sent[0] == "SET LOCAL lock_timeout = '10s'"
    assert "ADD VALUE IF NOT EXISTS 'change_request_decided'" in sent[1]


def test_the_upgrade_resets_it_for_later_revisions(sent: list[str]) -> None:
    assert sent[-1] == "RESET lock_timeout"
