# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Creating a service account hashes its password off the event loop."""

from __future__ import annotations

import threading
import uuid
from types import SimpleNamespace
from typing import Any

import pytest

import core.security
from services import service_account_service as service


class _Session:
    """Answers the two lookups and keeps what is added."""

    def __init__(self) -> None:
        self.added: list[Any] = []

    async def execute(self, _statement: Any) -> Any:
        found = SimpleNamespace(is_service_account=False)
        return SimpleNamespace(scalar_one_or_none=lambda: found)

    def add(self, row: Any) -> None:
        self.added.append(row)

    async def flush(self) -> None: ...

    async def commit(self) -> None: ...

    async def refresh(self, _row: Any) -> None: ...


async def test_the_hash_is_computed_in_another_thread(monkeypatch: pytest.MonkeyPatch) -> None:
    threads: list[int] = []

    def _hash(_plain: str) -> str:
        threads.append(threading.get_ident())
        return "$2b$12$stub"

    async def _allowed(*_args: Any) -> bool:
        return True

    monkeypatch.setattr(core.security, "hash_password", _hash)
    monkeypatch.setattr(service, "hash_password", _hash, raising=False)
    monkeypatch.setattr(service, "_can_administer_team", _allowed)

    session = _Session()
    account = await service.create_service_account(
        session,  # type: ignore[arg-type]
        SimpleNamespace(id=uuid.uuid4()),  # type: ignore[arg-type]
        team_id=uuid.uuid4(),
        slug="deploy-bot",
        display_name="Deploy",
    )

    assert account.hashed_password == "$2b$12$stub"
    assert len(threads) == 1
    assert threads[0] != threading.get_ident()
