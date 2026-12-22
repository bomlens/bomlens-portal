# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The order a transaction locks a pair's rows in: finding rows first, the
pair's ``security_check_judgment_states`` row last
(``services.priority_debt``)."""

from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import event
from sqlalchemy.engine import Engine

_FINDING = re.compile(
    r"^\s*(?:WITH\b.*?)?(?:INSERT INTO|UPDATE|DELETE FROM) "
    r"(?:security_findings|vulnerability_findings|scans)\b"
    r"|FROM security_findings\b.*\bFOR (?:NO KEY )?UPDATE",
    re.DOTALL,
)
_STATE = re.compile(r"^\s*(?:INSERT INTO|UPDATE) security_check_judgment_states\b")


class LockOrder:
    """``letters`` of each committed transaction: ``f`` a statement that locks
    finding rows (or deletes the scan whose foreign key does), ``s`` one that
    locks the pair's state row."""

    def __init__(self) -> None:
        self._open: dict[int, str] = {}
        self.transactions: list[str] = []

    def _record(self, conn: Any, _cursor: Any, statement: str, *_: Any) -> None:
        key = id(conn.connection.dbapi_connection)
        if _STATE.search(statement):
            self._open[key] = self._open.get(key, "") + "s"
        elif _FINDING.search(statement):
            self._open[key] = self._open.get(key, "") + "f"

    def _end(self, conn: Any) -> None:
        letters = self._open.pop(id(conn.connection.dbapi_connection), "")
        if letters:
            self.transactions.append(letters)

    @contextmanager
    def watching(self) -> Iterator[LockOrder]:
        event.listen(Engine, "before_cursor_execute", self._record)
        event.listen(Engine, "commit", self._end)
        event.listen(Engine, "rollback", self._end)
        try:
            yield self
        finally:
            event.remove(Engine, "before_cursor_execute", self._record)
            event.remove(Engine, "commit", self._end)
            event.remove(Engine, "rollback", self._end)

    def assert_findings_first(self) -> None:
        """No transaction locks a finding row after the state row, and one
        locks both (else the test proves nothing)."""
        assert any("f" in t and "s" in t for t in self.transactions), self.transactions
        assert not [t for t in self.transactions if "sf" in t], self.transactions
