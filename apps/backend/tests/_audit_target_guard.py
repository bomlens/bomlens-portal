# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Check, while the tests run, the name of every audit row that is saved.

``tests/unit/test_audit_vocabulary.py`` reads the source, so a name built in a
way its scan does not follow (``row["target_table"] = ...``, an attribute
assignment, an aliased import, a new helper) passes it. This one looks at the
statements SQLAlchemy sends: every ``INSERT`` into ``audit_logs``, whether it
came from the unit of work, a bulk ``insert(AuditLog)`` or Core, must carry a
``target_table`` the filter offers (``core.audit_vocabulary``).

Limits: it sees only what the tests execute, and only ``INSERT`` statements
built with SQLAlchemy whose value is a bound parameter. Textual SQL,
``INSERT ... SELECT``, values written as SQL literals and anything done inside
the database pass unseen.

A test that plants another name on purpose says so with
``@pytest.mark.audit_target_outside_vocabulary("the_name")``. Test-only: the
product code has no such check.
"""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy import event
from sqlalchemy.engine import Engine

MARKER = "audit_target_outside_vocabulary"

# Bind names: ``target_table``, or ``target_table_m0`` in a multi-row VALUES.
_PARAMETER = re.compile(r"target_table(_m\d+)?")

# Set on an execution whose rows were read.
_READ = "_audit_target_rows_read"

_seen: set[str] = set()


def _record(
    _conn: Any,
    _cursor: Any,
    _statement: str,
    _parameters: Any,
    context: Any,
    _executemany: bool,
) -> None:
    compiled = getattr(context, "compiled", None)
    if compiled is None or not compiled.isinsert:
        return
    table = getattr(compiled.statement, "table", None)
    if getattr(table, "name", None) != "audit_logs":
        return
    # A large insert goes out in many statements, down to one per row, and each
    # of them comes here with every row of the whole insert.
    if getattr(context, _READ, False):
        return
    setattr(context, _READ, True)
    for row in context.compiled_parameters:
        _seen.update(str(value) for key, value in row.items() if _PARAMETER.fullmatch(key))


def install() -> None:
    if not event.contains(Engine, "before_cursor_execute", _record):
        event.listen(Engine, "before_cursor_execute", _record)


def take_unknown() -> set[str]:
    """The names saved since the last call that the filter does not offer."""
    if not _seen:
        return set()
    from core.audit_vocabulary import audit_target_tables

    unknown = _seen - audit_target_tables()
    _seen.clear()
    return unknown
