# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Notice a test that leaves a setting on a connection of the worker's pool.

``core.db`` keeps one sync engine for the whole process, so a connection goes
from one test to the next. A plain ``SET`` that is committed stays on it, and
a later test, in whichever file the shard runs next, reads with that setting:
a ``SET TIME ZONE`` made every ``timestamptz`` print differently on one
connection of the pool and not on the others. ``SET LOCAL`` ends with the
transaction and is what a test should use.

Limits: only idle connections of that engine are looked at; the other engines
of the tests end with the test. A custom setting (``app.name``) is not listed
by Postgres and passes unseen.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

# ``role`` is not listed in pg_settings, so it is asked for by name.
_LEFT = text(
    "SELECT name, setting FROM pg_settings WHERE source = 'session' AND name <> ALL(:ours)"
    " UNION ALL SELECT 'role', current_user WHERE current_user <> session_user"
    " ORDER BY 1"
)


def take_left_settings() -> list[str]:
    """The settings left on idle connections, which are closed when they have any.

    Closing them keeps the failure with the test that caused it.
    """
    import core.db as core_db

    engine = core_db._sync_engine
    if engine is None:
        return []
    ours = [name for name, _value in core_db._SERVER_KEEPALIVES]
    left: set[str] = set()
    held: list[Any] = []
    try:
        # All at once: the pool would hand out the same one again.
        for _ in range(engine.pool.checkedin()):  # type: ignore[attr-defined]
            held.append(engine.connect())
        for connection in held:
            found = [
                f"{name} = {value}" for name, value in connection.execute(_LEFT, {"ours": ours})
            ]
            if found:
                left.update(found)
                connection.invalidate()
    except DBAPIError:
        # A database that went away is the test's own, louder problem.
        pass
    finally:
        for connection in held:
            connection.close()
    return sorted(left)
