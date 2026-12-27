# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Database error text without the values of the row.

PostgreSQL and its drivers put values into an error: the DETAIL line names the
key or the whole row, a data error quotes what it could not read, and
SQLAlchemy adds the statement's parameters. Error text goes to the log and, for
a failed scan, to the screen, so the values are taken out where the error is
made. What names the cause stays: the exception type, the constraint or column,
the SQLSTATE and the statement with its placeholders.

Every engine is created with :data:`ENGINE_OPTIONS`; importing it also
registers the listener.
"""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy import Engine, event
from sqlalchemy.engine import ExceptionContext

ENGINE_OPTIONS: dict[str, Any] = {"hide_parameters": True}

# ``LINE n:`` quotes the statement, and psycopg2 writes the values into it.
_VALUE_LINES = re.compile(r"\n(?:LINE \d+|DETAIL|CONTEXT):.*", re.DOTALL)
_ARGUMENT = re.compile(r"(for query argument \$\d+).*", re.DOTALL)
#: Class 22, data exception: the message quotes the value.
_DATA_EXCEPTION = "22"
#: What Python raises for a value it cannot convert for the database, by its own
#: type: an application's exception that passes through keeps its text.
_CONVERSION_ERRORS = (ValueError, TypeError, ArithmeticError, LookupError, AttributeError)
_CHAIN_LIMIT = 10
_OMITTED = "message omitted"


def without_values(message: str, sqlstate: str | None) -> str:
    """A driver's message without the values in it, and with its SQLSTATE."""
    text = _ARGUMENT.sub(r"\1", message)
    if sqlstate is not None and sqlstate.startswith(_DATA_EXCEPTION):
        before, quote, _ = text.partition('"')
        text = f'{before}"..."' if quote else text
    text = _VALUE_LINES.sub("", text).rstrip()
    if sqlstate is None or f"(SQLSTATE {sqlstate})" in text:
        return text
    return f"{text} (SQLSTATE {sqlstate})"


def _sqlstate(exc: BaseException) -> str | None:
    state = getattr(exc, "sqlstate", None) or getattr(exc, "pgcode", None)
    return state if isinstance(state, str) else None


def _is_driver_error(exc: BaseException) -> bool:
    """The driver's own class or SQLAlchemy's stand-in for it."""
    return type(exc).__module__.partition(".")[0] in {"asyncpg", "psycopg2", "sqlalchemy"}


def _is_conversion_error(exc: BaseException) -> bool:
    return type(exc).__module__ == "builtins" and isinstance(exc, _CONVERSION_ERRORS)


def _chain(exc: BaseException) -> list[BaseException]:
    """``exc`` and its causes. Not ``__context__``: that is what the application
    was handling when the statement failed, and it keeps its text."""
    chain: list[BaseException] = []
    current: BaseException | None = exc
    while current is not None and current not in chain and len(chain) < _CHAIN_LIMIT:
        chain.append(current)
        current = current.__cause__
    return chain


def _clean(error: BaseException, wrapper: BaseException | None) -> None:
    sqlstate = _sqlstate(error)
    before = str(error)
    for link in _chain(error):
        if not _is_driver_error(link):
            # It quotes the value. Not wrapped, it did not come from a statement.
            if wrapper is not None and _is_conversion_error(link):
                link.args = (_OMITTED,)
            continue
        # asyncpg adds these to its text from attributes.
        for name in ("detail", "context"):
            if getattr(link, name, None) is not None:
                setattr(link, name, None)
        if link.args and isinstance(link.args[0], str):
            state = _sqlstate(link) or sqlstate
            link.args = (without_values(link.args[0], state), *link.args[1:])

    # SQLAlchemy has already copied the driver's text into its own error.
    if before and wrapper is not None and wrapper.args and isinstance(wrapper.args[0], str):
        after = without_values(before, sqlstate) if _is_driver_error(error) else str(error)
        wrapper.args = (wrapper.args[0].replace(before, after), *wrapper.args[1:])


def _omit_values(context: ExceptionContext) -> None:
    """The listener. It must not raise: SQLAlchemy would raise that instead of
    the database error, and a retry or a 409 would no longer see its cause."""
    error, wrapper = context.original_exception, context.sqlalchemy_exception
    try:
        _clean(error, wrapper)
    except Exception:  # noqa: BLE001 - the error goes on, without its text
        for exc in (error, wrapper):
            if exc is not None:
                exc.args = (_OMITTED,)
        error.__cause__ = None


event.listen(Engine, "handle_error", _omit_values)

__all__ = ["ENGINE_OPTIONS", "without_values"]
