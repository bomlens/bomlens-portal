# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Database error text names the cause and holds no value of the row."""

from __future__ import annotations

import ast
import traceback
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import asyncpg
import pytest
from sqlalchemy.dialects.postgresql.asyncpg import AsyncAdapt_asyncpg_dbapi
from sqlalchemy.exc import DBAPIError, StatementError

from core import db_errors
from core.db_errors import without_values

#: By name, so a traceback's source lines do not show it.
_VALUE = "tok-SECRET"
_BACKEND = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(
    ("message", "sqlstate", "expected"),
    [
        (
            'duplicate key value violates unique constraint "uq_a"\n'
            "DETAIL:  Key (git_url)=(https://tok@h/r) already exists.\n",
            "23505",
            'duplicate key value violates unique constraint "uq_a" (SQLSTATE 23505)',
        ),
        (
            'null value in column "name" of relation "projects" violates not-null constraint\n'
            "DETAIL:  Failing row contains (1, tok\n[SQL: tok, null).",
            "23502",
            'null value in column "name" of relation "projects" violates not-null constraint'
            " (SQLSTATE 23502)",
        ),
        (
            'invalid input syntax for type uuid: "to"k\nDETAIL: x"',
            "22P02",
            'invalid input syntax for type uuid: "..." (SQLSTATE 22P02)',
        ),
        (
            "invalid input for query argument $3: 'tok' (expected int)",
            None,
            "invalid input for query argument $3",
        ),
        (
            'relation "x" does not exist\nHINT:  check it',
            "42P01",
            'relation "x" does not exist\nHINT:  check it (SQLSTATE 42P01)',
        ),
        (
            'operator does not exist: text + integer\nLINE 1: SELECT \'tok\' + 1\n  ^\nHINT:  No',
            "42883",
            "operator does not exist: text + integer (SQLSTATE 42883)",
        ),
        ("server closed the connection", None, "server closed the connection"),
    ],
)
def test_without_values(message: str, sqlstate: str | None, expected: str) -> None:
    once = without_values(message, sqlstate)
    assert once == expected
    assert without_values(once, sqlstate) == expected


def _asyncpg_argument_error() -> tuple[Any, DBAPIError]:
    """The three links asyncpg and SQLAlchemy leave for a value of the wrong type."""
    dbapi = AsyncAdapt_asyncpg_dbapi(asyncpg)
    try:
        try:
            try:
                raise ValueError(f"could not convert {_VALUE}")
            except ValueError as conversion:
                raise asyncpg.DataError(
                    f"invalid input for query argument $1: {_VALUE} (no)"
                ) from conversion
        except asyncpg.DataError as driver:
            raise dbapi.Error(f"{type(driver)}: {driver}") from driver
    except dbapi.Error as adapted:
        wrapper = DBAPIError("INSERT INTO t VALUES ($1)", None, adapted, hide_parameters=True)
        wrapper.__cause__ = adapted
        context: Any = SimpleNamespace(original_exception=adapted, sqlalchemy_exception=wrapper)
        return context, wrapper


def test_the_conversion_error_under_a_driver_error_holds_no_value() -> None:
    context, wrapper = _asyncpg_argument_error()
    assert "SECRET" in "".join(traceback.format_exception(wrapper))
    db_errors._omit_values(context)
    shown = "".join(traceback.format_exception(wrapper))
    assert "SECRET" not in shown
    assert "ValueError" in shown and "query argument $1" in shown


def test_what_the_application_was_handling_keeps_its_text() -> None:
    dbapi = AsyncAdapt_asyncpg_dbapi(asyncpg)
    try:
        try:
            raise ValueError("the application's own reason")
        except ValueError:
            raise dbapi.Error("duplicate key\nDETAIL:  Key (a)=(x)")  # noqa: B904
    except dbapi.Error as error:
        context: Any = SimpleNamespace(
            original_exception=error, sqlalchemy_exception=DBAPIError("S", None, error)
        )
        db_errors._omit_values(context)
        assert str(error) == "duplicate key"
        assert str(error.__context__) == "the application's own reason"


@pytest.mark.parametrize(
    ("error", "kept"), [(RuntimeError(_VALUE), True), (LookupError(_VALUE), False)]
)
def test_only_a_conversion_error_loses_its_text(error: Exception, kept: bool) -> None:
    wrapper = StatementError(f"(builtins.X) {error}", "SELECT 1", None, error)
    context: Any = SimpleNamespace(original_exception=error, sqlalchemy_exception=wrapper)
    db_errors._omit_values(context)
    assert (_VALUE in str(error)) is kept
    assert (_VALUE in str(wrapper)) is kept


def test_a_failure_of_the_listener_leaves_the_database_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _fail(*_args: Any) -> str:
        raise RuntimeError(_VALUE)

    monkeypatch.setattr(db_errors, "without_values", _fail)
    context, wrapper = _asyncpg_argument_error()
    context.original_exception.sqlstate = "40001"
    db_errors._omit_values(context)
    assert "SECRET" not in "".join(traceback.format_exception(wrapper))
    assert wrapper.orig is not None
    assert wrapper.orig.sqlstate == "40001"  # type: ignore[attr-defined]


def test_every_engine_of_the_product_is_created_with_the_options() -> None:
    makers = {"create_engine", "create_async_engine", "engine_from_config"}
    seen, without = 0, []
    for path in _BACKEND.rglob("*.py"):
        if path.relative_to(_BACKEND).parts[0] == "tests":
            continue
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", getattr(node.func, "attr", None))
            if name not in makers:
                continue
            seen += 1
            spread = [k.value.id for k in node.keywords
                      if k.arg is None and isinstance(k.value, ast.Name)]
            if "ENGINE_OPTIONS" not in spread:
                without.append(f"{path.relative_to(_BACKEND)}:{node.lineno}")
    assert seen >= 10
    assert without == []
