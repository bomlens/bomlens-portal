# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What PostgreSQL's errors say through each driver, and what reaches the log."""

from __future__ import annotations

import traceback
import uuid
from collections.abc import Callable
from typing import Any

import pytest
import structlog
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from core.db import build_engine, build_sync_engine
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

_TABLE = "CREATE TEMP TABLE t (a text UNIQUE, b text NOT NULL, c int CHECK (c > 0), d uuid)"
_INSERT = "INSERT INTO t (a, b, c, d) VALUES (:a, :b, :c, CAST(CAST(:d AS text) AS uuid))"
#: The broken column, the SQLSTATE, and the name the log keeps.
_CASES = [
    ({"a": "taken"}, "23505", "t_a_key"),
    ({"b": None}, "23502", '"b"'),
    ({"c": -1}, "23514", "t_c_check"),
    ({"d": "SECRET"}, "22P02", "type uuid"),
]


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _row(secret: str, change: dict[str, Any]) -> dict[str, Any]:
    row = {"a": f"a-{secret}", "b": f"b-{secret}", "c": 1, "d": str(uuid.uuid4())}
    row.update({k: secret if v in ("taken", "SECRET") else v for k, v in change.items()})
    return row


def _check(exc: DBAPIError, secret: str, sqlstate: str, name: str) -> None:
    logged = "".join(traceback.format_exception(exc))
    for shown in (logged, str(exc), repr(exc), str(exc.orig), repr(exc.orig)):
        assert secret not in shown
    assert f"SQLSTATE {sqlstate}" in str(exc)
    assert name in str(exc)
    assert "INSERT INTO t" in str(exc)


@pytest.mark.parametrize(("change", "sqlstate", "name"), _CASES)
async def test_an_async_error_holds_no_value(
    change: dict[str, Any], sqlstate: str, name: str
) -> None:
    secret = f"value-{uuid.uuid4().hex}"
    engine = build_engine()
    try:
        async with engine.connect() as connection:
            await connection.execute(text(_TABLE))
            await connection.execute(text(_INSERT), _row(secret, {"a": "taken"}))
            with pytest.raises(DBAPIError) as caught:
                await connection.execute(text(_INSERT), _row(secret, change))
        _check(caught.value, secret, sqlstate, name)
    finally:
        await engine.dispose()


@pytest.mark.parametrize(("change", "sqlstate", "name"), _CASES)
def test_a_sync_error_holds_no_value(change: dict[str, Any], sqlstate: str, name: str) -> None:
    secret = f"value-{uuid.uuid4().hex}"
    engine = build_sync_engine()
    try:
        with engine.connect() as connection:
            connection.execute(text(_TABLE))
            connection.execute(text(_INSERT), _row(secret, {"a": "taken"}))
            with pytest.raises(DBAPIError) as caught:
                connection.execute(text(_INSERT), _row(secret, change))
        _check(caught.value, secret, sqlstate, name)
    finally:
        engine.dispose()


async def test_an_async_value_of_the_wrong_type_is_not_named() -> None:
    secret = f"value-{uuid.uuid4().hex}"
    engine = build_engine()
    try:
        async with engine.connect() as connection:
            with pytest.raises(DBAPIError) as caught:
                await connection.execute(text("SELECT CAST(:v AS int)"), {"v": secret})
        logged = "".join(traceback.format_exception(caught.value))
        assert secret not in logged
        assert "query argument $1" in logged
    finally:
        await engine.dispose()


def test_a_sync_error_does_not_quote_the_statement_with_its_values() -> None:
    secret = f"value-{uuid.uuid4().hex}"
    engine = build_sync_engine()
    try:
        with engine.connect() as connection, pytest.raises(DBAPIError) as caught:
            connection.execute(text("SELECT CAST(:v AS text) + 1"), {"v": secret})
        assert secret not in "".join(traceback.format_exception(caught.value))
        assert "SQLSTATE 42883" in str(caught.value)
    finally:
        engine.dispose()


async def test_the_request_error_log_names_the_constraint_only(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient

    from core.errors import install_exception_handlers

    secret = f"value-{uuid.uuid4().hex}"
    app = FastAPI()

    @app.get("/fail")
    async def _fail() -> None:
        engine = build_engine()
        try:
            async with engine.connect() as connection:
                await connection.execute(text(_TABLE))
                for _ in range(2):
                    await connection.execute(text(_INSERT), _row(secret, {"a": "taken"}))
        finally:
            await engine.dispose()

    rendered: list[str] = []
    render: Callable[..., Any] = structlog.processors.JSONRenderer()

    def _keep(logger: Any, method: str, event: Any) -> str:
        line = str(render(logger, method, event))
        rendered.append(line)
        return line

    before = structlog.get_config()
    structlog.configure(processors=[structlog.processors.format_exc_info, _keep])
    try:
        install_exception_handlers(app)
        transport = ASGITransport(app=app, raise_app_exceptions=False)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            response = await client.get("/fail")
    finally:
        structlog.configure(**before)
    assert response.status_code == 500
    assert secret not in response.text

    line = next(entry for entry in rendered if "database_error" in entry)
    assert "t_a_key" in line and "SQLSTATE 23505" in line
    assert secret not in "".join(rendered) + capsys.readouterr().out
