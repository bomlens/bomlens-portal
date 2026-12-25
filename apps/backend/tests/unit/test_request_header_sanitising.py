# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The request headers that become audit columns, at the middleware.

The write itself is in ``tests/integration/test_audit_request_inputs.py``.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import String
from structlog.testing import capture_logs

from core import middleware
from core.audit import get_audit_context
from models import AuditLog, TaskRun
from tasks.log_context import REQUEST_ID_HEADER, attach_request_id


def _length(model: Any, column: str) -> int:
    column_type = model.__table__.c[column].type
    assert isinstance(column_type, String) and column_type.length
    return column_type.length


def test_the_limits_are_the_column_lengths() -> None:
    assert middleware.REQUEST_ID_MAX_LENGTH == _length(AuditLog, "request_id")
    assert middleware.REQUEST_ID_MAX_LENGTH == _length(TaskRun, "request_id")
    assert middleware.USER_AGENT_MAX_LENGTH == _length(AuditLog, "user_agent")


async def _call(headers: list[tuple[bytes, bytes]], client: Any = ("127.0.0.1", 1)):  # noqa: ANN202
    """Run both middlewares over one request and report what the app sees."""
    seen: dict[str, Any] = {}

    async def app(scope, receive, send) -> None:  # noqa: ANN001
        seen["audit"] = get_audit_context()
        message: dict[str, Any] = {}
        attach_request_id(headers=message)
        seen["task"] = message.get(REQUEST_ID_HEADER)
        await send({"type": "http.response.start", "status": 200, "headers": []})

    async def send(message) -> None:  # noqa: ANN001
        seen["response"] = dict(message.get("headers") or [])

    async def receive() -> dict[str, Any]:
        return {"type": "http.request"}

    chain = middleware.RequestIDMiddleware(middleware.AuditContextMiddleware(app))
    scope = {"type": "http", "method": "POST", "path": "/x", "headers": headers, "client": client}
    await chain(scope, receive, send)
    return seen


async def test_a_replaced_id_is_the_same_everywhere_and_only_its_length_is_logged() -> None:
    sent = "planted-" + "r" * 57
    with capture_logs() as logs:
        seen = await _call([(b"x-request-id", sent.encode())])

    new = seen["response"][b"x-request-id"].decode()
    assert str(uuid.UUID(new)) == new
    assert seen["audit"]["request_id"] == new
    assert seen["task"] == new
    discarded = [e for e in logs if e["event"] == "request_id_discarded"]
    assert [e["received_length"] for e in discarded] == [65]
    assert "planted-" not in str(logs)


async def test_a_usable_id_is_passed_on_and_nothing_is_logged() -> None:
    with capture_logs() as logs:
        seen = await _call([(b"x-request-id", b"abc-1")])
    assert seen["response"][b"x-request-id"] == b"abc-1"
    assert seen["audit"]["request_id"] == seen["task"] == "abc-1"
    assert not [e for e in logs if e["event"] == "request_id_discarded"]


@pytest.mark.parametrize(
    ("forwarded", "client", "expected"),
    [
        (None, ("198.51.100.4", 1), "198.51.100.4"),
        ("unknown", ("198.51.100.4", 1), "198.51.100.4"),
        (" , 203.0.113.7", ("198.51.100.4", 1), "198.51.100.4"),
        ("::ffff:203.0.113.7", None, "203.0.113.7"),
        ("[fe80::1%eth0]:80", None, "fe80::1"),
        ("[203.0.113.7]junk", None, None),
        ("[2001:db8::1]:abc", None, None),
        ("[2001:db8::1]x443", None, None),
        # Brackets are for IPv6 only.
        ("[203.0.113.7]", None, None),
        ("2001:db8::/64", None, None),
        ("unknown", None, None),
        (None, ("testclient", 1), None),
        (None, ("fe80::2%eth1", 1), "fe80::2"),
    ],
)
async def test_the_address(forwarded: str | None, client: Any, expected: str | None) -> None:
    headers = [] if forwarded is None else [(b"x-forwarded-for", forwarded.encode())]
    seen = await _call(headers, client=client)
    got = seen["audit"]["ip"]
    if expected is None:
        assert got is None
    else:
        from ipaddress import ip_address

        assert ip_address(got) == ip_address(expected)
        assert "%" not in got
