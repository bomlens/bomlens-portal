# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""With ``policy_change_approval`` off, service writes answer and audit
exactly as before service attribute change requests (D3-9).

The golden file was recorded by running this test, unchanged, against the
code before the unit (``UPDATE_GOLDEN=1``). It holds, for every step, the
status, the body and the audit rows the step wrote, with ids, timestamps and
generated names replaced by stable tokens. The unit adds one thing these
paths do under ``off``: a write that changes exposure or environment raises
the organization's ``policy_revision``. That is a Core UPDATE with no audit
row and no field of these answers, so it does not show here
(``test_service_attribute_requests.py`` pins it).
"""

from __future__ import annotations

import json
import os
import re
import uuid
from collections.abc import AsyncIterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import select

from models import AuditLog
from tests._db_required import migrate_to_head
from tests._existing_policy_writes import bearer, factory_of
from tests._service_attribute_writes import ServiceWorld, patch, seed_service_world

pytestmark = pytest.mark.integration

GOLDEN = Path(__file__).parent.parent / "fixtures" / "service_attribute_writes_off.json"

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
#: Values generated per run that are not ids.
_GENERATED = {"owner_group_name", "request_id", "ip", "user_agent"}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


class _Tokens:
    def __init__(self) -> None:
        self.seen: dict[str, str] = {}

    def __call__(self, value: Any, key: str | None = None) -> Any:
        if isinstance(value, dict):
            return {k: self(v, k) for k, v in sorted(value.items())}
        if isinstance(value, list):
            return [self(item) for item in value]
        if not isinstance(value, str):
            return value
        if key in _GENERATED:
            return f"<{key}>"
        if _STAMP.match(value):
            return "<timestamp>"
        return _UUID.sub(self._token, value)

    def _token(self, match: re.Match[str]) -> str:
        return self.seen.setdefault(match.group(0), f"<id{len(self.seen)}>")


_SEEN_AUDIT: set[uuid.UUID] = set()


async def _audit_rows(client: AsyncClient, actors: list[uuid.UUID]) -> list[Any]:
    async with factory_of(client)() as session:
        rows = (
            await session.execute(
                select(
                    AuditLog.id,
                    AuditLog.created_at,
                    AuditLog.action,
                    AuditLog.target_table,
                    AuditLog.target_id,
                    AuditLog.group_id,
                    AuditLog.actor_user_id,
                    AuditLog.diff,
                ).where(AuditLog.actor_user_id.in_(actors))
            )
        ).all()
    fresh = [row for row in rows if row.id not in _SEEN_AUDIT]
    _SEEN_AUDIT.update(row.id for row in fresh)

    def order(row: Any) -> tuple[datetime, str, str, str]:
        # Rows of one transaction share created_at; order them by content
        # with the ids masked, which does not depend on the ids drawn.
        masked = _UUID.sub("u", json.dumps(row.diff, sort_keys=True))
        return (row.created_at, row.target_table, row.action, masked)

    return [
        {
            "action": row.action,
            "target_table": row.target_table,
            "target_id": row.target_id,
            "group_id": str(row.group_id) if row.group_id else None,
            "actor_user_id": str(row.actor_user_id),
            "diff": row.diff,
        }
        for row in sorted(fresh, key=order)
    ]


def _response(response: Response) -> dict[str, Any]:
    body: Any = None
    if response.content:
        body = response.json()
    return {
        "status": response.status_code,
        "content_type": response.headers.get("content-type"),
        "body": body,
    }


async def _steps(client: AsyncClient, x: ServiceWorld) -> list[tuple[str, Response]]:
    w = x.w
    sid = x.service_id
    steps: list[tuple[str, Response]] = []

    async def step(name: str, response: Response) -> None:
        steps.append((name, response))

    await step("lower_exposure", await patch(client, w.child_admin, sid, exposure="internal"))
    await step(
        "lower_environment",
        await patch(client, w.child_admin, sid, environment="non_production"),
    )
    await step("raise_exposure", await patch(client, w.child_admin, sid, exposure="internet"))
    await step("exposure_unknown", await patch(client, w.child_admin, sid, exposure="unknown"))
    await step("same_value", await patch(client, w.child_admin, sid, exposure="unknown"))
    await step(
        "name_and_environment",
        await patch(client, w.child_admin, sid, name="payments-api", environment="production"),
    )
    await step(
        "data_classification",
        await patch(client, w.child_admin, sid, data_classification="confidential"),
    )
    await step("viewer", await patch(client, w.viewer, sid, exposure="internal"))
    await step("outsider", await patch(client, w.outsider, sid, exposure="internal"))
    await step(
        "parent_admin_child_viewer",
        await patch(client, x.root_admin_child_viewer, sid, exposure="internal"),
    )
    await step("second_admin", await patch(client, w.child_admin2, sid, exposure="internal"))
    await step("super_admin", await patch(client, w.super_admin, sid, exposure="internet"))
    await step(
        "move_and_lower",
        await patch(
            client,
            w.child_admin,
            sid,
            owner_group_id=str(w.grand.id),
            environment="non_production",
        ),
    )
    await step(
        "history",
        await client.get(f"/v1/services/{sid}/history", headers=bearer(w.child_admin)),
    )
    return steps


async def test_off_answers_and_audits_as_before(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    # The switch alone does not make a write a request: the setting decides.
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "true")
    x = await seed_service_world(client, mode="off")
    w = x.w
    actors = [
        user.id
        for user in (
            w.child_admin,
            w.child_admin2,
            w.viewer,
            w.outsider,
            w.super_admin,
            x.root_admin_child_viewer,
        )
    ]
    await _audit_rows(client, actors)  # the seeding's own rows
    recorded: list[dict[str, Any]] = []
    for name, response in await _steps(client, x):
        recorded.append({"step": name, **_response(response)})
    audit = await _audit_rows(client, actors)
    tokens = _Tokens()
    snapshot = tokens({"steps": recorded, "audit": audit})
    if os.getenv("UPDATE_GOLDEN") == "1":
        GOLDEN.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n")
    expected = json.loads(GOLDEN.read_text())
    assert snapshot["steps"] == expected["steps"]
    assert snapshot["audit"] == expected["audit"]
