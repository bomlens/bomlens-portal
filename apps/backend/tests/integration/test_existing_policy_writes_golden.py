# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""With ``policy_change_approval`` off the existing write paths answer and
audit exactly as before unit 4-05b.

The golden file was recorded by running this test, unchanged, against the
code before the unit (``UPDATE_GOLDEN=1``). It holds, for every step, the
status, the body, the entity tag's presence and the audit rows the step
wrote, with ids, timestamps and generated names replaced by stable tokens.
Unit 4-05b adds one thing these paths do under ``off``: the organization's
``policy_revision`` moves. That is a Core UPDATE with no audit row, so it
does not show here (``test_existing_policy_writes.py`` pins it).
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
from tests._existing_policy_writes import (
    BLOCKED,
    WritesWorld,
    bearer,
    declare,
    designate,
    factory_of,
    gate_delete,
    gate_org_put,
    gate_put,
    revoke,
    seed_writes_world,
)

pytestmark = pytest.mark.integration

GOLDEN = Path(__file__).parent.parent / "fixtures" / "existing_policy_writes_off.json"

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
#: Values generated per run that are not ids.
_GENERATED = {"key_prefix", "declared_by_display_name", "request_id", "ip", "user_agent"}
#: The organization's revision. 4-05b raises it on every direct write of the
#: paths it covers, ``off`` included, so its value in a later answer differs
#: from main by design; ``test_off_applies_a_loosening_write_and_raises_the_revision``
#: pins how it moves.
_REVISION = "policy_revision"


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
        if key == _REVISION and isinstance(value, int):
            return "<revision>"
        if not isinstance(value, str):
            return value
        if key in _GENERATED:
            return f"<{key}>"
        if _STAMP.match(value):
            return "<timestamp>"
        if key == "etag":
            return "<etag>"
        return _UUID.sub(self._token, value)

    def _token(self, match: re.Match[str]) -> str:
        return self.seen.setdefault(match.group(0), f"<id{len(self.seen)}>")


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
        masked = _UUID.sub("u", json.dumps(_diff(row), sort_keys=True))
        return (row.created_at, row.target_table, row.action, masked)

    return [
        {
            "action": row.action,
            "target_table": row.target_table,
            "target_id": row.target_id,
            "group_id": str(row.group_id) if row.group_id else None,
            "actor_user_id": str(row.actor_user_id),
            "diff": _diff(row),
        }
        for row in sorted(fresh, key=order)
    ]


#: Columns a later migration added, left out of a diff while empty. Migration
#: 0125 (PR #842 review) links a declaration or designation to the change
#: request that approved it; under ``off`` none does, so the audit row is
#: main's plus a null column, which is the schema change and not a change of
#: what ``off`` does. A non-null value would still show.
_NEW_NULL_COLUMNS = {"change_request_id"}


def _diff(row: Any) -> Any:
    if not isinstance(row.diff, dict):
        return row.diff
    return {
        key: value
        for key, value in row.diff.items()
        if not (key in _NEW_NULL_COLUMNS and value is None)
    }


_SEEN_AUDIT: set[uuid.UUID] = set()


def _response(response: Response) -> dict[str, Any]:
    body: Any = None
    if response.content:
        body = response.json()
    return {
        "status": response.status_code,
        "content_type": response.headers.get("content-type"),
        "etag": response.headers.get("etag"),
        "body": body,
    }


async def _steps(client: AsyncClient, x: WritesWorld) -> list[tuple[str, Response]]:
    w = x.w
    steps: list[tuple[str, Response]] = []

    async def step(name: str, response: Response) -> Response:
        steps.append((name, response))
        return response

    first = await step(
        "gate_put",
        await gate_put(client, w.child_admin, w.child, malicious_blocks=False, epss_threshold=0.4),
    )
    await step(
        "gate_put_stale",
        await client.put(
            f"/v1/gate-policies/teams/{w.child.id}",
            json={"epss_threshold": 0.2},
            headers={**bearer(w.child_admin), "If-Match": '"1"'},
        ),
    )
    await step(
        "gate_put_matching",
        await client.put(
            f"/v1/gate-policies/teams/{w.child.id}",
            json={"epss_threshold": 0.2, "approval_required_statuses": ["suppressed"]},
            headers={**bearer(w.child_admin), "If-Match": first.headers["etag"]},
        ),
    )
    await step("gate_put_viewer", await gate_put(client, w.viewer, w.child, epss_threshold=0.9))
    await step(
        "gate_org_put",
        await gate_org_put(client, w.super_admin, w.org, reachable_critical_only=True),
    )
    await step("gate_org_put_admin", await gate_org_put(client, w.root_admin, w.org))
    await step("gate_delete", await gate_delete(client, w.child_admin, w.child))
    await step("gate_delete_again", await gate_delete(client, w.child_admin, w.child))
    await step("declare", await declare(client, w.child_admin, w.p_grand, BLOCKED, True))
    await step("declare_same", await declare(client, w.child_admin, w.p_grand, BLOCKED, True))
    await step(
        "declare_new_reason",
        await declare(client, w.child_admin, w.p_grand, BLOCKED, True, "moved to another job"),
    )
    await step(
        "withdraw", await declare(client, w.child_admin, w.p_grand, BLOCKED, False, "runs now")
    )
    await step("declare_sca", await declare(client, w.child_admin, w.p_grand, "sca", True))
    first_key = await step(
        "designate", await designate(client, w.child_admin, w.p_grand, BLOCKED, x.key1)
    )
    second_key = await step(
        "replace",
        await designate(
            client,
            w.child_admin,
            w.p_grand,
            BLOCKED,
            x.key2,
            uuid.UUID(first_key.json()["id"]),
        ),
    )
    await step(
        "designate_twice", await designate(client, w.child_admin, w.p_grand, BLOCKED, x.key2)
    )
    second = uuid.UUID(second_key.json()["id"])
    await step("revoke", await revoke(client, w.child_admin, w.p_grand, BLOCKED, second))
    await step("revoke_again", await revoke(client, w.child_admin, w.p_grand, BLOCKED, second))
    # The 4-05a check policy writes answer as they did before 4-05b too: a
    # loosening one lists what loosens, with no project in its entries.
    await step(
        "check_policy_loosen",
        await client.put(
            f"/v1/check-policies/groups/{w.child.id}/gates/{BLOCKED}",
            json={"enforcement_mode": "observe", "justification": "golden"},
            headers=bearer(w.child_admin),
        ),
    )
    await step(
        "check_policy_org_loosen",
        await client.put(
            f"/v1/check-policies/organizations/{w.org.id}/gates/{BLOCKED}",
            json={"enforcement_mode": "warn"},
            headers=bearer(w.super_admin),
        ),
    )
    return steps


async def test_off_answers_and_audits_as_before(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CHECK_POLICIES_WRITE_ENABLED", "true")
    x = await seed_writes_world(client, mode="off")
    w = x.w
    actors = [user.id for user in (w.child_admin, w.viewer, w.super_admin, w.root_admin)]
    await _audit_rows(client, actors)  # the seeding's own rows
    recorded: list[dict[str, Any]] = []
    for name, response in await _steps(client, x):
        recorded.append({"step": name, **_response(response)})
    # Every step's rows, in one read: the steps commit before the next starts.
    audit = await _audit_rows(client, actors)
    tokens = _Tokens()
    snapshot = tokens({"steps": recorded, "audit": audit})
    if os.getenv("UPDATE_GOLDEN") == "1":
        GOLDEN.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n")
    expected = json.loads(GOLDEN.read_text())
    assert snapshot["steps"] == expected["steps"]
    assert snapshot["audit"] == expected["audit"]
