# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-22a: in-app notifications of finding exceptions
(``services.finding_exception_notify``) through the real routes.

* a request tells the group's Team Admins, or only the named decider, and
  never the requester;
* approving or rejecting tells the requester;
* Team Admins of a parent group are told where roles pass down, a request
  nobody hears of is logged, and a requester who lost access is not told;
* nothing is sent unless both ``SECURITY_FINDING_STATES_ENABLED`` and
  ``GATE_VERDICTS_ENABLED`` are on, and nobody whose in-app channel is off;
* each notification's message key has a text in both locales.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
import structlog
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from models import FindingException, Membership, Notification, NotificationPreferences, User
from services import finding_exception_notify
from tests._db_required import migrate_to_head
from tests.integration.test_finding_exceptions_api import (
    Scene,
    _ask_finding,
    _decide,
    _factory,
    _migrate_once,  # noqa: F401 - the module fixture
    _seed,
    client,  # noqa: F401 - the client fixture
)

pytestmark = pytest.mark.integration

LOCALES = Path(__file__).resolve().parents[3] / "frontend" / "src" / "locales"


@pytest.fixture
def switches(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")


async def _inbox(http: AsyncClient, user: User) -> list[Notification]:
    async with _factory(http)() as s:
        rows = await s.execute(
            sa.select(Notification)
            .where(Notification.user_id == user.id)
            .where(Notification.kind.in_(["exception_requested", "exception_decided"]))
            .order_by(Notification.created_at)
        )
        return list(rows.scalars())


async def _request(http: AsyncClient, scene: Scene, **over: Any) -> Any:
    opened = await _ask_finding(http, scene.developer, scene, "src_r1", **over)
    assert opened.status_code == 201, opened.text
    return opened.json()


@pytest.mark.usefixtures("switches")
async def test_a_request_tells_every_team_admin_and_not_the_requester(
    client: AsyncClient,  # noqa: F811
) -> None:
    scene = await _seed(client)
    opened = await _request(client, scene)

    for admin in (scene.admin, scene.admin2):
        [note] = await _inbox(client, admin)
        assert note.kind == "exception_requested"
        assert note.message_key == "exception_requested"
        assert note.params is not None
        assert (set(note.params), note.params["target"]) == ({"place", "target"}, "r1")
        assert (note.link, note.target_table) == ("/approvals", "finding_exceptions")
        assert note.target_id == uuid.UUID(opened["id"])
    for other in (scene.developer, scene.developer2, scene.viewer, scene.outsider):
        assert await _inbox(client, other) == []


@pytest.mark.usefixtures("switches")
async def test_a_named_decider_is_the_only_one_told(client: AsyncClient) -> None:  # noqa: F811
    scene = await _seed(client)
    await _request(client, scene, approval_target_user_id=str(scene.admin2.id))

    assert await _inbox(client, scene.admin) == []
    [note] = await _inbox(client, scene.admin2)
    assert note.kind == "exception_requested"


@pytest.mark.usefixtures("switches")
async def test_a_team_admin_who_asks_is_not_told_of_their_own_request(
    client: AsyncClient,  # noqa: F811
) -> None:
    scene = await _seed(client)
    opened = await _ask_finding(client, scene.admin, scene, "src_r1")
    assert opened.status_code == 201, opened.text

    assert await _inbox(client, scene.admin) == []
    [note] = await _inbox(client, scene.admin2)
    assert note.kind == "exception_requested"


@pytest.mark.usefixtures("switches")
@pytest.mark.parametrize(
    ("approve", "key"), [(True, "exception_approved"), (False, "exception_rejected")]
)
async def test_the_decision_tells_the_requester(
    client: AsyncClient,  # noqa: F811
    approve: bool,
    key: str,
) -> None:
    scene = await _seed(client)
    opened = await _request(client, scene)
    decided = await _decide(client, scene.admin, opened["approval_id"], approve=approve)
    assert decided.status_code == 200, decided.text

    [note] = await _inbox(client, scene.developer)
    assert (note.kind, note.message_key) == ("exception_decided", key)
    assert note.link == f"/projects/{scene.project_id}/devsecops"
    # The decider and the other admin got the request only.
    assert [n.kind for n in await _inbox(client, scene.admin)] == ["exception_requested"]


@pytest.mark.parametrize("off", ["SECURITY_FINDING_STATES_ENABLED", "GATE_VERDICTS_ENABLED"])
async def test_nothing_is_sent_unless_both_switches_are_on(
    client: AsyncClient,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    off: str,
) -> None:
    """Through the notifier itself, for a real exception: with the findings
    switch off the routes refuse to open one, so it is opened while both are
    on and the notifier is asked again with one off."""
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    scene = await _seed(client)
    opened = await _request(client, scene)
    exception_id = uuid.UUID(opened["id"])
    people = (scene.admin, scene.admin2, scene.developer)
    before = [len(await _inbox(client, user)) for user in people]
    assert before == [1, 1, 0]

    monkeypatch.setenv(off, "false")
    for outcome in ("requested", "approved", "rejected"):
        async with _factory(client)() as s:
            assert await finding_exception_notify.notify(s, exception_id, outcome) == 0
    assert [len(await _inbox(client, user)) for user in people] == before

    # The same calls send once the switch is back, so the zeros above are its.
    monkeypatch.setenv(off, "true")
    async with _factory(client)() as s:
        assert await finding_exception_notify.notify(s, exception_id, "requested") == 2
        assert await finding_exception_notify.notify(s, exception_id, "approved") == 1


async def test_a_request_made_without_gate_verdicts_tells_nobody(
    client: AsyncClient,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "false")
    scene = await _seed(client)
    opened = await _request(client, scene)
    decided = await _decide(client, scene.admin, opened["approval_id"])
    assert decided.status_code == 200, decided.text
    for user in (scene.admin, scene.admin2, scene.developer):
        assert await _inbox(client, user) == []


async def _child_exception(http: AsyncClient, scene: Scene) -> uuid.UUID:
    """A waiting exception of the child group's project, asked for by the
    child group's own (viewer) member."""
    async with _factory(http)() as s:
        row = FindingException(
            project_id=scene.child_project_id,
            check_type="sast",
            scope_kind="finding",
            security_finding_id=scene.findings["child_r1"],
            justification="Accepted while the parser is replaced",
            decision_kind="accept",
            requested_by_user_id=scene.child_viewer.id,
            status="requested",
            expires_on=datetime.now(tz=UTC).date() + timedelta(days=10),
        )
        s.add(row)
        await s.commit()
        return row.id


async def _notify(http: AsyncClient, exception_id: uuid.UUID, outcome: str) -> int:
    async with _factory(http)() as s:
        return await finding_exception_notify.notify(s, exception_id, outcome)


@pytest.mark.usefixtures("switches")
async def test_team_admins_of_a_parent_group_are_told_under_the_cascade(
    client: AsyncClient,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The child group has no Team Admin of its own; the parent's decide
    there, so they are told. One demoted in the child is not."""
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "true")
    scene = await _seed(client)
    async with _factory(client)() as s:
        s.add(Membership(user_id=scene.admin2.id, team_id=scene.child_id, role="viewer"))
        await s.commit()
    exception_id = await _child_exception(client, scene)

    assert await _notify(client, exception_id, "requested") == 1

    [note] = await _inbox(client, scene.admin)
    assert note.target_id == exception_id
    assert await _inbox(client, scene.admin2) == []


@pytest.mark.usefixtures("switches")
async def test_a_request_nobody_can_be_told_of_is_logged(
    client: AsyncClient,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    scene = await _seed(client)
    exception_id = await _child_exception(client, scene)
    with structlog.testing.capture_logs() as logs:
        assert await _notify(client, exception_id, "requested") == 0
    [entry] = [e for e in logs if e["event"] == "finding_exception.no_decider_to_notify"]
    assert (entry["log_level"], entry["exception_id"], entry["group_id"]) == (
        "warning",
        str(exception_id),
        str(scene.child_id),
    )


@pytest.mark.usefixtures("switches")
@pytest.mark.parametrize("change", ["inactive", "left", "super_admin", "nothing"])
async def test_a_decision_reaches_only_a_requester_who_can_still_read_the_group(
    client: AsyncClient,  # noqa: F811
    change: str,
) -> None:
    scene = await _seed(client)
    opened = await _request(client, scene)
    async with _factory(client)() as s:
        if change == "inactive":
            await s.execute(
                sa.update(User).where(User.id == scene.developer.id).values(is_active=False)
            )
        elif change in ("left", "super_admin"):
            await s.execute(sa.delete(Membership).where(Membership.user_id == scene.developer.id))
        if change == "super_admin":
            await s.execute(
                sa.update(User).where(User.id == scene.developer.id).values(is_superuser=True)
            )
        await s.commit()
    decided = await _decide(client, scene.admin, opened["approval_id"])
    assert decided.status_code == 200, decided.text

    told = len(await _inbox(client, scene.developer))
    assert told == (0 if change in ("inactive", "left") else 1)


@pytest.mark.usefixtures("switches")
async def test_the_caller_gives_its_connection_back_first(
    client: AsyncClient,  # noqa: F811
) -> None:
    """On a pool of one connection the notifier's own session could never
    start while the caller's read transaction held it."""
    from core.config import database_url

    migrate_to_head()
    scene = await _seed(client)
    opened = await _request(client, scene)
    engine = create_async_engine(database_url(), pool_size=1, max_overflow=0, pool_timeout=2)
    try:
        async with async_sessionmaker(engine, expire_on_commit=False)() as s:
            row = await s.get(FindingException, uuid.UUID(opened["id"]))
            assert row is not None and s.in_transaction()
            assert await finding_exception_notify.notify(s, row.id, "requested") == 2
            assert row.status == "requested", "the caller's row stays loaded"
    finally:
        await engine.dispose()


@pytest.mark.usefixtures("switches")
async def test_an_admin_with_the_in_app_channel_off_is_not_told(
    client: AsyncClient,  # noqa: F811
) -> None:
    scene = await _seed(client)
    async with _factory(client)() as s:
        s.add(NotificationPreferences(user_id=scene.admin.id, in_app_enabled=False))
        await s.commit()
    await _request(client, scene)

    assert await _inbox(client, scene.admin) == []
    assert len(await _inbox(client, scene.admin2)) == 1


async def test_a_failing_notification_leaves_the_request(
    client: AsyncClient,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    scene = await _seed(client)

    async def broken(*_: Any, **__: Any) -> int:
        raise RuntimeError("notification store down")

    monkeypatch.setattr(finding_exception_notify, "_send", broken)
    opened = await _request(client, scene)
    assert opened["status"] == "requested"
    assert await _inbox(client, scene.admin) == []


@pytest.mark.parametrize("language", ["en", "ko"])
def test_every_message_key_has_a_text(language: str) -> None:
    messages = json.loads((LOCALES / language / "notifications.json").read_text())
    for key in finding_exception_notify.MESSAGE_KEYS.values():
        text = messages["message"][key]
        assert "{{place}}" in text["title"] and "{{target}}" in text["body"]
    kinds = messages["kind"]
    assert {"exception_requested", "exception_decided"} <= set(kinds)
