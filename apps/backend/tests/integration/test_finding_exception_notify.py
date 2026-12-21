# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-22a: in-app notifications of finding exceptions
(``services.finding_exception_notify``) through the real routes.

* a request tells the group's Team Admins, or only the named decider, and
  never the requester;
* approving or rejecting tells the requester;
* nothing is sent unless both ``SECURITY_FINDING_STATES_ENABLED`` and
  ``GATE_VERDICTS_ENABLED`` are on, and nobody whose in-app channel is off;
* each notification's message key has a text in both locales.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import AsyncClient

from models import Notification, NotificationPreferences, User
from services import finding_exception_notify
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
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    scene = await _seed(client)
    monkeypatch.setenv(off, "false")
    if off == "SECURITY_FINDING_STATES_ENABLED":
        # Exceptions cannot be asked for at all; the notifier says no too.
        assert finding_exception_notify.exception_notifications_enabled() is False
        return
    opened = await _request(client, scene)
    await _decide(client, scene.admin, opened["approval_id"])
    for user in (scene.admin, scene.admin2, scene.developer):
        assert await _inbox(client, user) == []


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
