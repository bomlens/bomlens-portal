# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``/v1/admin/notifications/deliveries``: who reads it, filters, pages, old rows."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient

from core.config import database_url_sync
from core.security import create_access_token
from models.task_run import TaskRun
from notifications.outcome import ChannelTally, DeliverySummary
from tests._db_required import migrate_to_head
from tests._helpers import make_membership, make_organization, make_team, make_user

pytestmark = pytest.mark.integration

URL = "/v1/admin/notifications/deliveries"
NOTIFY = "trustedoss.send_notification"
NOW = datetime(2026, 12, 1, tzinfo=UTC)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _clean() -> Any:
    engine = sa.create_engine(database_url_sync())

    def wipe() -> None:
        with engine.begin() as conn:
            conn.execute(sa.delete(TaskRun))

    wipe()
    yield
    wipe()
    engine.dispose()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


async def _headers(client: AsyncClient, role: str) -> dict[str, str]:
    from core.db import _ensure_state

    app = client._transport.app  # type: ignore[attr-defined]
    factory = getattr(app.state, "session_factory", None) or _ensure_state(app)
    async with factory() as session:
        if role == "super_admin":
            user = await make_user(session, is_superuser=True)
            token = create_access_token(subject=str(user.id), role="super_admin")
        else:
            org = await make_organization(session)
            team = await make_team(session, organization=org)
            user = await make_user(session)
            await make_membership(session, user=user, team=team, role=role)
            token = create_access_token(subject=str(user.id))
    return {"Authorization": f"Bearer {token}"}


def _summary(channel: str = "slack", state: str = "sent", kind: str = "scan_completed") -> dict:
    tally = ChannelTally()
    if state == "sent":
        tally.sent = 1
    else:
        tally.fail(state, "timeout")
    return DeliverySummary(kind=kind, channels={channel: tally}).to_result()


def _add(*, at: int = 0, result: Any = None, **values: Any) -> str:
    """A closed run ``at`` minutes after ``NOW``; returns its celery task id."""
    values.setdefault("task_name", NOTIFY)
    values.setdefault("celery_task_id", str(uuid.uuid4()))
    values.setdefault("outcome", "succeeded")
    values.setdefault("attempt", 1)
    started = NOW + timedelta(minutes=at)
    engine = sa.create_engine(database_url_sync())
    with engine.begin() as conn:
        conn.execute(
            sa.insert(TaskRun).values(
                id=uuid.uuid4(),
                started_at=started,
                finished_at=started,
                result=result if result is not None else sa.null(),
                **values,
            )
        )
    engine.dispose()
    return str(values["celery_task_id"])


async def _get(client: AsyncClient, **params: Any) -> dict[str, Any]:
    response = await client.get(URL, params=params, headers=await _headers(client, "super_admin"))
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


@pytest.mark.parametrize("role", ["developer", "group_admin"])
@pytest.mark.parametrize("query", ["", "?kind=nope", "?cursor=nope", "?limit=0"])
async def test_it_is_hidden_from_everyone_else(client: AsyncClient, role: str, query: str) -> None:
    response = await client.get(URL + query, headers=await _headers(client, role))
    assert response.status_code == 404


async def test_a_caller_without_a_token_is_401(client: AsyncClient) -> None:
    assert (await client.get(URL)).status_code == 401


@pytest.mark.parametrize(
    "query",
    ["kind=nope", "status=x", "channel=sms", "cursor=nope", "from=0001-01-01T00:00:00%2B09:00"],
)
async def test_a_value_it_cannot_read_is_a_422(client: AsyncClient, query: str) -> None:
    response = await client.get(f"{URL}?{query}", headers=await _headers(client, "super_admin"))
    assert response.status_code == 422
    assert response.headers["content-type"].startswith("application/problem+json")


async def test_a_run_from_before_is_no_record_and_not_a_failure(client: AsyncClient) -> None:
    _add()
    _add(at=1, outcome="failed", error="x")
    _add(at=2, result={"detail_code": "task_run.redelivered"}, outcome="interrupted")

    body = await _get(client)
    assert [i["status"] for i in body["items"]] == ["no_record"] * 3
    assert (await _get(client, status="failed"))["items"] == []
    assert len((await _get(client, status="no_record"))["items"]) == 3
    assert (await _get(client, channel="slack"))["items"] == []


async def test_a_notification_with_nothing_to_send_outside_is_not_listed(
    client: AsyncClient,
) -> None:
    _add(result=DeliverySummary(kind="scan_completed").to_result())
    _add(at=1, task_name="trustedoss.backup.run")
    assert (await _get(client))["items"] == []


async def test_channels_from_the_attempt_that_left_them_and_the_rest_from_the_latest(
    client: AsyncClient,
) -> None:
    task_id = _add(result=_summary(state="temporary"), outcome="retrying")
    _add(at=1, celery_task_id=task_id, attempt=2, outcome="failed")

    (item,) = (await _get(client))["items"]
    assert (item["status"], item["attempt"], item["run_outcome"]) == ("temporary", 2, "failed")
    assert item["started_at"].startswith("2026-12-01T00:01")
    assert [c["channel"] for c in item["channels"]] == ["slack"]
    # The filters read the same result, and the period reads the latest attempt.
    for params in ({"status": "failed"}, {"channel": "slack"}, {"kind": "scan_completed"}):
        assert len((await _get(client, **params))["items"]) == 1, params
    assert (await _get(client, status="no_record"))["items"] == []
    late = (NOW + timedelta(seconds=30)).isoformat()
    assert len((await _get(client, **{"from": late}))["items"]) == 1
    assert (await _get(client, to=late))["items"] == []


async def test_the_latest_result_speaks_when_the_latest_run_left_none(
    client: AsyncClient,
) -> None:
    task_id = _add(result=_summary(state="temporary"), outcome="retrying")
    _add(at=1, celery_task_id=task_id, attempt=2, result=_summary(state="permanent"))
    _add(at=2, celery_task_id=task_id, attempt=3, outcome="failed")

    (item,) = (await _get(client))["items"]
    assert (item["status"], item["attempt"]) == ("permanent", 3)


async def test_the_two_tasks_do_not_hide_each_others_lines(client: AsyncClient) -> None:
    task_id = _add(result=_summary())
    _add(
        at=1,
        celery_task_id=task_id,
        task_name="trustedoss.post_ticket_event",
        result=_summary("ticket"),
    )
    assert len((await _get(client))["items"]) == 2


async def test_a_skip_with_nothing_on_record_is_found_as_no_record(client: AsyncClient) -> None:
    skipped = DeliverySummary(channels={"slack": ChannelTally(already_sent=1)})
    _add(result=skipped.to_result())

    for params in ({"status": "no_record"}, {"status": "no_record", "channel": "slack"}):
        (item,) = (await _get(client, **params))["items"]
        assert (item["status"], item["channels"][0]["state"]) == ("no_record", "no_record")
    assert (await _get(client, status="sent"))["items"] == []


async def test_a_channel_with_a_lost_earlier_result_is_shown_as_the_filters_find_it(
    client: AsyncClient,
) -> None:
    untried = ChannelTally()
    untried.fail("permanent", "not_tried")
    lost = DeliverySummary(
        channels={"slack": ChannelTally(sent=1), "teams": ChannelTally(), "email": untried},
        partial=True,
    )
    _add(result=lost.to_result())

    (item,) = (await _get(client, status="no_record"))["items"]

    assert item["status"] == "no_record"
    assert [c["state"] for c in item["channels"]] == ["no_record"] * 3
    assert [c["codes"] for c in item["channels"]] == [[]] * 3
    for status in ("sent", "failed", "not_configured"):
        assert (await _get(client, status=status))["items"] == []


@pytest.mark.parametrize("state", ["none", "gone", ["x"], None])
async def test_a_stored_state_it_does_not_know_is_read_from_the_counts(
    client: AsyncClient, state: Any
) -> None:
    result = _summary()
    result["detail_params"]["channels"]["slack"]["state"] = state
    _add(result=result)
    (item,) = (await _get(client))["items"]
    assert item["channels"][0]["state"] == "sent"


@pytest.mark.parametrize("result", [["x"], "x", 3, {"detail_code": "notification.delivery"}])
async def test_a_damaged_result_is_no_record(client: AsyncClient, result: Any) -> None:
    _add(result=result)
    (item,) = (await _get(client))["items"]
    assert item["status"] == "no_record"


async def test_status_with_a_channel_is_that_channels_state(client: AsyncClient) -> None:
    both = DeliverySummary(
        channels={"slack": ChannelTally(sent=1), "teams": ChannelTally(permanent=1)}
    )
    _add(result=both.to_result())

    assert len((await _get(client, status="permanent", channel="teams"))["items"]) == 1
    assert (await _get(client, status="permanent", channel="slack"))["items"] == []
    assert len((await _get(client, status="sent", channel="slack"))["items"]) == 1


async def test_pages_join_without_gaps_across_the_two_tasks(client: AsyncClient) -> None:
    for minute in range(7):
        task = NOTIFY if minute % 3 else "trustedoss.post_ticket_event"
        channel = "slack" if minute % 3 else "ticket"
        # Two rows share a start time.
        _add(at=minute // 2, task_name=task, result=_summary(channel))

    seen: list[str] = []
    cursor = None
    for _ in range(5):
        params: dict[str, Any] = {"limit": 2}
        if cursor:
            params["cursor"] = cursor
        body = await _get(client, **params)
        seen += [i["id"] for i in body["items"]]
        cursor = body["next_cursor"]
        assert body["has_more"] is (cursor is not None)
        if cursor is None:
            break
    assert len(seen) == len(set(seen)) == 7

    window = await _get(
        client,
        **{
            "from": (NOW + timedelta(minutes=1)).isoformat(),
            "to": (NOW + timedelta(minutes=2)).isoformat(),
        },
    )
    assert len(window["items"]) == 4
