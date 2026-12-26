# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
``/v1/admin/tasks``: who may read it, what a filter may say, and what the
states look like when the rows and beat's notes are real.

Every test starts from an empty ``task_runs`` table and no beat keys, in the
database and Redis index this run has to itself.
"""

from __future__ import annotations

import base64
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
import redis
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient

from core.config import database_url, database_url_sync, redis_url
from core.security import create_access_token
from models import User
from models.task_run import TaskRun
from notifications import NotificationDeliveryError
from services import beat_signal, beat_state
from services.admin_task_service import DETAIL_PARAM_KEYS
from services.beat_schedule import previous_fire
from services.task_run_recorder import record_finish, record_start
from tests._db_required import migrate_to_head
from tests._helpers import make_membership, make_organization, make_team, make_user

pytestmark = pytest.mark.integration

SCHEDULES = "/v1/admin/tasks/schedules"
RUNS = "/v1/admin/tasks/runs"
PROBLEM_JSON = "application/problem+json"
ENTRY = "finding-priority-catch-up-five-minutely"
DAILY = "daily-auto-backup"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def clean() -> Any:
    engine = sa.create_engine(database_url_sync())
    client = redis.Redis.from_url(redis_url(), decode_responses=True)

    def wipe() -> None:
        with engine.begin() as conn:
            conn.execute(sa.delete(TaskRun))
        client.delete(
            beat_signal.REDIS_KEY,
            beat_state.STARTED_KEY,
            beat_state.PUBLISHED_KEY,
            beat_state.ANCHORS_KEY,
        )

    wipe()
    yield client
    wipe()
    client.close()
    engine.dispose()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _bearer(user: User, role: str | None = None) -> dict[str, str]:
    token = create_access_token(subject=str(user.id), role=role)
    return {"Authorization": f"Bearer {token}"}


async def _user(client: AsyncClient, kind: str) -> dict[str, str]:
    from core.db import _ensure_state

    app = client._transport.app  # type: ignore[attr-defined]
    factory = getattr(app.state, "session_factory", None) or _ensure_state(app)
    async with factory() as session:
        if kind == "super_admin":
            user = await make_user(session, is_superuser=True)
            return _bearer(user, "super_admin")
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        user = await make_user(session)
        await make_membership(session, user=user, team=team, role=kind)
        return _bearer(user)


def _add(**values: Any) -> uuid.UUID:
    run_id = values.pop("id", uuid.uuid4())
    values.setdefault("task_name", "trustedoss.finding_priority_catch_up")
    values.setdefault("attempt", 1)
    values.setdefault("started_at", datetime.now(UTC))
    if values.get("outcome"):
        values.setdefault("finished_at", values["started_at"] + timedelta(seconds=2))
    engine = sa.create_engine(database_url_sync())
    with engine.begin() as conn:
        conn.execute(sa.insert(TaskRun).values(id=run_id, **values))
    engine.dispose()
    return uuid.UUID(str(run_id))


def _beat(
    store: Any, *, started_ago: timedelta, published_ago: timedelta, entry: str = ENTRY
) -> None:
    now = datetime.now(UTC)
    store.set(beat_state.STARTED_KEY, (now - started_ago).isoformat())
    store.set(beat_signal.REDIS_KEY, (now - published_ago).isoformat())
    store.hset(beat_state.PUBLISHED_KEY, entry, (now - published_ago).isoformat())


async def _schedules(client: AsyncClient) -> dict[str, Any]:
    response = await client.get(SCHEDULES, headers=await _user(client, "super_admin"))
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def _item(body: dict[str, Any], name: str) -> dict[str, Any]:
    (item,) = [i for i in body["items"] if i["name"] == name]
    found: dict[str, Any] = item
    return found


# --- who may read -----------------------------------------------------------

_PATHS = [SCHEDULES, RUNS, f"{RUNS}?outcome=bogus", f"{RUNS}?schedule=no-such-entry"]


@pytest.mark.parametrize("path", _PATHS)
async def test_anonymous_is_refused_before_anything_else(client: AsyncClient, path: str) -> None:
    response = await client.get(path)

    assert response.status_code == 401, response.text
    assert response.headers["content-type"].startswith(PROBLEM_JSON)


@pytest.mark.parametrize("kind", ["developer", "group_admin"])
@pytest.mark.parametrize("path", _PATHS)
async def test_below_super_admin_sees_no_such_route(
    client: AsyncClient, kind: str, path: str
) -> None:
    response = await client.get(path, headers=await _user(client, kind))

    assert response.status_code == 404, response.text
    assert response.headers["content-type"].startswith(PROBLEM_JSON)


@pytest.mark.parametrize(
    ("query", "field"),
    [
        ("schedule=no-such-entry", "schedule"),
        ("task=no.such.task", "task"),
        ("cursor=not-a-cursor", "cursor"),
        ("schedule=%00", "schedule"),
    ],
)
async def test_an_unknown_filter_value_is_a_problem(
    client: AsyncClient, query: str, field: str
) -> None:
    response = await client.get(f"{RUNS}?{query}", headers=await _user(client, "super_admin"))

    assert response.status_code == 422, response.text
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    assert response.json()["field"] == field


@pytest.mark.parametrize("query", ["outcome=bogus", "from=yesterday", "limit=101", "limit=0"])
async def test_a_value_of_the_wrong_shape_is_a_422(client: AsyncClient, query: str) -> None:
    response = await client.get(f"{RUNS}?{query}", headers=await _user(client, "super_admin"))

    assert response.status_code == 422, response.text
    assert response.headers["content-type"].startswith(PROBLEM_JSON)


async def test_a_task_or_entry_only_the_history_knows_is_accepted(client: AsyncClient) -> None:
    _add(task_name="trustedoss.send_notification", schedule_name="removed-entry")
    headers = await _user(client, "super_admin")

    for query in ("task=trustedoss.send_notification", "schedule=removed-entry"):
        response = await client.get(f"{RUNS}?{query}", headers=headers)
        assert response.status_code == 200, response.text
        assert len(response.json()["items"]) == 1


# --- the run list -----------------------------------------------------------


async def test_pages_cover_every_row_once_even_with_equal_start_times(
    client: AsyncClient,
) -> None:
    at = datetime(2026, 12, 1, tzinfo=UTC)
    ids = {str(_add(started_at=at + timedelta(minutes=i // 3))) for i in range(7)}
    headers = await _user(client, "super_admin")

    seen: list[str] = []
    cursor = None
    for _ in range(10):
        query = f"{RUNS}?limit=2" + (f"&cursor={cursor}" if cursor else "")
        page = (await client.get(query, headers=headers)).json()
        seen += [item["id"] for item in page["items"]]
        cursor = page["next_cursor"]
        assert page["has_more"] is (cursor is not None)
        if cursor is None:
            break

    assert len(seen) == 7
    assert set(seen) == ids
    assert "total" not in page


async def test_the_filters_narrow_the_list(client: AsyncClient) -> None:
    now = datetime.now(UTC)
    _add(schedule_name=ENTRY, outcome="succeeded", started_at=now - timedelta(days=2))
    running = _add(schedule_name=ENTRY, started_at=now - timedelta(minutes=1))
    _add(task_name="trustedoss.backup.run", schedule_name=DAILY, outcome="failed")
    retried = [
        _add(celery_task_id="same-dispatch", attempt=n, outcome=o)
        for n, o in ((1, "retrying"), (2, "succeeded"))
    ]
    headers = await _user(client, "super_admin")

    async def ids(query: str) -> set[str]:
        response = await client.get(f"{RUNS}?{query}", headers=headers)
        assert response.status_code == 200, response.text
        return {item["id"] for item in response.json()["items"]}

    assert await ids("outcome=running") == {str(running)}
    assert len(await ids(f"schedule={ENTRY}")) == 2
    assert len(await ids("task=trustedoss.backup.run")) == 1
    assert len(await ids("outcome=failed")) == 1
    assert await ids("celery_task_id=same-dispatch") == {str(i) for i in retried}
    day_ago = (now - timedelta(days=1)).isoformat().replace("+00:00", "Z")
    assert len(await ids(f"from={day_ago}")) == 4
    assert len(await ids(f"to={day_ago}")) == 1


async def test_a_run_reports_only_what_may_be_shown(client: AsyncClient) -> None:
    _add(
        outcome="succeeded",
        result={
            "detail_code": "vuln_sla_sweep.swept",
            "detail_params": {
                "findings_crossed": 3,
                "window_end": "2026-12-26T00:00:00+00:00",
                "project_name": "secret-project",
                "url": "https://internal.example/x",
                "projects": {"nested": "secret-project"},
            },
        },
    )
    body = (await client.get(RUNS, headers=await _user(client, "super_admin"))).json()

    (run,) = body["items"]
    assert run["detail_params"] == {
        "findings_crossed": 3,
        "window_end": "2026-12-26T00:00:00+00:00",
    }
    assert set(run["detail_params"]) <= DETAIL_PARAM_KEYS
    assert "secret-project" not in str(body)
    assert "internal.example" not in str(body)


async def test_neither_route_shows_a_secret_or_an_address(client: AsyncClient) -> None:
    secret = "S3cretMarker0123456789abcdefghijk"
    email = "marker.person@corp.example"
    for error in (
        ValueError(f"row ({email}) password={secret}"),
        NotificationDeliveryError(f"sent Authorization: Bearer {secret}"),
    ):
        run_id = uuid.uuid4()
        record_start(
            run_id=run_id,
            task_name="trustedoss.backup.run",
            celery_task_id=uuid.uuid4().hex,
            request_id=None,
            attempt=1,
            schedule_name=DAILY,
        )
        record_finish(run_id=run_id, outcome="failed", error=error)
    headers = await _user(client, "super_admin")

    for path in (RUNS, SCHEDULES):
        response = await client.get(path, headers=headers)
        assert response.status_code == 200, response.text
        assert "NotificationDeliveryError" in response.text
        assert secret not in response.text
        assert email not in response.text


async def test_an_interrupted_run_has_no_duration(client: AsyncClient) -> None:
    started = datetime.now(UTC) - timedelta(minutes=5)
    _add(started_at=started, outcome="interrupted")
    _add(started_at=started - timedelta(minutes=1), outcome="succeeded")

    body = (await client.get(RUNS, headers=await _user(client, "super_admin"))).json()

    assert [r["duration_seconds"] for r in body["items"]] == [None, 2.0]


# --- the schedule list ------------------------------------------------------


async def test_every_beat_entry_is_listed_with_its_schedule_and_queue(
    client: AsyncClient, clean: Any
) -> None:
    from tasks.celery_app import celery_app

    # Just deployed: beat is up and nothing has come due since.
    clean.set(beat_state.STARTED_KEY, datetime.now(UTC).isoformat())

    body = await _schedules(client)

    assert {i["name"] for i in body["items"]} == set(celery_app.conf.beat_schedule)
    backup = _item(body, DAILY)
    assert backup["queue"] == "trustedoss.security_check"
    assert backup["schedule"]["kind"] == "crontab"
    assert backup["time_limit_seconds"] > 0
    assert _item(body, "toolchain-cache-cleaner-scan-six-hourly")["queue"] == "trustedoss.scan"
    assert body["beat"]["state"] == "started"
    assert body["beat"]["stale_after_seconds"] == 900
    assert {i["state"] for i in body["items"]} == {"never_ran"}


async def test_last_run_and_last_success_are_read_per_entry(client: AsyncClient) -> None:
    now = datetime.now(UTC)
    _add(schedule_name=ENTRY, outcome="succeeded", started_at=now - timedelta(minutes=30))
    at = now - timedelta(minutes=2)
    _add(schedule_name=ENTRY, outcome="failed", error="ValueError", started_at=at)
    _beat(redis.Redis.from_url(redis_url(), decode_responses=True),
          started_ago=timedelta(days=1), published_ago=timedelta(minutes=2))

    item = _item(await _schedules(client), ENTRY)

    assert item["state"] == "failed"
    assert item["last_run"]["error"] == "ValueError"
    success = datetime.fromisoformat(item["last_success_at"])
    assert abs(success - (now - timedelta(minutes=30))) < timedelta(seconds=1)


async def test_an_overdue_entry_says_why_as_far_as_it_can(
    client: AsyncClient, clean: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import admin_task_service

    monkeypatch.setattr(admin_task_service, "_consumed_queues", lambda: (True, set()))
    old = datetime.now(UTC) - timedelta(hours=2)
    _add(schedule_name=ENTRY, outcome="succeeded", started_at=old)

    async def cause() -> tuple[str, str | None]:
        item = _item(await _schedules(client), ENTRY)
        return item["state"], item["late_cause"]

    # Beat has not published for an hour.
    _beat(clean, started_ago=timedelta(days=1), published_ago=timedelta(hours=1))
    assert await cause() == ("late", "beat_not_publishing")
    # Beat publishes others, this one not since it was due.
    _beat(clean, started_ago=timedelta(days=1), published_ago=timedelta(seconds=5), entry="other")
    clean.hdel(beat_state.PUBLISHED_KEY, ENTRY)
    assert await cause() == ("late", "not_published")
    # Published, and no worker consumes the queue.
    _beat(clean, started_ago=timedelta(days=1), published_ago=timedelta(seconds=5))
    assert await cause() == ("late", "no_worker")
    monkeypatch.setattr(
        admin_task_service, "_consumed_queues", lambda: (True, {"trustedoss.security_check"})
    )
    assert await cause() == ("late", "no_record")
    queue = "trustedoss.security_check"
    clean.rpush(queue, "waiting")
    try:
        assert await cause() == ("late", "queue_backlog")
    finally:
        clean.delete(queue)
    monkeypatch.setattr(admin_task_service, "_queue_length", lambda _q: None)
    assert await cause() == ("late", "queue_unknown")


async def test_the_entry_order_puts_what_needs_a_hand_first(
    client: AsyncClient, clean: Any
) -> None:
    now = datetime.now(UTC)
    _add(schedule_name=DAILY, task_name="trustedoss.backup.run", outcome="failed", started_at=now)
    _add(schedule_name=ENTRY, outcome="succeeded", started_at=now)

    names = [i["name"] for i in (await _schedules(client))["items"]]

    assert names[0] == DAILY
    assert names.index(DAILY) < names.index(ENTRY)


async def test_an_open_row_past_its_time_limit_is_not_shown_as_running(
    client: AsyncClient,
) -> None:
    now = datetime.now(UTC)
    _add(schedule_name=ENTRY, started_at=now - timedelta(days=1))

    item = _item(await _schedules(client), ENTRY)

    assert item["state"] == "stalled"
    assert item["last_run"]["past_time_limit"] is True


async def test_a_run_behind_an_interrupted_one_is_flagged_and_listed_first(
    client: AsyncClient, clean: Any
) -> None:
    now = datetime.now(UTC)
    clean.set(beat_state.STARTED_KEY, now.isoformat())
    _add(schedule_name=ENTRY, outcome="interrupted", started_at=now - timedelta(minutes=10))
    _add(schedule_name=ENTRY, started_at=now - timedelta(seconds=5))

    body = await _schedules(client)
    item = _item(body, ENTRY)

    assert (item["state"], item["needs_attention"]) == ("running", True)
    assert item["previous_failed"] is True
    assert body["items"][0]["name"] == ENTRY


async def test_redis_unreadable_is_unknown_and_not_zero(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import admin_task_service

    def broken() -> None:
        raise redis.ConnectionError("no broker")

    monkeypatch.setattr(admin_task_service, "read_beat_state", broken)
    _add(schedule_name=ENTRY, outcome="succeeded", started_at=datetime.now(UTC) - timedelta(days=1))

    body = await _schedules(client)

    assert body["beat"]["state"] == "unknown"
    assert _item(body, ENTRY)["state"] == "unknown"
    assert _item(body, DAILY)["state"] == "unknown"


async def test_an_entry_only_beat_schedules_is_listed_by_name_and_never_late(
    client: AsyncClient, clean: Any
) -> None:
    ago = timedelta(seconds=5)
    _beat(clean, started_ago=timedelta(days=1), published_ago=ago, entry="beat-only")
    _add(schedule_name="beat-only", task_name="trustedoss.bomlens_engine_reaper",
         outcome="succeeded", started_at=datetime.now(UTC) - timedelta(days=30))

    item = _item(await _schedules(client), "beat-only")

    assert (item["state"], item["schedule"], item["next_run_at"]) == ("unlisted", None, None)


async def test_a_crontab_entry_due_before_the_last_run_is_on_time(
    client: AsyncClient, clean: Any
) -> None:
    from tasks.celery_app import celery_app

    due = previous_fire(celery_app.conf.beat_schedule[DAILY]["schedule"], datetime.now(UTC))
    assert due is not None
    _add(schedule_name=DAILY, task_name="trustedoss.backup.run", outcome="succeeded",
         started_at=due + timedelta(seconds=1))
    _beat(clean, started_ago=timedelta(days=30), published_ago=timedelta(seconds=5), entry=DAILY)

    assert _item(await _schedules(client), DAILY)["state"] == "ok"


async def test_the_newest_row_of_an_entry_comes_from_the_entrys_own_index(
    client: AsyncClient,
) -> None:
    """With ``schedule_name =`` the planner walks every row by start time and
    filters, which reads the whole table for an entry that runs rarely."""
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from services.admin_task_service import _latest_rows

    engine = sa.create_engine(database_url_sync())
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "insert into task_runs (task_name, schedule_name, attempt, started_at) "
                "select 't', 'entry-' || (g % 3), 1, now() - g * interval '1 second' "
                "from generate_series(1, 100000) g"
            )
        )
        conn.execute(sa.text("analyze task_runs"))
    seen: list[tuple[str, Any]] = []
    reader = create_async_engine(database_url())
    sa.event.listen(
        reader.sync_engine,
        "before_cursor_execute",
        lambda _c, _cur, statement, params, _ctx, _m: seen.append((statement, params)),
    )
    async with AsyncSession(reader) as session:
        await _latest_rows(session, ["entry-1", "never-ran"], count=2)
        statement, params = seen[-1]
        connection = await session.connection()
        plan = "\n".join(
            row[0] for row in await connection.exec_driver_sql("explain " + statement, params)
        )
    await reader.dispose()
    engine.dispose()

    assert "ix_task_runs_schedule_started" in plan, plan
    assert "ix_task_runs_started_at" not in plan, plan


# --- sequences found in review ----------------------------------------------


@pytest.fixture
def workers(monkeypatch: pytest.MonkeyPatch) -> None:
    """No worker answers for real; the queue is there and empty."""
    from services import admin_task_service

    monkeypatch.setattr(admin_task_service, "_consumed_queues", lambda: (True, set()))


async def test_a_next_message_sent_early_by_the_due_time_still_counts_as_sent(
    client: AsyncClient, clean: Any, workers: None
) -> None:
    """Six hours apart; the last run started five minutes after its publish, so
    the next message went out before ``due`` less the clock slack."""
    name = "toolchain-cache-cleaner-scan-six-hourly"
    now = datetime.now(UTC)
    first = now - timedelta(hours=7, minutes=41)
    _add(
        schedule_name=name,
        task_name="trustedoss.toolchain_cache_cleaner",
        outcome="succeeded",
        started_at=first + timedelta(minutes=5),
    )
    _beat(clean, started_ago=timedelta(days=2), published_ago=timedelta(seconds=5), entry="other")
    clean.hset(beat_state.PUBLISHED_KEY, name, (first + timedelta(hours=6)).isoformat())

    item = _item(await _schedules(client), name)

    assert (item["state"], item["late_cause"]) == ("late", "no_worker")


async def test_a_task_that_fails_every_time_needs_a_look_while_it_runs(
    client: AsyncClient, clean: Any
) -> None:
    now = datetime.now(UTC)
    clean.set(beat_state.STARTED_KEY, now.isoformat())
    _add(schedule_name=ENTRY, outcome="failed", started_at=now - timedelta(minutes=5))
    _add(schedule_name=ENTRY, started_at=now - timedelta(seconds=5))

    item = _item(await _schedules(client), ENTRY)

    assert (item["state"], item["needs_attention"]) == ("running", True)


async def test_a_run_behind_one_whose_worker_died_needs_a_look(
    client: AsyncClient, clean: Any
) -> None:
    """The worker's container goes with the run, so nothing closes the row."""
    now = datetime.now(UTC)
    clean.set(beat_state.STARTED_KEY, now.isoformat())
    _add(schedule_name=ENTRY, started_at=now - timedelta(days=1))
    _add(schedule_name=ENTRY, started_at=now - timedelta(seconds=5))

    item = _item(await _schedules(client), ENTRY)

    assert (item["state"], item["needs_attention"]) == ("running", True)


async def test_a_run_still_within_its_limit_is_not_a_failure_of_the_one_before(
    client: AsyncClient, clean: Any
) -> None:
    now = datetime.now(UTC)
    clean.set(beat_state.STARTED_KEY, now.isoformat())
    # Sent every 5 minutes, may run for 45: a slow stretch overlaps itself.
    for minutes in (40, 20, 5):
        _add(schedule_name=ENTRY, started_at=now - timedelta(minutes=minutes))
    _add(schedule_name=ENTRY, outcome="succeeded", started_at=now - timedelta(minutes=50))
    _add(schedule_name=ENTRY, started_at=now - timedelta(seconds=5))

    assert not _item(await _schedules(client), ENTRY)["needs_attention"]


async def test_runs_that_never_end_are_not_shown_as_only_running(
    client: AsyncClient, clean: Any
) -> None:
    """The worker dies with every run, so nothing closes any of the rows."""
    now = datetime.now(UTC)
    _beat(clean, started_ago=timedelta(days=1), published_ago=timedelta(seconds=5))
    for n in range(40):
        _add(schedule_name=ENTRY, started_at=now - timedelta(minutes=5 * n, seconds=4))

    item = _item(await _schedules(client), ENTRY)

    assert (item["state"], item["needs_attention"]) == ("running", True)
    assert item["previous_failed"] is True


async def test_an_entry_beat_only_counts_can_be_listed_and_opened(
    client: AsyncClient, clean: Any
) -> None:
    clean.hset(beat_state.ANCHORS_KEY, "only-counted", datetime.now(UTC).isoformat())
    headers = await _user(client, "super_admin")

    assert _item(await _schedules(client), "only-counted")["state"] == "unlisted"
    response = await client.get(RUNS, params={"schedule": "only-counted"}, headers=headers)
    assert (response.status_code, response.json()["items"]) == (200, [])


async def test_a_run_lost_while_beat_was_down_is_missed_not_on_schedule(
    client: AsyncClient, clean: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A new container: no schedule file, so beat never sends the lost run."""
    from tasks.celery_app import celery_app

    spec = celery_app.conf.beat_schedule[DAILY]["schedule"]
    due = previous_fire(spec, datetime.now(UTC))
    assert due is not None
    _add(
        schedule_name=DAILY,
        task_name="trustedoss.backup.run",
        outcome="succeeded",
        started_at=due - timedelta(days=1),
    )
    started = due + timedelta(seconds=30)
    clean.set(beat_state.STARTED_KEY, started.isoformat())
    # Past the grace of that start, whatever the time of day the suite runs.
    monkeypatch.setattr("services.task_health._GRACE_FLOOR", timedelta(0))
    monkeypatch.setattr("services.task_health._GRACE_CEILING", timedelta(0))

    item = _item(await _schedules(client), DAILY)

    assert (item["state"], item["needs_attention"]) == ("missed", True)
    assert datetime.fromisoformat(item["due_at"]) == due
    assert datetime.fromisoformat(item["next_run_at"]) > datetime.now(UTC)
    assert item["late_cause"] is None

    # The same rows, but beat did send it on starting: it is not lost.
    monkeypatch.setattr("services.admin_task_service._consumed_queues", lambda: (True, set()))
    clean.hset(beat_state.PUBLISHED_KEY, DAILY, started.isoformat())
    clean.set(beat_signal.REDIS_KEY, datetime.now(UTC).isoformat())
    item = _item(await _schedules(client), DAILY)
    assert (item["state"], item["late_cause"]) == ("late", "no_worker")


@pytest.mark.parametrize(
    ("published_ago", "anchor_ago", "next_in"),
    [
        (timedelta(hours=2), None, timedelta(hours=4)),
        (None, timedelta(hours=1), timedelta(hours=5)),
        (timedelta(hours=3), timedelta(hours=1), timedelta(hours=5)),
        (None, None, timedelta(hours=6)),
    ],
    ids=["published", "kept-file", "later-of-both", "start-only"],
)
async def test_the_next_interval_run_counts_from_where_beat_counts(
    client: AsyncClient,
    clean: Any,
    published_ago: timedelta | None,
    anchor_ago: timedelta | None,
    next_in: timedelta,
) -> None:
    name = "toolchain-cache-cleaner-scan-six-hourly"
    now = datetime.now(UTC)
    clean.set(beat_state.STARTED_KEY, now.isoformat())
    for key, ago in (
        (beat_state.PUBLISHED_KEY, published_ago),
        (beat_state.ANCHORS_KEY, anchor_ago),
    ):
        if ago is not None:
            clean.hset(key, name, (now - ago).isoformat())

    item = _item(await _schedules(client), name)

    off = datetime.fromisoformat(item["next_run_at"]) - (now + next_in)
    assert abs(off) < timedelta(seconds=10), off


async def test_a_queue_that_cannot_be_asked_about_is_not_called_workerless(
    client: AsyncClient, clean: Any, monkeypatch: pytest.MonkeyPatch, workers: None
) -> None:
    """The engine worker has remote control off."""
    from celery.schedules import schedule

    from tasks.celery_app import celery_app

    name = "bomlens-engine-reaper-five-minutely"
    monkeypatch.setitem(
        celery_app.conf.beat_schedule,
        name,
        {
            "task": "trustedoss.bomlens_engine_reaper",
            "schedule": schedule(timedelta(minutes=5)),
        },
    )
    _add(schedule_name=name, outcome="succeeded", started_at=datetime.now(UTC) - timedelta(hours=2))
    _beat(clean, started_ago=timedelta(days=1), published_ago=timedelta(seconds=5), entry=name)

    item = _item(await _schedules(client), name)

    assert item["queue"] == "trustedoss.engine"
    assert (item["state"], item["late_cause"]) == ("late", "no_record")


@pytest.mark.parametrize(
    ("replies", "cause"),
    [(None, "no_reply"), ({}, "no_reply"), ({"w": [{"name": "other"}]}, "no_worker")],
)
async def test_silence_from_the_workers_is_not_no_worker(
    client: AsyncClient,
    clean: Any,
    monkeypatch: pytest.MonkeyPatch,
    replies: dict[str, Any] | None,
    cause: str,
) -> None:
    from tasks.celery_app import celery_app

    monkeypatch.setattr(
        celery_app.control,
        "inspect",
        lambda **_: SimpleNamespace(active_queues=lambda: replies),
    )
    old = datetime.now(UTC) - timedelta(hours=2)
    _add(schedule_name=ENTRY, outcome="succeeded", started_at=old)
    _beat(clean, started_ago=timedelta(days=1), published_ago=timedelta(seconds=5))

    item = _item(await _schedules(client), ENTRY)

    assert item["late_cause"] == cause


async def test_a_beat_just_restarted_is_started_not_stale(
    client: AsyncClient, clean: Any
) -> None:
    now = datetime.now(UTC)
    clean.set(beat_signal.REDIS_KEY, (now - timedelta(hours=2)).isoformat())
    clean.set(beat_state.STARTED_KEY, (now - timedelta(minutes=1)).isoformat())

    assert (await _schedules(client))["beat"]["state"] == "started"


# --- values the API must survive --------------------------------------------

_EDGES = ["0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-14:00"]


@pytest.mark.parametrize("edge", _EDGES)
@pytest.mark.parametrize("field", ["from", "to", "cursor"])
async def test_a_time_with_no_utc_form_is_a_422(
    client: AsyncClient, field: str, edge: str
) -> None:
    value = edge
    if field == "cursor":
        value = base64.urlsafe_b64encode(f"{edge}|{uuid.uuid4()}".encode()).decode()

    response = await client.get(
        RUNS, params={field: value}, headers=await _user(client, "super_admin")
    )

    assert response.status_code == 422, response.text
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    assert response.json()["field"] == field
    assert response.json()["type"] == "urn:trustedoss:problem:task_filter_invalid"


@pytest.mark.parametrize(
    "value",
    [b"\xff\xfe", b"9999-12-31T23:59:59-14:00", b"9999-12-31T23:00:00+00:00", b"soon"],
    ids=["not-utf8", "no-utc-form", "far-future", "not-a-time"],
)
@pytest.mark.parametrize(
    "key", [beat_state.STARTED_KEY, beat_state.PUBLISHED_KEY, beat_state.ANCHORS_KEY]
)
async def test_a_broken_beat_note_reads_as_unknown(
    client: AsyncClient, clean: Any, key: str, value: bytes
) -> None:
    if key == beat_state.STARTED_KEY:
        clean.set(key, value)
    else:
        clean.hset(key, ENTRY, value)
    _add(schedule_name=ENTRY, outcome="succeeded", started_at=datetime.now(UTC) - timedelta(days=1))

    body = await _schedules(client)

    assert body["beat"]["state"] == "unknown"
    assert _item(body, ENTRY)["state"] == "unknown"


async def test_names_beat_could_not_have_are_dropped_and_extras_are_capped(
    client: AsyncClient, clean: Any
) -> None:
    now = datetime.now(UTC).isoformat()
    names = [f"extra-{n:03d}" for n in range(80)]
    clean.hset(
        beat_state.PUBLISHED_KEY,
        mapping={name: now for name in [*names, "x" * 129, "bad\nname", ""]},
    )

    listed = {i["name"] for i in (await _schedules(client))["items"] if i["schedule"] is None}

    assert listed == set(names[:50])


async def test_the_demo_shows_scheduled_runs_only(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _add(task_name="trustedoss.scan_source", celery_task_id="somebodys-scan", outcome="succeeded")
    _add(schedule_name=ENTRY, outcome="succeeded")
    headers = await _user(client, "super_admin")
    monkeypatch.setenv("DEMO_READ_ONLY", "true")

    listed = await client.get(RUNS, headers=headers)

    assert [r["schedule_name"] for r in listed.json()["items"]] == [ENTRY]
    by_id = await client.get(f"{RUNS}?celery_task_id=somebodys-scan", headers=headers)
    assert by_id.json()["items"] == []
    # Only unscheduled rows know this task, so the demo does not confirm it ran.
    by_task = await client.get(f"{RUNS}?task=trustedoss.scan_source", headers=headers)
    assert by_task.status_code == 422


async def test_the_demo_does_not_confirm_a_task_only_unscheduled_rows_know(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _add(task_name="trustedoss.gone_task", outcome="succeeded")
    headers = await _user(client, "super_admin")
    query = f"{RUNS}?task=trustedoss.gone_task"
    assert (await client.get(query, headers=headers)).status_code == 200
    monkeypatch.setenv("DEMO_READ_ONLY", "true")

    assert (await client.get(query, headers=headers)).status_code == 422


# --- beat's notes -----------------------------------------------------------


def test_beat_notes_its_start_and_each_entry(clean: Any) -> None:
    from tasks.beat_state_boot import note_beat_start, note_entry_publish
    from tasks.log_context import SCHEDULE_NAME_HEADER

    clean.hset(beat_state.PUBLISHED_KEY, "gone-entry", datetime.now(UTC).isoformat())
    clean.hset(beat_state.PUBLISHED_KEY, DAILY, datetime.now(UTC).isoformat())
    anchor = datetime.now(UTC) - timedelta(hours=1)
    entries = {name: SimpleNamespace(last_run_at=anchor) for name in (ENTRY, DAILY)}
    note_beat_start(sender=SimpleNamespace(scheduler=SimpleNamespace(schedule=entries)))
    state = beat_state.read_beat_state()
    assert state.started_at is not None
    # A publish survives a restart; an entry that left the schedule does not.
    assert set(state.entries) == {DAILY}
    assert state.anchors == {ENTRY: anchor, DAILY: anchor}
    note_entry_publish(headers={SCHEDULE_NAME_HEADER: ENTRY})
    note_entry_publish(headers={SCHEDULE_NAME_HEADER: DAILY, "retries": 1})
    note_entry_publish(headers={})
    after = beat_state.read_beat_state()
    assert set(after.entries) == {ENTRY, DAILY}
    assert after.entries[DAILY] == state.entries[DAILY]
    assert after.started_at == state.started_at


def test_a_flushed_start_time_is_written_again_no_earlier_than_now(clean: Any) -> None:
    before = datetime.now(UTC)
    beat_state.record_entry_publish(ENTRY)

    started = beat_state.read_beat_state().started_at

    assert started is not None
    assert started >= before - timedelta(seconds=1)


def test_a_start_clears_a_note_that_cannot_be_read(clean: Any) -> None:
    clean.hset(beat_state.PUBLISHED_KEY, b"\xff\xfe", datetime.now(UTC).isoformat())

    beat_state.record_beat_start({ENTRY: datetime.now(UTC)})

    state = beat_state.read_beat_state()
    assert state.started_at is not None
    assert state.entries == {}
