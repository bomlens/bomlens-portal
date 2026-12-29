# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``GET /v1/admin/diagnostics`` and ``python -m scripts.diagnostics``.

The file is handed to people outside the company, so the first question is
what never comes out of it. Values that exist nowhere in the product are put
where a real installation has its own (settings, rows, Redis keys, a worker's
name, what a server answers), the real reads run into them, and every answer,
log line, audit row and command output is searched for them.

The second is that it can be had while something is broken. The stores are
broken with a closed port, a proxy that stops forwarding, a held table lock
and a volume that hangs, never by stopping a shared server.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import os
import random
import re
import shutil
import socket
import string
import subprocess
import sys
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus, urlsplit, urlunsplit

import pytest
import redis
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from structlog.testing import capture_logs

from core import readiness
from core.config import database_url, redis_url
from core.readiness import check_schema_readiness, compute_expected_heads
from core.security import create_access_token
from models import AuditLog, Scan, User
from models.audit_export import AuditExportCursor
from models.task_run import TaskRun
from schemas import diagnostics as out
from services import admin_disk_service as disk
from services import admin_health_service as health
from services import admin_task_service as tasks
from services import diagnostics_service as service
from services import diagnostics_settings as settings
from services import metrics_service, trivy_health_service
from services.beat_signal import REDIS_KEY as LAST_PUBLISHED_KEY
from services.beat_state import ANCHORS_KEY, PUBLISHED_KEY, STARTED_KEY
from tests._closed_schema import disagreements
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
)
from tests._stalling_proxy import stalling_proxy

pytestmark = pytest.mark.integration

PATH = "/v1/admin/diagnostics"
BACKEND = Path(__file__).resolve().parents[3]
PROBLEM_JSON = "application/problem+json"
SCHEMA = out.Diagnostics.model_json_schema(mode="serialization")


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _own_settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Volumes that exist, and nothing optional unless a test asks for it."""
    for name in ("AUDIT_EXPORT_URL", "GATE_VERDICTS_ENABLED", "SCAN_ENGINE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(tmp_path))
    trivy_health_service.reset_cache()


@pytest.fixture
def app() -> Any:
    from main import app as fastapi_app

    return fastapi_app


@pytest.fixture
async def client(app: Any) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@contextlib.asynccontextmanager
async def _session(url: str | None = None) -> AsyncIterator[AsyncSession]:
    """A connection of the test's own, so it sees only what was committed."""
    engine = create_async_engine(url or database_url())
    try:
        async with async_sessionmaker(engine, expire_on_commit=False)() as session:
            yield session
    finally:
        await engine.dispose()


async def _super_admin(**fields: Any) -> tuple[User, dict[str, str]]:
    async with _session() as session:
        user = await make_user(session, is_superuser=True, **fields)
    return user, _bearer(user)


def _bearer(user: User) -> dict[str, str]:
    role = "super_admin" if user.is_superuser else None
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=role)}"}


async def _audit_rows(actor: User) -> list[AuditLog]:
    async with _session() as session:
        rows = await session.scalars(select(AuditLog).where(AuditLog.actor_user_id == actor.id))
        return list(rows)


def _document(response: Response) -> dict[str, Any]:
    assert response.status_code == 200, response.text
    document: dict[str, Any] = json.loads(response.content)
    assert list(disagreements(document, SCHEMA)) == []
    return document


def _component(document: dict[str, Any], name: str) -> dict[str, Any]:
    return next(row for row in document["health"] if row["name"] == name)


def _volume(document: dict[str, Any], name: str) -> dict[str, Any]:
    return next(row for row in document["disk"] if row["name"] == name)


# ---------------------------------------------------------------------------
# Who gets it, and how it is sent
# ---------------------------------------------------------------------------


async def test_without_a_sign_in_it_is_a_401(client: AsyncClient) -> None:
    response = await client.get(PATH)
    assert response.status_code == 401
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("role", ["developer", "group_admin", None])
async def test_for_anyone_else_it_does_not_exist(client: AsyncClient, role: str | None) -> None:
    async with _session() as session:
        user = await make_user(session)
        if role is not None:
            team = await make_team(session, organization=await make_organization(session))
            await make_membership(session, user=user, team=team, role=role)
    response = await client.get(PATH, headers=_bearer(user))
    assert response.status_code == 404
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    assert response.headers["cache-control"] == "no-store"
    assert await _audit_rows(user) == []


async def test_the_read_only_demo_does_not_offer_it(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    user, headers = await _super_admin()
    monkeypatch.setenv("DEMO_READ_ONLY", "true")
    response = await client.get(PATH, headers=headers)
    assert response.status_code == 403
    assert await _audit_rows(user) == []


async def test_a_file_and_one_audit_row(client: AsyncClient) -> None:
    user, headers = await _super_admin()
    before = datetime.now(UTC).replace(microsecond=0)
    response = await client.get(PATH, headers=headers)
    document = _document(response)

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-type"] == "application/json"
    named = re.fullmatch(
        r'attachment; filename="bomlens-portal-diagnostics-(\d{8}T\d{6}Z)\.json"',
        response.headers["content-disposition"],
    )
    assert named is not None
    made = datetime.strptime(named[1], "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    assert before <= made <= datetime.now(UTC)

    assert document["incomplete_sections"] == []
    assert document["versions"]["database_migration"]["data"] == list(compute_expected_heads())
    assert document["versions"]["postgresql"]["data"]["major"] >= 15
    assert _component(document, "postgres")["status"] == "ok"

    [row] = await _audit_rows(user)
    assert (row.action, row.target_table) == ("diagnostics.exported", "diagnostics")
    assert row.diff == {"sections": list(out.SECTIONS), "incomplete": []}


async def test_the_audit_row_is_there_before_the_file_leaves(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    user, headers = await _super_admin()
    seen: list[int] = []
    named = service.filename

    def _look(created_at: datetime) -> str:
        """Runs once the row must be committed, on a connection of its own."""
        import psycopg2

        from core.config import database_url_owner_sync

        with contextlib.closing(psycopg2.connect(database_url_owner_sync())) as connection:
            cursor = connection.cursor()
            cursor.execute(
                "SELECT count(*) FROM audit_logs WHERE actor_user_id = %s", (str(user.id),)
            )
            seen.append(cursor.fetchone()[0])
        return named(created_at)

    monkeypatch.setattr(service, "filename", _look)
    _document(await client.get(PATH, headers=headers))
    assert seen == [1]


# ---------------------------------------------------------------------------
# What it counts
# ---------------------------------------------------------------------------


async def test_scans_are_counted_by_kind_outcome_and_age(client: AsyncClient) -> None:
    _, headers = await _super_admin()
    before = _document(await client.get(PATH, headers=headers))
    async with _session() as session:
        team = await make_team(session, organization=await make_organization(session))
        project = await make_project(session, team=team)
        for status, age in (("failed", 1), ("failed", 100), ("cancelled", 100), ("failed", 200)):
            scan = await make_scan(session, project=project, status=status)
            await session.execute(
                update(Scan)
                .where(Scan.id == scan.id)
                .values(
                    kind="container",
                    completed_at=func.now() - timedelta(hours=age),
                    scan_metadata={
                        "stage_outcomes": {"scancode": {"reason": "timeout"}},
                        "scancode_skipped": "too_large",
                        "license_enrichment": {
                            "not_looked_up": 7,
                            "not_looked_up_reason": "both",
                        },
                    },
                )
            )
        waiting = await make_scan(session, project=project, status="queued")
        await session.execute(
            update(Scan)
            .where(Scan.id == waiting.id)
            .values(created_at=func.now() - timedelta(days=900))
        )
        await session.commit()
    try:
        after = _document(await client.get(PATH, headers=headers))
    finally:
        async with _session() as session:
            await session.execute(delete(Scan).where(Scan.id == waiting.id))
            await session.commit()

    def grew(pick: Callable[[dict[str, Any]], int]) -> int:
        return pick(after) - pick(before)

    def finished(status: str, window: str) -> Callable[[dict[str, Any]], int]:
        return lambda document: next(
            row[window]
            for row in document["finished_scans"]["data"]
            if (row["kind"], row["status"]) == ("container", status)
        )

    def stages(part: str, count: str, **where: str) -> Callable[[dict[str, Any]], int]:
        return lambda document: sum(
            row[count]
            for row in document["scan_stages"][part]["data"]
            if where.items() <= row.items()
        )

    assert grew(finished("failed", "last_24_hours")) == 1
    assert grew(finished("failed", "last_7_days")) == 2
    assert grew(finished("cancelled", "last_24_hours")) == 0
    assert grew(finished("cancelled", "last_7_days")) == 1
    assert grew(stages("degraded", "scans", stage="scancode", reason="timeout")) == 3
    assert grew(stages("scancode_skipped", "scans", reason="too_large")) == 3
    assert grew(stages("license_lookups_skipped", "lookups", reason="both")) == 21
    assert grew(lambda document: document["scans"]["data"]["queued"]) == 1
    assert after["scans"]["data"]["longest_queued_seconds"] >= 900 * 86400


async def test_a_scan_that_could_not_be_queued_counts_as_failed(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It never ran, so its row has no time it ended at. The count that matters
    most when Redis is down would leave it out."""
    _, headers = await _super_admin()

    async def counts() -> tuple[int, int, Any, Any]:
        document = _document(await client.get(PATH, headers=headers))
        [row] = [
            row
            for row in document["finished_scans"]["data"]
            if (row["kind"], row["status"]) == ("source", "failed")
        ]
        page = await health.get_system_health()
        [shown] = [c.value for c in page.components if c.name == "last_24h_errors"]
        reported = _component(document, "last_24h_errors")["value"]
        return row["last_24_hours"], row["last_7_days"], reported, shown

    day, week, reported, shown = await counts()

    def _unreachable(_scan: Any) -> str:
        raise ConnectionError("broker")

    monkeypatch.setattr("services.scan_service.enqueue_scan", _unreachable)
    async with _session() as session:
        team = await make_team(session, organization=await make_organization(session))
        project = await make_project(session, team=team)
    refused = await client.post(
        f"/v1/projects/{project.id}/scans", headers=headers, json={"kind": "source"}
    )
    assert refused.status_code == 503, refused.text
    async with _session() as session:
        [scan] = await session.scalars(select(Scan).where(Scan.project_id == project.id))
    assert (scan.status, scan.completed_at) == ("failed", None)

    assert await counts() == (day + 1, week + 1, reported + 1, shown + 1)

    async with _session() as session:
        await session.execute(
            update(Scan)
            .where(Scan.id == scan.id)
            .values(created_at=func.now() - timedelta(days=3))
        )
        await session.commit()
    assert await counts() == (day, week + 1, reported, shown)


async def test_a_day_ends_at_the_same_moment_on_the_page_and_in_the_file() -> None:
    """``now()`` stands still in a transaction, so both are asked at one time."""

    async def counts(session: AsyncSession) -> tuple[int, Any]:
        finished = await service._finished_scans(session)
        page = await health._probe_last_24h_errors(session)
        return sum(day for (_, status), (day, _) in finished.items() if status == "failed"), (
            page.value
        )

    async with _session() as session:
        team = await make_team(session, organization=await make_organization(session))
        project = await make_project(session, team=team)
        scan = await make_scan(session, project=project, status="failed")
        scan_id = scan.id
        day_ago = func.now() - timedelta(hours=24)
        try:
            for column in (Scan.completed_at, Scan.created_at):
                other = {"completed_at": None} if column is Scan.created_at else {}
                seen = []
                for moment in (day_ago - timedelta(microseconds=1), day_ago):
                    await session.execute(
                        update(Scan)
                        .where(Scan.id == scan_id)
                        .values({**other, column.key: moment})
                    )
                    seen.append(await counts(session))
                (before, shown_before), (at, shown_at) = seen
                assert (at - before, shown_at - shown_before) == (1, 1), column.key
                assert at == shown_at
                await session.rollback()
        finally:
            await session.rollback()
            await session.execute(delete(Scan).where(Scan.id == scan_id))
            await session.commit()


async def test_it_says_what_the_screens_say(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """One of everything that can be off, each with a number of its own, held
    against the numbers put in and against the health and the schedule page."""
    _, headers = await _super_admin()
    before = _document(await client.get(PATH, headers=headers))["scans"]["data"]
    now = datetime.now(UTC)
    # The late one runs on an interval: a daily one is on time for some hours a day.
    ran, late = "daily-auto-backup", "scan-schedule-poll-15-minutes"
    sizes = (1_000_000_007, 830_000_003, 170_000_004)
    monkeypatch.setattr(shutil, "disk_usage", lambda _path: shutil._ntuple_diskusage(*sizes))
    (tmp_path / "db").mkdir()
    (tmp_path / "db" / "metadata.json").write_text(json.dumps({"UpdatedAt": now.isoformat()}))

    async with _session() as session:
        team = await make_team(session, organization=await make_organization(session))
        project = await make_project(session, team=team)
        scans = [
            await make_scan(session, project=project, status=status, ref=f"{status}-{number}")
            for status, number in (("queued", 0), ("running", 0), ("running", 1), ("running", 2))
        ]
        ids = [scan.id for scan in scans]
        await session.execute(
            update(Scan)
            .where(Scan.id.in_(ids))
            .values(
                created_at=func.now() - timedelta(days=2000),
                started_at=func.now() - timedelta(days=1000),
            )
        )
        succeeded = await make_scan(session, project=project, status="succeeded")
        await session.execute(
            update(Scan).where(Scan.id == succeeded.id).values(completed_at=func.now())
        )
        ids.append(succeeded.id)
        runs = [
            TaskRun(
                task_name="trustedoss.probe",
                schedule_name=name,
                celery_task_id=f"probe-{name}",
                started_at=started,
                finished_at=started + timedelta(seconds=seconds),
                outcome="succeeded",
            )
            for name, started, seconds in (
                (ran, now - timedelta(minutes=3), 41),
                (late, now - timedelta(days=9), 7),
            )
        ]
        session.add_all(runs)
        # A revision that the code does not know.
        await session.execute(text("INSERT INTO alembic_version (version_num) VALUES ('9999')"))
        await session.commit()

    store = redis.Redis.from_url(redis_url())
    store.hset(PUBLISHED_KEY, mapping={ran: now.isoformat(), late: now.isoformat()})
    store.set(STARTED_KEY, (now - timedelta(days=30)).isoformat())
    store.set(LAST_PUBLISHED_KEY, now.isoformat())
    waiting = {"trustedoss.scan": 3, "trustedoss.default": 5}
    # Earlier tests of the same run leave messages nobody takes.
    store.delete(*out.QUEUE_NAMES)
    for queue, length in waiting.items():
        store.rpush(queue, *["{}"] * length)
    try:
        with _worker("probe@here", "trustedoss.security_check"):
            document = _document(await client.get(PATH, headers=headers))
            page = await health.get_system_health()
            async with _session() as session:
                # At the document's time: a state changes when a due time passes.
                schedules = await tasks.list_schedules(
                    session, now=datetime.fromisoformat(document["created_at"])
                )
            async with _session() as session:
                size = await session.scalar(
                    text("SELECT pg_database_size(current_database())")
                )
        volumes = await disk.read_volumes()
    finally:
        store.delete(PUBLISHED_KEY, STARTED_KEY, LAST_PUBLISHED_KEY, *waiting)
        async with _session() as session:
            await session.execute(delete(Scan).where(Scan.id.in_(ids)))
            await session.execute(delete(TaskRun).where(TaskRun.id.in_([run.id for run in runs])))
            await session.execute(text("DELETE FROM alembic_version WHERE version_num = '9999'"))
            await session.commit()

    # What was put in.
    assert document["incomplete_sections"] == []
    scans_now = document["scans"]["data"]
    assert scans_now["queued"] - before["queued"] == 1
    assert scans_now["running"] - before["running"] == 3
    assert scans_now["longest_queued_seconds"] == pytest.approx(2000 * 86400, abs=120)
    assert scans_now["longest_running_seconds"] == pytest.approx(1000 * 86400, abs=120)
    assert {row["name"]: row["length"] for row in document["queues"]["data"]} == {
        **dict.fromkeys(out.QUEUE_NAMES, 0),
        **waiting,
    }
    assert document["workers"]["data"] == {
        "answered": 1,
        "queues_without_worker": ["trustedoss.scan", "trustedoss.default"],
    }
    total, used, _free = sizes
    for name in ("workspace", "trivy_db", "root_fs"):
        volume = _volume(document, name)
        assert (volume["total_bytes"], volume["used_bytes"]) == (total, used), name
        assert volume["used_pct"] == pytest.approx(83, abs=0.1)
        assert volume["status"] == "degraded"
    # Read a moment apart, and other rows may be written meanwhile.
    assert _volume(document, "postgres")["used_bytes"] == pytest.approx(size, rel=0.05)
    assert _component(document, "migrations")["status"] != "ok"
    listed = {row["name"]: row for row in document["scheduled_tasks"]["tasks"]["data"]}
    assert listed[ran]["last_run"]["duration_seconds"] == 41
    assert (listed[late]["state"], listed[late]["late_cause"]) == ("late", "no_worker")

    # What the screens say of the same.
    assert {
        row["name"]: (row["status"], row["detail_code"], row["value"])
        for row in document["health"]
    } == {row.name: (row.status, row.detail_code, row.value) for row in page.components}
    assert len({row["status"] for row in document["health"]}) > 1

    def _run(run: Any) -> Any:
        return run and {
            "started_at": run.started_at,
            "finished_at": run.finished_at,
            "outcome": run.outcome,
            "duration_seconds": run.duration_seconds,
        }

    assert {
        name: (row["state"], row["late_cause"], row["last_run"] and _times(row["last_run"]))
        for name, row in listed.items()
    } == {item.name: (item.state, item.late_cause, _run(item.last_run)) for item in schedules.items}
    for item in volumes:
        if item.name in ("workspace", "trivy_db", "root_fs"):
            row = _volume(document, item.name)
            assert (row["status"], row["total_bytes"], row["used_bytes"], row["used_pct"]) == (
                item.status,
                item.total_bytes,
                item.used_bytes,
                item.used_pct,
            )


def _times(run: dict[str, Any]) -> dict[str, Any]:
    return {
        "started_at": datetime.fromisoformat(run["started_at"]),
        "finished_at": run["finished_at"] and datetime.fromisoformat(run["finished_at"]),
        "outcome": run["outcome"],
        "duration_seconds": run["duration_seconds"],
    }


async def test_the_sign_in_check_holds_no_connection_meanwhile(
    client: AsyncClient, app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pool has a handful, and the file can take 20 seconds."""
    _, headers = await _super_admin()
    held: list[int] = []
    collect = service.collect

    async def _looked_at() -> out.Diagnostics:
        held.append(app.state.engine.pool.checkedout())
        return await collect()

    monkeypatch.setattr(service, "collect", _looked_at)
    _document(await client.get(PATH, headers=headers))
    assert held == [0]
    assert app.state.engine.pool.checkedin() >= 1


# ---------------------------------------------------------------------------
# What never comes out
# ---------------------------------------------------------------------------


class Planted:
    """Random values by the place they were put in."""

    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    def __call__(self, place: str, length: int = 20) -> str:
        value = "".join(random.choices(string.ascii_lowercase, k=length))
        self.values[place] = value
        return value

    def digits(self, place: str, length: int = 18) -> str:
        value = "9" + "".join(random.choices(string.digits, k=length - 1))
        self.values[place] = value
        return value

    def found_in(self, haystack: str) -> list[str]:
        """Places whose value is there, whole, encoded or only its start."""
        haystack = haystack.lower()
        return [
            f"{place} ({form!r})"
            for place, value in self.values.items()
            for form in _forms(value)
            if form.lower() in haystack
        ]


def _forms(value: str) -> set[str]:
    forms = {value, quote(value, safe=""), quote_plus(value), value[:8]}
    raw = value.encode()
    for shift in range(3):
        # Inside a longer text the encoding depends on what stands before it.
        encoded = base64.b64encode(b"\0" * shift + raw).decode().rstrip("=")
        forms.add(encoded[4 if shift else 0 : -2])
    return forms


def test_the_search_finds_every_form() -> None:
    planted = Planted()
    value = planted("here")
    for text_ in (
        value,
        f"x{value[:8]}y",
        quote(f"a b {value}"),
        base64.b64encode(value.encode()).decode(),
        base64.b64encode(f"user:{value}@host".encode()).decode(),
        base64.b64encode(f"use:{value}@host".encode()).decode(),
        base64.b64encode(f"us:{value}@host".encode()).decode(),
        value.upper(),
    ):
        assert planted.found_in(text_), text_
    assert planted.found_in("nothing of the kind") == []


@pytest.fixture
def seen(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """What the reads brought in, before any of it was sorted."""
    found: list[dict[str, Any]] = []

    class _Recording(service._Answers):
        def __init__(self) -> None:
            super().__init__()
            found.append(self.found)

    monkeypatch.setattr(service, "_Answers", _Recording)
    return found


@contextlib.contextmanager
def _worker(name: str, queue: str) -> Iterator[None]:
    """A real worker with a name and a queue of its own, on the test's Redis."""
    source = (
        "import sys\n"
        "from celery import Celery\n"
        "app = Celery('probe', broker=sys.argv[1])\n"
        "app.worker_main(['worker', '-n', sys.argv[2], '-Q', sys.argv[3], '-P', 'solo',\n"
        "    '--without-gossip', '--without-mingle', '--without-heartbeat', '-l', 'error'])\n"
    )
    # The broker client writes down that the queue exists and leaves it there.
    store = redis.Redis.from_url(redis_url())
    binding, member = f"_kombu.binding.{queue}", "\x06\x16".join((queue, "", queue))
    was_there = store.sismember(binding, member)
    process = subprocess.Popen(
        [sys.executable, "-c", source, redis_url(), name, queue],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        cwd=BACKEND,
    )
    try:
        from services.admin_health_service import ask_workers

        end = time.monotonic() + 40
        while not ask_workers():
            assert process.poll() is None and time.monotonic() < end, "no worker"
        yield
    finally:
        process.terminate()
        process.wait(timeout=20)
        if not was_there:
            store.srem(binding, member)


def test_the_worker_leaves_nothing_in_redis() -> None:
    store = redis.Redis.from_url(redis_url())
    name, queue = f"left-{random.getrandbits(48):x}@here", f"left-{random.getrandbits(48):x}"
    with _worker(name, queue):
        assert store.exists(f"_kombu.binding.{queue}")
    left = [key for key in store.scan_iter("*") if queue.encode() in key]
    assert left == []


#: Settings that name the stores, or that the test itself needs as they are.
_KEPT = {
    "DATABASE_URL",
    "DATABASE_URL_APP",
    "REDIS_URL",
    "WORKSPACE_HOST_PATH",
    "TRIVY_CACHE_DIR",
    "AUDIT_EXPORT_URL",
}


async def test_nothing_of_the_installation_is_in_an_answer(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    seen: list[dict[str, Any]],
    capfd: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
    tmp_path: Path,
) -> None:
    planted = Planted()
    plant = planted

    # Settings. The secret key first: the sign-in token depends on it.
    for name in settings.PRESENCE:
        if name not in _KEPT:
            monkeypatch.setenv(name, plant(name, 40))
    destination = f"https://{plant('export host')}.internal/{plant('export path')}"
    monkeypatch.setenv("AUDIT_EXPORT_URL", destination)
    cache = tmp_path / plant("cache directory")
    (cache / "db").mkdir(parents=True)
    (cache / "db" / "metadata.json").write_text(
        json.dumps({"UpdatedAt": plant("trivy metadata"), "Version": 2})
    )
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(cache))
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / plant("workspace path")))
    monkeypatch.setenv("TRUSTEDOSS_VERSION", f"0.31.0-{plant('product version')}")
    monkeypatch.setenv("TRUSTEDOSS_COMMIT", plant("commit"))

    user, headers = await _super_admin(
        email=f"{plant('email')}@{plant('mail domain')}.example", full_name=plant("full name")
    )
    # After the token: a lifetime that is no number breaks signing in.
    for name in (*settings.CHOICES, *settings.RATES, *settings.SWITCHES):
        monkeypatch.setenv(name, plant(name))
    for index, name in enumerate(settings.NUMBERS):
        monkeypatch.setenv(name, plant(name) if index % 2 else planted.digits(name))

    # Rows.
    now = datetime.now(UTC)
    entry = "daily-auto-backup"
    async with _session() as session:
        organization = await make_organization(session, name=plant("organization"))
        team = await make_team(session, organization=organization, name=plant("team"))
        project = await make_project(session, team=team, name=plant("project"))
        scan = await make_scan(session, project=project, status="failed")
        await session.execute(
            update(Scan)
            .where(Scan.id == scan.id)
            .values(
                completed_at=func.now(),
                error_message=plant("scan error"),
                ref=plant("branch"),
                scan_metadata={
                    "stage_outcomes": {plant("stage"): {"reason": plant("stage reason")}},
                    "scancode_skipped": plant("scancode reason"),
                    "license_enrichment": {
                        "not_looked_up": 3,
                        "not_looked_up_reason": plant("lookup reason"),
                    },
                },
            )
        )
        run = TaskRun(
            task_name="trustedoss.backup.run",
            schedule_name=entry,
            celery_task_id=plant("celery id"),
            started_at=now + timedelta(seconds=30),
            finished_at=now + timedelta(seconds=31),
            outcome="skipped",
            skipped_reason=f"unexpected:{plant('skipped reason')}",
            result={
                "detail_code": plant("task detail code"),
                "detail_params": {"projects": plant("task detail param")},
            },
            error=plant("task error"),
        )
        session.add(run)
        cursor = AuditExportCursor(destination=destination, updated_at=now)
        session.add(cursor)
        await session.commit()
        await session.execute(
            text("INSERT INTO alembic_version (version_num) VALUES (:planted)"),
            {"planted": plant("alembic version")},
        )
        await session.commit()

    # Redis.
    stamp = now.isoformat()
    store = redis.Redis.from_url(redis_url())
    store.hset(PUBLISHED_KEY, mapping={entry: stamp, plant("published entry"): stamp})
    store.hset(ANCHORS_KEY, plant("anchored entry"), stamp)
    store.set(STARTED_KEY, stamp)

    headers |= {"X-Request-ID": plant("request id"), "User-Agent": plant("user agent")}
    # Echoed by the middleware and kept in the row's own columns, for every
    # request alike. What this route may not do is put them anywhere else.
    echoed = {"x-request-id"}
    try:
        with (
            _worker(f"{plant('worker')}@{plant('worker host')}", plant("worker queue")),
            capture_logs() as logs,
        ):
            capfd.readouterr()
            response = await client.get(PATH, headers=headers)
            printed = capfd.readouterr()
            read = seen[-1]
    finally:
        store.delete(PUBLISHED_KEY, ANCHORS_KEY, STARTED_KEY)
        async with _session() as session:
            await session.execute(
                text("DELETE FROM alembic_version WHERE version_num = :planted"),
                {"planted": planted.values["alembic version"]},
            )
            await session.execute(delete(TaskRun).where(TaskRun.id == run.id))
            await session.execute(delete(AuditExportCursor))
            await session.commit()

    document = _document(response)
    sent = {name: value for name, value in response.headers.items() if name not in echoed}
    [row] = await _audit_rows(user)
    assert planted.found_in(response.text) == []
    assert planted.found_in(json.dumps(sent)) == []
    assert planted.found_in(repr(logs) + caplog.text + printed.out + printed.err) == []
    assert planted.found_in(json.dumps(row.diff)) == []

    # The reads did meet them. A read that never saw the value proves nothing.
    [last] = read["schedule_rows"].recent[entry][:1]
    assert last.error == planted.values["task error"]
    assert last.result["detail_code"] == planted.values["task detail code"]
    assert planted.values["skipped reason"] in last.skipped_reason
    assert planted.values["alembic version"] in read["migrations"].current
    assert planted.values["published entry"] in read["beat"].entries
    assert planted.values["anchored entry"] in read["beat"].anchors
    met = repr(read["workers"])
    assert all(planted.values[place] in met for place in ("worker", "worker host", "worker queue"))
    assert read["audit_export"].has_cursor
    paths = " ".join(str(item.path) for item in read["volumes"])
    assert planted.values["workspace path"] in paths and planted.values["cache directory"] in paths

    # And each became the listed word, not a gap.
    [task] = [t for t in document["scheduled_tasks"]["tasks"]["data"] if t["name"] == entry]
    assert task["last_run"]["skipped_reason"] == "unexpected"
    assert task["last_run"]["detail_code"] == "other"
    assert document["scheduled_tasks"]["beat"]["data"]["unlisted"] == 2
    assert "other" in document["versions"]["database_migration"]["data"]
    assert document["versions"]["product"] == document["versions"]["commit"] == "other"
    assert document["workers"]["data"]["answered"] == 1
    stages = document["scan_stages"]
    unknown = [(row["stage"], row["reason"]) for row in stages["degraded"]["data"]]
    assert ("unknown", "unknown") in unknown
    assert any(r["reason"] == "unknown" for r in stages["scancode_skipped"]["data"])
    states = {
        row["name"]: row["state"]
        for kind in ("choices", "numbers", "switches", "rate_limits")
        for row in document["settings"]["data"][kind]
    }
    assert set(states.values()) == {"invalid", "out_of_range"}
    # A setting that is wrong costs its own line and nothing else.
    assert set(document["incomplete_sections"]) == {"vulnerability_database", "disk"}
    assert [v["name"] for v in document["disk"] if v["failure"]] == ["workspace"]


# ---------------------------------------------------------------------------
# Something is broken
# ---------------------------------------------------------------------------


def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _at(url: str, port: int, login: str | None = None) -> str:
    parts = urlsplit(url)
    if login is None:
        login = parts.netloc.rsplit("@", 1)[0] if "@" in parts.netloc else ""
    host = f"127.0.0.1:{port}"
    return urlunsplit(parts._replace(netloc=f"{login}@{host}" if login else host))


def _port(url: str) -> int:
    return urlsplit(url).port or 0


@contextlib.contextmanager
def _within(seconds: float) -> Iterator[None]:
    started = time.monotonic()
    yield
    assert time.monotonic() - started < seconds


#: The sections that need nothing but PostgreSQL.
_FROM_THE_DATABASE = {"scans", "finished_scans", "scan_stages", "scale"}


async def test_with_redis_down_the_rest_is_there(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, headers = await _super_admin()
    monkeypatch.setenv("REDIS_URL", f"redis://127.0.0.1:{_closed_port()}/0")
    with _within(service.TOTAL_SECONDS):
        document = _document(await client.get(PATH, headers=headers))
    assert _component(document, "redis") == {
        "name": "redis",
        "status": "down",
        "detail_code": "probe.unreadable",
        "value": None,
        "failure": "refused",
    }
    # Unreadable, and never an empty queue or no workers.
    assert document["queues"] == document["workers"] == {"failure": "error", "data": None}
    assert not _FROM_THE_DATABASE & set(document["incomplete_sections"])
    assert document["scheduled_tasks"]["tasks"]["failure"] is None


async def test_a_redis_whose_name_is_unknown_says_so(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In Compose a container that is not running has no name."""
    _, headers = await _super_admin()
    monkeypatch.setenv("REDIS_URL", "redis://redis.invalid:6379/0")
    document = _document(await client.get(PATH, headers=headers))
    assert _component(document, "redis")["failure"] == "unresolved"


async def test_a_redis_that_refuses_the_password_says_so(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    seen: list[dict[str, Any]],
) -> None:
    _, headers = await _super_admin()
    planted = Planted()
    login = f"{planted('redis user')}:{planted('redis password')}"
    monkeypatch.setenv("REDIS_URL", _at(redis_url(), _port(redis_url()), login))
    with capture_logs() as logs:
        response = await client.get(PATH, headers=headers)
    document = _document(response)
    assert isinstance(seen[-1]["redis"], redis.AuthenticationError)
    assert _component(document, "redis")["failure"] == "auth_failed"
    assert planted.found_in(response.text + repr(logs)) == []


async def test_with_a_silent_redis_it_still_comes_in_time(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, headers = await _super_admin()
    with stalling_proxy("127.0.0.1", _port(redis_url())) as proxy:
        proxy.stalled = True
        monkeypatch.setenv("REDIS_URL", _at(redis_url(), proxy.port))
        with _within(service.TOTAL_SECONDS):
            document = _document(await client.get(PATH, headers=headers))
    assert _component(document, "redis")["failure"] == "timeout"
    assert document["queues"]["failure"] == "timeout"
    assert _volume(document, "redis")["failure"] == "timeout"
    assert not _FROM_THE_DATABASE & set(document["incomplete_sections"])


async def test_without_a_worker_it_says_that_none_answered(client: AsyncClient) -> None:
    _, headers = await _super_admin()
    document = _document(await client.get(PATH, headers=headers))
    assert document["workers"]["data"] == {
        "answered": 0,
        "queues_without_worker": [q for q in out.QUEUE_NAMES if q != "trustedoss.engine"],
    }


async def test_a_redis_with_words_for_a_version(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, seen: list[dict[str, Any]]
) -> None:
    """A Redis-compatible server answers with a version string of its own."""
    _, headers = await _super_admin()
    planted = Planted()
    version = f"7.2.4-{planted('server version')}"

    def _serve(listener: socket.socket) -> None:
        while True:
            try:
                peer, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=_talk, args=(peer,), daemon=True).start()

    def _talk(peer: socket.socket) -> None:
        info = f"redis_version:{version}\r\n".encode()
        with contextlib.suppress(OSError), peer:
            while data := peer.recv(65536).upper():
                for _ in range(data.count(b"SETINFO")):
                    peer.sendall(b"+OK\r\n")
                if b"PING" in data:
                    peer.sendall(b"+PONG\r\n")
                if b"\r\nINFO\r\n" in data:
                    peer.sendall(b"$%d\r\n%s\r\n" % (len(info), info))

    with contextlib.closing(socket.create_server(("127.0.0.1", 0))) as listener:
        threading.Thread(target=_serve, args=(listener,), daemon=True).start()
        monkeypatch.setenv("REDIS_URL", f"redis://127.0.0.1:{listener.getsockname()[1]}/0")
        with capture_logs() as logs, _within(service.TOTAL_SECONDS):
            response = await client.get(PATH, headers=headers)
        with contextlib.suppress(OSError):
            listener.shutdown(socket.SHUT_RDWR)
    document = _document(response)
    assert seen[-1]["redis_version"] == version
    assert document["versions"]["redis"] == {"failure": "error", "data": None}
    assert planted.found_in(response.text + repr(logs)) == []


@contextlib.asynccontextmanager
async def _locked(table: str) -> AsyncIterator[None]:
    async with _session() as session:
        await session.execute(text(f"LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))
        yield
        await session.rollback()


async def test_a_table_that_does_not_answer_costs_only_its_sections(client: AsyncClient) -> None:
    _, headers = await _super_admin()
    async with _locked("scans"):
        with _within(service.TOTAL_SECONDS):
            document = _document(await client.get(PATH, headers=headers))
    assert document["scans"]["failure"] == "timeout"
    assert document["finished_scans"]["failure"] == "timeout"
    assert document["scan_stages"]["degraded"]["failure"] == "timeout"
    assert _component(document, "active_scans")["failure"] == "timeout"
    assert set(document["incomplete_sections"]) == {
        "health",
        "scans",
        "finished_scans",
        "scan_stages",
    }
    assert _component(document, "backup")["failure"] is None


async def test_slow_reads_of_a_large_table_leave_time_for_the_others(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """More of them than the time allows, each ended by the server."""
    _, headers = await _super_admin()

    async def _slow(session: AsyncSession, *_: Any) -> Any:
        await session.execute(text("SELECT pg_sleep(30)"))

    monkeypatch.setattr(service, "_finished_scans", _slow)
    for name in ("_scan_stages_degraded", "_scancode_skipped", "_license_lookups_skipped"):
        monkeypatch.setattr(metrics_service, name, _slow)
    with _within(service.TOTAL_SECONDS):
        document = _document(await client.get(PATH, headers=headers))
    assert document["incomplete_sections"] == ["health", "finished_scans", "scan_stages"]
    # What is counted from that table, and the slowest read, which comes last.
    assert {row["name"] for row in document["health"] if row["failure"]} == {
        "last_24h_errors",
        "vulnerability_rematch",
    }
    stages = document["scan_stages"].values()
    assert {part["failure"] for part in stages} == {"timeout"}


async def test_with_every_connection_in_use_it_says_busy(client: AsyncClient) -> None:
    """As it is while the health page and the metrics wait for a slow store."""
    from services.bounded_reads import MAX_CONNECTIONS, DatabaseReads

    _, headers = await _super_admin()
    async with contextlib.AsyncExitStack() as held:
        for _ in range(MAX_CONNECTIONS):
            reads = await held.enter_async_context(DatabaseReads(each=5, total=5))
            await reads.read(lambda session: session.execute(text("SELECT 1")))
        with _within(service.TOTAL_SECONDS):
            document = _document(await client.get(PATH, headers=headers))
    # The audit row was still written: it does not wait for a place.
    assert document["scans"]["failure"] == document["scale"]["failure"] == "busy"
    assert _component(document, "postgres")["failure"] == "busy"
    assert _component(document, "redis")["failure"] is None


async def test_without_the_audit_row_no_file_leaves(client: AsyncClient) -> None:
    user, headers = await _super_admin()
    async with _locked("audit_logs"):
        with _within(service.TOTAL_SECONDS):
            response = await client.get(PATH, headers=headers)
    _refused(response, 503, "diagnostics-not-recorded")
    assert await _audit_rows(user) == []


def _refused(response: Response, code: int, slug: str) -> None:
    assert response.status_code == code, response.text
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    assert response.headers["cache-control"] == "no-store"
    assert "content-disposition" not in response.headers
    problem = response.json()
    assert problem["type"].endswith(f"/{slug}")
    # Nothing that was collected.
    assert set(problem) == {"type", "title", "status", "detail", "instance"}


async def test_a_database_that_refuses_the_reads(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, seen: list[dict[str, Any]]
) -> None:
    """The sign-in went through the request pool; the reads open their own."""
    user, headers = await _super_admin()
    planted = Planted()
    login = f"{planted('database user')}:{planted('database password')}"
    real = database_url()
    async with _session(real) as session:
        await session.execute(text("SELECT 1"))
    (await client.get("/v1/admin/disk", headers=headers)).raise_for_status()  # opens the pool
    broken = _at(real, _port(real), login).replace(
        urlsplit(real).path, f"/{planted('database name')}"
    )
    monkeypatch.setenv("DATABASE_URL", broken)
    monkeypatch.delenv("DATABASE_URL_APP", raising=False)
    with capture_logs() as logs, _within(service.TOTAL_SECONDS):
        response = await client.get(PATH, headers=headers)
    monkeypatch.setenv("DATABASE_URL", real)
    _refused(response, 503, "diagnostics-not-recorded")
    assert planted.values["database user"] in str(seen[-1]["postgres"])
    assert service.refusal_of(seen[-1]["postgres"]) == "auth_failed"
    assert planted.found_in(response.text + repr(dict(response.headers)) + repr(logs)) == []
    assert await _audit_rows(user) == []


async def test_the_reads_behind_the_health_page_log_no_address(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The page and the readiness check log about the same failures."""
    _, headers = await _super_admin()
    (await client.get("/v1/admin/disk", headers=headers)).raise_for_status()  # opens the pool
    planted = Planted()
    real = database_url()
    async with _session(real) as session:
        await session.execute(
            text("INSERT INTO alembic_version (version_num) VALUES (:planted)"),
            {"planted": planted("alembic version")},
        )
        await session.commit()
    try:
        with capture_logs() as ready_logs:
            assert (await client.get("/health/ready")).status_code == 503
    finally:
        async with _session(real) as session:
            await session.execute(
                text("DELETE FROM alembic_version WHERE version_num = :planted"),
                {"planted": planted.values["alembic version"]},
            )
            await session.commit()
    login = f"{planted('user')}:{planted('password')}"
    monkeypatch.setenv("DATABASE_URL", _at(real, _port(real), login))
    monkeypatch.delenv("DATABASE_URL_APP", raising=False)
    monkeypatch.setenv("REDIS_URL", _at(redis_url(), _port(redis_url()), login))
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / planted("path")))
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    broken = tmp_path / planted("cache path")
    (broken / "db" / "metadata.json").mkdir(parents=True)
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(broken))
    monkeypatch.setattr(readiness, "_clients", type(readiness._clients)())
    with capture_logs() as logs:
        for path in ("/v1/admin/health", "/v1/admin/disk", "/v1/admin/trivy/health"):
            await client.get(path, headers=headers)
        await client.get("/health/ready")
        assert health._probe_gate_verdict_repost().status == "down"
        async with _session() as session:
            with contextlib.suppress(Exception):
                await disk._probe_postgres(session)
            assert (await check_schema_readiness(session)).exception is not None
    events = {entry["event"] for entry in (*ready_logs, *logs)}
    assert {
        "admin.health.postgres_failed",
        "admin.health.redis_failed",
        "admin.health.gate_verdict_repost_failed",
        "admin.disk.probe_failed",
        "admin.disk.postgres_probe_failed",
        "admin.disk.redis_probe_failed",
        "readiness.schema_behind_head",
        "readiness.db_revision_failed",
        "readiness.redis_degraded",
        "trivy_db_metadata_unreadable",
    } <= events
    assert planted.found_in(repr(ready_logs) + repr(logs)) == []


async def test_the_log_has_the_code_of_a_database_error(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``DBAPIError`` alone does not tell a wrong password from a missing table."""
    real = database_url()
    login = f"{Planted()('user')}:wrong"
    monkeypatch.setenv("DATABASE_URL", _at(real, _port(real), login))
    monkeypatch.delenv("DATABASE_URL_APP", raising=False)
    with capture_logs() as logs:
        await health.get_system_health()
        async with _session() as session:
            await check_schema_readiness(session)
    codes = {entry["event"]: entry.get("sqlstate") for entry in logs}
    # invalid_password, or invalid_authorization_specification
    assert codes["admin.health.postgres_failed"] in ("28P01", "28000")
    assert codes["readiness.db_revision_failed"] in ("28P01", "28000")


async def test_a_database_that_goes_silent_before_the_commit(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, headers = await _super_admin()
    (await client.get("/v1/admin/disk", headers=headers)).raise_for_status()
    record = service.record_export
    with stalling_proxy("127.0.0.1", _port(database_url())) as proxy:

        async def _then_silent(*args: Any) -> None:
            proxy.stalled = True
            await record(*args)

        monkeypatch.setattr(service, "record_export", _then_silent)
        monkeypatch.setenv("DATABASE_URL", _at(database_url(), proxy.port))
        monkeypatch.delenv("DATABASE_URL_APP", raising=False)
        with _within(service.TOTAL_SECONDS):
            response = await client.get(PATH, headers=headers)
        _refused(response, 503, "diagnostics-not-recorded")
        # Nothing is left waiting on the silent server.
        assert await asyncio.to_thread(proxy.wait_until_empty)


async def test_a_vulnerability_database_that_hangs(
    client: AsyncClient, tmp_path: Path
) -> None:
    """A named pipe nobody writes to: opening it waits, as a dead mount does."""
    _, headers = await _super_admin()
    (tmp_path / "db").mkdir()
    pipe = tmp_path / "db" / "metadata.json"
    os.mkfifo(pipe)
    try:
        with _within(service.TOTAL_SECONDS):
            document = _document(await client.get(PATH, headers=headers))
    finally:
        # Lets the waiting threads go.
        for _ in range(3):
            with contextlib.suppress(OSError):
                os.close(os.open(pipe, os.O_WRONLY | os.O_NONBLOCK))
            await asyncio.sleep(0.1)
    assert document["vulnerability_database"] == {"failure": "timeout", "data": None}
    # The rematch asks for the same file, and judges without it.
    assert _component(document, "vulnerability_rematch")["failure"] is None
    assert document["incomplete_sections"] == ["vulnerability_database"]


@pytest.mark.parametrize(
    ("written", "failure"),
    [
        (None, None),
        ('{"UpdatedAt": "2026-12-2', "error"),
        ("[]", "error"),
        ('{"UpdatedAt": "yesterday"}', "error"),
        (
            '{"UpdatedAt": "2026-12-20T00:00:00Z", "DownloadedAt": "0001-01-01T00:00:00Z"}',
            "error",
        ),
        ('{"UpdatedAt": "2026-12-20T00:00:00Z"}', None),
    ],
    ids=["never downloaded", "cut short", "not an object", "no time", "unfinished", "good"],
)
async def test_a_damaged_vulnerability_database_is_not_a_missing_one(
    client: AsyncClient, tmp_path: Path, written: str | None, failure: str | None
) -> None:
    _, headers = await _super_admin()
    if written is not None:
        (tmp_path / "db").mkdir()
        (tmp_path / "db" / "metadata.json").write_text(written)
    database = _document(await client.get(PATH, headers=headers))["vulnerability_database"]
    assert database["failure"] == failure
    if written is None:
        assert database["data"]["freshness"] == "unknown"


@pytest.fixture
def hung_volume(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[threading.Event]:
    """``statvfs`` on the workspace waits until the event is set."""
    release = threading.Event()
    real = shutil.disk_usage

    def _usage(path: Any) -> Any:
        if str(path) == str(tmp_path / "workspace"):
            release.wait(60)
        return real(path)

    (tmp_path / "workspace").mkdir()
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setattr(shutil, "disk_usage", _usage)
    yield release
    release.set()


@pytest.mark.usefixtures("hung_volume")
async def test_a_volume_that_hangs_costs_only_itself(client: AsyncClient) -> None:
    _, headers = await _super_admin()
    with _within(service.TOTAL_SECONDS):
        document = _document(await client.get(PATH, headers=headers))
    failed = [volume["name"] for volume in document["disk"] if volume["failure"] == "timeout"]
    assert failed == ["workspace"]
    assert document["incomplete_sections"] == ["disk"]


async def test_an_unexpected_error_says_nothing_of_itself(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    user, headers = await _super_admin()
    planted = Planted()
    message = planted("message")

    def _breaks(*_: Any) -> Any:
        raise RuntimeError(message)

    monkeypatch.setattr(service, "_incomplete", _breaks)
    with capture_logs() as logs:
        response = await client.get(PATH, headers=headers)
    _refused(response, 500, "diagnostics-failed")
    printed = capfd.readouterr()
    assert planted.found_in(response.text + repr(logs) + printed.out + printed.err) == []
    assert "scripts.diagnostics" in response.json()["detail"]
    assert await _audit_rows(user) == []
    assert service._making is False


# ---------------------------------------------------------------------------
# One at a time
# ---------------------------------------------------------------------------


async def _until(condition: Callable[[], bool]) -> None:
    end = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < end
        await asyncio.sleep(0.01)


async def test_a_second_one_is_told_to_wait(
    client: AsyncClient, hung_volume: threading.Event
) -> None:
    user, headers = await _super_admin()
    planted = Planted()
    first = asyncio.create_task(client.get(PATH, headers=headers))
    await _until(lambda: service._making)
    with capture_logs() as logs:
        second = await client.get(
            PATH, headers=headers | {"User-Agent": planted("user agent")}
        )
    _refused(second, 429, "diagnostics-busy")
    assert second.headers["retry-after"] == "20"
    assert planted.found_in(second.text + repr(dict(second.headers)) + repr(logs)) == []

    hung_volume.set()
    _document(await first)
    _document(await client.get(PATH, headers=headers))
    assert len(await _audit_rows(user)) == 2


@pytest.mark.usefixtures("hung_volume")
async def test_leaving_gives_the_place_back() -> None:
    user, _ = await _super_admin()
    leaving = asyncio.create_task(service.export(user.id))
    await _until(lambda: service._making)
    leaving.cancel()
    with pytest.raises(asyncio.CancelledError):
        await leaving
    assert service._making is False
    assert await _audit_rows(user) == []


# ---------------------------------------------------------------------------
# On the server
# ---------------------------------------------------------------------------


def _command(**env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "scripts.diagnostics"],
        cwd=BACKEND,
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )


async def _rows_of_this_kind() -> int:
    async with _session() as session:
        return int(
            await session.scalar(
                select(func.count()).where(AuditLog.action == "diagnostics.exported")
            )
            or 0
        )


async def test_the_command_prints_the_same_file(client: AsyncClient) -> None:
    _, headers = await _super_admin()
    sent = _document(await client.get(PATH, headers=headers))
    recorded = await _rows_of_this_kind()
    ran = await asyncio.to_thread(_command)
    assert (ran.returncode, ran.stderr) == (0, "")
    printed = json.loads(ran.stdout)
    assert list(disagreements(printed, SCHEMA)) == []
    assert printed["incomplete_sections"] == []

    def steady(document: dict[str, Any]) -> dict[str, Any]:
        return {name: document[name] for name in ("versions", "queues", "settings", "scale")}

    assert steady(printed) == steady(sent)
    assert await _rows_of_this_kind() == recorded


async def test_the_command_works_with_every_store_down() -> None:
    planted = Planted()
    port = _closed_port()
    login = f"{planted('user')}:{planted('password')}@127.0.0.1:{port}"
    ran = await asyncio.to_thread(
        _command,
        DATABASE_URL=f"postgresql+asyncpg://{login}/{planted('database')}",
        DATABASE_URL_APP="",
        REDIS_URL=f"redis://{planted('redis user')}:{planted('redis password')}@127.0.0.1:{port}/0",
        SECRET_KEY=planted("secret key", 40),
        SCAN_ENGINE=planted("engine"),
        LOG_LEVEL=planted("log level"),
        TRUSTEDOSS_COMMIT=planted("commit"),
        WORKSPACE_HOST_PATH=f"/{planted('path')}",
    )
    assert ran.returncode == 0, ran.stderr
    document = json.loads(ran.stdout)
    assert list(disagreements(document, SCHEMA)) == []
    assert _component(document, "postgres")["failure"] == "refused"
    assert _component(document, "redis")["failure"] == "refused"
    assert document["versions"]["code_migration"]["data"] == list(compute_expected_heads())
    assert document["settings"]["failure"] is None
    assert _volume(document, "root_fs")["failure"] is None
    assert "Could not be read in full: versions, health" in ran.stderr
    assert planted.found_in(ran.stdout + ran.stderr) == []


@pytest.mark.parametrize("host", ["silent", "unknown"])
async def test_the_command_with_a_database_that_cannot_be_reached(host: str) -> None:
    planted = Planted()
    with stalling_proxy("127.0.0.1", _port(database_url())) as proxy:
        proxy.stalled = True
        url = _at(database_url(), proxy.port, f"{planted('user')}:{planted('password')}")
        if host == "unknown":
            url = f"postgresql+asyncpg://u:p@{planted('host')}.invalid/db"
        with _within(service.TOTAL_SECONDS + 10):  # starting Python included
            ran = await asyncio.to_thread(_command, DATABASE_URL=url, DATABASE_URL_APP="")
    assert ran.returncode == 0, ran.stderr
    document = json.loads(ran.stdout)
    assert _component(document, "postgres")["failure"] == (
        "timeout" if host == "silent" else "unresolved"
    )
    assert document["queues"]["failure"] is None
    assert planted.found_in(ran.stdout + ran.stderr) == []


async def test_the_command_with_a_setting_the_worker_refuses() -> None:
    """The schedule cannot be built then, and the backend does not start."""
    word = Planted()
    ran = await asyncio.to_thread(_command, SCAN_SOFT_TIME_LIMIT_SECONDS=word("limit"))
    assert ran.returncode == 0, ran.stderr
    document = json.loads(ran.stdout)
    [soft] = [
        row
        for row in document["settings"]["data"]["numbers"]
        if row["name"] == "SCAN_SOFT_TIME_LIMIT_SECONDS"
    ]
    assert soft["state"] == "invalid"
    assert not _FROM_THE_DATABASE & set(document["incomplete_sections"])
    assert word.found_in(ran.stdout + ran.stderr) == []


def test_the_limits_add_up() -> None:
    """The screen waits longer than this, and says so in its own test."""
    assert service.TOTAL_SECONDS == 20
    assert service.DATABASE_TOTAL_SECONDS + 2 < service.COLLECT_SECONDS
