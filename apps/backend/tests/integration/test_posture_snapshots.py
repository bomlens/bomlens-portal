# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Daily posture snapshots on PostgreSQL (stage 5, unit 5-02).

Real tasks, services and routes; assertions read committed rows through a
session that did not write them (hardening rule 6). What it pins, one test
or more per done criterion of the unit:

* a row equals what ``GET /v1/dashboard/devsecops`` and
  ``GET /v1/projects/{id}/findings`` answer at the same moment, and the
  numbers a person counts by hand from the scene;
* ``day`` is the UTC date, on both sides of midnight;
* the first success of a day stays: a later failure, and a later success,
  replace nothing;
* a failed row is measured again the same day and becomes ``measured``; a
  past day is never written, failed or missing;
* the switch off writes no row and the task reads nothing;
* archive, restore and group delete (rule 5): an archived project gets no
  row from that day, a restored one gets them again, and deleting the group
  keeps the rows and marks them in the delete's transaction;
* retention removes only the days past the setting, and refuses a value
  under the minimum;
* the two writes that run with the switch off (group delete mark, retention)
  change nothing on a portal where it was never on;
* races: an archive and group delete during a measurement never leave an
  unmarked row, a scan landing during one is in all values or none, and the
  counts use the day of ``measured_at``.

The beat measures every live project of the database. Tests that run the
sweep directly narrow its list to their own projects by wrapping the real
query, so the query still runs; the task test runs it unwrapped.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta, timezone
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker

from core.db import sync_session_scope
from models import (
    AuditLog,
    FindingException,
    PostureDailySnapshot,
    Project,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
    Team,
    User,
)
from models.security_check_vocab import CHECK_TYPE_VALUES
from services import posture_snapshot_service as snapshots
from services import security_finding_sla as sla
from services.posture_snapshot_service import Measurement, record_statement, run_snapshot_sweep
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)
from tests._security_check_upload import jwt_for, seed_run, update_row

pytestmark = pytest.mark.integration

DASHBOARD = "/v1/dashboard/devsecops"
S = PostureDailySnapshot


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("POSTURE_SNAPSHOTS_ENABLED", "true")
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.delenv("POSTURE_SNAPSHOT_RETENTION_DAYS", raising=False)
    for check in CHECK_TYPE_VALUES:
        for severity in sla.SLA_SEVERITIES:
            monkeypatch.delenv(
                f"SECURITY_FINDING_SLA_DAYS_{check.upper()}_{severity.upper()}", raising=False
            )


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def engine_of(factory: async_sessionmaker[Any]) -> AsyncEngine:
    bind = factory.kw["bind"]
    assert isinstance(bind, AsyncEngine)
    return bind


def auth(user: User) -> dict[str, str]:
    return {"authorization": f"Bearer {jwt_for(user)}"}


def today() -> date:
    return datetime.now(tz=UTC).date()


def at(day: date, hour: int = 12, minute: int = 0, second: int = 0) -> datetime:
    return datetime.combine(day, time(hour, minute, second), tzinfo=UTC)


def fixed(moment: datetime) -> Callable[[], datetime]:
    return lambda: moment


def only(monkeypatch: pytest.MonkeyPatch, *project_ids: uuid.UUID) -> None:
    """Narrow the sweep to these projects; the real query still runs."""
    real = snapshots._due_projects
    wanted = set(project_ids)

    async def narrowed(session: Any, day: date) -> list[tuple[uuid.UUID, uuid.UUID]]:
        return [row for row in await real(session, day) if row[0] in wanted]

    monkeypatch.setattr(snapshots, "_due_projects", narrowed)


def rows_of(project_id: uuid.UUID) -> list[PostureDailySnapshot]:
    with sync_session_scope() as s:
        found = list(s.execute(select_rows(project_id)).scalars())
        s.expunge_all()
        return found


def select_rows(project_id: uuid.UUID) -> Any:
    return sa.select(S).where(S.project_id == project_id).order_by(S.day)


def row_of(project_id: uuid.UUID, day: date) -> PostureDailySnapshot:
    [row] = [r for r in rows_of(project_id) if r.day == day]
    return row


@dataclass
class Scene:
    group: Team
    project_id: uuid.UUID
    admin: User
    developer: User


async def scene(factory: async_sessionmaker[Any]) -> Scene:
    async with factory() as s:
        org = await make_organization(s)
        group = await make_team(s, organization=org)
        admin = await make_user(s)
        developer = await make_user(s)
        await make_membership(s, user=admin, team=group, role="group_admin")
        await make_membership(s, user=developer, team=group, role="developer")
        project = await make_project(s, team=group)
        await s.commit()
    return Scene(group=group, project_id=project.id, admin=admin, developer=developer)


async def run(
    factory: async_sessionmaker[Any], project_id: uuid.UUID, check_type: str, ok: bool
) -> uuid.UUID:
    run_id = await seed_run(
        factory,
        project_id=project_id,
        principal=uuid.uuid4(),
        run_key=None,
        status="completed" if ok else "failed",
    )
    await update_row(
        factory,
        SecurityCheckRun,
        run_id,
        check_type=check_type,
        received_at=datetime.now(tz=UTC) - timedelta(hours=1),
    )
    return run_id


async def finding(
    factory: async_sessionmaker[Any],
    project_id: uuid.UUID,
    *,
    check_type: str,
    severity: str,
    status: str | None,
    **values: Any,
) -> uuid.UUID:
    now = datetime.now(tz=UTC)
    start = now - timedelta(days=3)
    async with factory() as s:
        columns: dict[str, Any] = {
            "first_seen_baseline_at": start,
            "last_seen_baseline_at": start,
            "first_detected_at": start,
            "sla_started_at": start,
            "resolved_at": now if status == "fixed" else None,
            **values,
        }
        row = SecurityFinding(
            project_id=project_id,
            check_type=check_type,
            fingerprint=uuid.uuid4().hex * 2,
            fingerprint_version=1,
            tool_family="semgrep",
            rule_id=f"r-{uuid.uuid4().hex[:6]}",
            location_uri="src/a.py",
            fingerprint_basis="resource",
            severity=severity,
            first_seen_at=start,
            last_seen_at=now,
            status=status,
            **columns,
        )
        s.add(row)
        await s.commit()
        return row.id


async def hold(
    factory: async_sessionmaker[Any], project_id: uuid.UUID, finding_id: uuid.UUID
) -> None:
    """An open drop hold on the finding's only target, as a judgment leaves it."""
    run_id = await run(factory, project_id, "sast", True)
    async with factory() as s:
        unit = SecurityCheckUnit(
            project_id=project_id,
            check_type="sast",
            current_run_id=run_id,
            tool_family="semgrep",
            scan_target=f"source:{run_id.hex[:12]}",
        )
        s.add(unit)
        await s.flush()
        held = SecurityFindingHold(
            project_id=project_id,
            check_type="sast",
            unit_id=unit.id,
            run_id=run_id,
            reason="drop",
            finding_count=1,
        )
        s.add(held)
        await s.flush()
        s.add(
            SecurityFindingTarget(
                finding_id=finding_id,
                unit_id=unit.id,
                project_id=project_id,
                check_type="sast",
                state="held",
                hold_reason="drop",
                hold_id=held.id,
            )
        )
        await s.commit()


async def except_(
    factory: async_sessionmaker[Any],
    scene_: Scene,
    finding_id: uuid.UUID,
    check_type: str,
    *,
    pauses_sla: bool = False,
    expires_on: date | None = None,
) -> None:
    async with factory() as s:
        exception = FindingException(
            scope_kind="finding",
            project_id=scene_.project_id,
            check_type=check_type,
            security_finding_id=finding_id,
            justification="Compensated by the input validation in front of it",
            decision_kind="accept",
            requested_by_user_id=scene_.developer.id,
            approver_user_id=scene_.admin.id,
            status="approved",
            approved_at=datetime.now(tz=UTC),
            pauses_sla=pauses_sla,
            expires_on=today() + timedelta(days=9),
        )
        s.add(exception)
        await s.commit()
        exception_id = exception.id
    if expires_on is not None:
        # Requested and approved earlier, so an expiry in the past is valid.
        earlier = datetime.combine(expires_on, time(), tzinfo=UTC) - timedelta(days=2)
        await update_row(
            factory,
            FindingException,
            exception_id,
            requested_at=earlier,
            approved_at=earlier,
            expires_on=expires_on,
        )
    await update_row(factory, SecurityFinding, finding_id, active_exception_id=exception_id)


async def populated(factory: async_sessionmaker[Any]) -> Scene:
    """A project whose numbers differ on every axis the row records.

    Gates: secret detection and SCA succeeded (level 2), IaC failed, SAST
    succeeded (it also holds the hold's run), the others never ran.

    Findings, counted by hand:

    ========================  =====  =======  ====  ========
    finding                   open   overdue  held  excepted
    ========================  =====  =======  ====  ========
    sast high new             yes
    sast critical new, late   yes    yes
    sast medium new, held     yes           yes
    sast low new, excepted    yes                   yes
    sast medium new, late,
      excepted, clock paused  yes                   yes
    sast high fixed, late
    sca low suppressed        yes
    sca medium suppressed,
      resolved
    secret critical
      false_positive
    iac info analyzing        yes
    ========================  =====  =======  ====  ========
    """
    scene_ = await scene(factory)
    pid = scene_.project_id
    await run(factory, pid, "secret_detection", True)
    await run(factory, pid, "sca", True)
    await run(factory, pid, "iac", False)
    await finding(factory, pid, check_type="sast", severity="high", status="new")
    await finding(
        factory,
        pid,
        check_type="sast",
        severity="critical",
        status="new",
        due_on=today() - timedelta(days=2),
    )
    held_id = await finding(factory, pid, check_type="sast", severity="medium", status="new")
    await hold(factory, pid, held_id)
    excepted_id = await finding(factory, pid, check_type="sast", severity="low", status="new")
    await except_(factory, scene_, excepted_id, "sast")
    paused_id = await finding(
        factory,
        pid,
        check_type="sast",
        severity="medium",
        status="new",
        due_on=today() - timedelta(days=1),
    )
    await except_(factory, scene_, paused_id, "sast", pauses_sla=True)
    await finding(
        factory,
        pid,
        check_type="sast",
        severity="high",
        status="fixed",
        due_on=today() - timedelta(days=5),
    )
    await finding(factory, pid, check_type="sca", severity="low", status="suppressed")
    await finding(
        factory,
        pid,
        check_type="sca",
        severity="medium",
        status="suppressed",
        resolved_at=datetime.now(tz=UTC),
    )
    await finding(
        factory, pid, check_type="secret_detection", severity="critical", status="false_positive"
    )
    await finding(factory, pid, check_type="iac", severity="info", status="analyzing")
    return scene_


# ---------------------------------------------------------------------------
# What a row holds
# ---------------------------------------------------------------------------


async def _list_all(client: AsyncClient, user: User, project_id: uuid.UUID) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    cursor: str | None = None
    while True:
        params: dict[str, Any] = {"limit": 100}
        if cursor is not None:
            params["cursor"] = cursor
        response = await client.get(
            f"/v1/projects/{project_id}/findings", params=params, headers=auth(user)
        )
        assert response.status_code == 200, response.text
        body = response.json()
        items += body["items"]
        cursor = body["next_cursor"]
        if cursor is None:
            return items


def _by_gate(items: list[dict[str, Any]], keep: Callable[[dict[str, Any]], bool]) -> Any:
    out: dict[str, dict[str, int]] = {}
    for item in items:
        if keep(item):
            gate = out.setdefault(item["check_type"], {})
            gate[item["severity"]] = gate.get(item["severity"], 0) + 1
    return out


async def test_the_task_writes_what_the_dashboard_and_the_list_answer(
    client: AsyncClient, db_factory: async_sessionmaker[Any]
) -> None:
    """Runs the Celery task itself (rule 6), unnarrowed, then reads the two
    routes at the same moment and compares field by field. The hand counts
    of :func:`populated` are the second oracle: a row and a route that
    agreed on a wrong number would still fail here."""
    scene_ = await populated(db_factory)
    from tasks.posture_snapshot import posture_snapshot_task

    result = await asyncio.to_thread(posture_snapshot_task.run)
    assert result["enabled"] is True and result["measured"] >= 1, result
    row = row_of(scene_.project_id, today())

    dashboard = (await client.get(DASHBOARD, headers=auth(scene_.admin))).json()
    [shown] = [
        p
        for team in dashboard["teams"]
        for p in team["projects"]
        if p["project_id"] == str(scene_.project_id)
    ]
    assert row.state == "measured"
    assert row.group_id == scene_.group.id
    assert row.maturity_level == shown["maturity"]["level"] == 2
    assert row.check_states == {c["check_type"]: c["state"] for c in shown["cells"]}
    assert row.check_states == {
        "secret_detection": "covered",
        "sast": "covered",
        "sca": "covered",
        "container": "never",
        "iac": "failed",
        "dast": "never",
    }

    items = await _list_all(client, scene_.admin, scene_.project_id)
    listed_open = _by_gate(
        items, lambda i: sla.is_open(i["check_type"], i["status"], i["resolved_at"])
    )
    assert (
        row.open_counts
        == listed_open
        == {
            "sast": {"critical": 1, "high": 1, "medium": 2, "low": 1},
            "sca": {"low": 1},
            "iac": {"info": 1},
        }
    )
    assert (
        row.overdue_counts == _by_gate(items, lambda i: i["overdue"]) == {"sast": {"critical": 1}}
    )
    assert row.held_counts == _by_gate(items, lambda i: i["held"]) == {"sast": {"medium": 1}}
    assert (
        row.exception_counts
        == _by_gate(items, lambda i: i["active_exception_id"] is not None)
        == {"sast": {"low": 1, "medium": 1}}
    )
    # The list filters a person uses give the same numbers.
    for param, column in (
        ({"sla": "overdue"}, row.overdue_counts),
        ({"held": "true"}, row.held_counts),
        ({"excepted": "true"}, row.exception_counts),
    ):
        response = await client.get(
            f"/v1/projects/{scene_.project_id}/findings",
            params={**param, "limit": 100},
            headers=auth(scene_.admin),
        )
        assert response.status_code == 200, response.text
        assert _by_gate(response.json()["items"], lambda _i: True) == column, param
    assert row.catalog_version == 1 and row.schema_version == 1
    assert row.project_deleted_at is None
    assert row.measured_at.date() == row.day


async def test_an_empty_project_is_measured_with_empty_counts(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """No finding is zero everywhere, not a missing value: the row is
    ``measured`` with empty objects, which a failed row never has."""
    scene_ = await scene(db_factory)
    only(monkeypatch, scene_.project_id)
    await run_snapshot_sweep(engine_of(db_factory))
    row = row_of(scene_.project_id, today())
    assert row.state == "measured" and row.maturity_level == 1
    assert row.open_counts == row.overdue_counts == row.held_counts == {}
    assert row.exception_counts == {}
    assert set(row.check_states or {}) == set(CHECK_TYPE_VALUES)


# ---------------------------------------------------------------------------
# The day
# ---------------------------------------------------------------------------


def test_the_day_is_the_utc_date() -> None:
    d = date(2026, 12, 22)
    assert snapshots.utc_day(at(d, 23, 59, 59) + timedelta(microseconds=999_999)) == d
    assert snapshots.utc_day(at(d + timedelta(days=1), 0, 0, 0)) == d + timedelta(days=1)
    seoul = timezone(timedelta(hours=9))
    # 08:59 in Seoul on the 23rd is 23:59 UTC on the 22nd.
    assert snapshots.utc_day(datetime(2026, 12, 23, 8, 59, tzinfo=seoul)) == d
    assert snapshots.utc_day(datetime(2026, 12, 23, 9, 0, tzinfo=seoul)) == d + timedelta(days=1)
    with pytest.raises(ValueError):
        snapshots.utc_day(datetime(2026, 12, 22, 12, 0))


async def test_runs_on_both_sides_of_midnight_write_two_days(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    scene_ = await scene(db_factory)
    only(monkeypatch, scene_.project_id)
    engine = engine_of(db_factory)
    day = today() - timedelta(days=5)
    late = at(day, 23, 59, 59)
    await run_snapshot_sweep(engine, clock=fixed(late))
    await run_snapshot_sweep(engine, clock=fixed(late + timedelta(seconds=1)))
    rows = rows_of(scene_.project_id)
    assert [(r.day, r.measured_at) for r in rows] == [
        (day, late),
        (day + timedelta(days=1), late + timedelta(seconds=1)),
    ]


async def test_one_run_across_midnight_counts_each_project_at_its_own_day(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run that starts at 23:59:59 UTC yesterday and reaches the second
    project after midnight. Each project has a finding due yesterday and an
    exception whose last day is yesterday: still on time and still excepted
    on the first project's day, overdue and no longer excepted on the
    second's. The counts follow ``measured_at``, not the clock of the
    process, which is already today for both."""
    first = await scene(db_factory)
    second = await scene(db_factory)
    day = today() - timedelta(days=1)
    for scene_ in (first, second):
        pid = scene_.project_id
        await finding(db_factory, pid, check_type="sast", severity="high", status="new", due_on=day)
        excepted = await finding(db_factory, pid, check_type="sast", severity="low", status="new")
        await except_(db_factory, scene_, excepted, "sast", expires_on=day)
    only(monkeypatch, first.project_id, second.project_id)
    moments = iter([at(day, 23, 59, 58), at(day, 23, 59, 59), at(today(), 0, 0, 1)])
    await run_snapshot_sweep(engine_of(db_factory), clock=lambda: next(moments))
    before, after = sorted([first.project_id, second.project_id])
    [late] = rows_of(before)
    [early] = rows_of(after)
    assert (late.day, early.day) == (day, today())
    assert late.overdue_counts == {}
    assert late.exception_counts == {"sast": {"low": 1}}
    assert early.overdue_counts == {"sast": {"high": 1}}
    assert early.exception_counts == {}
    assert late.open_counts == early.open_counts == {"sast": {"high": 1, "low": 1}}


async def test_the_table_refuses_a_day_that_is_not_the_utc_date(
    db_factory: async_sessionmaker[Any],
) -> None:
    scene_ = await scene(db_factory)
    seoul_morning = datetime(2026, 12, 23, 8, 0, tzinfo=timezone(timedelta(hours=9)))
    async with db_factory() as s:
        with pytest.raises(IntegrityError, match="ck_posture_daily_snapshots_day_is_utc"):
            await s.execute(
                sa.insert(S).values(
                    project_id=scene_.project_id,
                    day=date(2026, 12, 23),
                    group_id=scene_.group.id,
                    measured_at=seoul_morning,
                    state="failed",
                    schema_version=1,
                )
            )


# ---------------------------------------------------------------------------
# First success stays; failures are retried the same day
# ---------------------------------------------------------------------------


def _measurement(level: int, marker: int) -> Measurement:
    return Measurement(
        maturity_level=level,
        check_states=dict.fromkeys(CHECK_TYPE_VALUES, "never"),
        open_counts={"sast": {"high": marker}},
        overdue_counts={},
        held_counts={},
        exception_counts={},
        catalog_version=1,
    )


async def _write(
    factory: async_sessionmaker[Any],
    scene_: Scene,
    moment: datetime,
    measurement: Measurement | None,
) -> None:
    async with factory() as s:
        await s.execute(
            record_statement(
                project_id=scene_.project_id,
                group_id=scene_.group.id,
                measured_at=moment,
                measurement=measurement,
            )
        )
        await s.commit()


async def test_the_statement_never_replaces_a_success(
    db_factory: async_sessionmaker[Any],
) -> None:
    """The write's own rule, without the sweep's skip in front of it: a
    later failure and a later success of the same day leave the first
    success as it was."""
    scene_ = await scene(db_factory)
    day = today() - timedelta(days=3)
    first = at(day, 1)
    await _write(db_factory, scene_, first, _measurement(2, 7))
    await _write(db_factory, scene_, at(day, 2), None)
    await _write(db_factory, scene_, at(day, 3), _measurement(3, 9))
    row = row_of(scene_.project_id, day)
    assert (row.state, row.measured_at, row.maturity_level) == ("measured", first, 2)
    assert row.open_counts == {"sast": {"high": 7}}


def test_the_statements_carry_the_day_s_rules() -> None:
    """The rules in the SQL itself. A failure that tried to replace a row
    would also be refused by ``ck_posture_daily_snapshots_failed_has_no_values``;
    this holds the statement to the rule without that CHECK behind it."""
    from sqlalchemy.dialects import postgresql

    def sql(measurement: Measurement | None) -> str:
        statement = record_statement(
            project_id=uuid.uuid4(),
            group_id=uuid.uuid4(),
            measured_at=datetime.now(tz=UTC),
            measurement=measurement,
        )
        return " ".join(str(statement.compile(dialect=postgresql.dialect())).split())

    assert sql(None).endswith("ON CONFLICT (project_id, day) DO NOTHING")
    measured = sql(_measurement(1, 1))
    assert "ON CONFLICT (project_id, day) DO UPDATE SET" in measured
    assert measured.endswith("WHERE posture_daily_snapshots.state = %(state_1)s")


async def test_the_statement_replaces_a_failure_with_a_success_only(
    db_factory: async_sessionmaker[Any],
) -> None:
    scene_ = await scene(db_factory)
    day = today() - timedelta(days=3)
    await _write(db_factory, scene_, at(day, 1), None)
    await _write(db_factory, scene_, at(day, 2), None)
    row = row_of(scene_.project_id, day)
    assert (row.state, row.measured_at) == ("failed", at(day, 1))
    assert row.open_counts is None and row.maturity_level is None
    await _write(db_factory, scene_, at(day, 3), _measurement(2, 4))
    row = row_of(scene_.project_id, day)
    assert (row.state, row.measured_at, row.open_counts) == (
        "measured",
        at(day, 3),
        {"sast": {"high": 4}},
    )


async def test_a_measured_project_is_not_read_again_that_day(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The sweep's skip on its own: after the day's success a later run does
    not measure the project at all."""
    scene_ = await scene(db_factory)
    only(monkeypatch, scene_.project_id)
    engine = engine_of(db_factory)
    day = today() - timedelta(days=2)
    first = await run_snapshot_sweep(engine, clock=fixed(at(day, 1)))
    assert first.measured == 1
    calls: list[uuid.UUID] = []
    real = snapshots.measure_project

    async def counted(session: Any, project_id: uuid.UUID, *, now: datetime) -> Measurement:
        calls.append(project_id)
        return await real(session, project_id, now=now)

    monkeypatch.setattr(snapshots, "measure_project", counted)
    again = await run_snapshot_sweep(engine, clock=fixed(at(day, 5)))
    assert (again.measured, calls) == (0, [])
    assert row_of(scene_.project_id, day).measured_at == at(day, 1)


def _failing_for(monkeypatch: pytest.MonkeyPatch, project_id: uuid.UUID) -> None:
    real = snapshots.measure_project

    async def broken(session: Any, pid: uuid.UUID, *, now: datetime) -> Measurement:
        if pid == project_id:
            raise RuntimeError("coverage read failed")
        return await real(session, pid, now=now)

    monkeypatch.setattr(snapshots, "measure_project", broken)


async def test_a_failure_is_retried_the_same_day_and_past_days_stay(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Yesterday failed and today failed once; today's next run measures it.
    Yesterday stays failed: the sweep writes only the day it runs on. The
    day before that had no run and still has no row."""
    scene_ = await scene(db_factory)
    other = await scene(db_factory)
    only(monkeypatch, scene_.project_id, other.project_id)
    engine = engine_of(db_factory)
    day = today() - timedelta(days=1)
    with monkeypatch.context() as broken:
        _failing_for(broken, scene_.project_id)
        yesterday = await run_snapshot_sweep(engine, clock=fixed(at(day, 9)))
        morning = await run_snapshot_sweep(engine, clock=fixed(at(today(), 0, 48)))
        again = await run_snapshot_sweep(engine, clock=fixed(at(today(), 0, 58)))
    # One project failing does not stop the other.
    assert (yesterday.failed, yesterday.measured) == (1, 1)
    assert (morning.failed, morning.measured) == (1, 1)
    # Failing again on a day that is already failed changes no row.
    assert (again.failed, again.unchanged, again.measured) == (0, 1, 0)
    assert again.failed_project_ids == [str(scene_.project_id)]
    assert row_of(scene_.project_id, today()).measured_at == at(today(), 0, 48)
    assert row_of(scene_.project_id, today()).state == "failed"
    noon = await run_snapshot_sweep(engine, clock=fixed(at(today(), 1, 48)))
    assert (noon.measured, noon.failed) == (1, 0)
    rows = {r.day: r for r in rows_of(scene_.project_id)}
    assert set(rows) == {day, today()}
    assert rows[day].state == "failed" and rows[day].open_counts is None
    assert rows[today()].state == "measured" and rows[today()].open_counts == {}
    assert rows[today()].measured_at == at(today(), 1, 48)


async def test_a_failed_row_that_cannot_be_written_is_counted(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    scene_ = await scene(db_factory)
    only(monkeypatch, scene_.project_id)
    _failing_for(monkeypatch, scene_.project_id)
    real = snapshots.record_statement

    def refuse(**kwargs: Any) -> Any:
        if kwargs["measurement"] is None:
            raise RuntimeError("database gone")
        return real(**kwargs)

    monkeypatch.setattr(snapshots, "record_statement", refuse)
    summary = await run_snapshot_sweep(engine_of(db_factory))
    assert (summary.failed, summary.unrecorded) == (1, 1)
    assert rows_of(scene_.project_id) == []


async def test_the_budget_leaves_the_rest_to_the_next_run(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    first = await scene(db_factory)
    second = await scene(db_factory)
    only(monkeypatch, first.project_id, second.project_id)
    engine = engine_of(db_factory)
    stopped = await run_snapshot_sweep(engine, budget_seconds=-1)
    assert (stopped.measured, stopped.remaining) == (0, 2)
    assert rows_of(first.project_id) == rows_of(second.project_id) == []
    done = await run_snapshot_sweep(engine)
    assert (done.measured, done.remaining) == (2, 0)


# ---------------------------------------------------------------------------
# The switch
# ---------------------------------------------------------------------------


async def test_off_the_sweep_reads_and_writes_nothing(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The service's own check, with the task's in front of it removed."""
    scene_ = await scene(db_factory)
    monkeypatch.setenv("POSTURE_SNAPSHOTS_ENABLED", "false")

    async def must_not_run(*_: Any, **__: Any) -> Any:
        raise AssertionError("read while the switch is off")

    monkeypatch.setattr(snapshots, "_due_projects", must_not_run)
    summary = await run_snapshot_sweep(engine_of(db_factory))
    assert summary.as_dict() == {"enabled": False, "skipped_reason": "disabled"}
    assert rows_of(scene_.project_id) == []


@pytest.mark.parametrize("value", ["false", "", "0", "off", "no", "enabled"])
async def test_off_the_task_returns_before_it_builds_an_engine(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    scene_ = await scene(db_factory)
    monkeypatch.setenv("POSTURE_SNAPSHOTS_ENABLED", value)
    import tasks.posture_snapshot as task_module

    def no_engine() -> Any:
        raise AssertionError("engine built while the switch is off")

    monkeypatch.setattr(task_module, "build_engine", no_engine)
    with sync_session_scope() as s:
        before = s.scalar(sa.select(sa.func.count()).select_from(S))
    assert await asyncio.to_thread(task_module.posture_snapshot_task.run) == {
        "enabled": False,
        "skipped_reason": "disabled",
    }
    with sync_session_scope() as s:
        assert s.scalar(sa.select(sa.func.count()).select_from(S)) == before
    assert rows_of(scene_.project_id) == []


# ---------------------------------------------------------------------------
# Archive, restore, delete (rule 5)
# ---------------------------------------------------------------------------


async def test_archive_stops_rows_and_restore_starts_them_again(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    scene_ = await scene(db_factory)
    only(monkeypatch, scene_.project_id)
    engine = engine_of(db_factory)
    d = today() - timedelta(days=10)
    await run_snapshot_sweep(engine, clock=fixed(at(d)))
    await update_row(db_factory, Project, scene_.project_id, archived_at=at(d + timedelta(days=1)))
    archived = await run_snapshot_sweep(engine, clock=fixed(at(d + timedelta(days=1), 13)))
    await run_snapshot_sweep(engine, clock=fixed(at(d + timedelta(days=2))))
    assert archived.measured == 0
    assert [r.day for r in rows_of(scene_.project_id)] == [d]
    await update_row(db_factory, Project, scene_.project_id, archived_at=None)
    await run_snapshot_sweep(engine, clock=fixed(at(d + timedelta(days=3))))
    assert [r.day for r in rows_of(scene_.project_id)] == [d, d + timedelta(days=3)]


async def test_the_listing_leaves_out_archived_and_measured_projects(
    db_factory: async_sessionmaker[Any],
) -> None:
    """The query on its own (the measurement checks the archive again, so a
    sweep alone would not show which of the two left a project out)."""
    live = await scene(db_factory)
    archived = await scene(db_factory)
    measured = await scene(db_factory)
    failed = await scene(db_factory)
    day = today() - timedelta(days=6)
    await update_row(db_factory, Project, archived.project_id, archived_at=at(day))
    await _write(db_factory, measured, at(day), _measurement(1, 1))
    await _write(db_factory, failed, at(day), None)
    async with db_factory() as s:
        due = {row[0]: row[1] for row in await snapshots._due_projects(s, day)}
    assert due[live.project_id] == live.group.id
    assert due[failed.project_id] == failed.group.id
    assert archived.project_id not in due and measured.project_id not in due


async def test_a_project_archived_after_the_listing_is_skipped(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    scene_ = await scene(db_factory)
    real = snapshots._due_projects

    async def then_archive(session: Any, day: date) -> list[tuple[uuid.UUID, uuid.UUID]]:
        due = [row for row in await real(session, day) if row[0] == scene_.project_id]
        await update_row(db_factory, Project, scene_.project_id, archived_at=datetime.now(tz=UTC))
        return due

    monkeypatch.setattr(snapshots, "_due_projects", then_archive)
    summary = await run_snapshot_sweep(engine_of(db_factory))
    assert (summary.measured, summary.skipped) == (0, 1)
    assert rows_of(scene_.project_id) == []


async def _measured_meanwhile(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch, scene_: Scene
) -> None:
    """Another run measures the project between this run's listing and its
    write."""
    real = snapshots._due_projects

    async def then_measured(session: Any, day: date) -> list[tuple[uuid.UUID, uuid.UUID]]:
        due = [row for row in await real(session, day) if row[0] == scene_.project_id]
        await _write(db_factory, scene_, at(day, 0, 30), _measurement(1, 3))
        return due

    monkeypatch.setattr(snapshots, "_due_projects", then_measured)


async def test_a_success_that_changes_no_row_is_counted_as_kept(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    scene_ = await scene(db_factory)
    await _measured_meanwhile(db_factory, monkeypatch, scene_)
    day = today() - timedelta(days=2)
    summary = await run_snapshot_sweep(engine_of(db_factory), clock=fixed(at(day, 1)))
    assert (summary.measured, summary.kept, summary.failed) == (0, 1, 0)
    assert row_of(scene_.project_id, day).measured_at == at(day, 0, 30)


async def test_a_failure_that_changes_no_row_is_counted_as_kept(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    scene_ = await scene(db_factory)
    await _measured_meanwhile(db_factory, monkeypatch, scene_)
    _failing_for(monkeypatch, scene_.project_id)
    day = today() - timedelta(days=2)
    summary = await run_snapshot_sweep(engine_of(db_factory), clock=fixed(at(day, 1)))
    assert (summary.measured, summary.kept, summary.failed) == (0, 1, 0)
    assert summary.failed_project_ids == []
    assert row_of(scene_.project_id, day).state == "measured"


async def test_a_scan_landing_during_a_measurement_is_in_no_value(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first SAST run and its finding commit between the maturity read
    and the counts read. One snapshot: the row shows SAST never ran and no
    open finding, not a gate that never ran with a finding from it."""
    scene_ = await scene(db_factory)
    only(monkeypatch, scene_.project_id)
    from services.security_finding_read_service import posture_counts as real

    async def scan_lands(session: Any, project_id: uuid.UUID, *, today: date) -> Any:
        await run(db_factory, scene_.project_id, "sast", True)
        await finding(
            db_factory, scene_.project_id, check_type="sast", severity="high", status="new"
        )
        return await real(session, project_id, today=today)

    monkeypatch.setattr(snapshots, "posture_counts", scan_lands)
    await run_snapshot_sweep(engine_of(db_factory))
    row = row_of(scene_.project_id, today())
    assert row.check_states is not None and row.check_states["sast"] == "never"
    assert row.open_counts == {}


async def test_a_failure_committed_during_a_measurement_does_not_lose_the_success(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Another run commits the day's ``failed`` row after this run's
    snapshot. The write then hits a serialization failure; the project's
    transaction starts again and its success replaces the failed row."""
    scene_ = await scene(db_factory)
    only(monkeypatch, scene_.project_id)
    from services.security_finding_read_service import posture_counts as real

    day = today() - timedelta(days=2)
    calls: list[int] = []

    async def failure_lands(session: Any, project_id: uuid.UUID, *, today: date) -> Any:
        calls.append(1)
        if len(calls) == 1:
            await _write(db_factory, scene_, at(day, 0, 50), None)
        return await real(session, project_id, today=today)

    monkeypatch.setattr(snapshots, "posture_counts", failure_lands)
    summary = await run_snapshot_sweep(engine_of(db_factory), clock=fixed(at(day, 1)))
    assert len(calls) == 2
    assert (summary.measured, summary.failed, summary.unchanged) == (1, 0, 0)
    row = row_of(scene_.project_id, day)
    assert (row.state, row.measured_at) == ("measured", at(day, 1))


class _PgError(Exception):
    def __init__(self, sqlstate: str) -> None:
        super().__init__(sqlstate)
        self.sqlstate = sqlstate


@pytest.mark.parametrize(
    ("sqlstate", "attempts"),
    [("40001", snapshots.MEASURE_ATTEMPTS), ("57014", 1)],
    ids=["serialization", "other"],
)
async def test_only_a_serialization_failure_is_retried_and_only_so_often(
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    sqlstate: str,
    attempts: int,
) -> None:
    from sqlalchemy.exc import DBAPIError

    scene_ = await scene(db_factory)
    only(monkeypatch, scene_.project_id)
    calls: list[int] = []

    async def refused(session: Any, project_id: uuid.UUID, *, now: datetime) -> Measurement:
        calls.append(1)
        raise DBAPIError("SELECT 1", {}, _PgError(sqlstate))

    monkeypatch.setattr(snapshots, "measure_project", refused)
    summary = await run_snapshot_sweep(engine_of(db_factory))
    assert len(calls) == attempts
    assert (summary.measured, summary.failed) == (0, 1)
    assert row_of(scene_.project_id, today()).state == "failed"


async def _backend_pid(session: Any) -> int:
    return int(await session.scalar(sa.text("SELECT pg_backend_pid()")))


async def _blocked_by(db_factory: async_sessionmaker[Any], waiter: int, holder: int) -> bool:
    """Whether connection ``waiter`` is waiting for a lock that ``holder``
    has: those two connections, not any lock wait in the database."""
    async with db_factory() as s:
        blockers = await s.scalar(sa.text("SELECT pg_blocking_pids(:pid)"), {"pid": waiter})
    return holder in (blockers or [])


async def _until_blocked(
    db_factory: async_sessionmaker[Any],
    waiter: Callable[[], int | None],
    holder: int,
    done: Callable[[], bool],
) -> str:
    """``blocked`` once ``waiter`` waits on ``holder``'s lock, ``done`` if
    the other side finished without waiting; fails after ten seconds."""
    for _ in range(200):
        pid = waiter()
        if pid is not None and await _blocked_by(db_factory, pid, holder):
            return "blocked"
        if done():
            return "done"
        await asyncio.sleep(0.05)
    raise AssertionError("neither blocked nor finished")


async def _archive_and_delete(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    scene_: Scene,
    root: User,
    pids: list[int],
) -> int:
    async with db_factory() as s:
        pids.append(await _backend_pid(s))
        await s.execute(
            sa.update(Project)
            .where(Project.id == scene_.project_id)
            .values(archived_at=sa.func.now())
        )
        await s.commit()
    response = await client.delete(f"/v1/admin/teams/{scene_.group.id}", headers=auth(root))
    return response.status_code


def _racing(
    monkeypatch: pytest.MonkeyPatch,
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    scene_: Scene,
    root: User,
    *,
    fail: bool,
) -> tuple[list[asyncio.Task[int]], list[str]]:
    """While the project is being measured, another transaction archives it
    and deletes its group. The measurement goes on (or raises, with
    ``fail``) once that archive is blocked on the measurement's own
    connection, or has finished without waiting. What happened is recorded
    for the test to assert: a failure here would be swallowed by the
    sweep."""
    real = snapshots.measure_project
    started: list[asyncio.Task[int]] = []
    seen: list[str] = []

    async def raced(session: Any, pid: uuid.UUID, *, now: datetime) -> Measurement:
        ours = await _backend_pid(session)
        theirs: list[int] = []
        task = asyncio.create_task(_archive_and_delete(client, db_factory, scene_, root, theirs))
        started.append(task)
        seen.append(
            await _until_blocked(db_factory, lambda: theirs[0] if theirs else None, ours, task.done)
        )
        if fail:
            raise RuntimeError("coverage read failed")
        return await real(session, pid, now=now)

    monkeypatch.setattr(snapshots, "measure_project", raced)
    return started, seen


@pytest.mark.parametrize("fail", [False, True], ids=["measured", "failed"])
async def test_an_archive_and_group_delete_during_a_measurement_leave_no_unmarked_row(
    client: AsyncClient,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    fail: bool,
) -> None:
    """The two transactions interleaved. The measurement holds the project
    row, so the archive waits on its connection. On success the delete that
    follows marks the row; on failure the ``failed`` write sees the archive
    and writes nothing."""
    scene_ = await scene(db_factory)
    only(monkeypatch, scene_.project_id)
    async with db_factory() as s:
        root = await make_user(s, is_superuser=True)
    started, seen = _racing(monkeypatch, client, db_factory, scene_, root, fail=fail)
    summary = await run_snapshot_sweep(engine_of(db_factory))
    assert seen == ["blocked"]
    [task] = started
    assert await task == 204
    async with db_factory() as s:
        assert await s.get(Project, scene_.project_id) is None
    rows = rows_of(scene_.project_id)
    if fail:
        assert rows == []
        assert (summary.measured, summary.failed, summary.skipped) == (0, 0, 1)
    else:
        assert len(rows) == 1 and rows[0].project_deleted_at is not None
        assert (summary.measured, summary.failed, summary.skipped) == (1, 0, 0)


async def test_an_archive_that_holds_the_project_first_leaves_no_row(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other order: the archive has the project row when the run gets
    to it. The run's connection waits on the archive's, then cannot read the
    row in its snapshot; its transaction starts again, sees the archive and
    writes nothing, without going through the ``failed`` write."""
    scene_ = await scene(db_factory)
    only(monkeypatch, scene_.project_id)
    real_failure = snapshots._record_failure
    failures: list[uuid.UUID] = []

    async def counted(engine: Any, project_id: uuid.UUID, moment: datetime) -> str:
        failures.append(project_id)
        return await real_failure(engine, project_id, moment)

    monkeypatch.setattr(snapshots, "_record_failure", counted)
    sweep_pids: list[int] = []

    async with db_factory() as archive:
        holder = await _backend_pid(archive)
        await archive.execute(
            sa.update(Project)
            .where(Project.id == scene_.project_id)
            .values(archived_at=sa.func.now())
        )
        sweep = asyncio.create_task(run_snapshot_sweep(engine_of(db_factory)))

        async def waiting_on_us() -> None:
            async with db_factory() as s:
                rows = await s.scalars(
                    sa.text(
                        "SELECT pid FROM pg_stat_activity"
                        " WHERE :holder = ANY(pg_blocking_pids(pid))"
                    ),
                    {"holder": holder},
                )
                sweep_pids[:] = list(rows)

        for _ in range(200):
            await waiting_on_us()
            if sweep_pids or sweep.done():
                break
            await asyncio.sleep(0.05)
        assert sweep_pids and not sweep.done(), "the run never waited on the archive"
        await archive.commit()
    summary = await sweep
    assert (summary.measured, summary.failed, summary.skipped) == (0, 0, 1)
    assert failures == []
    assert rows_of(scene_.project_id) == []


async def test_the_group_delete_keeps_the_rows_and_marks_them(
    client: AsyncClient, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Measured, archived, group deleted: the rows stay with
    ``project_deleted_at`` equal to the delete's audit time (one transaction,
    one ``now()``). Another group's rows are not touched."""
    scene_ = await scene(db_factory)
    kept = await scene(db_factory)
    only(monkeypatch, scene_.project_id, kept.project_id)
    engine = engine_of(db_factory)
    d = today() - timedelta(days=4)
    await run_snapshot_sweep(engine, clock=fixed(at(d)))
    await run_snapshot_sweep(engine, clock=fixed(at(d + timedelta(days=1))))
    await update_row(db_factory, Project, scene_.project_id, archived_at=datetime.now(tz=UTC))
    async with db_factory() as s:
        root = await make_user(s, is_superuser=True)
    response = await client.delete(f"/v1/admin/teams/{scene_.group.id}", headers=auth(root))
    assert response.status_code == 204, response.text
    async with db_factory() as s:
        assert await s.get(Project, scene_.project_id) is None
        audit_at = (
            await s.execute(
                sa.select(AuditLog.created_at).where(
                    AuditLog.target_table == "groups",
                    AuditLog.target_id == str(scene_.group.id),
                    AuditLog.action == "delete",
                )
            )
        ).scalar_one()
    rows = rows_of(scene_.project_id)
    assert [r.day for r in rows] == [d, d + timedelta(days=1)]
    assert {r.project_deleted_at for r in rows} == {audit_at}
    assert {r.group_id for r in rows} == {scene_.group.id}
    assert {r.project_deleted_at for r in rows_of(kept.project_id)} == {None}


async def test_a_failed_group_delete_leaves_the_rows_unmarked(
    client: AsyncClient, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The mark is part of the delete's transaction: when the delete fails
    after the mark, the mark goes with it."""
    scene_ = await scene(db_factory)
    only(monkeypatch, scene_.project_id)
    await run_snapshot_sweep(engine_of(db_factory))
    await update_row(db_factory, Project, scene_.project_id, archived_at=datetime.now(tz=UTC))
    real_mark = snapshots.mark_projects_deleted
    marked: list[list[uuid.UUID]] = []

    async def mark_then_fail(session: Any, ids: Any) -> None:
        await real_mark(session, ids)
        marked.append(list(ids))
        raise RuntimeError("delete failed after the mark")

    monkeypatch.setattr(snapshots, "mark_projects_deleted", mark_then_fail)
    async with db_factory() as s:
        root = await make_user(s, is_superuser=True)
    response = await client.delete(f"/v1/admin/teams/{scene_.group.id}", headers=auth(root))
    assert response.status_code == 500
    assert marked == [[scene_.project_id]]
    async with db_factory() as s:
        assert await s.get(Project, scene_.project_id) is not None
    assert {r.project_deleted_at for r in rows_of(scene_.project_id)} == {None}


# ---------------------------------------------------------------------------
# Retention
# ---------------------------------------------------------------------------


async def test_retention_removes_only_the_days_past_the_setting(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Default 1,095 days: day ``today - 1096`` goes, ``today - 1095``
    stays. A setting under the minimum uses the default, never the minimum."""
    scene_ = await scene(db_factory)
    for back in (1096, 1095, 400, 0):
        await _write(db_factory, scene_, at(today() - timedelta(days=back)), None)
    from tasks.posture_snapshot import posture_snapshot_retention_task

    monkeypatch.setenv("POSTURE_SNAPSHOT_RETENTION_DAYS", "30")
    result = await asyncio.to_thread(posture_snapshot_retention_task.run)
    assert result["retention_days"] == 1095 and result["deleted"] >= 1
    assert [today() - r.day for r in rows_of(scene_.project_id)] == [
        timedelta(days=1095),
        timedelta(days=400),
        timedelta(days=0),
    ]
    monkeypatch.setenv("POSTURE_SNAPSHOT_RETENTION_DAYS", "400")
    await asyncio.to_thread(posture_snapshot_retention_task.run)
    assert [today() - r.day for r in rows_of(scene_.project_id)] == [
        timedelta(days=400),
        timedelta(days=0),
    ]


async def test_retention_runs_in_batches(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    scene_ = await scene(db_factory)
    for back in range(1100, 1105):
        await _write(db_factory, scene_, at(today() - timedelta(days=back)), None)
    monkeypatch.setattr(snapshots, "PRUNE_BATCH", 2)
    with sync_session_scope() as s:
        removed = snapshots.prune_old_snapshots(s, retention_days=1095)
    assert removed >= 5
    assert rows_of(scene_.project_id) == []


async def test_retention_refuses_a_direct_value_under_the_minimum(
    db_factory: async_sessionmaker[Any],
) -> None:
    scene_ = await scene(db_factory)
    await _write(db_factory, scene_, at(today() - timedelta(days=500)), None)
    with sync_session_scope() as s, pytest.raises(ValueError, match="minimum of 400"):
        snapshots.prune_old_snapshots(s, retention_days=399)
    assert len(rows_of(scene_.project_id)) == 1
    with sync_session_scope() as s:
        snapshots.prune_old_snapshots(s, retention_days=400)
    assert rows_of(scene_.project_id) == []


# ---------------------------------------------------------------------------
# What runs with the switch off
# ---------------------------------------------------------------------------


def _counted_marks(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    real = snapshots.mark_projects_deleted
    marked: list[int] = []

    async def counted(session: Any, ids: Any) -> int:
        marked.append(await real(session, ids))
        return marked[-1]

    monkeypatch.setattr(snapshots, "mark_projects_deleted", counted)
    return marked


async def test_turned_off_the_group_delete_and_retention_still_keep_old_rows_right(
    client: AsyncClient, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rows written while the switch was on, then the switch off: the group
    delete still marks them and retention still removes the expired one."""
    scene_ = await scene(db_factory)
    only(monkeypatch, scene_.project_id)
    await run_snapshot_sweep(engine_of(db_factory))
    await _write(db_factory, scene_, at(today() - timedelta(days=1096)), None)
    monkeypatch.setenv("POSTURE_SNAPSHOTS_ENABLED", "false")
    marked = _counted_marks(monkeypatch)
    from tasks.posture_snapshot import posture_snapshot_retention_task

    await asyncio.to_thread(posture_snapshot_retention_task.run)
    assert [r.day for r in rows_of(scene_.project_id)] == [today()]
    await update_row(db_factory, Project, scene_.project_id, archived_at=datetime.now(tz=UTC))
    async with db_factory() as s:
        root = await make_user(s, is_superuser=True)
    response = await client.delete(f"/v1/admin/teams/{scene_.group.id}", headers=auth(root))
    assert response.status_code == 204, response.text
    assert marked == [1]
    assert all(r.project_deleted_at is not None for r in rows_of(scene_.project_id))


async def test_never_on_the_group_delete_and_retention_change_nothing(
    client: AsyncClient, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A portal where the switch was never on has an empty table. The group
    delete touches no row, the retention deletes none, neither writes an
    audit row of its own, and the response is the plain 204."""
    monkeypatch.setenv("POSTURE_SNAPSHOTS_ENABLED", "false")
    with sync_session_scope() as s:
        s.execute(sa.delete(S))
        s.commit()
        audit_before = s.scalar(sa.select(sa.func.count()).select_from(AuditLog))
    from tasks.posture_snapshot import posture_snapshot_retention_task

    result = await asyncio.to_thread(posture_snapshot_retention_task.run)
    assert result["deleted"] == 0
    with sync_session_scope() as s:
        assert s.scalar(sa.select(sa.func.count()).select_from(AuditLog)) == audit_before
    scene_ = await scene(db_factory)
    await update_row(db_factory, Project, scene_.project_id, archived_at=datetime.now(tz=UTC))
    marked = _counted_marks(monkeypatch)
    async with db_factory() as s:
        root = await make_user(s, is_superuser=True)
    response = await client.delete(f"/v1/admin/teams/{scene_.group.id}", headers=auth(root))
    assert (response.status_code, response.content) == (204, b"")
    assert marked == [0]
    with sync_session_scope() as s:
        assert s.scalar(sa.select(sa.func.count()).select_from(S)) == 0
        tables = set(
            s.scalars(
                sa.select(AuditLog.target_table).where(
                    AuditLog.created_at >= sa.func.now() - sa.text("interval '1 minute'")
                )
            )
        )
    assert "posture_daily_snapshots" not in tables


async def test_the_api_description_names_no_snapshot(client: AsyncClient) -> None:
    """Nothing of the unit is in the API: no route, schema or field."""
    response = await client.get("/openapi.json")
    assert response.status_code == 200
    text = response.text
    for name in ("posture_daily", "posture_snapshot", "project_deleted_at", "measured_at"):
        assert name not in text, name


# ---------------------------------------------------------------------------
# The table
# ---------------------------------------------------------------------------


def test_the_table_has_no_foreign_key_and_matches_the_model() -> None:
    with sync_session_scope() as s:
        bind = s.get_bind()
        inspector = sa.inspect(bind)
        assert inspector.get_foreign_keys("posture_daily_snapshots") == []
        assert inspector.get_pk_constraint("posture_daily_snapshots") == {
            "constrained_columns": ["project_id", "day"],
            "name": "pk_posture_daily_snapshots",
            "comment": None,
        }
        table = PostureDailySnapshot.__table__
        assert isinstance(table, sa.Table)
        assert {c["name"] for c in inspector.get_columns("posture_daily_snapshots")} == set(
            table.columns.keys()
        )
        declared = {c.name for c in table.constraints if isinstance(c, sa.CheckConstraint)}
        assert {
            c["name"] for c in inspector.get_check_constraints("posture_daily_snapshots")
        } == declared
        assert {i["name"] for i in inspector.get_indexes("posture_daily_snapshots")} == {
            i.name for i in table.indexes
        }


async def test_a_measured_row_without_values_is_refused(
    db_factory: async_sessionmaker[Any],
) -> None:
    scene_ = await scene(db_factory)
    async with db_factory() as s:
        with pytest.raises(IntegrityError, match="ck_posture_daily_snapshots_measured_has_values"):
            await s.execute(
                sa.insert(S).values(
                    project_id=scene_.project_id,
                    day=today(),
                    group_id=scene_.group.id,
                    measured_at=datetime.now(tz=UTC),
                    state="measured",
                    schema_version=1,
                )
            )
    async with db_factory() as s:
        with pytest.raises(IntegrityError, match="ck_posture_daily_snapshots_failed_has_no_values"):
            await s.execute(
                sa.insert(S).values(
                    project_id=scene_.project_id,
                    day=today(),
                    group_id=scene_.group.id,
                    measured_at=datetime.now(tz=UTC),
                    state="failed",
                    maturity_level=1,
                    schema_version=1,
                )
            )
