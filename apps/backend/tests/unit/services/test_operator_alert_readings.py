# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What each watched thing reads as, from the facts the pages show."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, cast

import pytest

from core.config import backup_task_time_limit_seconds, default_task_time_limit_seconds
from models.task_run import TaskRun
from schemas.admin_ops import AdminDiskItem
from services import operator_alert_readings as readings_module
from services.admin_disk_service import TIMED_OUT
from services.admin_health_checks import BackupFacts, ExportFacts, judge_backup, judge_export
from services.admin_task_service import longest_time_limit
from services.beat_schedule import beat_schedule
from services.beat_state import BeatState
from services.operator_alert_readings import (
    OPERATOR_ALERT_BEAT_ENTRY_NAME,
    backup_in_progress,
    disk_readings,
    read_all,
    reading_of,
    task_readings,
    watched_entries,
)
from services.operator_alert_rules import GOOD, UNKNOWN, Reading

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)  # a Wednesday
HOUR = timedelta(hours=1)
DAY = timedelta(days=1)


def volume(name: str, status: str, pct: float | None = 50.0, error: str | None = None) -> Any:
    return AdminDiskItem(
        name=name,  # type: ignore[arg-type]
        path="/secret/path",
        total_bytes=100,
        used_bytes=1,
        free_bytes=99,
        used_pct=pct,
        threshold_warning=80,
        threshold_critical=90,
        status=status,  # type: ignore[arg-type]
        error=error,
    )


def test_what_a_volume_reads_as() -> None:
    found = disk_readings(
        [
            volume("workspace", "degraded", 85.0),
            volume("trivy_db", "down", 95.5),
            volume("root_fs", "ok"),
            volume("redis", "down", 99.0),
        ],
        kubernetes=False,
    )
    assert found == {
        "disk:workspace": Reading("bad", "warning", used_pct=85.0),
        "disk:trivy_db": Reading("bad", "critical", used_pct=95.5),
        "disk:root_fs": GOOD,
    }


def test_a_volume_that_cannot_be_read_or_does_not_answer_is_critical() -> None:
    found = disk_readings(
        [
            volume("workspace", "down", None, "path not found or inaccessible"),
            volume("trivy_db", "down", None, TIMED_OUT),
        ],
        kubernetes=False,
    )
    assert found == {
        "disk:workspace": Reading("bad", "critical", unreadable=True),
        "disk:trivy_db": Reading("bad", "critical", unreadable=True),
    }


def test_the_root_filesystem_is_not_watched_in_kubernetes(monkeypatch: Any) -> None:
    volumes = [volume("workspace", "ok"), volume("root_fs", "down", 99.0)]
    assert set(disk_readings(volumes, kubernetes=True)) == {"disk:workspace"}
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    assert not readings_module.in_kubernetes()
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
    assert readings_module.in_kubernetes()


def test_what_the_health_pages_judgments_read_as() -> None:
    facts = BackupFacts(NOW, NOW - 9 * DAY, None, None, None)
    assert reading_of(judge_backup(facts, None)) == UNKNOWN
    assert reading_of(judge_backup(facts, NOW - DAY)) == Reading("bad")
    fresh = BackupFacts(NOW, NOW - HOUR, None, None, None)
    assert reading_of(judge_backup(fresh, NOW - DAY)) == GOOD
    export = ExportFacts(NOW, True, NOW - DAY, NOW - DAY, 5, NOW - DAY, NOW - DAY)
    assert reading_of(judge_export(export, window=HOUR, lag=HOUR)) == Reading("bad")


@pytest.mark.parametrize(
    ("outcome", "ago", "expected"),
    [
        (None, 2 * HOUR, True),
        (None, 2 * HOUR + timedelta(minutes=2), False),
        ("retrying", 3 * HOUR, True),
        ("retrying", 3 * HOUR + timedelta(minutes=2), False),
        ("failed", HOUR, False),
        ("succeeded", HOUR, False),
    ],
)
def test_a_backup_that_may_still_finish(
    outcome: str | None, ago: timedelta, expected: bool
) -> None:
    run = TaskRun(started_at=NOW - ago, outcome=outcome)
    assert backup_in_progress(run, 2 * HOUR, NOW) is expected
    assert backup_in_progress(None, 2 * HOUR, NOW) is False


def test_which_entries_are_watched(monkeypatch: pytest.MonkeyPatch) -> None:
    from tasks import celery_app

    monkeypatch.setenv("SCAN_ENGINE", "bomlens")
    schedule = celery_app._build_beat_schedule()
    monkeypatch.setattr(readings_module, "beat_schedule", lambda: schedule)
    assert set(schedule) - set(watched_entries()) == {
        "daily-auto-backup",
        "audit-export-every-five-minutes",
        OPERATOR_ALERT_BEAT_ENTRY_NAME,
        # The scan and engine queues.
        "toolchain-cache-cleaner-scan-six-hourly",
        "bomlens-engine-reaper-five-minutely",
    }


def test_the_longest_task_of_each_queue() -> None:
    from tasks.celery_app import _DEFAULT_QUEUE, _SECURITY_CHECK_QUEUE

    longest = longest_time_limit(_SECURITY_CHECK_QUEUE)
    assert longest >= timedelta(seconds=backup_task_time_limit_seconds())
    default = longest_time_limit(_DEFAULT_QUEUE)
    assert timedelta(seconds=default_task_time_limit_seconds()) <= default < longest


def _read_tasks(started: datetime | None, now: datetime = NOW, **known: Any) -> set[str]:
    beat = BeatState(started_at=NOW - 30 * DAY)
    runs = {} if started is None else {
        name: TaskRun(started_at=started, outcome="skipped") for name in watched_entries()
    }
    facts = {"restore_known": True, "restored_at": None, **known}
    return {r.state for r in task_readings(runs, beat, now, **cast(Any, facts)).values()}


def test_what_the_entries_read_as() -> None:
    # A skipped run is a run: a task that is switched off still starts.
    assert _read_tasks(NOW) == {"good"}
    # Weekly ones too: beat has been up for longer than that.
    assert _read_tasks(None) == {"bad"}
    assert _read_tasks(None, restore_known=False) == {"unknown"}
    assert _read_tasks(None, restored_at=NOW) == {"unknown"}


def test_a_security_check_entry_may_wait_as_long_as_a_backup_runs() -> None:
    """Every ten minutes, behind a backup: its own grace alone is ten minutes."""
    name = "security-check-reclaim-ten-minutely"
    assert name in beat_schedule()
    beat = BeatState(started_at=NOW - 30 * DAY)

    def state(ago: timedelta) -> str:
        found = task_readings(
            {name: TaskRun(started_at=NOW - ago)}, beat, NOW, restore_known=True, restored_at=None
        )
        return found[f"task:{name}"].state

    assert state(timedelta(seconds=backup_task_time_limit_seconds())) == "good"
    assert state(timedelta(seconds=backup_task_time_limit_seconds()) + HOUR) == "bad"


# ---------------------------------------------------------------------------
# One source that fails
# ---------------------------------------------------------------------------


@pytest.fixture
def sources(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    """Every source answers, without a database."""

    class Reads:
        def __init__(self, **_limits: float) -> None: ...

        async def __aenter__(self) -> Reads:
            return self

        async def __aexit__(self, *_exc: object) -> None: ...

        async def read(self, work: Any) -> Any:
            return await work(None)

    def answers(value: Any) -> Any:
        async def _answer(*_args: Any, **_kwargs: Any) -> Any:
            return value

        return _answer

    export = judge_export(
        ExportFacts(NOW, True, NOW, NOW, 0, None, NOW - DAY), window=HOUR, lag=HOUR
    )
    monkeypatch.setenv("AUDIT_EXPORT_URL", "https://logs.example.com/secret")
    monkeypatch.setattr(readings_module, "DatabaseReads", Reads)
    monkeypatch.setattr(readings_module, "read_volumes", answers([volume("workspace", "ok")]))
    monkeypatch.setattr(readings_module, "read_beat_state", lambda: BeatState(NOW - 30 * DAY))
    monkeypatch.setattr(
        readings_module,
        "read_backup_facts",
        answers(BackupFacts(NOW, NOW - 9 * DAY, NOW - HOUR, None, NOW - 5 * DAY)),
    )
    monkeypatch.setattr(readings_module, "read_last_runs", answers({}))
    monkeypatch.setattr(readings_module, "probe_audit_export", answers(export))
    monkeypatch.setenv("SCAN_ENGINE", "bomlens")
    monkeypatch.delenv("DEMO_READ_ONLY", raising=False)
    monkeypatch.setattr(
        readings_module, "live_registration", answers(SimpleNamespace(generation=3, enabled=True))
    )
    monkeypatch.setattr(readings_module, "read_paused", lambda generation: generation != 3)
    return monkeypatch


def _fails(*_args: Any, **_kwargs: Any) -> Any:
    raise ConnectionError("host db.internal refused")


async def _hangs(*_args: Any, **_kwargs: Any) -> Any:
    raise TimeoutError


def _states(names: tuple[str, ...]) -> tuple[dict[str, str], Any]:
    checked = asyncio.run(read_all(NOW))
    return {n: checked.readings[n].state for n in names if n in checked.readings}, checked


NAMES = (
    "disk:workspace",
    "backup",
    "audit_export",
    "task:kev-catalog-refresh-daily",
    "source_match",
)
STATES = ("good", "good", "good", "bad", "good")


def test_everything_can_be_read(sources: Any) -> None:
    states, checked = _states(NAMES)
    assert states == dict(zip(NAMES, STATES, strict=True))
    assert checked.unread == frozenset()
    assert checked.restore_known
    assert checked.restored_at == NOW - 5 * DAY


def test_no_entry_is_late_right_after_a_restore(sources: Any) -> None:
    async def restored(*_args: Any) -> BackupFacts:
        return BackupFacts(NOW, NOW - 9 * DAY, NOW - HOUR, None, NOW)

    sources.setattr(readings_module, "read_backup_facts", restored)
    _, checked = _states(NAMES)
    tasks = {n: r.state for n, r in checked.readings.items() if n.startswith("task:")}
    assert len(tasks) > 10
    assert set(tasks.values()) == {"unknown"}


@pytest.mark.parametrize(
    ("source", "changed", "unread"),
    [
        ("read_volumes", {"disk:workspace": None}, {"disk"}),
        (
            "read_backup_facts",
            {"backup": "unknown", "task:kev-catalog-refresh-daily": "unknown"},
            set(),
        ),
        (
            "read_last_runs",
            {"backup": "unknown", "task:kev-catalog-refresh-daily": None},
            {"tasks"},
        ),
        ("probe_audit_export", {"audit_export": "unknown"}, set()),
        ("live_registration", {"source_match": None}, {"source_match"}),
        ("read_paused", {"source_match": "unknown"}, set()),
        ("read_beat_state", {"task:kev-catalog-refresh-daily": "unknown"}, set()),
    ],
)
@pytest.mark.parametrize("failure", [_fails, _hangs])
def test_one_source_that_fails_leaves_the_others(
    sources: Any, source: str, changed: dict[str, str | None], unread: set[str], failure: Any
) -> None:
    if source in ("read_beat_state", "read_paused"):
        failure = _fails  # called in a thread
    sources.setattr(readings_module, source, failure)
    states, checked = _states(NAMES)
    expected = dict(zip(NAMES, STATES, strict=True)) | changed
    assert states == {name: state for name, state in expected.items() if state is not None}
    assert checked.unread == unread
    assert checked.restore_known is (source != "read_backup_facts")


def test_the_export_is_not_watched_while_it_is_off(sources: Any) -> None:
    sources.setenv("AUDIT_EXPORT_URL", "")
    states, checked = _states(NAMES)
    assert "audit_export" not in states
    assert "audit_export" not in checked.unread


@pytest.mark.parametrize(
    ("paused", "state"), [(True, "bad"), (False, "good"), (None, "unknown")]
)
def test_a_paused_match_service_is_told(sources: Any, paused: bool | None, state: str) -> None:
    sources.setattr(readings_module, "read_paused", lambda _generation: paused)
    states, checked = _states(("source_match",))
    assert states == {"source_match": state}
    assert checked.unread == frozenset()


@pytest.mark.parametrize("why", ["nothing registered", "turned off", "another engine", "demo"])
def test_the_match_service_is_not_watched_while_nothing_is_matched(sources: Any, why: str) -> None:
    async def registration(_session: Any) -> Any:
        if why == "nothing registered":
            return None
        return SimpleNamespace(generation=3, enabled=why != "turned off")

    sources.setattr(readings_module, "live_registration", registration)
    sources.setattr(readings_module, "read_paused", lambda _generation: True)
    if why == "another engine":
        sources.setenv("SCAN_ENGINE", "inprocess")
    if why == "demo":
        sources.setenv("DEMO_READ_ONLY", "true")
    states, checked = _states(("source_match",))
    assert states == {}
    assert checked.unread == frozenset()


def test_a_running_backup_is_unknown(sources: Any) -> None:
    async def running(*_args: Any) -> dict[str, TaskRun]:
        return {"daily-auto-backup": TaskRun(started_at=NOW - HOUR, outcome=None)}

    sources.setattr(readings_module, "read_last_runs", running)
    assert _states(("backup",))[0] == {"backup": "unknown"}
