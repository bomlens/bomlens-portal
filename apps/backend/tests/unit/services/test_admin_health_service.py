"""
Service-layer tests for ``services.admin_health_service`` — Phase 4 PR #14.

Each per-component probe is independently testable. Top-level
``get_system_health`` orchestration is covered against a real DB +
fakeredis to pin the contract end-to-end.

Coverage:
  - postgres probe: SELECT 1 ok / DB error
  - redis probe: PING ok / connection error
  - celery probe: workers present / no workers / control failure
  - dt probe: closed (ok) / half_open (degraded) / open (down)
  - disk probe: ok / degraded / down (worst-of-N selection)
  - active_scans + last_24h_errors: count and detail rendering
  - get_system_health orchestrates all probes in fixed order
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from services.admin_health_service import (
    _probe_active_scans,
    _probe_celery,
    _probe_last_24h_errors,
    _probe_postgres,
    _probe_redis,
    get_system_health,
)
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_organization,
    make_project,
    make_scan,
    make_team,
)

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def db_session() -> AsyncIterator[AsyncSession]:
    from core.config import database_url

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as session:
        yield session
    await engine.dispose()


# ---------------------------------------------------------------------------
# Postgres probe
# ---------------------------------------------------------------------------


async def test_probe_postgres_ok(db_session: AsyncSession) -> None:
    component = await _probe_postgres(db_session)
    assert component.status == "ok"
    assert component.name == "postgres"


async def test_probe_postgres_failure_returns_down(db_session: AsyncSession) -> None:
    """Force the SELECT to raise — the probe must return status='down'."""

    class _BoomSession:
        async def execute(self, _stmt: Any) -> Any:
            raise RuntimeError("simulated DB outage")

    boom_session: Any = _BoomSession()
    component = await _probe_postgres(boom_session)
    assert component.status == "down"
    assert component.detail is not None
    assert "RuntimeError" in component.detail


# ---------------------------------------------------------------------------
# Redis probe
# ---------------------------------------------------------------------------


def test_probe_redis_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    class _OkClient:
        def ping(self) -> bool:
            return True

        def close(self) -> None:
            pass

    monkeypatch.setattr(
        "services.admin_health_service._redis.Redis.from_url",
        lambda _url, **_kw: _OkClient(),
    )
    component = _probe_redis()
    assert component.status == "ok"


def test_probe_redis_outage(monkeypatch: pytest.MonkeyPatch) -> None:
    class _BoomClient:
        def ping(self) -> bool:
            raise ConnectionError("redis down")

        def close(self) -> None:
            pass

    monkeypatch.setattr(
        "services.admin_health_service._redis.Redis.from_url",
        lambda _url, **_kw: _BoomClient(),
    )
    component = _probe_redis()
    assert component.status == "down"
    assert component.detail_code is None  # a probe exception is not translated


def test_probe_redis_ping_false_is_a_named_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A reachable Redis that answers ``False`` is a state we describe."""

    class _FalseClient:
        def ping(self) -> bool:
            return False

        def close(self) -> None:
            pass

    monkeypatch.setattr(
        "services.admin_health_service._redis.Redis.from_url",
        lambda _url, **_kw: _FalseClient(),
    )
    component = _probe_redis()
    assert component.status == "down"
    assert component.detail_code == "redis.ping_false"


# ---------------------------------------------------------------------------
# Celery probe
# ---------------------------------------------------------------------------


_ALL_QUEUES = ["trustedoss.scan", "trustedoss.default", "trustedoss.security_check"]


class _FakeCelery:
    """``control.inspect().active_queues()`` of ``workers`` workers, each
    consuming ``queues``."""

    def __init__(
        self,
        *,
        workers: int = 1,
        queues: list[str] | None = None,
        raise_err: Exception | None = None,
    ) -> None:
        replies = {
            f"worker{i}": [{"name": name} for name in (queues or _ALL_QUEUES)]
            for i in range(workers)
        }

        class _Inspect:
            def active_queues(_inner_self) -> Any:  # noqa: N805
                if raise_err is not None:
                    raise raise_err
                return replies or None

        class _Control:
            def inspect(_inner_self, timeout: float = 2.0) -> _Inspect:  # noqa: ARG002, N805
                return _Inspect()

        self.control = _Control()


def test_probe_celery_workers_present() -> None:
    fake = _FakeCelery()
    component = _probe_celery(celery_app_override=fake)
    assert component.status == "ok"
    assert component.value == 1
    assert component.detail_code == "celery.workers_responded"
    assert component.detail_params == {"count": 1}
    # The English fallback names the right noun form, not "worker(s)".
    assert component.detail == "1 worker responded"


def test_probe_celery_several_workers_uses_plural() -> None:
    fake = _FakeCelery(workers=2)
    component = _probe_celery(celery_app_override=fake)
    assert component.value == 2
    assert component.detail == "2 workers responded"


def test_probe_celery_without_a_reply_does_not_claim_there_is_no_worker() -> None:
    component = _probe_celery(celery_app_override=_FakeCelery(workers=0))
    assert (component.status, component.detail_code) == ("degraded", "celery.no_reply")
    assert component.value is None


def test_probe_celery_control_failure_is_unknown_not_a_count() -> None:
    fake = _FakeCelery(raise_err=ConnectionError("redis://u:secret@h refused"))
    component = _probe_celery(celery_app_override=fake)
    assert (component.status, component.detail_code) == ("degraded", "probe.unreadable")
    assert component.value is None
    assert component.detail_params == {"error": "ConnectionError"}
    assert "secret" not in (component.detail or "")


@pytest.mark.parametrize("unconsumed", _ALL_QUEUES)
def test_probe_celery_names_a_queue_nobody_consumes(unconsumed: str) -> None:
    fake = _FakeCelery(queues=[q for q in _ALL_QUEUES if q != unconsumed])
    component = _probe_celery(celery_app_override=fake)
    assert (component.status, component.detail_code) == (
        "degraded",
        "celery.queues_unconsumed",
    )
    assert component.detail_params == {"queues": unconsumed}


def test_probe_celery_does_not_ask_for_the_engine_queue() -> None:
    """The engine worker answers no control command, on any installation."""
    component = _probe_celery(celery_app_override=_FakeCelery())
    assert component.status == "ok"


# ---------------------------------------------------------------------------
# DT probe — REMOVED in W6-#43a (ADR-0001). The DT breaker is gone; the
# replacement Trivy DB health panel is W6-#43e.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Active scans + last 24h errors
# ---------------------------------------------------------------------------


async def test_probe_active_scans_counts_queued_and_running(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Pin a very high warn threshold so queued/running rows accumulated by
    # sibling tests can't flip the status — this case only asserts counting
    # and the ok classification below the threshold.
    monkeypatch.setenv("HEALTH_ACTIVE_SCANS_WARN", "1000000")
    monkeypatch.setenv("HEALTH_ACTIVE_SCANS_CRIT", "2000000")

    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    await make_scan(db_session, project=project, status="queued")
    project2 = await make_project(db_session, team=team)
    await make_scan(db_session, project=project2, status="succeeded")

    component = await _probe_active_scans(db_session)
    assert component.status == "ok"
    # The DB has at least the row we just inserted; other tests may have
    # added more queued/running rows so we use ``>= 1`` rather than equality.
    assert component.value is not None
    assert int(component.value) >= 1
    assert component.detail_code == "active_scans.count"
    assert component.detail_params == {"count": int(component.value)}
    assert component.detail is not None
    assert "(s)" not in component.detail
    assert component.detail.endswith(" queued or running")


async def test_probe_active_scans_flags_backlog(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A large queued+running backlog is degraded/down — not 'healthy'.

    Regression guard for the manual-walkthrough finding: 410 in-flight scans
    were reported as ok. Thresholds are env-tunable; we set tiny ones so the
    seeded rows deterministically trip each band regardless of accumulation.
    """
    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    # One active scan per project (partial unique ix_scans_project_active), so
    # seed two projects to get two in-flight rows.
    project = await make_project(db_session, team=team)
    await make_scan(db_session, project=project, status="queued")
    project2 = await make_project(db_session, team=team)
    await make_scan(db_session, project=project2, status="running")

    # crit at 1 → any in-flight scan trips ``down``.
    monkeypatch.setenv("HEALTH_ACTIVE_SCANS_WARN", "1")
    monkeypatch.setenv("HEALTH_ACTIVE_SCANS_CRIT", "1")
    component = await _probe_active_scans(db_session)
    assert component.status == "down"
    assert int(component.value or 0) >= 2

    # warn ≤ count < crit → ``degraded``.
    monkeypatch.setenv("HEALTH_ACTIVE_SCANS_WARN", "1")
    monkeypatch.setenv("HEALTH_ACTIVE_SCANS_CRIT", "1000000")
    component = await _probe_active_scans(db_session)
    assert component.status == "degraded"


async def test_probe_last_24h_errors_counts_recent_failures(db_session: AsyncSession) -> None:
    """Seed a recently-failed scan; the count includes it."""
    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    scan = await make_scan(db_session, project=project, status="failed")
    scan.completed_at = datetime.now(tz=UTC) - timedelta(hours=1)
    await db_session.commit()

    component = await _probe_last_24h_errors(db_session)
    assert component.status == "ok"
    assert component.value is not None
    assert int(component.value) >= 1
    assert component.detail_code == "last_24h_errors.count"
    assert component.detail_params == {"count": int(component.value)}
    assert component.detail is not None
    assert "(s)" not in component.detail


# ---------------------------------------------------------------------------
# get_system_health — orchestration shape
# ---------------------------------------------------------------------------


async def test_get_system_health_returns_the_components_in_order(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The aggregated payload always carries these components in fixed order."""

    # Force the Redis + Celery + DT probes to deterministic 'ok' so the test
    # does not depend on the surrounding stack state.
    class _OkRedis:
        def ping(self) -> bool:
            return True

        def info(self, _section: str) -> dict[str, int]:
            return {"used_memory": 0, "maxmemory": 0}

        def close(self) -> None:
            pass

    monkeypatch.setattr(
        "services.admin_health_service._redis.Redis.from_url",
        lambda _url, **_kw: _OkRedis(),
    )
    monkeypatch.setattr(
        "services.admin_disk_service._redis.Redis.from_url",
        lambda _url, **_kw: _OkRedis(),
    )

    from tasks.celery_app import celery_app

    monkeypatch.setattr(celery_app, "control", _FakeCelery().control)
    monkeypatch.delenv("AUDIT_EXPORT_URL", raising=False)
    monkeypatch.setenv("SCAN_ENGINE", "inprocess")
    monkeypatch.setenv("SCAN_CONTAINER_ENGINE", "inprocess")
    payload = await get_system_health(db_session)

    # W6-#43a (ADR-0001): the ``dt`` probe was removed alongside the DT
    # integration; the order shrinks from 7 components to 6.
    names = [c.name for c in payload.components]
    assert names == [
        "postgres",
        "redis",
        "celery",
        "beat",
        "disk",
        "active_scans",
        "last_24h_errors",
        "vulnerability_rematch",
        "backup",
        "migrations",
        "queues",
    ]


async def test_get_system_health_runs_blocking_probes_off_the_loop(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The Redis and Celery probes are synchronous clients (#41).

    Celery's control ping waits up to two seconds for a reply. On the loop
    thread that is two seconds in which nothing else in the process is served
    and the dashboard polling this endpoint is what an operator opens when
    the workers are already unwell.
    """
    import threading

    loop_thread = threading.get_ident()
    probe_threads: dict[str, int] = {}

    class _RecordingRedis:
        def ping(self) -> bool:
            probe_threads["redis"] = threading.get_ident()
            return True

        def info(self, _section: str) -> dict[str, int]:
            probe_threads["redis"] = threading.get_ident()
            return {"used_memory": 0, "maxmemory": 0}

        def close(self) -> None:
            pass

    class _RecordingInspect:
        def active_queues(self) -> dict[str, list[dict[str, str]]]:
            probe_threads["celery"] = threading.get_ident()
            return {"worker1": [{"name": name} for name in _ALL_QUEUES]}

    class _RecordingCeleryControl:
        def inspect(self, timeout: float = 1.0) -> _RecordingInspect:  # noqa: ARG002
            return _RecordingInspect()

    monkeypatch.setattr(
        "services.admin_health_service._redis.Redis.from_url",
        lambda _url, **_kw: _RecordingRedis(),
    )
    monkeypatch.setattr(
        "services.admin_disk_service._redis.Redis.from_url",
        lambda _url, **_kw: _RecordingRedis(),
    )

    from tasks.celery_app import celery_app

    monkeypatch.setattr(celery_app, "control", _RecordingCeleryControl())
    await get_system_health(db_session)

    assert set(probe_threads) == {"redis", "celery"}
    assert loop_thread not in probe_threads.values()


# ---------------------------------------------------------------------------
# Gate verdict repost (unit 4-13)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("minutes_ago", "status", "code"),
    [
        (4, "ok", "gate_verdict_repost.last_run"),
        (14, "ok", "gate_verdict_repost.last_run"),
        (15, "degraded", "gate_verdict_repost.stale"),
        (60, "degraded", "gate_verdict_repost.stale"),
    ],
)
def test_probe_gate_verdict_repost_marks_an_old_run_stale(
    monkeypatch: pytest.MonkeyPatch, minutes_ago: int, status: str, code: str
) -> None:
    from services import admin_health_service, gate_verdict_triggers

    now = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    monkeypatch.setattr(admin_health_service, "_now", lambda: now)
    monkeypatch.setattr(
        gate_verdict_triggers,
        "last_repost_run",
        lambda: now - timedelta(minutes=minutes_ago, seconds=5),
    )
    component = admin_health_service._probe_gate_verdict_repost()
    assert (component.name, component.status, component.detail_code) == (
        "gate_verdict_repost",
        status,
        code,
    )
    assert component.value == minutes_ago
    assert component.detail_params == {"count": minutes_ago}


def test_probe_gate_verdict_repost_without_a_run_or_redis(monkeypatch: pytest.MonkeyPatch) -> None:
    from services import admin_health_service, gate_verdict_triggers

    monkeypatch.setattr(gate_verdict_triggers, "last_repost_run", lambda: None)
    never = admin_health_service._probe_gate_verdict_repost()
    assert (never.status, never.detail_code) == ("degraded", "gate_verdict_repost.never")

    def down() -> None:
        raise ConnectionError("redis://user:secret@redis:6379/0 refused")

    monkeypatch.setattr(gate_verdict_triggers, "last_repost_run", down)
    broken = admin_health_service._probe_gate_verdict_repost()
    assert (broken.status, broken.detail_code) == ("down", None)
    assert "secret" not in (broken.detail or "")


async def test_get_system_health_shows_the_repost_only_while_gate_verdicts_are_on(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from schemas.admin_ops import HealthComponent
    from services import admin_health_service

    probe = HealthComponent(name="gate_verdict_repost", status="ok", detail=None, value=1)
    monkeypatch.setattr(admin_health_service, "_probe_gate_verdict_repost", lambda: probe)
    monkeypatch.setattr(admin_health_service, "_probe_redis", lambda: probe)
    monkeypatch.setattr(admin_health_service, "_probe_celery", lambda: probe)

    monkeypatch.setattr(admin_health_service, "gate_verdicts_enabled", lambda: False)
    off = await get_system_health(db_session)
    assert off.components.count(probe) == 2  # the redis and celery stand-ins

    monkeypatch.setattr(admin_health_service, "gate_verdicts_enabled", lambda: True)
    on = await get_system_health(db_session)
    assert on.components[-1] is probe
    assert on.components.count(probe) == 3


def test_the_last_repost_run_round_trips_through_redis(monkeypatch: pytest.MonkeyPatch) -> None:
    from services import gate_verdict_triggers

    client = gate_verdict_triggers._redis()
    assert client.exists(gate_verdict_triggers.REPOST_LAST_RUN_KEY) == 0
    at = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    try:
        gate_verdict_triggers.record_repost_run(at)
        assert gate_verdict_triggers.last_repost_run() == at
        assert 0 < client.ttl(gate_verdict_triggers.REPOST_LAST_RUN_KEY) <= 24 * 3600
    finally:
        client.delete(gate_verdict_triggers.REPOST_LAST_RUN_KEY)
    assert gate_verdict_triggers.last_repost_run() is None
