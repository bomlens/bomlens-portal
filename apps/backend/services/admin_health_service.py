# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Admin system-health service — Phase 4 PR #14.

Aggregates the per-component probes the ops dashboard polls every 30s:

  - postgres        — ``SELECT 1``.
  - redis           — ``PING``.
  - celery          — ``celery_app.control.ping(timeout=2)``; worker count ≥ 1.
  - disk            — derived from :func:`services.admin_disk_service.get_disk_telemetry`.
  - active_scans    — count of ``status IN ('queued', 'running')``.
  - last_24h_errors — count of ``status='failed' AND finished_at > now()-24h``.
  - worker_build    - what the scan workers last saw of ``worker-build``.

W6-#43a (ADR-0001): the DT breaker probe was removed when DT was replaced
by Trivy; the Trivy DB health panel is a separate W6-#43e follow-up.

Each probe is independent: a failed probe contributes a single ``down`` /
``degraded`` component without raising, so a partial outage produces a
useful response instead of a 500.

CLAUDE.md core rule #11: every accessor reads env at call time. We do not
cache the redis URL / celery app reference at module level.
"""

from __future__ import annotations

import asyncio
import os
from datetime import UTC, datetime, timedelta
from typing import Any

import redis as _redis
import structlog
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import gate_verdicts_enabled, redis_url, scan_engine
from core.plural import count_noun, noun
from models import Scan
from schemas.admin_ops import (
    HealthComponent,
    HealthStatus,
    SystemHealthOut,
)
from services import rematch_queue
from services.admin_disk_service import _strip_credentials, get_disk_telemetry

log = structlog.get_logger("admin.health.service")

# ---------------------------------------------------------------------------
# Detail codes
# ---------------------------------------------------------------------------
#
# Every state this service *knows how to describe* carries a stable code, so a
# UI can render it in the reader's language. The English ``detail`` string is
# still populated alongside it: it is what the API, the CLI and any non-UI
# consumer read, and it is the fallback for a code a client does not know.
#
# G0-5 found "no workers responded" sitting in the middle of an otherwise
# Korean admin page. The states below are the ones the product writes itself,
# so they are the ones it can be asked to translate.
#
# Probe EXCEPTIONS deliberately get no code. ``TypeError: connection refused``
# is a diagnostic, and translating it would make it a worse one — the operator
# needs the text the runtime produced, verbatim.


def _now() -> datetime:
    return datetime.now(tz=UTC)


# ---------------------------------------------------------------------------
# Per-component probes
# ---------------------------------------------------------------------------


async def _probe_postgres(session: AsyncSession) -> HealthComponent:
    try:
        await session.execute(text("SELECT 1"))
        return HealthComponent(name="postgres", status="ok", detail=None, value=None)
    except Exception as exc:  # noqa: BLE001
        log.warning("admin.health.postgres_failed", error=str(exc))
        return HealthComponent(
            name="postgres",
            status="down",
            detail=_strip_credentials(f"{type(exc).__name__}: {exc}"),
            value=None,
        )


def _probe_redis() -> HealthComponent:
    try:
        client = _redis.Redis.from_url(redis_url(), decode_responses=True)
        ok = bool(client.ping())
        client.close()  # type: ignore[no-untyped-call]
    except Exception as exc:  # noqa: BLE001
        log.warning("admin.health.redis_failed", error=str(exc))
        return HealthComponent(
            name="redis",
            status="down",
            detail=_strip_credentials(f"{type(exc).__name__}: {exc}"),
            value=None,
        )
    return HealthComponent(
        name="redis",
        status="ok" if ok else "down",
        detail=None if ok else "PING returned False",
        detail_code=None if ok else "redis.ping_false",
        value=None,
    )


def _probe_celery(*, celery_app_override: Any | None = None) -> HealthComponent:
    """
    Send ``control.ping`` with a 2-second budget and count alive workers.

    The Celery control client returns a list of ``{worker_name: {"ok": "pong"}}``
    dicts. We treat ``len(replies) >= 1`` as ok, 0 as down. The injection
    point is for unit tests — pass an object with the same ``.control.ping``
    surface.
    """
    if celery_app_override is None:
        from tasks.celery_app import celery_app

        celery_app_override = celery_app
    try:
        replies = celery_app_override.control.ping(timeout=2.0) or []
    except Exception as exc:  # noqa: BLE001
        log.warning("admin.health.celery_failed", error=str(exc))
        return HealthComponent(
            name="celery",
            status="down",
            detail=_strip_credentials(f"{type(exc).__name__}: {exc}"),
            value=None,
        )
    count = len(replies)
    if count >= 1:
        return HealthComponent(
            name="celery",
            status="ok",
            detail=f"{count_noun(count, 'worker')} responded",
            detail_code="celery.workers_responded",
            detail_params={"count": count},
            value=count,
        )
    return HealthComponent(
        name="celery",
        status="down",
        detail="no workers responded",
        detail_code="celery.no_workers",
        value=0,
    )


async def _probe_disk(session: AsyncSession) -> HealthComponent:
    """Derive a one-line disk summary from the per-mount telemetry."""
    try:
        telemetry = await get_disk_telemetry(session)
    except Exception as exc:  # noqa: BLE001
        log.warning("admin.health.disk_failed", error=str(exc))
        return HealthComponent(
            name="disk",
            status="down",
            detail=_strip_credentials(f"{type(exc).__name__}: {exc}"),
            value=None,
        )

    # Worst-case status across all items wins. ``down`` > ``degraded`` > ``ok``.
    rank = {"ok": 0, "degraded": 1, "down": 2}
    worst: HealthStatus = "ok"
    worst_name = ""
    worst_pct: float | None = None
    for item in telemetry.items:
        if rank[item.status] > rank[worst]:
            worst = item.status
            worst_name = item.name
            worst_pct = item.used_pct

    detail: str | None = None
    detail_code: str | None = None
    detail_params: dict[str, str | int | float] | None = None
    if worst != "ok":
        if worst_pct is not None:
            detail = f"{worst_name}: {worst_pct}% used"
            detail_code = "disk.worst_mount"
            detail_params = {"name": worst_name, "pct": worst_pct}
        else:
            detail = worst_name
            detail_code = "disk.worst_mount_unknown"
            detail_params = {"name": worst_name}
    return HealthComponent(
        name="disk",
        status=worst,
        detail=detail,
        detail_code=detail_code,
        detail_params=detail_params,
        value=worst_pct,
    )


def _active_scans_warn() -> int:
    """Queued+running count at/above which the queue is flagged ``degraded``."""
    return int(os.getenv("HEALTH_ACTIVE_SCANS_WARN", "50"))


def _active_scans_crit() -> int:
    """Queued+running count at/above which the queue is flagged ``down`` —
    a backlog this large almost always means stuck / zombie scans rather than
    legitimate load (worker concurrency is small)."""
    return int(os.getenv("HEALTH_ACTIVE_SCANS_CRIT", "200"))


async def _probe_active_scans(session: AsyncSession) -> HealthComponent:
    stmt = select(func.count()).select_from(Scan).where(Scan.status.in_(("queued", "running")))
    try:
        count = int((await session.execute(stmt)).scalar_one())
    except Exception as exc:  # noqa: BLE001
        log.warning("admin.health.active_scans_failed", error=str(exc))
        return HealthComponent(
            name="active_scans",
            status="down",
            detail=_strip_credentials(f"{type(exc).__name__}: {exc}"),
            value=None,
        )

    # A perpetually-large in-flight queue is a real operational signal (stuck
    # dispatch, dead workers, zombie scans), not "healthy". Classify against
    # env-tunable thresholds instead of always reporting ok.
    warn = _active_scans_warn()
    crit = _active_scans_crit()
    if count >= crit:
        status: HealthStatus = "down"
    elif count >= warn:
        status = "degraded"
    else:
        status = "ok"

    return HealthComponent(
        name="active_scans",
        status=status,
        detail=f"{count_noun(count, 'scan')} queued or running",
        detail_code="active_scans.count",
        detail_params={"count": count},
        value=count,
    )


async def _probe_last_24h_errors(session: AsyncSession) -> HealthComponent:
    cutoff = _now() - timedelta(hours=24)
    stmt = (
        select(func.count())
        .select_from(Scan)
        .where(Scan.status == "failed", Scan.completed_at > cutoff)
    )
    try:
        count = int((await session.execute(stmt)).scalar_one())
    except Exception as exc:  # noqa: BLE001
        log.warning("admin.health.last_24h_errors_failed", error=str(exc))
        return HealthComponent(
            name="last_24h_errors",
            status="down",
            detail=_strip_credentials(f"{type(exc).__name__}: {exc}"),
            value=None,
        )

    # No fixed threshold — the operator decides what "too many" means. We
    # report ok for any count and surface the number; the UI colours the
    # card based on local heuristics if it wants to.
    return HealthComponent(
        name="last_24h_errors",
        status="ok",
        detail=f"{count} failed {noun(count, 'scan')} in the last 24h",
        detail_code="last_24h_errors.count",
        detail_params={"count": count},
        value=count,
    )


#: A repost run older than this reads as stale: the beat runs it every five
#: minutes, so three missed runs (unit 4-13).
GATE_VERDICT_REPOST_STALE_MINUTES = 15


def _probe_gate_verdict_repost() -> HealthComponent:
    """When the gate verdict repost beat last finished a run. Without it a
    status whose post timed out or failed stays wrong on the code host, so a
    run older than :data:`GATE_VERDICT_REPOST_STALE_MINUTES` (or none in the
    last day) is ``degraded``. Shown only while ``GATE_VERDICTS_ENABLED`` is
    on."""
    from services.gate_verdict_triggers import last_repost_run

    try:
        last = last_repost_run()
    except Exception as exc:  # noqa: BLE001
        log.warning("admin.health.gate_verdict_repost_failed", error=str(exc))
        return HealthComponent(
            name="gate_verdict_repost",
            status="down",
            detail=_strip_credentials(f"{type(exc).__name__}: {exc}"),
            value=None,
        )
    if last is None:
        return HealthComponent(
            name="gate_verdict_repost",
            status="degraded",
            detail="No repost run in the last day",
            detail_code="gate_verdict_repost.never",
            value=None,
        )
    minutes = max(int((_now() - last).total_seconds() // 60), 0)
    stale = minutes >= GATE_VERDICT_REPOST_STALE_MINUTES
    return HealthComponent(
        name="gate_verdict_repost",
        status="degraded" if stale else "ok",
        detail=f"Last repost run {minutes} min ago",
        detail_code="gate_verdict_repost.stale" if stale else "gate_verdict_repost.last_run",
        detail_params={"count": minutes},
        value=minutes,
    )


def _probe_worker_build() -> HealthComponent:
    """Whether the scan workers reach ``worker-build``, which runs the build
    tools of in-process source scans and the reachability analysis. The API
    cannot ask it: only the scan workers share a network with it, so they
    report what they see (``tasks.build_worker_report``)."""
    from services.build_worker_status import last_report

    try:
        report = last_report()
    except Exception as exc:  # noqa: BLE001
        log.warning("admin.health.worker_build_failed", error=str(exc))
        return HealthComponent(
            name="worker_build",
            status="down",
            detail=_strip_credentials(f"{type(exc).__name__}: {exc}"),
            value=None,
        )
    if report is None:
        return HealthComponent(
            name="worker_build",
            status="degraded",
            detail="no scan worker has reported on worker-build in the last minutes",
            detail_code="worker_build.no_report",
            value=None,
        )
    if report.answering == 0:
        # Without it every in-process source scan fails; under the BomLens
        # engine only the reachability analysis is missing.
        needed = scan_engine() == "inprocess"
        return HealthComponent(
            name="worker_build",
            status="down" if needed else "degraded",
            detail=(
                "worker-build does not answer: in-process source scans fail"
                if needed
                else "worker-build does not answer: Go reachability is not analysed"
            ),
            detail_code="worker_build.missing_scans" if needed else "worker_build.missing",
            value=0,
        )
    return HealthComponent(
        name="worker_build",
        status="ok",
        detail=f"{count_noun(report.answering, 'build worker')} answered",
        detail_code="worker_build.answering",
        detail_params={"count": report.answering},
        value=report.answering,
    )


async def _probe_vulnerability_rematch(session: AsyncSession) -> HealthComponent:
    """Current results the vulnerability rematch is behind on. Their findings
    miss the CVEs published since, and nothing else says so."""
    try:
        counts = await rematch_queue.rematch_state_counts(session)
        lost = await rematch_queue.stored_sboms_lost(session, counts)
    except Exception as exc:  # noqa: BLE001
        log.warning("admin.health.vulnerability_rematch_failed", error=str(exc))
        return HealthComponent(
            name="vulnerability_rematch",
            status="down",
            detail=_strip_credentials(f"{type(exc).__name__}: {exc}"),
            value=None,
        )
    overdue = counts[rematch_queue.STATE_OVERDUE]
    failing = counts[rematch_queue.STATE_FAILING]
    no_sbom = counts[rematch_queue.STATE_NO_SBOM]
    total = overdue + failing + counts[rematch_queue.STATE_CURRENT]
    params: dict[str, str | int | float] = {
        "count": total,
        "overdue": overdue,
        "failing": failing,
        "no_sbom": no_sbom,
    }
    if lost:
        return HealthComponent(
            name="vulnerability_rematch",
            status="degraded",
            detail=(
                f"No scan can be matched: {no_sbom} without a stored SBOM. "
                "Check that the workspace volume is mounted and was restored"
            ),
            detail_code="vulnerability_rematch.no_sbom",
            detail_params=params,
            value=no_sbom,
        )
    # Each said part has its name in the code, which picks the translation.
    said: list[tuple[str, str]] = []
    if overdue:
        said.append(
            ("overdue", f"{overdue} of {count_noun(total, 'scan')} waiting too long for a match")
        )
    if failing:
        said.append(("failing", f"{failing} of {count_noun(total, 'scan')} could not be matched"))
    if not said:
        said.append(("up_to_date", f"{count_noun(total, 'scan')} up to date"))
    if no_sbom:
        said.append(("no_sbom", f"{no_sbom} without a stored SBOM"))
    detail = ", ".join(text for _, text in said)
    if overdue:
        detail += ". If this lasts, check the beat, then raise VULN_REMATCH_BATCH_SIZE"
    return HealthComponent(
        name="vulnerability_rematch",
        status="degraded" if rematch_queue.needs_attention(counts) else "ok",
        detail=detail,
        detail_code=f"vulnerability_rematch.{'_and_'.join(name for name, _ in said)}",
        detail_params=params,
        value=overdue + failing,
    )


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


async def get_system_health(session: AsyncSession) -> SystemHealthOut:
    """Run every probe in sequence and return the aggregated payload.

    Sequence rather than ``asyncio.gather`` because each probe touches a
    single resource and the real bottleneck is the Redis / Celery network
    hop — fanning out via gather adds complexity without measurable
    speedup at the per-poll cadence the dashboard uses.

    Those two hops are synchronous clients, so they run in worker threads.
    The Celery probe waits up to its 2-second ping budget on every poll and
    would hold the event loop for all of it, one dashboard poll delaying
    every other request in the process, worst exactly when the workers are
    already unwell.
    """
    components = [
        await _probe_postgres(session),
        await asyncio.to_thread(_probe_redis),
        await asyncio.to_thread(_probe_celery),
        await _probe_disk(session),
        await _probe_active_scans(session),
        await _probe_last_24h_errors(session),
        await _probe_vulnerability_rematch(session),
    ]
    if gate_verdicts_enabled():
        components.append(await asyncio.to_thread(_probe_gate_verdict_repost))
    # Last, so that the rows before it keep their place for scripts that read by position.
    components.append(await asyncio.to_thread(_probe_worker_build))
    return SystemHealthOut(components=components, updated_at=_now())


__all__ = [
    "get_system_health",
]
