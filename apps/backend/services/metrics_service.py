# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
What the metrics endpoint publishes, and nothing else (N10).

The list of series lives in ``tests/contracts/metrics-series.json`` and this
module is held to it. That is the wrong way round for most code and the right
way round here: an operational endpoint grows one series at a time, each
obviously fine on its own, and nobody re-reads the whole output to notice that
it now says how many people work at the company and what their projects are
called. Adding a series means editing the list, which is a moment somebody
decides it is safe to publish.

Two rules hold for every series, and the contract test checks both. The value
is an aggregate and never a row, so a count of scans is fine and a scan id is
not. The labels are a closed vocabulary this module owns, never a string that
came from a user, so no project, package, person or repository name can reach
the output.

The exposition format is written by hand rather than pulled in as a
dependency. It is four lines of string formatting for gauges, and the
alternative is a package on the request path of an endpoint that exists to be
scraped by something outside the deployment.

A value that cannot be read produces no sample rather than a zero, and says
so in ``bomlens_portal_metrics_source_up`` or
``bomlens_portal_metrics_optional_read_up`` (``services.metrics_sources``).

Two series (``bomlens_portal_broker_queue_backlog``, ``bomlens_portal_scan_queue_wait_seconds``)
carry their own switch, ``queue_backlog_metrics_enabled()`` (core.config),
off by default and separate from the endpoint's own on/off: they ask the broker
for every queue's length on each scrape. The endpoint reads Redis without them
too, for what beat and the periodic comparisons last wrote there, and for the
engine queue where the engine is in use.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from functools import lru_cache, partial
from typing import TYPE_CHECKING

import redis as _redis
import structlog
from sqlalchemy import Select, String, cast, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import (
    audit_export_lag_seconds,
    audit_export_url,
    gate_verdicts_enabled,
    queue_backlog_metrics_enabled,
    redis_url,
    scan_engine,
    scan_hard_time_limit_seconds,
    security_finding_states_enabled,
    slsa_builder_version,
    trustedoss_built_at,
    trustedoss_commit,
)
from core.readiness import check_schema_readiness, compute_expected_heads
from models import (
    ComponentApproval,
    Project,
    Scan,
    User,
    Vulnerability,
    VulnerabilityFinding,
)
from models.scan import SCAN_STATUS_VALUES, VULN_SEVERITY_VALUES
from models.security_finding_vocab import VERDICT_READ_CURRENT
from models.task_run import TaskRun
from services import scan_outcome
from services.admin_disk_service import read_workspace_volume
from services.beat_state import read_beat_state
from services.bounded_reads import blocking_read
from services.build_worker_status import last_report as last_build_worker_report
from services.gate_verdict_triggers import last_repost_run
from services.metrics_sources import OPTIONAL_READS, SOURCES, SourceReads
from services.rematch_queue import lost_uploads, rematch_state_counts
from services.sca_verdict import package_open_condition, verdict_select
from services.sca_verdict_consistency import read_report as read_consistency_report
from services.sca_verdict_cutover import count_states, pair_states_select
from services.sca_verdict_cutover_budget import STREAK_LIMIT
from services.sca_verdict_cutover_budget import read_streaks as read_time_budget_streaks
from services.sign_in_failure_report import last_full_hour as failed_sign_ins_last_full_hour
from services.trivy_health_service import get_trivy_db_status_cached

if TYPE_CHECKING:
    from services.admin_health_checks import ExportFacts

log = structlog.get_logger("services.metrics")


def _line(name: str, value: float, **labels: str) -> str:
    if labels:
        rendered = ",".join(f'{key}="{value}"' for key, value in sorted(labels.items()))
        return f"{name}{{{rendered}}} {value}\n"
    return f"{name} {value}\n"


def _block(
    name: str,
    help_text: str,
    kind: str,
    samples: list[tuple[dict[str, str], float]],
) -> str:
    out = [f"# HELP {name} {help_text}\n", f"# TYPE {name} {kind}\n"]
    for labels, value in samples:
        out.append(_line(name, value, **labels))
    return "".join(out)


async def _count(session: AsyncSession, stmt: Select[tuple[int]]) -> int:
    return int((await session.execute(stmt)).scalar_one())



#: Longest a read of the vulnerability database's metadata file may take.
VULN_DB_READ_SECONDS = 3.0

#: Window the task-run aggregates cover. A constant rather than a setting:
#: changing it changes what the series means, and a time series whose
#: definition moved cannot be compared with its own past. Ninety days of rows
#: are retained, but a ninety-day average would hide a regression that started
#: yesterday, which is the case these metrics exist for.
_TASK_RUN_WINDOW = timedelta(hours=24)

#: Quantiles reported for task duration, and the suffix each is published
#: under. They go in the metric name rather than a ``quantile`` label: that
#: label belongs to Prometheus' summary type, which also promises ``_sum`` and
#: ``_count`` and a counter underneath. These are gauges over a sliding
#: window, so borrowing the label would describe them as something they are
#: not.
#:
#: p99 is left out on purpose. Beat schedules here range from every five
#: minutes to weekly, so a day's window holds one or two runs of the sparse
#: ones and a 99th percentile of two samples is just the maximum wearing a
#: statistic's name.
_DURATION_QUANTILES = ((0.5, "p50"), (0.95, "p95"))


async def _task_run_outcomes(session: AsyncSession) -> dict[tuple[str, str], int]:
    """Runs per (task, outcome) inside the window.

    Unfinished runs carry a NULL outcome and are counted under ``running``.
    They are not dropped: a task that starts and never reports back is the
    shape a killed worker leaves, and a series that omitted it would show the
    failure as an absence of data rather than as a number.
    """
    cutoff = datetime.now(UTC) - _TASK_RUN_WINDOW
    rows = (
        await session.execute(
            select(TaskRun.task_name, TaskRun.outcome, func.count())
            .where(TaskRun.started_at >= cutoff)
            .group_by(TaskRun.task_name, TaskRun.outcome)
        )
    ).all()
    return {
        (str(name), str(outcome) if outcome else "running"): int(count)
        for name, outcome, count in rows
    }


async def _task_run_durations(
    session: AsyncSession,
) -> dict[tuple[str, str], float]:
    """Duration quantiles per task, over finished runs inside the window.

    Computed in the database with ``percentile_cont`` rather than by pulling
    rows into Python: this runs on every scrape and the row count grows with
    scheduler traffic.

    An interrupted run is left out: its ``finished_at`` is when the portal
    learned that it had stopped, which can be hours after it did.
    """
    cutoff = datetime.now(UTC) - _TASK_RUN_WINDOW
    seconds = func.extract("epoch", TaskRun.finished_at - TaskRun.started_at)
    columns = [
        func.percentile_cont(q).within_group(seconds.asc()).label(suffix)
        for q, suffix in _DURATION_QUANTILES
    ]
    rows = (
        await session.execute(
            select(TaskRun.task_name, *columns)
            .where(
                TaskRun.started_at >= cutoff,
                TaskRun.finished_at.is_not(None),
                TaskRun.outcome.is_distinct_from("interrupted"),
            )
            .group_by(TaskRun.task_name)
        )
    ).all()

    out: dict[tuple[str, str], float] = {}
    for row in rows:
        name = str(row[0])
        for i, (_, suffix) in enumerate(_DURATION_QUANTILES):
            value = row[i + 1]
            if value is not None:
                out[(name, suffix)] = float(value)
    return out


async def _task_run_last_recorded(session: AsyncSession) -> float:
    """Unix time of the most recent task-run row, 0 when there are none.

    This one watches the watcher. The recorder swallows its own errors so that
    recording history can never fail the work being recorded, which means a
    missing grant, an unrun migration or a revoked permission produces no
    symptom: tasks keep succeeding and the table quietly stays empty. A
    deployment whose scheduler runs every few minutes and whose newest row is
    hours old has lost its history without anything else noticing.

    No threshold is applied here. Beat schedules in this repo range from five
    minutes to weekly, and which of them a given deployment enables is a local
    fact, so the judgement belongs to whatever scrapes this.
    """
    newest = (
        await session.execute(select(func.max(TaskRun.started_at)))
    ).scalar_one_or_none()
    return newest.timestamp() if newest else 0.0



#: Window the scan-outcome aggregates (#496) cover, by ``scans.completed_at``.
#: Scans have retention sweeps, so a count over all rows would fall when the
#: sweep runs and read to a collector as a reset; a fixed window does not. The
#: constant is in the series names (``_24h``) for the same reason as
#: ``_TASK_RUN_WINDOW``: a series whose window moved cannot be compared with
#: its own past. Compared against the database clock (``now()``), the clock
#: that wrote ``completed_at``.
_SCAN_OUTCOME_WINDOW_HOURS = 24

#: Label for a recorded value outside the vocabulary this code owns (a stage
#: or reason written by a newer or older release, or a malformed record). Kept
#: rather than dropped: a series that skipped it would show the gap as nothing
#: having happened.
_UNKNOWN_LABEL = "unknown"

_TERMINAL_SCAN_STATUSES = tuple(
    status for status in SCAN_STATUS_VALUES if status not in ("queued", "running")
)


def _known(value: object, vocabulary: tuple[str, ...]) -> str:
    return value if isinstance(value, str) and value in vocabulary else _UNKNOWN_LABEL


async def _scans_finished(session: AsyncSession) -> dict[str, int]:
    """Scans that reached a terminal status inside the window, by status.

    The denominator for the stage series below: "scancode was skipped on 40
    scans" means something different on a day with 40 scans than on a day
    with 4,000.
    """
    counts = dict.fromkeys(_TERMINAL_SCAN_STATUSES, 0)
    rows = (
        await session.execute(
            text(
                "SELECT status::text, count(*) FROM scans "
                "WHERE completed_at >= now() - make_interval(hours => :hours) "
                "GROUP BY 1"
            ),
            {"hours": _SCAN_OUTCOME_WINDOW_HOURS},
        )
    ).all()
    for status, count in rows:
        key = _known(status, _TERMINAL_SCAN_STATUSES)
        counts[key] = counts.get(key, 0) + int(count)
    return counts


async def _scan_stages_degraded(
    session: AsyncSession, hours: int = _SCAN_OUTCOME_WINDOW_HOURS
) -> dict[tuple[str, str], int]:
    """Scans per (stage, reason) whose ``stage_outcomes`` recorded a degradation.

    Read in the database with ``jsonb_each`` so a scrape does not pull the
    window's metadata into Python. A record that is not an object counts as
    no degradation, the reading ``scan_outcome.degraded_stages`` applies; a
    stage or reason outside the vocabulary is counted under ``unknown``.
    """
    rows = (
        await session.execute(
            text(
                "SELECT o.key, o.value ->> 'reason', count(*) FROM scans s "
                "CROSS JOIN LATERAL jsonb_each(CASE "
                "WHEN jsonb_typeof(s.metadata -> 'stage_outcomes') = 'object' "
                "THEN s.metadata -> 'stage_outcomes' ELSE '{}'::jsonb END) AS o "
                "WHERE s.completed_at >= now() - make_interval(hours => :hours) "
                "GROUP BY 1, 2"
            ),
            {"hours": hours},
        )
    ).all()
    out: dict[tuple[str, str], int] = {}
    for stage, reason, count in rows:
        key = (
            _known(stage, scan_outcome.DEGRADABLE_STAGES),
            _known(reason, scan_outcome.STAGE_REASONS),
        )
        out[key] = out.get(key, 0) + int(count)
    return out


async def _scancode_skipped(
    session: AsyncSession, hours: int = _SCAN_OUTCOME_WINDOW_HOURS
) -> dict[str, int]:
    """Scans per reason whose first-party licence detection did not run (#496)."""
    counts = dict.fromkeys(scan_outcome.SCANCODE_SKIP_REASONS, 0)
    rows = (
        await session.execute(
            text(
                "SELECT s.metadata ->> 'scancode_skipped', count(*) FROM scans s "
                "WHERE s.completed_at >= now() - make_interval(hours => :hours) "
                "AND s.metadata -> 'scancode_skipped' IS NOT NULL "
                "GROUP BY 1"
            ),
            {"hours": hours},
        )
    ).all()
    for reason, count in rows:
        key = _known(reason, scan_outcome.SCANCODE_SKIP_REASONS)
        counts[key] = counts.get(key, 0) + int(count)
    return counts


async def _license_lookups_skipped(
    session: AsyncSession, hours: int = _SCAN_OUTCOME_WINDOW_HOURS
) -> dict[str, int]:
    """Licence lookups not made, summed per reason over the window (#496).

    The count is ``not_looked_up`` from each scan's ``license_enrichment``
    record, so one scan that skipped 300 lookups weighs 300. A record whose
    count is not a number adds 0 but still puts its reason on the output.
    """
    counts = dict.fromkeys(scan_outcome.LICENSE_LOOKUP_REASONS, 0)
    rows = (
        await session.execute(
            text(
                "SELECT le ->> 'not_looked_up_reason', "
                "sum(CASE WHEN jsonb_typeof(le -> 'not_looked_up') = 'number' "
                "THEN (le ->> 'not_looked_up')::numeric ELSE 0 END) "
                "FROM (SELECT s.metadata -> 'license_enrichment' AS le FROM scans s "
                "WHERE s.completed_at >= now() - make_interval(hours => :hours)) AS x "
                "WHERE le IS NOT NULL GROUP BY 1"
            ),
            {"hours": hours},
        )
    ).all()
    for reason, total in rows:
        key = _known(reason, scan_outcome.LICENSE_LOOKUP_REASONS)
        counts[key] = counts.get(key, 0) + int(total or 0)
    return counts


def _vuln_db_freshness() -> tuple[float, float]:
    """When the vulnerability database was last updated, and our refresh gap.

    Two values because neither answers the question alone. The timestamp says
    when the data stopped changing; the interval says how long that is
    supposed to be able to go on. A collector that has both can decide
    staleness for the deployment it is watching, which is the only place that
    decision can be made correctly: schedules differ, and an air-gapped
    install that mirrors the database on a slower cadence is not broken.

    No threshold is computed here, and the panel's own fresh / stale
    classification is deliberately not published. That bucketing exists for a
    screen somebody is looking at; a series carrying it would freeze one
    judgement into the metric and make the collector's own rule unreachable.

    Reads the cached snapshot. The uncached read touches the filesystem, and
    this runs on every scrape.

    Returns ``(0.0, interval)`` when no database has been downloaded yet.
    Zero is distinguishable from any real timestamp and keeps the series
    present, which matters: a missing series draws nothing on a dashboard and
    reads as nothing being wrong, and "no database at all" is the worst state
    this can be in.
    """
    status = get_trivy_db_status_cached()
    last_update = status.last_update.timestamp() if status.last_update else 0.0
    return last_update, float(status.refresh_interval_hours)


def _build_time_seconds() -> float:
    """``TRUSTEDOSS_BUILT_AT`` as Unix seconds, or ``0.0`` when unset/unparseable.

    O11: the label on ``bomlens_portal_build_info`` carries the human-readable ISO
    string; this is the same value as a number, published separately so a
    collector can compute "image age" (``time() - this``) without parsing a
    label, the convention ``bomlens_portal_vuln_db_last_update_timestamp_seconds``
    below already uses for the same reason. Zero rather than omitting the
    series: a missing series draws nothing on a dashboard and reads as
    nothing being wrong, and "no build timestamp at all" is a state worth
    seeing.
    """
    raw = trustedoss_built_at()
    if raw == "unknown":
        return 0.0
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


async def _projects(session: AsyncSession) -> int:
    return await _count(session, select(func.count()).select_from(Project))


async def _scans_by_status(session: AsyncSession) -> dict[str, int]:
    counts = {status: 0 for status in SCAN_STATUS_VALUES}
    for status, count in (
        await session.execute(select(Scan.status, func.count()).group_by(Scan.status))
    ).all():
        # A status the enum does not know cannot appear, but if the enum grows
        # and this dict does not, the row is dropped rather than emitted under
        # a label nobody declared.
        if status in counts:
            counts[status] = int(count)
    return counts


async def _open_findings_by_severity(session: AsyncSession) -> dict[str, int]:
    open_by_severity = {severity: 0 for severity in VULN_SEVERITY_VALUES}
    # Open now, as the verdict accessor reads it (``current``): a finding the
    # default branch resolved is no longer work, whichever scan still has it.
    # Built on the accessor's own statement rather than joined to its view, so
    # the whole-table count reads ``vulnerability_findings`` once.
    verdict = (
        verdict_select(VERDICT_READ_CURRENT)
        .add_columns(VulnerabilityFinding.vulnerability_id.label("vulnerability_id"))
        # Only a succeeded scan holds a result: a re-run that failed before its
        # Trivy stage keeps the earlier attempt's findings on a ``failed`` scan
        # (they are reconciled, not deleted up front), and those are no work.
        .where(cast(Scan.status, String) == "succeeded")
        .subquery("open_finding_verdicts")
    )
    for severity, count in (
        await session.execute(
            # Severity lives on the CVE rather than on the finding, so this
            # joins rather than reading a column off the finding row. Counting
            # findings and not CVEs is deliberate: one CVE in forty projects
            # is forty pieces of work.
            select(Vulnerability.severity, func.count())
            .join(verdict, verdict.c.vulnerability_id == Vulnerability.id)
            .where(package_open_condition(verdict))
            .group_by(Vulnerability.severity)
        )
    ).all():
        if severity in open_by_severity:
            open_by_severity[severity] = int(count)
    return open_by_severity


async def _approvals_pending(session: AsyncSession) -> int:
    return await _count(
        session,
        select(func.count())
        .select_from(ComponentApproval)
        .where(ComponentApproval.status == "pending"),
    )


async def _active_accounts(session: AsyncSession) -> tuple[int, int]:
    """(people, service accounts) that can sign in or authenticate."""
    counts = []
    for service in (False, True):
        counts.append(
            await _count(
                session,
                select(func.count())
                .select_from(User)
                .where(User.is_active.is_(True), User.is_service_account.is_(service)),
            )
        )
    return counts[0], counts[1]


async def _pair_states(session: AsyncSession) -> dict[str, int]:
    return count_states(
        (
            await session.execute(
                pair_states_select(states_enabled=security_finding_states_enabled())
            )
        ).all()
    )


@lru_cache(maxsize=1)
def _expected_heads() -> tuple[str, ...]:
    # The revisions ship in the image; loading the script tree on every scrape
    # would cost more than the query it is compared with.
    return compute_expected_heads()


async def _schema_at_head(session: AsyncSession) -> bool:
    result = await check_schema_readiness(session, expected_heads=_expected_heads)
    if result.error is not None:
        raise RuntimeError("schema revision unreadable")
    return result.ready


def _engine_queue_length() -> int:
    from tasks.celery_app import _ENGINE_QUEUE

    return read_queue_lengths([_ENGINE_QUEUE])[_ENGINE_QUEUE]


def _timestamp(value: datetime | None) -> list[tuple[dict[str, str], float]]:
    return [] if value is None else [({}, value.timestamp())]


def _value(value: float | None) -> list[tuple[dict[str, str], float]]:
    return [] if value is None else [({}, value)]


def _labelled(
    label: str, counts: Mapping[str, float] | None
) -> list[tuple[dict[str, str], float]]:
    return [({label: key}, float(count)) for key, count in (counts or {}).items()]


#: The render that is under way, which later scrapes join.
_run: asyncio.Task[str] | None = None


async def render_metrics() -> str:
    """The whole document, in the order the contract file lists it.

    One render at a time per process, shared by the scrapes that arrive while
    it runs. It holds one of the few database connections the health page's
    reads also use (:mod:`services.bounded_reads`), so scrapes that pile up on
    a slow database must not take the rest. A caller that leaves does not end
    it: it finishes within its own limits.
    """
    global _run
    if _run is None or _run.done() or _run.get_loop() is not asyncio.get_running_loop():
        _run = asyncio.create_task(_render())
    return await asyncio.shield(_run)


async def _render() -> str:
    async with SourceReads() as reads:
        return await _document(reads)


async def _document(reads: SourceReads) -> str:
    """Read and format.

    One query per series rather than one clever query for all of them: this
    runs on a scrape interval, the counts are indexed, and a single readable
    statement per series is what lets somebody check that a metric measures
    what its name says.

    A series whose source could not be read keeps its HELP and TYPE lines and
    has no sample (``services.metrics_sources``).
    """
    # Imported here: the health checks import this module's queue reader.
    from services.admin_health_checks import (
        engine_in_use,
        read_backup_facts,
        read_engine_facts,
        read_export_facts,
    )

    # Beside the database reads: a volume that hangs must not use up the time
    # those have between them. Neither raises, and both end by themselves.
    workspace = asyncio.create_task(_workspace_used_ratio())
    vulnerability_database = asyncio.create_task(_vuln_db_or_none())

    # Redis first: whether it answers decides the other Redis reads.
    beat = await reads.redis("beat_state", read_beat_state)
    database_answers = await reads.probe_database()

    # The reads behind the alert rules on stopped work go first, so that a
    # slow count after them cannot use up the time they need, and only they
    # count towards ``source_up``. The two that walk the scan table's history
    # (verdict pairs, rematch) go last. The document's order is its own.
    backup = await reads.database("backup", read_backup_facts)
    at_head = await reads.database("schema", _schema_at_head)
    export_destination = audit_export_url()
    export = (
        None
        if export_destination is None
        else await reads.database(
            "audit_export",
            partial(read_export_facts, destination=export_destination, beat_started_at=None),
        )
    )
    last_recorded = await reads.database("task_run_last_recorded", _task_run_last_recorded)
    lost = await reads.database("lost_uploads", lost_uploads)
    engine_on = engine_in_use()
    engine_scans = (
        await reads.database("engine_scans", read_engine_facts) if engine_on else None
    )
    engine_messages = (
        await reads.redis("engine_queue", _engine_queue_length) if engine_on else None
    )
    # With the BomLens engine only the Go reachability analysis needs
    # worker-build. Scans keep their results without it, and the ones that
    # missed the analysis are in the scan stage series.
    build_worker = (
        await reads.redis("build_worker", last_build_worker_report)
        if scan_engine() == "inprocess"
        else None
    )
    projects = await reads.optional("projects", _projects)
    scans_by_status = await reads.optional("scans", _scans_by_status)
    open_by_severity = await reads.optional("open_findings", _open_findings_by_severity)
    approvals_pending = await reads.optional("approvals", _approvals_pending)
    accounts = await reads.optional("accounts", _active_accounts)
    outcomes = await reads.optional("task_run_outcomes", _task_run_outcomes)
    durations = await reads.optional("task_run_durations", _task_run_durations)
    finished = await reads.optional("scans_finished", _scans_finished)
    degraded = await reads.optional("scan_stages", _scan_stages_degraded)
    scancode = await reads.optional("scancode_skipped", _scancode_skipped)
    lookups = await reads.optional("license_lookups", _license_lookups_skipped)
    wait = (
        await reads.optional("scan_queue_wait", _oldest_queued_scan_wait_seconds)
        if queue_backlog_metrics_enabled()
        else None
    )
    sign_in_failures = await reads.optional("sign_in_failures", failed_sign_ins_last_full_hour)
    pair_states = await reads.optional("verdict_pairs", _pair_states)
    rematch = await reads.optional("rematch", rematch_state_counts)

    # After the last database read: a wait here counts towards their time.
    disk_ratio = await workspace
    vuln_db = await vulnerability_database
    if disk_ratio is None or vuln_db is None:
        reads.up["disk"] = False

    document = [
        _block(
            "bomlens_portal_projects_total",
            "Projects that exist, archived ones included.",
            "gauge",
            _value(projects),
        ),
        _block(
            "bomlens_portal_scans_total",
            "Scans by status. The queued and running counts are the ones an operator watches.",
            "gauge",
            _labelled("status", scans_by_status),
        ),
        _block(
            "bomlens_portal_vulnerability_findings_open",
            "Open vulnerability findings by severity, across every project.",
            "gauge",
            _labelled("severity", open_by_severity),
        ),
        _block(
            "bomlens_portal_component_approvals_pending",
            "Component approvals waiting on somebody.",
            "gauge",
            _value(approvals_pending),
        ),
        _block(
            "bomlens_portal_users_active",
            "Accounts that can sign in. Service accounts are counted separately.",
            "gauge",
            _value(None if accounts is None else accounts[0]),
        ),
        _block(
            "bomlens_portal_service_accounts_active",
            "Automation identities that can still authenticate.",
            "gauge",
            _value(None if accounts is None else accounts[1]),
        ),
        _block(
            "bomlens_portal_workspace_disk_used_ratio",
            "Workspace volume in use, 0 to 1. The scan guard refuses above its own threshold.",
            "gauge",
            _value(disk_ratio),
        ),
        # O11: which image is running, and when it was built. The Prometheus
        # build_info idiom, constant value 1, information carried entirely in
        # the labels (a gauge cannot carry a string as its value). Withheld
        # while the database does not answer at all: a failed scrape used to
        # be the only sign of that, and rules copied from an earlier release
        # alert on this series being absent.
        _block(
            "bomlens_portal_build_info",
            "Which image is running. Always 1; the version/commit/built_at "
            "labels are the payload.",
            "gauge",
            [
                (
                    {
                        "version": slsa_builder_version(),
                        "commit": trustedoss_commit(),
                        "built_at": trustedoss_built_at(),
                    },
                    1,
                )
            ]
            if database_answers
            else [],
        ),
        _block(
            "bomlens_portal_build_time_seconds",
            "Unix time the running image was built; 0 when unknown. "
            "Published separately from bomlens_portal_build_info's built_at label so "
            "a collector can derive image age without parsing a label.",
            "gauge",
            [({}, _build_time_seconds())],
        ),
    ]

    # O5: what the background scheduler has been doing. Gauges over a fixed
    # window rather than counters, because task_runs has a retention sweep and
    # a counter that goes down reads to a collector as a process restart.
    document.append(
        _block(
            "bomlens_portal_task_runs_24h",
            "Background task runs in the last 24h by task and outcome. "
            "outcome=running counts runs that started and never reported an end; "
            "retrying counts attempts that failed and are run again, failed the "
            "ones that are not, interrupted the ones whose worker was stopped.",
            "gauge",
            [
                ({"task": task, "outcome": outcome}, float(count))
                for (task, outcome), count in sorted((outcomes or {}).items())
            ],
        )
    )

    for _, suffix in _DURATION_QUANTILES:
        document.append(
            _block(
                f"bomlens_portal_task_run_duration_seconds_{suffix}_24h",
                f"Task duration in seconds, {suffix} over runs that finished "
                f"in the last 24h.",
                "gauge",
                [
                    ({"task": task}, value)
                    for (task, this_suffix), value in sorted((durations or {}).items())
                    if this_suffix == suffix
                ],
            )
        )

    document.append(
        _block(
            "bomlens_portal_vuln_db_last_update_timestamp_seconds",
            "Unix time the vulnerability database was last updated upstream; "
            "0 when none has been downloaded. Scans keep succeeding against a "
            "stale database, so nothing else reports this.",
            "gauge",
            _value(None if vuln_db is None else vuln_db[0]),
        )
    )
    document.append(
        _block(
            "bomlens_portal_vuln_db_refresh_interval_hours",
            "Configured hours between refresh attempts. Published so a "
            "collector can derive staleness from this deployment's own "
            "cadence rather than a threshold baked in here.",
            "gauge",
            _value(None if vuln_db is None else vuln_db[1]),
        )
    )
    document.append(
        _block(
            "bomlens_portal_task_runs_last_recorded_timestamp_seconds",
            "Unix time of the newest task-run row; 0 when the table is empty. "
            "Watches the recorder itself, which fails silently by design.",
            "gauge",
            _value(last_recorded),
        )
    )

    # #496: what the scan pipeline skipped or degraded, by stage and reason,
    # over the same kind of fixed window as the task-run series above. Gauges,
    # not counters: scan rows have retention sweeps. No threshold here; how many
    # skipped stages are too many is the collector's call.
    document.append(
        _block(
            "bomlens_portal_scans_finished_24h",
            "Scans that reached a terminal status in the last 24h, by status. "
            "The denominator for the scan stage series.",
            "gauge",
            _labelled("status", finished),
        )
    )
    document.append(
        _block(
            "bomlens_portal_scan_stages_degraded_24h",
            "Scans finished in the last 24h on which an optional stage degraded, by "
            "stage and reason. A pair appears once a scan in the window records it; "
            "unknown counts values outside this release's vocabulary.",
            "gauge",
            [
                ({"stage": stage, "reason": reason}, float(count))
                for (stage, reason), count in sorted((degraded or {}).items())
            ],
        )
    )
    document.append(
        _block(
            "bomlens_portal_scan_scancode_skipped_24h",
            "Scans finished in the last 24h on which license detection in the "
            "project's own files (scancode) did not run, by reason. Turned off on "
            "purpose is not counted.",
            "gauge",
            _labelled("reason", scancode),
        )
    )
    document.append(
        _block(
            "bomlens_portal_scan_license_lookups_skipped_24h",
            "License lookups not made by scans finished in the last 24h, summed, by "
            "reason. Those components stay license-unknown.",
            "gauge",
            _labelled("reason", lookups),
        )
    )

    # How far the vulnerability rematch is. Nothing else shows it: a rematch
    # that never reaches a scan leaves no error, only findings that stop aging
    # with the vulnerability database.
    document.append(
        _block(
            "bomlens_portal_rematch_scans",
            "Current scan results by where they stand with the vulnerability rematch: "
            "current, overdue (not matched in time after a vulnerability database refresh), "
            "failing (tried since then without a match), no_sbom (no stored SBOM to match) and "
            "container (never matched again).",
            "gauge",
            _labelled("state", rematch),
        )
    )

    # Stage 2b-10a: where each pair's SCA verdict lives, and why a pair is
    # not cut over yet. A state, read off the database at every scrape, so
    # it never drifts from what ``--check`` of the cutover script reports.
    document.append(
        _block(
            "bomlens_portal_sca_verdict_pairs",
            "Projects and package gates by where their SCA verdict lives: cut_over to "
            "the finding layer, or left and why (pending, unlinked_rows, "
            "no_baseline_scan, stale_baseline_scan, upload_only, no_unit_target, "
            "units_held, states_disabled, unit_already_judged).",
            "gauge",
            _labelled("state", pair_states),
        )
    )
    # Stage 2b-12: pairs the cutover beat rolled back for time, by whether
    # they reached the streak at which the beat reports them (Redis, written
    # by the beat). No samples when it cannot be read: unknown is not zero.
    streaks = await reads.redis("time_budget_streaks", read_time_budget_streaks)
    document.append(
        _block(
            "bomlens_portal_sca_verdict_time_budget_pairs",
            "Projects and package gates whose last cutover passes rolled them back for "
            "running past the time budget: repeated=true once the passes in a row reach "
            "the limit at which the cutover beat reports them as failed. No samples when "
            "the count cannot be read.",
            "gauge",
            []
            if streaks is None
            else [
                ({"repeated": "false"}, float(sum(c < STREAK_LIMIT for c in streaks.values()))),
                ({"repeated": "true"}, float(sum(c >= STREAK_LIMIT for c in streaks.values()))),
            ],
        )
    )
    # Stage 2b-10d: the daily consistency check's last result (Redis, written
    # by its task; a scrape never runs the check). No samples until a check
    # has run, or once its result has expired: unknown is not zero.
    consistency = await reads.redis("verdict_consistency", read_consistency_report)
    document.append(
        _block(
            "bomlens_portal_sca_verdict_consistency_defects",
            "Defects the daily SCA verdict consistency check found, summed over projects, "
            "by package gate and kind (unlinked_rows, identity_verdict_not_cut_over, "
            "open_conflicts, old_kind_pending_approvals, unjudged_scans, untargeted_rows). "
            "No samples until the check has run.",
            "gauge",
            [
                ({"check_type": gate, "kind": kind}, float(count))
                for gate, counts in sorted((consistency.totals if consistency else {}).items())
                for kind, count in counts.items()
            ],
        )
    )
    document.append(
        _block(
            "bomlens_portal_sca_verdict_consistency_checked_timestamp_seconds",
            "When the daily SCA verdict consistency check last ran, in Unix seconds. No "
            "sample until it has run.",
            "gauge",
            [({}, consistency.checked_at.timestamp())] if consistency else [],
        )
    )

    # What the health page says has stopped, as facts for a collector. Each
    # is a time or a count; the alert rules hold the thresholds.
    document.append(
        _block(
            "bomlens_portal_beat_last_published_timestamp_seconds",
            "Unix time beat last put a scheduled task on a queue. No sample when none "
            "is recorded or the record cannot be read.",
            "gauge",
            _timestamp(beat.published_at if beat else None),
        )
    )
    document.append(
        _block(
            "bomlens_portal_beat_started_timestamp_seconds",
            "Unix time the running beat started. No sample when none is recorded or "
            "the record cannot be read.",
            "gauge",
            _timestamp(beat.started_at if beat else None),
        )
    )
    document.append(
        _block(
            "bomlens_portal_installed_timestamp_seconds",
            "Unix time this installation was set up (its first organization).",
            "gauge",
            _timestamp(backup.installed_at if backup else None),
        )
    )
    document.append(
        _block(
            "bomlens_portal_backup_auto_last_completed_timestamp_seconds",
            "Unix time the last automatic backup finished. Manual backups do not count. "
            "No sample until one has.",
            "gauge",
            _timestamp(backup.completed_at if backup else None),
        )
    )
    document.append(
        _block(
            "bomlens_portal_backup_last_restored_timestamp_seconds",
            "Unix time a backup was last restored, in the portal or by scripts/restore.sh. "
            "Includes a restore in the portal that failed after the database was replaced. "
            "No sample until one has.",
            "gauge",
            _timestamp(backup.restored_at if backup else None),
        )
    )
    document.extend(_audit_export_blocks(export_destination, export))
    document.append(
        _block(
            "bomlens_portal_engine_scans_queued",
            "Scans queued for the BomLens engine, counted in the database. No sample "
            "where the engine runs no scans.",
            "gauge",
            _value(None if engine_scans is None else engine_scans.queued),
        )
    )
    document.append(
        _block(
            "bomlens_portal_engine_queue_non_scan_messages",
            "Messages on the engine queue beyond the queued scans: the worker's "
            "clean-up, sent every five minutes. They pile up when nothing reads the queue.",
            "gauge",
            _value(
                None
                if engine_scans is None or engine_messages is None
                else max(engine_messages - engine_scans.queued, 0)
            ),
        )
    )
    document.append(
        _block(
            "bomlens_portal_engine_scan_started_within_limit",
            "1 when an engine scan started within the longest a scan may run, else 0.",
            "gauge",
            _value(None if engine_scans is None else int(engine_scans.started_recently)),
        )
    )
    document.append(
        _block(
            "bomlens_portal_engine_scan_time_limit_seconds",
            "The longest a scan may run.",
            "gauge",
            _value(scan_hard_time_limit_seconds() if engine_on else None),
        )
    )
    document.append(
        _block(
            "bomlens_portal_worker_build_answering",
            "How many worker-build containers answered the scan workers' last check, "
            "made every minute. No sample when no scan worker reported in the last five "
            "minutes, or where source scans do not run on the in-process engine.",
            "gauge",
            _value(None if build_worker is None else build_worker.answering),
        )
    )
    document.append(
        _block(
            "bomlens_portal_schema_at_head",
            "1 when the database schema is at the revision this release expects, 0 when not.",
            "gauge",
            _value(None if at_head is None else int(at_head)),
        )
    )
    document.append(
        _block(
            "bomlens_portal_rematch_uploads_without_original",
            "Newest SBOM uploads whose stored original is gone.",
            "gauge",
            _value(lost),
        )
    )
    document.append(
        _block(
            "bomlens_portal_gate_verdict_repost_last_run_timestamp_seconds",
            "Unix time the gate verdict repost last finished a run; 0 when none did in "
            "the last day. No sample while GATE_VERDICTS_ENABLED is off.",
            "gauge",
            await _gate_repost_samples(reads),
        )
    )

    document.append(
        _block(
            "bomlens_portal_sign_in_failures_last_full_hour",
            "Failed sign-ins in the last hour that has ended, by how the attempt ended. "
            "Attempts from its last seconds are added up to 15 seconds after the hour.",
            "gauge",
            _labelled("outcome", sign_in_failures),
        )
    )

    # M2 (concurrency plan 2026-08-22 §3.1): off by default and independent
    # of the endpoint's own switch, so a deployment that already scrapes the
    # six series above does not get a broker round trip on every poll unless
    # it asks for one. See queue_backlog_metrics_enabled().
    if queue_backlog_metrics_enabled():
        backlogs = await reads.redis("queue_backlog", _queue_backlog_samples)
        document.append(
            _block(
                "bomlens_portal_broker_queue_backlog",
                "Messages waiting in the Celery broker queue, not yet delivered to a worker.",
                "gauge",
                _labelled("queue", backlogs),
            )
        )
        document.append(
            _block(
                "bomlens_portal_scan_queue_wait_seconds",
                "Age in seconds of the oldest scan still queued; 0 when nothing is queued.",
                "gauge",
                _value(wait),
            )
        )

    # Last, so that it covers every read above.
    document.append(
        _block(
            "bomlens_portal_metrics_source_up",
            "1 when the source answered and every value the alert rules use was read "
            "from it in this scrape, 0 when not. Other database reads are in "
            "bomlens_portal_metrics_optional_read_up.",
            "gauge",
            [({"source": source}, int(reads.up[source])) for source in SOURCES],
        )
    )
    document.append(
        _block(
            "bomlens_portal_metrics_optional_read_up",
            "1 when this database read succeeded in this scrape, 0 when it did not. "
            "Its series have no sample then. No sample while the database does not "
            "answer.",
            "gauge",
            [
                ({"read": name}, int(reads.optional_up[name]))
                for name in OPTIONAL_READS
                if name in reads.optional_up
            ],
        )
    )

    return "".join(document)


def _audit_export_blocks(destination: str | None, facts: ExportFacts | None) -> list[str]:
    """Where the audit export got to. No samples without a destination."""
    from services.admin_health_checks import PENDING_COUNT_CAP

    cursor = facts if facts is not None and facts.has_cursor else None
    return [
        _block(
            "bomlens_portal_audit_export_last_run_timestamp_seconds",
            "Unix time of the last audit export run that reached the configured "
            "destination; 0 when none has. No sample without AUDIT_EXPORT_URL.",
            "gauge",
            _value(
                None
                if destination is None or facts is None
                else facts.last_run_at.timestamp()
                if facts.last_run_at
                else 0.0
            ),
        ),
        _block(
            "bomlens_portal_audit_export_last_advanced_timestamp_seconds",
            "Unix time the export position last moved (its creation if it never has).",
            "gauge",
            _timestamp(cursor.advanced_at if cursor else None),
        ),
        _block(
            "bomlens_portal_audit_export_oldest_pending_timestamp_seconds",
            "Unix time of the oldest audit row not yet exported. No sample when none waits.",
            "gauge",
            _timestamp(cursor.oldest_pending_at if cursor else None),
        ),
        _block(
            "bomlens_portal_audit_export_pending_rows",
            f"Audit rows not yet exported, counted up to {PENDING_COUNT_CAP + 1}.",
            "gauge",
            _value(cursor.pending if cursor else None),
        ),
        _block(
            "bomlens_portal_audit_export_lag_seconds",
            "AUDIT_EXPORT_LAG_SECONDS: how old a row must be before it is exported. "
            "No sample without AUDIT_EXPORT_URL.",
            "gauge",
            _value(None if destination is None else audit_export_lag_seconds()),
        ),
    ]


async def _gate_repost_samples(reads: SourceReads) -> list[tuple[dict[str, str], float]]:
    if not gate_verdicts_enabled():
        return []

    def read() -> tuple[datetime | None]:
        return (last_repost_run(),)

    found = await reads.redis("gate_verdict_repost", read)
    if found is None:
        return []
    return [({}, found[0].timestamp() if found[0] else 0.0)]


def _queue_backlog_samples() -> dict[str, int]:
    """The queues' lengths; raises when the broker cannot be read."""
    from tasks.celery_app import _SCAN_QUEUE, _SECURITY_CHECK_QUEUE, celery_app

    # Not the engine queue: beat also sends the engine worker's reaper there
    # every five minutes, so its length is not a number of waiting scans.
    return read_queue_lengths(
        [_SCAN_QUEUE, str(celery_app.conf.task_default_queue), _SECURITY_CHECK_QUEUE]
    )


async def _vuln_db_or_none() -> tuple[float, float] | None:
    try:
        return await blocking_read(
            "metrics.vuln_db", _vuln_db_freshness, seconds=VULN_DB_READ_SECONDS
        )
    except Exception as exc:  # noqa: BLE001 - one read must not stop the scrape
        log.warning("metrics_vuln_db_unreadable", error_type=type(exc).__name__)
        return None


async def _workspace_used_ratio() -> float | None:
    """The workspace mount, as a fraction rather than a percentage.

    Fractions are the convention a scraper expects for a ratio, and the health
    panel's percentage is a display choice rather than the underlying number.
    ``None`` when the mount cannot be read: 0 would say the volume is empty.
    """
    try:
        item = await read_workspace_volume()
    except Exception as exc:  # noqa: BLE001
        log.warning("metrics_workspace_disk_unavailable", error_type=type(exc).__name__)
        return None
    return None if item.used_pct is None else round(float(item.used_pct) / 100.0, 4)


def _broker_queue_backlogs() -> dict[str, int]:
    """Every Celery queue's length, read straight from the broker with ``LLEN``.

    Concurrency plan 2026-08-22 §1.1: the DB-derived ``active_scans`` count
    (admin_health_service) is queued+running together, so it cannot tell "the
    worker died and ten scans piled up" from "ten scans are running fine".
    This series answers a narrower question that count cannot: how many
    messages are sitting in the broker, unclaimed by any worker, right now.
    ``LLEN`` is O(1) and this deployment does not assign Celery message
    priorities (grep confirms no ``priority=`` call site), so the bare queue
    name is the one key that can hold anything; a deployment that starts
    using priorities would need to sum the priority-suffixed keys too.

    S3 (concurrency-scaling-plan-2026-08-22.md §3.2/§4) split the single
    queue this function used to read into ``trustedoss.scan`` and
    ``trustedoss.default``. Reading only ``task_default_queue`` after that
    split would silently stop measuring the scan queue - the half §1.1's
    slot-capacity math is actually about - so this reads both by name and
    returns one entry per queue, scan first (declaration order, so the
    document's sample order is stable scrape to scrape). S6 (``tasks.
    queue_backlog_alert``) and S7 (``services.scan_service.
    _estimate_scan_queue_wait_seconds``) both reuse this function directly
    rather than re-reading the broker a second time.

    Synchronous client, the same shape as admin_health_service's Redis probe
    (``_probe_redis``) and for the same reason: the caller offloads this to a
    worker thread so a slow broker cannot hold the event loop for the rest of
    the process. A broker that cannot be reached reports 0 for every queue
    here, which is what the queue alert and the wait estimate were written
    against. ``/metrics`` does not use this function: it reads with
    :func:`read_queue_lengths` and publishes nothing when that fails.
    """
    from tasks.celery_app import _SCAN_QUEUE, _SECURITY_CHECK_QUEUE, celery_app

    default_queue = str(celery_app.conf.task_default_queue)
    queues = [_SCAN_QUEUE, default_queue, _SECURITY_CHECK_QUEUE]
    try:
        return read_queue_lengths(queues)
    except Exception as exc:  # noqa: BLE001
        log.warning("metrics_broker_backlog_unavailable", error=str(exc)[:200])
        return dict.fromkeys(queues, 0)


def read_queue_lengths(queues: list[str]) -> dict[str, int]:
    """``LLEN`` of each queue. Raises when the broker cannot be read, for a
    caller that must not show that as an empty queue."""
    client = _redis.Redis.from_url(
        redis_url(), decode_responses=True, socket_timeout=2.0, socket_connect_timeout=2.0
    )
    try:
        return {queue: int(client.llen(queue)) for queue in queues}  # type: ignore[arg-type]
    finally:
        client.close()  # type: ignore[no-untyped-call]


async def _oldest_queued_scan_wait_seconds(session: AsyncSession) -> float:
    """How long the longest-waiting queued scan has been sitting there.

    Concurrency plan 2026-08-22 §1.1: the broker itself does not stamp a
    message with the time it was enqueued (Celery does not add one, and this
    deployment's tasks are dispatched from ``tasks/scan_*.py``, outside this
    unit's scope, so no header can be added here to carry one). ``scans.
    created_at`` is the measurable stand-in the docstring's "or at least
    something measurable" allows for: it is stamped at the same moment the
    scan is queued, by a column every scan already has.

    ``func.now()`` rather than the process clock, so this is one Postgres
    round trip comparing a column Postgres wrote against a timestamp Postgres
    produces, immune to any drift between this process's clock and the
    database's.
    """
    stmt = select(
        func.coalesce(
            func.max(func.extract("epoch", func.now() - Scan.created_at)),
            0,
        )
    ).where(Scan.status == "queued")
    value = (await session.execute(stmt)).scalar_one()
    return round(float(value or 0.0), 3)
