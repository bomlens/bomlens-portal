# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Scan usage for the admin screen: scans per month, stage durations, and the
projects whose artifacts take the most space.

Scan rows are deleted (retention, or by a person), and succeeded ones go first,
so counting what is left reads too few scans and too many failures. A month is
counted from three sources, one entry per scan id:

- the scans that still exist;
- the ``delete`` audit rows of scans (``services.scan_deletion_record``). A row
  written before the record carried the status and the times counts as
  succeeded when its reason is ``superseded``, takes its creation time from the
  scan's ``create`` audit row, and is otherwise unverifiable;
- ``create`` audit rows whose scan is gone without a ``delete`` row (its group
  was deleted). The outcome of those is unknown.

A scan with no ``create`` row (a scheduled scan is written by a worker, which
keeps no audit trail of its own) and no ``delete`` row is not counted at all.

Months are UTC calendar months by creation time. A month the audit log no
longer reaches back to is marked incomplete (:func:`_unrecorded`).
"""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import (
    DateTime,
    String,
    and_,
    case,
    cast,
    exists,
    func,
    literal_column,
    null,
    select,
    text,
    true,
    union_all,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased
from sqlalchemy.sql import CompoundSelect, Select

from core.config import demo_read_only
from models import AuditLog, Organization, Project, Scan, ScanArtifact
from schemas.admin_usage import (
    AdminUsageOut,
    UsageKinds,
    UsageMonth,
    UsageProject,
    UsageQuantiles,
    UsageStage,
)
from services import demo_scope

DEFAULT_MONTHS = 6
MAX_MONTHS = 12
TOP_PROJECTS = 20

#: Stage durations are read from at most this many recent months. Reading the
#: stage record of every scan is the slowest part of the report.
STAGE_MONTHS = 3

#: A new install writes its first audit row within this time of being set up.
#: A longer stretch with no row is records that were removed. It is added to the
#: day of the installation only, never to the start of a month.
AUDIT_GAP_TOLERANCE = timedelta(days=7)

#: Per statement. The report reads whole tables, and a page an administrator
#: opens must not hold a connection the other requests need.
STATEMENT_TIMEOUT_MS = 5_000

#: A report that took at least this long to build is kept and answered again
#: for :data:`CACHE_SECONDS`, so reloading a large deployment's page does not
#: scan the tables each time. A quick report is never kept. Per API process.
CACHE_AFTER_SECONDS = 1.0
CACHE_SECONDS = 60.0

#: SQLSTATE query_canceled, what ``statement_timeout`` raises.
_QUERY_CANCELED = "57014"

_TIMESTAMP = DateTime(timezone=True)


#: The problem type of the 503 the screen asks for a shorter period on.
USAGE_TIMEOUT_TYPE = "https://docs.trustedoss.io/errors/usage-report-timeout"


class UsageTimeout(Exception):
    """A statement of the report ran past :data:`STATEMENT_TIMEOUT_MS`."""


#: ``(months, demo mode) -> (monotonic expiry, report)``.
_cache: dict[tuple[int, bool], tuple[float, AdminUsageOut]] = {}


def month_starts(now: datetime, months: int) -> list[datetime]:
    """The first instant of the last ``months`` UTC months, oldest first."""
    utc = now.astimezone(UTC)
    index = utc.year * 12 + utc.month - 1
    return [
        datetime(i // 12, i % 12 + 1, 1, tzinfo=UTC)
        for i in range(index - months + 1, index + 1)
    ]


def _diff_time(column: Any) -> Any:
    return cast(column, _TIMESTAMP)


def _scan_rows(start: datetime) -> tuple[CompoundSelect, Select[Any]]:
    """``(dated, undated)``: one row per scan created since ``start``, and the
    deletions since ``start`` whose creation time no record holds."""
    live = select(
        cast(Scan.kind, String).label("kind"),
        cast(Scan.status, String).label("status"),
        Scan.created_at.label("created_at"),
        Scan.started_at.label("started_at"),
        Scan.completed_at.label("completed_at"),
    ).where(Scan.created_at >= start)
    live_scope = demo_scope.demo_group_predicate(Project.group_id)
    if live_scope is not None:
        live = live.join(Project, Project.id == Scan.project_id).where(live_scope)

    audit_scope = demo_scope.demo_group_predicate(AuditLog.group_id)
    scoped = audit_scope if audit_scope is not None else true()

    # The creation record of a deleted scan, read only for a delete row that
    # does not carry the creation time itself. Not bounded by ``start``: a scan
    # created before the window and deleted inside it has its row out there.
    creation = aliased(AuditLog)
    created = (
        select(
            creation.created_at.label("created_at"),
            creation.diff["kind"].astext.label("kind"),
        )
        .where(
            creation.target_table == "scans",
            creation.target_id == AuditLog.target_id,
            creation.action == "create",
            AuditLog.diff["created_at"].astext.is_(None),
        )
        .limit(1)
        .lateral("creation_record")
    )
    # One row per scan: two deletes of the same scan used to write two. The one
    # that knows the most about it is read.
    best = case(
        (AuditLog.diff["status"].astext.is_not(None), 0),
        (AuditLog.diff["reason"].astext == "superseded", 1),
        else_=2,
    )
    deleted = (
        select(
            func.coalesce(AuditLog.diff["kind"].astext, created.c.kind).label("kind"),
            func.coalesce(
                AuditLog.diff["status"].astext,
                case((AuditLog.diff["reason"].astext == "superseded", "succeeded")),
            ).label("status"),
            func.coalesce(
                _diff_time(AuditLog.diff["created_at"].astext), created.c.created_at
            ).label("created_at"),
            _diff_time(AuditLog.diff["started_at"].astext).label("started_at"),
            _diff_time(AuditLog.diff["completed_at"].astext).label("completed_at"),
            AuditLog.created_at.label("deleted_at"),
        )
        .distinct(AuditLog.target_id)
        .order_by(AuditLog.target_id, best, AuditLog.created_at)
        .outerjoin(created, true())
        .where(
            AuditLog.target_table == "scans",
            AuditLog.action == "delete",
            # A scan created inside the window was deleted inside it too.
            AuditLog.created_at >= start,
            scoped,
        )
    ).cte("deleted_scans")

    removal = aliased(AuditLog)
    vanished = select(
        AuditLog.diff["kind"].astext.label("kind"),
        cast(null(), String).label("status"),
        AuditLog.created_at.label("created_at"),
        cast(null(), _TIMESTAMP).label("started_at"),
        cast(null(), _TIMESTAMP).label("completed_at"),
    ).where(
        AuditLog.target_table == "scans",
        AuditLog.action == "create",
        AuditLog.target_id.is_not(None),
        AuditLog.created_at >= start,
        scoped,
        ~exists().where(Scan.id == cast(AuditLog.target_id, UUID(as_uuid=True))),
        ~exists().where(
            removal.target_table == "scans",
            removal.target_id == AuditLog.target_id,
            removal.action == "delete",
        ),
    )

    dated = union_all(
        live,
        select(
            deleted.c.kind,
            deleted.c.status,
            deleted.c.created_at,
            deleted.c.started_at,
            deleted.c.completed_at,
        ).where(deleted.c.created_at >= start),
        vanished,
    )
    undated = select(func.count(), func.max(deleted.c.deleted_at)).where(
        deleted.c.created_at.is_(None)
    )
    return dated, undated


def _quantiles(seconds: Any, prefix: str) -> list[Any]:
    """p50 and p95 as one array, and the sample count, of ``seconds``; NULLs
    are not samples. One array, so the values are sorted once for both."""
    return [
        func.percentile_cont(literal_column("ARRAY[0.5, 0.95]::float8[]"))
        .within_group(seconds.asc())
        .label(prefix),
        func.count(seconds).label(f"{prefix}_samples"),
    ]


def _interval(begin: Any, end: Any) -> Any:
    """Seconds from ``begin`` to ``end``; NULL when either is missing or the
    interval is negative."""
    return case((end >= begin, func.extract("epoch", end - begin)))


def _as_quantiles(values: Any, samples: int) -> UsageQuantiles:
    p50, p95 = values if values and samples else (None, None)
    return UsageQuantiles(
        p50_seconds=None if p50 is None else float(p50),
        p95_seconds=None if p95 is None else float(p95),
        samples=int(samples),
    )


async def _unrecorded(
    session: AsyncSession, now: datetime
) -> tuple[datetime, datetime] | None:
    """The stretch of this installation's life the audit log no longer covers.

    The documented purge removes every row older than a cutoff, so what is left
    starts after it. The installation's start is the organisation's creation,
    which a purge does not touch: months before it have nothing to be missing.
    Rows removed from the middle of the log are not detected.
    """
    installed = (
        await session.execute(select(func.min(Organization.created_at)))
    ).scalar_one()
    if installed is None:
        return None
    oldest = (await session.execute(select(func.min(AuditLog.created_at)))).scalar_one()
    return installed, oldest or now


async def _months(
    session: AsyncSession, starts: list[datetime], now: datetime
) -> tuple[list[UsageMonth], int]:
    dated, undated = _scan_rows(starts[0])
    rows = dated.subquery("scan_rows")
    month = func.date_trunc("month", func.timezone("UTC", rows.c.created_at))
    finished = rows.c.status.in_(("succeeded", "failed"))
    wait = _interval(rows.c.created_at, rows.c.started_at)
    run = case((finished, _interval(rows.c.started_at, rows.c.completed_at)))

    def count_where(predicate: Any) -> Any:
        return func.count().filter(predicate)

    query = select(
        month.label("month"),
        func.count().label("scans"),
        *(
            count_where(rows.c.kind == kind).label(kind)
            for kind in ("source", "container", "sbom")
        ),
        count_where(rows.c.status == "succeeded").label("succeeded"),
        count_where(rows.c.status == "failed").label("failed"),
        count_where(rows.c.status == "cancelled").label("cancelled"),
        count_where(rows.c.status.in_(("queued", "running"))).label("unfinished"),
        count_where(rows.c.status.is_(None)).label("unverifiable"),
        *_quantiles(wait, "wait"),
        *_quantiles(run, "run"),
    ).group_by(text("1"))
    by_month = {
        row.month.strftime("%Y-%m"): row for row in (await session.execute(query)).all()
    }

    undated_count, last_undated = (await session.execute(undated)).one()

    gap = await _unrecorded(session, now)
    ends = [*starts[1:], now]

    out: list[UsageMonth] = []
    for index, start in enumerate(starts):
        key = start.strftime("%Y-%m")
        row = by_month.get(key)
        succeeded = row.succeeded if row else 0
        failed = row.failed if row else 0
        unverifiable = row.unverifiable if row else 0
        known = (row.source + row.container + row.sbom) if row else 0
        total = row.scans if row else 0
        out.append(
            UsageMonth(
                month=key,
                in_progress=index == len(starts) - 1,
                scans=total,
                by_kind=UsageKinds(
                    source=row.source if row else 0,
                    container=row.container if row else 0,
                    sbom=row.sbom if row else 0,
                    unknown=total - known,
                ),
                succeeded=succeeded,
                failed=failed,
                cancelled=row.cancelled if row else 0,
                unfinished=row.unfinished if row else 0,
                unverifiable=unverifiable,
                failure_rate=(
                    failed / (succeeded + failed) if succeeded + failed else None
                ),
                # An undated deletion was created before it was deleted, so it
                # can belong to any month up to the deletion's.
                incomplete=unverifiable > 0
                or (last_undated is not None and start <= last_undated)
                or (
                    gap is not None
                    and max(start, gap[0] + AUDIT_GAP_TOLERANCE)
                    < min(ends[index], gap[1])
                ),
                wait=_as_quantiles(row.wait, row.wait_samples)
                if row
                else _as_quantiles(None, 0),
                run=_as_quantiles(row.run, row.run_samples)
                if row
                else _as_quantiles(None, 0),
            )
        )
    return out, int(undated_count)


async def _stages(session: AsyncSession, start: datetime) -> list[UsageStage]:
    """Durations per stage over the scans that still exist.

    Only scans a worker started: starting one drops whatever the request that
    queued it had put under ``stage_timings``. The text is still checked before
    the cast, so one bad value cannot fail the whole report.
    """
    timings = Scan.scan_metadata["stage_timings"]
    entries = func.jsonb_each(
        case(
            (func.jsonb_typeof(timings) == "object", timings),
            else_=func.jsonb_build_object(),
        )
    ).table_valued("key", "value").lateral("stage_entry")

    def moment(name: str) -> Any:
        text_value = func.jsonb_extract_path_text(entries.c.value, name)
        well_formed = and_(
            text_value.op("~")(r"^\d{4}-\d\d-\d\dT"),
            func.pg_input_is_valid(text_value, "timestamptz"),
        )
        return case((well_formed, cast(text_value, _TIMESTAMP)), else_=null())

    # Materialized, so that the text is read once per entry: written into the
    # aggregates it would be parsed again for every one of them.
    windows = (
        select(
            entries.c.key.label("stage"),
            moment("started_at").label("started_at"),
            moment("ended_at").label("ended_at"),
        )
        .select_from(Scan)
        .join(entries, true())
        .where(Scan.created_at >= start, Scan.started_at.is_not(None))
    )
    scope = demo_scope.demo_group_predicate(Project.group_id)
    if scope is not None:
        windows = windows.join(Project, Project.id == Scan.project_id).where(scope)
    rows = windows.cte("stage_windows").prefix_with("MATERIALIZED")
    seconds = _interval(rows.c.started_at, rows.c.ended_at)
    query = (
        select(rows.c.stage, *_quantiles(seconds, "stage_q"))
        .group_by(rows.c.stage)
        .having(func.count(seconds) > 0)
    )
    stages = [
        UsageStage(
            stage=row.stage,
            **_as_quantiles(row.stage_q, row.stage_q_samples).model_dump(),
        )
        for row in (await session.execute(query)).all()
    ]
    return sorted(stages, key=lambda s: (-(s.p50_seconds or 0.0), s.stage))


async def _projects(session: AsyncSession) -> list[UsageProject]:
    scope = demo_scope.demo_group_predicate(Project.group_id)
    artifact_bytes = func.coalesce(func.sum(ScanArtifact.byte_size), 0)
    query = (
        select(
            Project.id,
            Project.name,
            Project.archived_at,
            artifact_bytes.label("artifact_bytes"),
            func.count(ScanArtifact.id).label("artifacts"),
            func.count(ScanArtifact.id)
            .filter(ScanArtifact.byte_size.is_(None))
            .label("unsized"),
        )
        .join(Scan, Scan.project_id == Project.id)
        .join(ScanArtifact, ScanArtifact.scan_id == Scan.id)
        .group_by(Project.id)
        .order_by(artifact_bytes.desc(), func.count(ScanArtifact.id).desc(), Project.id)
        .limit(TOP_PROJECTS)
    )
    if scope is not None:
        query = query.where(scope)
    rows = (await session.execute(query)).all()
    scan_counts: dict[Any, int] = {}
    if rows:
        counted = await session.execute(
            select(Scan.project_id, func.count())
            .where(Scan.project_id.in_([row.id for row in rows]))
            .group_by(Scan.project_id)
        )
        scan_counts = {project_id: int(count) for project_id, count in counted.all()}
    return [
        UsageProject(
            project_id=row.id,
            name=row.name,
            archived=row.archived_at is not None,
            artifact_bytes=int(row.artifact_bytes),
            artifacts=int(row.artifacts),
            unsized_artifacts=int(row.unsized),
            scans=scan_counts.get(row.id, 0),
        )
        for row in rows
    ]


async def get_usage(
    session: AsyncSession, *, months: int, now: datetime | None = None
) -> AdminUsageOut:
    # An explicit ``now`` asks about another moment, which the cache cannot answer.
    key = (months, demo_read_only()) if now is None else None
    started = time.monotonic()
    if key is not None:
        kept = _cache.get(key)
        if kept is not None and kept[0] > started:
            return kept[1]
    now = now or datetime.now(UTC)
    starts = month_starts(now, months)
    stage_months = min(months, STAGE_MONTHS)
    try:
        # All transaction-local: gone when the request's session ends. The
        # sorts for the percentiles spill to disk at the default work_mem, and
        # JIT compiling these statements costs more than it saves (measured at
        # 60,000 scans and 1,000,000 audit rows).
        await session.execute(
            select(
                func.set_config("statement_timeout", f"{STATEMENT_TIMEOUT_MS}ms", True),
                func.set_config("work_mem", "64MB", True),
                func.set_config("jit", "off", True),
            )
        )
        month_rows, undated = await _months(session, starts, now)
        stages = await _stages(session, starts[-stage_months:][0])
        projects = await _projects(session)
    except DBAPIError as exc:
        if getattr(exc.orig, "sqlstate", None) != _QUERY_CANCELED:
            raise
        await session.rollback()
        raise UsageTimeout(
            "the usage report took longer than its time limit; ask for fewer months"
        ) from exc
    report = AdminUsageOut(
        generated_at=now,
        months=month_rows,
        undated_deleted_scans=undated,
        stage_months=stage_months,
        stages=stages,
        projects=projects,
    )
    finished = time.monotonic()
    if key is not None and finished - started >= CACHE_AFTER_SECONDS:
        _cache[key] = (finished + CACHE_SECONDS, report)
    return report


__all__ = [
    "DEFAULT_MONTHS",
    "MAX_MONTHS",
    "UsageTimeout",
    "get_usage",
    "month_starts",
]
