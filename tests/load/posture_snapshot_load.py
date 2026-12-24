#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Load test of ``posture_daily_snapshots`` (stage 5, unit 5-02).

Not part of CI. Run it against a throwaway database migrated to head; it
writes and deletes rows of that table only.

What it measures:

1. One day's writes: 10,000 projects, each row written by the beat's own
   statement (``record_statement``) in its own transaction, as the sweep does.
   A second pass of the same day (every row already ``measured``) shows the
   cost of the conflict path.
2. The measurement itself: ``measure_project`` over projects that have runs
   and findings, to size one sweep.
3. Reads over 90 days of 10,000 projects (900,000 rows): one project's 90
   days, the daily totals of one group (500 projects), the daily totals of
   every project, and one day of every project. Each with ``EXPLAIN
   (ANALYZE, BUFFERS)`` so the plan and the index are recorded.
4. The retention prune of one day (10,000 rows).

Example::

    DATABASE_URL=postgresql+asyncpg://trustedoss:trustedoss@localhost:55502/posture_load \\
        python3 tests/load/posture_snapshot_load.py --json out/posture-load.json

Run from ``apps/backend`` on ``PYTHONPATH`` (it imports the service).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import statistics
import sys
import time
import uuid
from datetime import UTC, date, datetime, timedelta
from datetime import time as dtime
from typing import Any

import sqlalchemy as sa

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "apps", "backend"))

from services.posture_snapshot_service import (  # noqa: E402
    Measurement,
    prune_old_snapshots,
    record_statement,
)

GATES = ("secret_detection", "sast", "sca", "container", "iac", "dast")
SEVERITIES = ("critical", "high", "medium", "low")


def _sync_url() -> str:
    return os.environ["DATABASE_URL"].replace("+asyncpg", "+psycopg2")


def _measurement(rng: random.Random) -> Measurement:
    def counts(scale: int) -> dict[str, dict[str, int]]:
        out: dict[str, dict[str, int]] = {}
        for gate in rng.sample(GATES, rng.randint(1, 4)):
            out[gate] = {s: rng.randint(1, scale) for s in rng.sample(SEVERITIES, 3)}
        return out

    return Measurement(
        maturity_level=rng.randint(1, 3),
        check_states={g: rng.choice(("covered", "stale", "failed", "never")) for g in GATES},
        open_counts=counts(40),
        overdue_counts=counts(5),
        held_counts=counts(2),
        exception_counts=counts(3),
        catalog_version=1,
    )


def write_day(
    engine: sa.Engine, projects: list[tuple[uuid.UUID, uuid.UUID]], day: date, seed: int
) -> list[float]:
    """One row per project, one transaction each. Per-statement durations."""
    rng = random.Random(seed)  # noqa: S311 - load data, not secrets
    durations = []
    moment = datetime.combine(day, dtime(0, 48), tzinfo=UTC)
    with engine.connect() as conn:
        for project_id, group_id in projects:
            statement = record_statement(
                project_id=project_id,
                group_id=group_id,
                measured_at=moment,
                measurement=_measurement(rng),
            )
            started = time.perf_counter()
            conn.execute(statement)
            conn.commit()
            durations.append(time.perf_counter() - started)
    return durations


def bulk_fill(
    engine: sa.Engine, projects: list[tuple[uuid.UUID, uuid.UUID]], days: list[date]
) -> float:
    """The history the reads run over, written in large batches (not timed as
    a write path; the beat never writes this way)."""
    rng = random.Random(7)  # noqa: S311 - load data, not secrets
    started = time.perf_counter()
    with engine.begin() as conn:
        for day in days:
            moment = datetime.combine(day, dtime(0, 48), tzinfo=UTC)
            rows = []
            for project_id, group_id in projects:
                m = _measurement(rng)
                rows.append(
                    {
                        "project_id": project_id,
                        "day": day,
                        "group_id": group_id,
                        "measured_at": moment,
                        "state": "measured",
                        "maturity_level": m.maturity_level,
                        "check_states": json.dumps(m.check_states),
                        "open_counts": json.dumps(m.open_counts),
                        "overdue_counts": json.dumps(m.overdue_counts),
                        "held_counts": json.dumps(m.held_counts),
                        "exception_counts": json.dumps(m.exception_counts),
                        "catalog_version": 1,
                        "schema_version": 1,
                    }
                )
            conn.execute(
                sa.text(
                    "INSERT INTO posture_daily_snapshots (project_id, day, group_id, "
                    "measured_at, state, maturity_level, check_states, open_counts, "
                    "overdue_counts, held_counts, exception_counts, catalog_version, "
                    "schema_version) VALUES (:project_id, :day, :group_id, :measured_at, "
                    ":state, :maturity_level, CAST(:check_states AS jsonb), "
                    "CAST(:open_counts AS jsonb), CAST(:overdue_counts AS jsonb), "
                    "CAST(:held_counts AS jsonb), CAST(:exception_counts AS jsonb), "
                    ":catalog_version, :schema_version)"
                ),
                rows,
            )
        conn.execute(sa.text("ANALYZE posture_daily_snapshots"))
    return time.perf_counter() - started


# The daily open findings of a set of projects by gate and severity: what a
# 90-day trend reads. The JSON is expanded with lateral joins; a correlated
# subquery per row (``SELECT sum(...) FROM jsonb_each(s.open_counts) ...`` in
# the select list) measured ten times slower on the same rows.
_DAILY_TOTALS = """
SELECT s.day, g.key AS check_type, e.key AS severity, sum(e.value::int) AS open_total
  FROM posture_daily_snapshots s,
       jsonb_each(s.open_counts) g,
       jsonb_each_text(g.value) e
 WHERE s.day >= :start AND s.day < :end AND s.state = 'measured' {scope}
 GROUP BY 1, 2, 3
"""

_MATURITY = """
SELECT day, maturity_level, count(*) FROM posture_daily_snapshots
 WHERE day >= :start AND day < :end AND state = 'measured'
 GROUP BY 1, 2
"""


def explain(conn: sa.Connection, sql: str, params: dict[str, Any]) -> dict[str, Any]:
    # Every caller passes one of this file's constant statements; values are
    # bound through ``params``.
    # nosemgrep: avoid-sqlalchemy-text
    statement = sa.text("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + sql)
    plan = conn.execute(statement, params).scalar_one()
    top = plan[0]
    indexes: set[str] = set()

    def walk(node: dict[str, Any]) -> None:
        if "Index Name" in node:
            indexes.add(node["Index Name"])
        for child in node.get("Plans", []):
            walk(child)

    walk(top["Plan"])
    return {
        "execution_ms": round(top["Execution Time"], 1),
        "planning_ms": round(top["Planning Time"], 1),
        "top_node": top["Plan"]["Node Type"],
        "indexes": sorted(indexes),
    }


def reads(engine: sa.Engine, projects: list[tuple[uuid.UUID, uuid.UUID]], end: date) -> Any:
    start = end - timedelta(days=90)
    one_project = projects[1234][0]
    group = [p for p, _ in projects[:500]]
    results: dict[str, Any] = {}
    with engine.connect() as conn:
        # Warm the cache once, then measure: the beat and the metrics read a
        # table that is in use every day.
        conn.execute(sa.text("SELECT count(*) FROM posture_daily_snapshots"))
        results["one_project_90_days"] = explain(
            conn,
            "SELECT * FROM posture_daily_snapshots WHERE project_id = :p "
            "AND day >= :start AND day < :end ORDER BY day",
            {"p": one_project, "start": start, "end": end},
        )
        results["group_500_projects_90_days_totals"] = explain(
            conn,
            _DAILY_TOTALS.format(scope="AND s.project_id IN :ids"),
            {"start": start, "end": end, "ids": tuple(str(p) for p in group)},
        )
        results["all_projects_90_days_totals"] = explain(
            conn, _DAILY_TOTALS.format(scope=""), {"start": start, "end": end}
        )
        results["all_projects_90_days_maturity"] = explain(
            conn, _MATURITY, {"start": start, "end": end}
        )
        results["all_projects_one_day"] = explain(
            conn,
            "SELECT project_id, maturity_level, check_states FROM posture_daily_snapshots "
            "WHERE day = :d",
            {"d": end - timedelta(days=1)},
        )
        results["table_size"] = (
            conn.execute(
                sa.text(
                    "SELECT count(*) AS rows, "
                    "pg_size_pretty(pg_total_relation_size('posture_daily_snapshots')) AS total, "
                    "pg_size_pretty(pg_relation_size('posture_daily_snapshots')) AS heap, "
                    "pg_size_pretty(pg_indexes_size('posture_daily_snapshots')) AS indexes, "
                    "round(avg(pg_column_size(s.*))) AS avg_row_bytes "
                    "FROM posture_daily_snapshots s"
                )
            )
            .one()
            ._asdict()
        )
    return results


def seed_projects(engine: sa.Engine, count: int, findings: int) -> None:
    """``count`` live projects in one group, each with a run per gate and
    ``findings`` findings across gates, severities and statuses, so the
    measurement reads realistic rows."""
    from sqlalchemy.orm import Session

    from models import Organization, Project, SecurityCheckRun, SecurityFinding, Team

    rng = random.Random(3)  # noqa: S311 - load data, not secrets
    now = datetime.now(tz=UTC)
    with Session(engine) as session:
        suffix = uuid.uuid4().hex[:8]
        org = Organization(name=f"Load {suffix}", slug=f"load-{suffix}", is_personal=False)
        session.add(org)
        session.flush()
        group = Team(organization_id=org.id, name=f"Load {suffix}", slug=f"load-{suffix}")
        session.add(group)
        session.flush()
        for n in range(count):
            project = Project(
                team_id=group.id, name=f"load-{suffix}-{n}", slug=f"load-{suffix}-{n}"
            )
            session.add(project)
            session.flush()
            for gate in GATES[:5]:
                state = rng.choice(("completed", "completed", "failed"))
                session.add(
                    SecurityCheckRun(
                        project_id=project.id,
                        check_type=gate,
                        source="sarif_upload",
                        processing_status=state,
                        processing_failure_code="document_invalid" if state == "failed" else None,
                        baseline_eligible=False,
                        baseline_ineligible_reasons=["processing_failed"],
                        document_sha256="0" * 64,
                        document_bytes=1,
                        received_at=now - timedelta(days=rng.randint(0, 20)),
                    )
                )
            for _ in range(findings):
                start = now - timedelta(days=rng.randint(1, 60))
                status = rng.choice(("new", "new", "analyzing", "fixed", "false_positive"))
                session.add(
                    SecurityFinding(
                        project_id=project.id,
                        check_type=rng.choice(("sast", "iac", "secret_detection")),
                        fingerprint=uuid.uuid4().hex * 2,
                        fingerprint_version=1,
                        tool_family="semgrep",
                        rule_id=f"r{rng.randint(1, 30)}",
                        location_uri="src/a.py",
                        fingerprint_basis="resource",
                        severity=rng.choice(SEVERITIES),
                        first_seen_at=start,
                        last_seen_at=now,
                        first_seen_baseline_at=start,
                        last_seen_baseline_at=start,
                        first_detected_at=start,
                        sla_started_at=start,
                        due_on=(start + timedelta(days=30)).date(),
                        status=status,
                        resolved_at=now if status == "fixed" else None,
                    )
                )
        session.commit()


async def measure_cost(sample: int) -> dict[str, Any] | None:
    """``measure_project`` over live projects of the database, if any."""
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from services.posture_snapshot_service import measure_project

    engine = create_async_engine(os.environ["DATABASE_URL"])
    try:
        async with AsyncSession(engine) as session:
            ids = list(
                (
                    await session.execute(
                        sa.text(
                            "SELECT id FROM projects WHERE archived_at IS NULL ORDER BY id LIMIT :n"
                        ),
                        {"n": sample},
                    )
                ).scalars()
            )
        if not ids:
            return None
        durations = []
        for project_id in ids:
            async with AsyncSession(engine) as session:
                started = time.perf_counter()
                await measure_project(session, project_id, now=datetime.now(tz=UTC))
                durations.append(time.perf_counter() - started)
        return _summary(durations)
    finally:
        await engine.dispose()


def _summary(durations: list[float]) -> dict[str, Any]:
    ordered = sorted(durations)
    return {
        "n": len(durations),
        "total_s": round(sum(durations), 2),
        "mean_ms": round(statistics.mean(durations) * 1000, 2),
        "p50_ms": round(ordered[len(ordered) // 2] * 1000, 2),
        "p95_ms": round(ordered[int(len(ordered) * 0.95)] * 1000, 2),
        "max_ms": round(ordered[-1] * 1000, 2),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--projects", type=int, default=10_000)
    parser.add_argument("--days", type=int, default=90)
    parser.add_argument("--measure-sample", type=int, default=200)
    parser.add_argument(
        "--seed-findings",
        type=int,
        default=0,
        help="Seed --measure-sample projects with this many findings each first.",
    )
    parser.add_argument("--json", default=None)
    args = parser.parse_args()

    engine = sa.create_engine(_sync_url())
    with engine.begin() as conn:
        conn.execute(sa.text("DELETE FROM posture_daily_snapshots"))
    groups = [uuid.uuid4() for _ in range(50)]
    projects = [(uuid.uuid4(), groups[i % len(groups)]) for i in range(args.projects)]
    today = datetime.now(tz=UTC).date()
    out: dict[str, Any] = {"projects": args.projects, "days": args.days}

    if args.seed_findings:
        seed_projects(engine, args.measure_sample, args.seed_findings)
    out["measure_project"] = asyncio.run(measure_cost(args.measure_sample))
    print(json.dumps({"measure_project": out["measure_project"]}), flush=True)

    history = [today - timedelta(days=d) for d in range(args.days, 0, -1)]
    out["bulk_fill_s"] = round(bulk_fill(engine, projects, history), 1)
    print(json.dumps({"bulk_fill_s": out["bulk_fill_s"]}), flush=True)

    first = write_day(engine, projects, today, seed=1)
    out["day_write_first"] = _summary(first)
    print(json.dumps({"day_write_first": out["day_write_first"]}), flush=True)
    again = write_day(engine, projects, today, seed=2)
    out["day_write_second_pass"] = _summary(again)

    out["reads"] = reads(engine, projects, today)

    from sqlalchemy.orm import Session

    with Session(engine) as session:
        oldest = history[0]
        retention = (today - oldest).days - 1
        started = time.perf_counter()
        removed = prune_old_snapshots(session, retention_days=retention)
        out["prune_one_day"] = {
            "removed": removed,
            "seconds": round(time.perf_counter() - started, 2),
        }

    text = json.dumps(out, indent=2, default=str)
    print(text)
    if args.json:
        os.makedirs(os.path.dirname(args.json) or ".", exist_ok=True)
        with open(args.json, "w") as handle:
            handle.write(text + "\n")
    with engine.begin() as conn:
        conn.execute(sa.text("DELETE FROM posture_daily_snapshots"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
