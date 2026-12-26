# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Check that a database may take the SCA verdict contract (stage 2b-17).

Until 0.31.0 this script moved SCA and container verdicts from the scans'
finding rows to the finding layer (``--dry-run``, a run, ``--finalize``).
Migration 0117 dropped those columns, and 0.31.0 keeps only ``--check``:

    docker-compose exec backend python -m scripts.sca_verdict_cutover --check

It reads the database's Alembic revision and decides by that, not by which
release is installed:

* at or past 0117 (the contract is applied): nothing to check, exit 0;
* 0116 (0.30.1): exit 1 while a project and gate pair whose scans hold
  findings is neither cut over nor finalized
  (``security_check_judgment_states.sca_verdict_cutover_at`` is NULL;
  archived projects included), or a two-person request still names a scan
  finding row (``transition_approvals.finding_id``). These are the
  conditions migration 0117 refuses on; the fix, on 0.30.1, is a plain
  ``python -m scripts.sca_verdict_cutover`` (the move) and then ``--finalize``
  (which leaves ``pending`` pairs to the move);
* before 0116, or a schema without the columns 0.30.1 added: exit 1, the
  installation has to go through 0.30.2 (which contains 0.30.1) first;
* no revision to read (no ``alembic_version`` table, an empty one, or one
  this role may not read): exit 0 only when the application's tables do not
  exist either (an empty database, a fresh install has nothing to move);
  with them, exit 1, since nothing tells which release left the database.

It reads with plain SQL and needs nothing of the application's models, so
the 0.31.0 image can run it against a 0.30.1 schema: the Helm chart's
pre-upgrade hook does (``templates/job-sca-verdict-check.yaml``), and
``scripts/upgrade.sh`` runs the old release's own ``--check`` before it
pulls. Exit codes: 0 clean, 1 refused, 2 usage error.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError

from core.db import build_sync_engine

#: Migration 0117, the contract. A revision at or past it has nothing left.
CONTRACT_REVISION = 117
#: Migration 0116, the schema of 0.30.1 (the finalize). Required before it.
FINALIZE_REVISION = 116

#: The order on 0.30.1 or 0.30.2: ``--finalize`` leaves the pairs still ``pending``
#: to the move, so the move runs first (a plain run needs no arming).
STEPS_BEFORE = (
    "'python -m scripts.sca_verdict_cutover' (the move), then "
    "'python -m scripts.sca_verdict_cutover --finalize', then "
    "'python -m scripts.sca_verdict_cutover --check'"
)
GUIDANCE_OLD = (
    "This database is older than 0.30.1. Upgrade to 0.30.2 first with that release's "
    "own files (its checkout's scripts/upgrade.sh, or its Helm chart), run "
    f"{STEPS_BEFORE} there until --check exits 0, then upgrade to this release."
)
GUIDANCE_LEFT = (
    f"On the running release (0.30.1 or 0.30.2) run {STEPS_BEFORE} until --check exits 0, "
    "then upgrade again."
)

#: The pairs migration 0117 refuses on: a project and package gate whose
#: scans hold findings, with no cutover time.
PAIRS_LEFT_SQL = """
SELECT count(*)
  FROM (
    SELECT DISTINCT s.project_id,
           public.security_check_type_of_scan_kind(s.kind::text) AS check_type
      FROM public.scans s
     WHERE EXISTS (SELECT 1 FROM public.vulnerability_findings vf WHERE vf.scan_id = s.id)
  ) p
  LEFT JOIN public.security_check_judgment_states j
    ON j.project_id = p.project_id AND j.check_type = p.check_type
 WHERE j.sca_verdict_cutover_at IS NULL
"""
REQUESTS_LEFT_SQL = (
    "SELECT count(*) FROM public.transition_approvals WHERE finding_id IS NOT NULL"
)


@dataclass(frozen=True)
class CheckResult:
    exit_code: int
    lines: tuple[str, ...]


GUIDANCE_NO_REVISION = (
    "The database holds the application's tables but no readable Alembic "
    "revision (alembic_version is missing, empty or not readable by this "
    "role). Run this check with the role the migrations use, or restore the "
    "revision, before upgrading."
)


def _has_application_tables(conn: Connection) -> bool:
    return (
        conn.execute(text("SELECT to_regclass('public.vulnerability_findings')")).scalar()
        is not None
    )


def _revision(conn: Connection) -> str | None:
    """The revision, or None when there is none to read. A read the role is
    refused raises (``DBAPIError``)."""
    exists = conn.execute(text("SELECT to_regclass('public.alembic_version')")).scalar()
    if exists is None:
        return None
    value = conn.execute(text("SELECT version_num FROM public.alembic_version")).scalar()
    return None if value is None else str(value)


def _has_column(conn: Connection, table: str, column: str) -> bool:
    return bool(
        conn.execute(
            text(
                "SELECT EXISTS (SELECT 1 FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = :t AND column_name = :c)"
            ),
            {"t": table, "c": column},
        ).scalar()
    )


def check(conn: Connection) -> CheckResult:
    """The decision of the module docstring, for one connection."""
    application = _has_application_tables(conn)
    try:
        revision = _revision(conn)
        shown = "none"
    except DBAPIError as exc:
        conn.rollback()
        revision = None
        shown = f"unreadable ({str(getattr(exc, 'orig', exc)).splitlines()[0]})"
    if revision is None:
        if application:
            return CheckResult(
                1, (f"revision: {shown}", f"contract: refused. {GUIDANCE_NO_REVISION}")
            )
        return CheckResult(
            0, (f"revision: {shown}", "contract: nothing to check (empty database)")
        )
    try:
        number = int(revision)
    except ValueError:
        return CheckResult(
            1, (f"revision: {revision}", f"contract: unknown revision. {GUIDANCE_OLD}")
        )
    if number >= CONTRACT_REVISION:
        return CheckResult(
            0, (f"revision: {revision}", "contract: applied, nothing to check")
        )
    if number < FINALIZE_REVISION or not (
        _has_column(conn, "security_check_judgment_states", "sca_verdict_cutover_at")
        and _has_column(conn, "security_check_judgment_states", "sca_verdict_finalized_reason")
        and _has_column(conn, "transition_approvals", "finding_id")
    ):
        return CheckResult(1, (f"revision: {revision}", f"contract: refused. {GUIDANCE_OLD}"))
    pairs = int(conn.execute(text(PAIRS_LEFT_SQL)).scalar() or 0)
    requests = int(conn.execute(text(REQUESTS_LEFT_SQL)).scalar() or 0)
    lines = [
        f"revision: {revision}",
        f"pairs_left: {pairs}",
        f"approvals_left_finding_id: {requests}",
    ]
    if pairs or requests:
        lines.append(f"contract: refused. {GUIDANCE_LEFT}")
        return CheckResult(1, tuple(lines))
    lines.append("contract: ready")
    return CheckResult(0, tuple(lines))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.sca_verdict_cutover",
        description=(
            "Check that this database may take the SCA verdict contract (migration "
            "0117). The cutover and finalize moves ended with 0.30.x; only --check is left."
        ),
    )
    parser.add_argument(
        "--check", action="store_true", help="report what the contract would refuse"
    )
    args = parser.parse_args(argv)
    if not args.check:
        parser.error(
            "only --check is left in this release; the cutover and --finalize ran on 0.30.x"
        )
    engine = build_sync_engine()
    try:
        with engine.connect() as conn:
            result = check(conn)
    finally:
        engine.dispose()
    for line in result.lines:
        print(line)
    return result.exit_code


if __name__ == "__main__":
    sys.exit(main())
