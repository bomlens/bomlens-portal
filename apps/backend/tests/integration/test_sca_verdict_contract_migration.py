# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0117, the SCA verdict contract (stage 2b-17), on throwaway
databases migrated to 0116 (0.30.1) and seeded with SQL as 0.30.1 left them.

What this pins:

* the pre-check refuses, with the guidance, a database with a project and
  gate whose scans hold findings and that is neither cut over nor finalized
  (an archived project's included), or with a two-person request that still
  names a scan finding row; the refused database stays at 0116 with its
  columns, so 0.30.1 can run on it again;
* a finished database upgrades: every scan finding row whose verdict columns
  held something is copied into ``vulnerability_finding_verdict_archive``
  (the rows at their defaults are not), the columns, their indexes, the
  write ban and ``transition_approvals.finding_id`` are gone, the rebuilt
  CHECKs hold, and the archive follows a project's and a user's deletion;
* ``python -m scripts.sca_verdict_cutover --check`` (the module the Helm
  pre-upgrade hook and ``upgrade.sh`` read) answers by the revision: 0 on an
  empty database and past the contract, 1 below 0.30.1, and on 0116 exactly
  what the migration would refuse.
"""

from __future__ import annotations

import os
import subprocess
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url

from scripts import sca_verdict_cutover as script
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]

DROPPED = (
    "status",
    "analysis_state",
    "analysis_justification",
    "analysis_source",
    "vex_origin",
    "analyst_user_id",
    "analyzed_at",
    "assignee_user_id",
    "due_on",
    "ticket_url",
    "ticket_key",
    "ticket_status",
    "ticket_resolved",
    "ticket_checked_at",
    "ticket_check_error",
    "first_detected_at",
)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


Upgrade = Callable[[str], subprocess.CompletedProcess[str]]


@pytest.fixture(scope="module")
def scratch() -> Iterator[Callable[[str], tuple[sa.Engine, Upgrade]]]:
    """Throwaway databases, dropped afterwards; each made at a revision.
    ``upgrade`` returns the finished process (it may have refused)."""
    from core.config import database_url_sync

    url = make_url(database_url_sync())
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    made: list[tuple[str, sa.Engine]] = []

    def make(revision: str) -> tuple[sa.Engine, Upgrade]:
        name = f"bp_mig0117_{uuid.uuid4().hex[:10]}"
        with admin.connect() as conn:
            conn.execute(sa.text(f'CREATE DATABASE "{name}"'))
        target = url.set(database=name)
        env_url = target.set(drivername="postgresql+asyncpg").render_as_string(hide_password=False)

        def upgrade(to: str) -> subprocess.CompletedProcess[str]:
            env = {**os.environ, "DATABASE_URL": env_url}
            env.pop("DATABASE_URL_OWNER", None)
            env.pop("DATABASE_URL_APP", None)
            return subprocess.run(
                ["alembic", "upgrade", to],
                cwd=BACKEND_ROOT,
                capture_output=True,
                text=True,
                check=False,
                env=env,
                timeout=600,
            )

        engine = sa.create_engine(target)
        made.append((name, engine))
        if revision != "empty":
            assert upgrade(revision).returncode == 0
        return engine, upgrade

    try:
        yield make
    finally:
        for name, engine in made:
            engine.dispose()
            with admin.connect() as conn:
                conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


#: A project with one source scan and three scan finding rows of one
#: package: one decided and assigned, one with a ticket check only, one at
#: the defaults; its identity rows; a person.
_SEED = """
WITH o AS (INSERT INTO organizations (name, slug) VALUES ('O', 'o') RETURNING id),
g AS (INSERT INTO groups (organization_id, name, slug)
      SELECT id, 'G', 'g' FROM o RETURNING id),
u AS (INSERT INTO users (email, hashed_password, full_name)
      VALUES ('person@example.com', 'x', 'Person') RETURNING id),
p AS (INSERT INTO projects (group_id, name, slug, archived_at)
      SELECT id, 'P', 'p', CASE WHEN :archived THEN now() END FROM g RETURNING id),
s AS (INSERT INTO scans (project_id, kind) SELECT id, 'source' FROM p RETURNING id),
c AS (INSERT INTO components (package_type, name, purl)
      VALUES ('npm', 'left-pad', 'pkg:npm/left-pad') RETURNING id),
cv AS (INSERT INTO component_versions (component_id, version, purl_with_version)
       SELECT id, '1.0.0', 'pkg:npm/left-pad@1.0.0' FROM c RETURNING id),
v1 AS (INSERT INTO vulnerabilities (external_id, source, severity)
       VALUES ('CVE-2026-1001', 'nvd', 'high') RETURNING id),
v2 AS (INSERT INTO vulnerabilities (external_id, source, severity)
       VALUES ('CVE-2026-1002', 'nvd', 'low') RETURNING id),
v3 AS (INSERT INTO vulnerabilities (external_id, source, severity)
       VALUES ('CVE-2026-1003', 'nvd', 'low') RETURNING id),
f AS (INSERT INTO security_findings
        (project_id, check_type, fingerprint, fingerprint_version, rule_id,
         fingerprint_basis, severity, first_seen_at, last_seen_at, verdict_status)
      SELECT p.id, 'sca', repeat('e', 64), 1, 'CVE-2026-1001', 'package', 'high', now(),
             now(), 'not_affected' FROM p RETURNING id),
decided AS (INSERT INTO vulnerability_findings
              (scan_id, component_version_id, vulnerability_id, security_finding_id, status,
               analysis_state, analysis_justification, analysis_source, vex_origin,
               analyst_user_id, analyzed_at, assignee_user_id, due_on, ticket_url,
               first_detected_at)
            SELECT s.id, cv.id, v1.id, f.id, 'not_affected', 'not_affected',
                   'code_not_reachable', 'vex_import', '{"author": "a"}'::jsonb, u.id, now(),
                   u.id, DATE '2027-01-31', 'https://tracker.example.com/browse/SEC-1',
                   now() - interval '9 days'
            FROM s, cv, v1, f, u RETURNING id),
checked AS (INSERT INTO vulnerability_findings
              (scan_id, component_version_id, vulnerability_id, ticket_status,
               first_detected_at)
            SELECT s.id, cv.id, v2.id, 'Done', now() FROM s, cv, v2 RETURNING id),
plain AS (INSERT INTO vulnerability_findings
            (scan_id, component_version_id, vulnerability_id, first_detected_at)
          SELECT s.id, cv.id, v3.id, now() FROM s, cv, v3 RETURNING id)
SELECT (SELECT id FROM p), (SELECT id FROM s), (SELECT id FROM f), (SELECT id FROM u),
       (SELECT id FROM g), (SELECT id FROM decided), (SELECT id FROM checked),
       (SELECT id FROM plain)
"""


def _seed(engine: sa.Engine, *, archived: bool = False) -> sa.Row[tuple[uuid.UUID, ...]]:
    with engine.begin() as conn:
        return conn.execute(sa.text(_SEED), {"archived": archived}).one()


def _cut_over(engine: sa.Engine, project_id: uuid.UUID) -> None:
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO security_check_judgment_states (project_id, check_type, "
                "sca_verdict_cutover_at) VALUES (:p, 'sca', now())"
            ),
            {"p": project_id},
        )


def _revision(engine: sa.Engine) -> str:
    with engine.connect() as conn:
        return str(conn.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one())


def _columns(engine: sa.Engine, table: str) -> set[str]:
    with engine.connect() as conn:
        return set(
            conn.execute(
                sa.text(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = 'public' AND table_name = :t"
                ),
                {"t": table},
            ).scalars()
        )


def _check(engine: sa.Engine) -> script.CheckResult:
    with engine.connect() as conn:
        return script.check(conn)


# ---------------------------------------------------------------------------
# Refused
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("archived", [False, True])
def test_a_pair_neither_cut_over_nor_finalized_is_refused(
    scratch: Callable[[str], tuple[sa.Engine, Upgrade]], archived: bool
) -> None:
    engine, upgrade = scratch("0116")
    _seed(engine, archived=archived)
    assert _check(engine).exit_code == 1

    result = upgrade("0117")

    assert result.returncode != 0
    assert "the SCA verdict cutover is not finished: 1 project and gate pairs" in result.stderr
    assert "Upgrade to 0.30.1 first" in result.stderr
    assert _revision(engine) == "0116"
    assert set(DROPPED) <= _columns(engine, "vulnerability_findings")
    assert "finding_id" in _columns(engine, "transition_approvals")


def test_a_request_still_naming_a_scan_row_is_refused(
    scratch: Callable[[str], tuple[sa.Engine, Upgrade]],
) -> None:
    engine, upgrade = scratch("0116")
    project, _scan, _finding, person, group, decided, _checked, _plain = _seed(engine)
    _cut_over(engine, project)
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO transition_approvals (finding_id, team_id, target_status, "
                "justification, requested_by_user_id, state) "
                "VALUES (:f, :g, 'suppressed', 'accepted for now', :u, 'approved')"
            ),
            {"f": decided, "g": group, "u": person},
        )
    result = _check(engine)
    assert (result.exit_code, "approvals_left_finding_id: 1" in result.lines) == (1, True)

    refused = upgrade("0117")

    assert refused.returncode != 0
    assert "0 project and gate pairs" in refused.stderr
    assert "1 two-person requests still name a scan finding row" in refused.stderr
    assert _revision(engine) == "0116"


# ---------------------------------------------------------------------------
# Upgraded
# ---------------------------------------------------------------------------


def test_a_finished_database_is_archived_then_contracted(
    scratch: Callable[[str], tuple[sa.Engine, Upgrade]],
) -> None:
    engine, upgrade = scratch("0116")
    project, scan, finding, person, group, decided, checked, plain = _seed(engine)
    _cut_over(engine, project)
    ready = _check(engine)
    assert ready.exit_code == 0 and "contract: ready" in ready.lines

    result = upgrade("0117")
    assert result.returncode == 0, result.stderr[-2000:]

    assert not set(DROPPED) & _columns(engine, "vulnerability_findings")
    assert "finding_id" not in _columns(engine, "transition_approvals")
    with engine.begin() as conn:
        archived = {
            row.vulnerability_finding_id: row
            for row in conn.execute(sa.text("SELECT * FROM vulnerability_finding_verdict_archive"))
        }
        # The decided row and the row with a ticket check; not the one at
        # the defaults (its first detection is on the identity row).
        assert set(archived) == {decided, checked}
        row = archived[decided]
        assert (row.scan_id, row.project_id, row.security_finding_id) == (scan, project, finding)
        assert (row.status, row.analysis_state, row.analysis_justification) == (
            "not_affected",
            "not_affected",
            "code_not_reachable",
        )
        assert (row.analysis_source, row.vex_origin) == ("vex_import", {"author": "a"})
        assert (row.analyst_user_id, row.assignee_user_id) == (person, person)
        assert row.ticket_url == "https://tracker.example.com/browse/SEC-1"
        assert row.first_detected_at is not None and row.row_created_at is not None
        assert (archived[checked].status, archived[checked].ticket_status) == ("new", "Done")
        # The write ban and its function are gone; so are the old indexes.
        assert (
            conn.execute(
                sa.text(
                    "SELECT count(*) FROM pg_trigger "
                    "WHERE tgname = 'trg_vulnerability_findings_cutover_verdict_write'"
                )
            ).scalar_one()
            == 0
        )
        assert (
            conn.execute(
                sa.text(
                    "SELECT count(*) FROM pg_proc "
                    "WHERE proname = 'vulnerability_findings_refuse_cutover_verdict_write'"
                )
            ).scalar_one()
            == 0
        )
        assert (
            conn.execute(
                sa.text(
                    "SELECT count(*) FROM pg_indexes WHERE indexname IN "
                    "('ix_vuln_findings_analyst_user_id', 'ix_vuln_findings_assignee', "
                    "'ix_vuln_findings_due', 'ix_vuln_findings_scan_status', "
                    "'uq_transition_approvals_open')"
                )
            ).scalar_one()
            == 0
        )
        # A scan finding row is written without any of the dropped columns.
        conn.execute(sa.text("UPDATE vulnerability_findings SET fixed_version = '1.0.1'"))
        # The rebuilt CHECKs: one subject, a finding's status vocabulary.
        conn.execute(
            sa.text(
                "INSERT INTO transition_approvals (security_finding_id, team_id, "
                "target_status, justification, state) "
                "VALUES (:f, :g, 'suppressed', 'accepted for now', 'pending')"
            ),
            {"f": finding, "g": group},
        )
    for bad in (
        "INSERT INTO transition_approvals (team_id, target_status, justification) "
        "VALUES (:g, 'suppressed', 'nothing named')",
        "INSERT INTO transition_approvals (security_finding_id, team_id, target_status, "
        "justification) VALUES (:f, :g, 'approved', 'not a finding status')",
    ):
        with pytest.raises(sa.exc.IntegrityError), engine.begin() as conn:
            conn.execute(sa.text(bad), {"f": finding, "g": group})

    # A user's deletion clears the name; the project's removes the record.
    with engine.begin() as conn:
        conn.execute(sa.text("DELETE FROM transition_approvals"))
        conn.execute(sa.text("DELETE FROM users WHERE id = :u"), {"u": person})
        names = conn.execute(
            sa.text(
                "SELECT analyst_user_id, assignee_user_id "
                "FROM vulnerability_finding_verdict_archive WHERE vulnerability_finding_id = :v"
            ),
            {"v": decided},
        ).one()
        assert tuple(names) == (None, None)
        conn.execute(sa.text("DELETE FROM projects WHERE id = :p"), {"p": project})
        left = conn.execute(
            sa.text("SELECT count(*) FROM vulnerability_finding_verdict_archive")
        ).scalar_one()
        assert left == 0
    assert _check(engine).exit_code == 0
    assert "contract: applied, nothing to check" in _check(engine).lines


def test_an_empty_database_passes_the_contract(
    scratch: Callable[[str], tuple[sa.Engine, Upgrade]],
) -> None:
    engine, upgrade = scratch("0116")
    assert _check(engine).exit_code == 0
    assert upgrade("0117").returncode == 0


# ---------------------------------------------------------------------------
# The check by revision
# ---------------------------------------------------------------------------


def test_the_check_answers_by_the_revision(
    scratch: Callable[[str], tuple[sa.Engine, Upgrade]],
) -> None:
    empty, _ = scratch("empty")
    assert _check(empty).exit_code == 0
    assert "contract: nothing to check (empty database)" in _check(empty).lines

    old, _ = scratch("0115")
    result = _check(old)
    assert result.exit_code == 1
    assert "older than 0.30.1" in result.lines[-1]

    with old.begin() as conn:
        conn.execute(sa.text("UPDATE alembic_version SET version_num = 'nonsense'"))
    assert _check(old).exit_code == 1


def test_the_script_takes_check_only() -> None:
    with pytest.raises(SystemExit) as usage:
        script.main([])
    assert usage.value.code == 2
