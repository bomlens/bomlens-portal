# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The verdict accessor (unit 2b-04) against a real database.

The snapshot rows come from captured Trivy output persisted through the real
persist path (``tests/fixtures/trivy/npm-lockfile-source-report.json``: axios
carries 25 CVEs, lodash 7, minimist 2), so every identity row has the density
the pipeline produces (hardening rule 3). Identity rows and links are made
here, as unit 2b-02 will make them, and the cutover is a timestamp on the
pair's judgment state, as unit 2b-10a will set it.

Read side:

* a pair not cut over reads its snapshot columns unchanged in both modes,
  even when its rows are linked to identity rows that say something else;
* the counterexample of plan 4.0: the default branch bumped axios, so the
  identity rows of axios 0.21.0 are resolved automatically; a pull request
  scan that still has 0.21.0 reads them open in ``scan_pinned`` and closed in
  ``current``;
* a person's ``not_affected`` is read in ``scan_pinned``, on a tracked row
  and on a pull-request-only row;
* an unlinked row of a cut-over pair reads ``new`` and open in both modes,
  and a ``status NOT IN (closed)`` count keeps it;
* ``suppressed`` with a resolution time is closed in ``current`` only;
* the open condition of ``current`` agrees with the SLA's and with the
  partial index predicate;
* the view adds no statement per row.

Write side: the layer follows the cutover state read under the lock, the
current value of a cut-over row is ``coalesce(verdict_status, 'new')``, the
lifecycle of an automatically resolved row is kept, a refusal writes
nothing, every change writes one audit row, a held lock answers busy, and the
statement count does not grow with the rows.

Isolation alone (hardening rule 8): with the link triggers off for one
statement, a snapshot row pointed at another project's or another gate's
identity row reads none of it in either mode, and a write through it is
refused with nothing written and no audit row. Audit rows carry the request
context the listener records, and the approval path's actor and approval.
"""

from __future__ import annotations

import json
import threading
import uuid
from collections.abc import Collection, Iterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import event, func, select
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Session

from integrations.sarif.fingerprint import FINGERPRINT_VERSION, portal_package_fingerprint
from models import (
    AuditLog,
    Component,
    ComponentVersion,
    Organization,
    Project,
    Scan,
    ScanComponent,
    SecurityCheckJudgmentState,
    SecurityFinding,
    Team,
    User,
    Vulnerability,
    VulnerabilityFinding,
)
from services import sca_verdict
from services.policy_gate import _CLOSED_FINDING_STATUSES
from services.security_check_ingest_service import ADVISORY_LOCK_CLASS
from services.security_check_project_errors import FindingBusy
from services.security_finding_sla import open_condition as sla_open_condition
from services.vulnerability_matching import persist_trivy_findings
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

VF = VulnerabilityFinding
F = SecurityFinding

_REPORT = (
    Path(__file__).resolve().parents[1] / "fixtures" / "trivy" / "npm-lockfile-source-report.json"
)
AXIOS = "pkg:npm/axios@0.21.0"
LODASH = "pkg:npm/lodash@4.17.15"
MINIMIST = "pkg:npm/minimist@1.2.0"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _report() -> dict[str, Any]:
    report: dict[str, Any] = json.loads(_REPORT.read_text(encoding="utf-8"))
    return report


def _pairs(report: dict[str, Any]) -> set[tuple[str, str]]:
    return {
        (v["VulnerabilityID"], v["PkgIdentifier"]["PURL"])
        for r in report["Results"]
        for v in r.get("Vulnerabilities") or []
    }


# ---------------------------------------------------------------------------
# World
# ---------------------------------------------------------------------------

Key = tuple[str, str]  # (CVE id, purl_with_version)


class World:
    """An organization, a group, a project and an analyst, committed."""

    def __init__(self, session: Session) -> None:
        self.s = session
        suffix = uuid.uuid4().hex[:10]
        org = Organization(name=f"Org {suffix}", slug=f"org-{suffix}")
        session.add(org)
        session.flush()
        self.group = Team(organization_id=org.id, name=f"G {suffix}", slug=f"g-{suffix}")
        session.add(self.group)
        session.flush()
        self.project = Project(
            team_id=self.group.id, name=f"P {suffix}", slug=f"p-{suffix}", visibility="team"
        )
        self.other = Project(
            team_id=self.group.id, name=f"O {suffix}", slug=f"o-{suffix}", visibility="team"
        )
        self.user = User(
            email=f"analyst-{suffix}@example.com", hashed_password="x", full_name="Analyst"
        )
        session.add_all([self.project, self.other, self.user])
        session.commit()

    def scan(self, *, ref: str | None, project: Project | None = None) -> uuid.UUID:
        scan = Scan(
            project_id=(project or self.project).id,
            kind="source",
            status="succeeded",
            progress_percent=0,
            ref=ref,
            scan_metadata={},
        )
        self.s.add(scan)
        self.s.commit()
        return scan.id

    def persist(self, scan_id: uuid.UUID, report: dict[str, Any]) -> dict[Key, uuid.UUID]:
        """Persist the captured report onto the scan through the real path."""
        for _, purl_with_version in _pairs(report):
            purl, version = purl_with_version.rsplit("@", 1)
            cv = self.s.execute(
                select(ComponentVersion).where(
                    ComponentVersion.purl_with_version == purl_with_version
                )
            ).scalar_one_or_none()
            if cv is None:
                component = self.s.execute(
                    select(Component).where(Component.purl == purl)
                ).scalar_one_or_none()
                if component is None:
                    component = Component(purl=purl, package_type="npm", name=purl.split("/")[-1])
                    self.s.add(component)
                    self.s.flush()
                cv = ComponentVersion(
                    component_id=component.id, version=version, purl_with_version=purl_with_version
                )
                self.s.add(cv)
                self.s.flush()
            linked = self.s.execute(
                select(ScanComponent).where(
                    ScanComponent.scan_id == scan_id, ScanComponent.component_version_id == cv.id
                )
            ).scalar_one_or_none()
            if linked is None:
                self.s.add(ScanComponent(scan_id=scan_id, component_version_id=cv.id))
        self.s.commit()
        persist_trivy_findings(self.s, scan_uuid=scan_id, trivy_report=report)
        self.s.commit()
        return self.rows(scan_id)

    def rows(self, scan_id: uuid.UUID) -> dict[Key, uuid.UUID]:
        found = self.s.execute(
            select(Vulnerability.external_id, ComponentVersion.purl_with_version, VF.id)
            .join(Vulnerability, Vulnerability.id == VF.vulnerability_id)
            .join(ComponentVersion, ComponentVersion.id == VF.component_version_id)
            .where(VF.scan_id == scan_id)
        ).all()
        return {(cve, purl): vid for cve, purl, vid in found}

    def link(
        self, snapshot: dict[Key, uuid.UUID], *, skip: Collection[Key] = ()
    ) -> dict[Key, uuid.UUID]:
        """An identity row per pair (made once per project), and the links.

        The scan save links its rows itself (unit 2b-02); a key in ``skip``
        is unlinked again, the state a save whose link was deferred leaves.
        """
        now = datetime.now(tz=UTC)
        identities: dict[Key, uuid.UUID] = {}
        for key, vid in sorted(snapshot.items()):
            if key in skip:
                self.s.execute(
                    sa.update(VF).where(VF.id == vid).values(security_finding_id=None)
                )
                continue
            cve, purl = key
            fingerprint = portal_package_fingerprint("sca", purl, cve)
            assert fingerprint is not None
            fid = self.s.execute(
                select(F.id).where(
                    F.project_id == self.project.id,
                    F.check_type == "sca",
                    F.fingerprint == fingerprint,
                )
            ).scalar_one_or_none()
            if fid is None:
                table = F.__table__
                fid = self.s.execute(
                    sa.insert(table)
                    .values(
                        project_id=self.project.id,
                        check_type="sca",
                        fingerprint=fingerprint,
                        fingerprint_version=FINGERPRINT_VERSION,
                        rule_id=cve,
                        package_purl=purl,
                        vulnerability_ref=cve,
                        fingerprint_basis="package",
                        severity="high",
                        first_seen_at=now,
                        last_seen_at=now,
                        observed_by=["portal"],
                    )
                    .returning(table.c.id)
                ).scalar_one()
            self.s.execute(sa.update(VF).where(VF.id == vid).values(security_finding_id=fid))
            identities[key] = fid
        self.s.commit()
        return identities

    def cut_over(self) -> None:
        table = SecurityCheckJudgmentState.__table__
        self.s.execute(
            sa.dialects.postgresql.insert(table)
            .values(
                project_id=self.project.id,
                check_type="sca",
                sca_verdict_cutover_at=func.now(),
            )
            .on_conflict_do_update(
                index_elements=["project_id", "check_type"],
                set_={"sca_verdict_cutover_at": func.now()},
            )
        )
        self.s.commit()

    def set_finding(self, fid: uuid.UUID, **values: Any) -> None:
        self.s.execute(sa.update(F).where(F.id == fid).values(**values))
        self.s.commit()

    def set_snapshot(self, vid: uuid.UUID, **values: Any) -> None:
        self.s.execute(sa.update(VF).where(VF.id == vid).values(**values))
        self.s.commit()

    def read(self, scan_id: uuid.UUID, mode: str) -> dict[uuid.UUID, Any]:
        view = sca_verdict.verdict_view(mode)  # type: ignore[arg-type]
        self.s.expire_all()
        found = self.s.execute(
            select(view)
            .join(VF, VF.id == view.c.vulnerability_finding_id)
            .where(VF.scan_id == scan_id)
        ).all()
        return {row.vulnerability_finding_id: row for row in found}

    def open_count(self, scan_id: uuid.UUID, mode: str) -> int:
        view = sca_verdict.verdict_view(mode)  # type: ignore[arg-type]
        return int(
            self.s.execute(
                select(func.count())
                .select_from(VF)
                .join(view, view.c.vulnerability_finding_id == VF.id)
                .where(VF.scan_id == scan_id, sca_verdict.open_condition(view, "sca"))
            ).scalar_one()
        )


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


def _snapshot_columns(session: Session, scan_id: uuid.UUID) -> dict[uuid.UUID, dict[str, Any]]:
    session.expire_all()
    cols = [getattr(VF, name) for name in sca_verdict.MOVED_SNAPSHOT_COLUMNS]
    found = session.execute(select(VF.id, *cols).where(VF.scan_id == scan_id)).all()
    return {
        row.id: {name: getattr(row, name) for name in sca_verdict.MOVED_SNAPSHOT_COLUMNS}
        for row in found
    }


def _decide_snapshot(world: World, vid: uuid.UUID, status: str) -> None:
    world.set_snapshot(
        vid,
        status=status,
        analysis_state=status,
        analysis_justification="Reviewed by the team; not reachable here.",
        analyst_user_id=world.user.id,
        analyzed_at=datetime.now(tz=UTC),
        assignee_user_id=world.user.id,
        due_on=date(2027, 1, 31),
        ticket_url="https://tracker.example.com/browse/SEC-1",
        ticket_key="SEC-1",
        ticket_status="Open",
        ticket_resolved=False,
    )


# ---------------------------------------------------------------------------
# Read side
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["scan_pinned", "current"])
def test_a_pair_not_cut_over_reads_its_snapshot_unchanged(world: World, mode: str) -> None:
    main = world.scan(ref="main")
    rows = world.persist(main, _report())
    assert len(rows) == len(_pairs(_report())) == 34
    axios = sorted(k for k in rows if k[1] == AXIOS)
    _decide_snapshot(world, rows[axios[0]], "not_affected")
    _decide_snapshot(world, rows[axios[1]], "suppressed")
    world.set_snapshot(rows[axios[2]], status="analyzing")
    identities = world.link(rows)
    # The identity rows say something else; before the cutover they are not
    # the truth and must not be read.
    for fid in identities.values():
        world.set_finding(
            fid,
            status="fixed",
            verdict_status="exploitable",
            resolved_at=datetime.now(tz=UTC),
            resolution_context="general",
            committed_due_on=date(2020, 1, 1),
            ticket_key="OTHER-9",
        )

    expected = _snapshot_columns(world.s, main)
    read = world.read(main, mode)
    assert set(read) == set(expected)
    for vid, columns in expected.items():
        got = read[vid]
        assert {name: getattr(got, name) for name in columns} == columns, vid
        assert got.cut_over is False
        assert got.security_finding_id is None
        assert got.resolved_at is None
    # Today's gate count: every status but the closed set.
    assert world.open_count(main, mode) == 34 - 1


def test_main_bumped_a_version_a_pull_request_scan_still_reads_open(world: World) -> None:
    """Plan 4.0's counterexample. The default branch moved off axios 0.21.0,
    so the lifecycle resolved its 25 findings; a pull request scan still has
    0.21.0 and must still be blocked by it."""
    report = _report()
    pr = world.scan(ref="feature/old-axios")
    rows = world.persist(pr, report)
    identities = world.link(rows)
    world.cut_over()
    resolved = datetime.now(tz=UTC) - timedelta(hours=1)
    axios = {k for k in rows if k[1] == AXIOS}
    assert len(axios) == 25
    for key in axios:
        world.set_finding(
            identities[key], status="fixed", resolved_at=resolved, resolution_context="general"
        )
    for key in set(rows) - axios:
        world.set_finding(identities[key], status="new")

    pinned = world.read(pr, "scan_pinned")
    current = world.read(pr, "current")
    for key in axios:
        assert pinned[rows[key]].status == "new"
        assert pinned[rows[key]].resolved_at is None
        assert current[rows[key]].status == "fixed"
        assert current[rows[key]].resolved_at == resolved
    assert all(row.cut_over for row in pinned.values())
    assert {row.security_finding_id for row in pinned.values()} == set(identities.values())
    assert world.open_count(pr, "scan_pinned") == 34
    assert world.open_count(pr, "current") == 34 - 25


def test_a_persons_not_affected_is_read_in_scan_pinned(world: World) -> None:
    pr = world.scan(ref="feature/x")
    rows = world.persist(pr, _report())
    identities = world.link(rows)
    world.cut_over()
    lodash = sorted(k for k in rows if k[1] == LODASH)
    tracked, pr_only, auto = lodash[0], lodash[1], lodash[2]
    when = datetime(2026, 12, 10, 8, tzinfo=UTC)
    # Tracked: the lifecycle took the person's verdict.
    world.set_finding(
        identities[tracked],
        status="not_affected",
        verdict_status="not_affected",
        analysis_state="not_affected",
        analysis_justification="The vulnerable path is never called.",
        analyst_user_id=world.user.id,
        analyzed_at=when,
        assignee_user_id=world.user.id,
        committed_due_on=date(2027, 2, 1),
        due_on=date(2026, 12, 31),
        ticket_key="SEC-7",
    )
    # Pull-request only: no lifecycle, the person's verdict alone.
    world.set_finding(identities[pr_only], status=None, verdict_status="not_affected")
    # Resolved automatically, then a person started looking at it.
    world.set_finding(
        identities[auto],
        status="fixed",
        verdict_status="analyzing",
        resolved_at=when,
        resolution_context="general",
    )

    pinned = world.read(pr, "scan_pinned")
    current = world.read(pr, "current")
    row = pinned[rows[tracked]]
    assert row.status == "not_affected"
    assert row.analysis_justification == "The vulnerable path is never called."
    assert row.analyst_user_id == world.user.id
    assert row.analyzed_at == when
    assert row.assignee_user_id == world.user.id
    # The person's date, not the SLA deadline.
    assert row.due_on == date(2027, 2, 1)
    assert row.ticket_key == "SEC-7"
    assert pinned[rows[pr_only]].status == "not_affected"
    assert current[rows[pr_only]].status == "not_affected"
    assert pinned[rows[auto]].status == "analyzing"
    assert current[rows[auto]].status == "fixed"
    assert world.open_count(pr, "scan_pinned") == 34 - 2
    assert world.open_count(pr, "current") == 34 - 3


def test_an_unlinked_row_of_a_cut_over_pair_reads_new_and_open(world: World) -> None:
    pr = world.scan(ref="feature/y")
    rows = world.persist(pr, _report())
    minimist = {k for k in rows if k[1] == MINIMIST}
    assert len(minimist) == 2
    # The snapshot copy says closed; after the cutover it is not the truth.
    for key in minimist:
        _decide_snapshot(world, rows[key], "not_affected")
    identities = world.link(rows, skip=minimist)
    world.cut_over()
    # Closed by a person in a way that holds on any scan (a person's ``fixed``
    # reads open on a scan that is not a baseline scan, unit 2b-10a).
    for fid in identities.values():
        world.set_finding(
            fid, status="not_affected", verdict_status="not_affected", resolved_at=func.now()
        )

    for mode in ("scan_pinned", "current"):
        read = world.read(pr, mode)
        for key in minimist:
            row = read[rows[key]]
            assert row.status == "new", mode
            assert row.cut_over is True
            assert row.security_finding_id is None
            assert row.analysis_justification is None
            assert row.assignee_user_id is None
            assert row.ticket_key is None
        assert world.open_count(pr, mode) == 2, mode

    # The gate's own shape, ``status NOT IN (closed)``, keeps them too.
    view = sca_verdict.verdict_view("scan_pinned")
    counted = world.s.execute(
        select(func.count())
        .select_from(VF)
        .join(view, view.c.vulnerability_finding_id == VF.id)
        .where(VF.scan_id == pr, view.c.status.not_in(list(_CLOSED_FINDING_STATUSES)))
    ).scalar_one()
    assert counted == 2


def test_status_not_in_counts_a_null_status_as_open(world: World) -> None:
    pr = world.scan(ref="feature/z")
    rows = world.persist(pr, _report())
    identities = world.link(rows)
    nulls = world.s.execute(
        select(func.count())
        .select_from(F)
        .where(
            F.id.in_(list(identities.values())),
            sca_verdict.status_not_in(F.verdict_status, _CLOSED_FINDING_STATUSES),
        )
    ).scalar_one()
    assert nulls == 34
    plain = world.s.execute(
        select(func.count())
        .select_from(F)
        .where(
            F.id.in_(list(identities.values())),
            F.verdict_status.not_in(list(_CLOSED_FINDING_STATUSES)),
        )
    ).scalar_one()
    assert plain == 0  # what the helper is for


def test_suppressed_with_a_resolution_time_is_closed_in_current_only(world: World) -> None:
    pr = world.scan(ref="feature/s")
    rows = world.persist(pr, _report())
    identities = world.link(rows)
    world.cut_over()
    for fid in identities.values():
        world.set_finding(fid, status="new")
    key = sorted(k for k in rows if k[1] == MINIMIST)[0]
    world.set_finding(
        identities[key],
        status="suppressed",
        verdict_status="suppressed",
        resolved_at=datetime.now(tz=UTC),
    )
    assert world.open_count(pr, "scan_pinned") == 34
    assert world.open_count(pr, "current") == 33
    other = sorted(k for k in rows if k[1] == MINIMIST)[1]
    world.set_finding(identities[other], status="suppressed", verdict_status="suppressed")
    assert world.open_count(pr, "current") == 33  # unresolved suppressed stays open


def test_current_open_condition_agrees_with_the_sla_and_the_index(world: World) -> None:
    """Every tracked identity status, with and without a resolution time:
    the accessor's ``current`` open rows are the rows the SLA's
    ``open_condition("sca")`` selects and the rows the partial index
    predicate (``ix_security_findings_open_due``) admits."""
    pr = world.scan(ref="feature/i")
    rows = world.persist(pr, _report())
    identities = world.link(rows)
    world.cut_over()
    statuses = ["new", "analyzing", "exploitable", "not_affected", "false_positive", "suppressed"]
    keys = sorted(rows)
    resolved = datetime.now(tz=UTC)
    for i, key in enumerate(keys):
        status = statuses[i % len(statuses)]
        with_time = (i // len(statuses)) % 2 == 1 or status == "fixed"
        world.set_finding(
            identities[key],
            status=status,
            resolved_at=resolved if with_time else None,
            due_on=date(2027, 1, 1),
        )
    view = sca_verdict.verdict_view("current")
    ours = set(
        world.s.execute(
            select(view.c.security_finding_id)
            .join(VF, VF.id == view.c.vulnerability_finding_id)
            .where(VF.scan_id == pr, sca_verdict.open_condition(view, "sca"))
        ).scalars()
    )
    sla = set(
        world.s.execute(
            select(F.id).where(F.id.in_(list(identities.values())), sla_open_condition("sca"))
        ).scalars()
    )
    predicate = world.s.execute(
        sa.text(
            "SELECT pg_get_expr(i.indpred, i.indrelid) FROM pg_index i "
            "JOIN pg_class c ON c.oid = i.indexrelid "
            "WHERE c.relname = 'ix_security_findings_open_due'"
        )
    ).scalar_one()
    index = set(
        world.s.execute(
            select(F.id).where(F.id.in_(list(identities.values())), sa.text(predicate))
        ).scalars()
    )
    assert ours == sla == index
    assert 0 < len(ours) < 34


def test_the_view_adds_no_statement_per_row(world: World) -> None:
    small = world.scan(ref="feature/small")
    trimmed = _report()
    for result in trimmed["Results"]:
        result["Vulnerabilities"] = [
            v for v in result.get("Vulnerabilities") or [] if v["PkgName"] == "minimist"
        ]
    small_rows = world.persist(small, trimmed)
    big = world.scan(ref="feature/big")
    big_rows = world.persist(big, _report())
    world.link({**small_rows, **big_rows})
    world.cut_over()
    assert (len(small_rows), len(big_rows)) == (2, 34)

    engine = world.s.get_bind()
    counts: list[str] = []

    def _record(*args: Any) -> None:
        counts.append(args[2])

    event.listen(engine, "before_cursor_execute", _record)
    try:
        for scan_id, n in ((small, 2), (big, 34)):
            counts.clear()
            for mode in ("scan_pinned", "current"):
                assert len(world.read(scan_id, mode)) == n
            assert len(counts) == 2, counts
    finally:
        event.remove(engine, "before_cursor_execute", _record)

    # And PostgreSQL pulls the view up into the caller's query.
    view = sca_verdict.verdict_view("scan_pinned")
    statement = (
        select(view)
        .join(VF, VF.id == view.c.vulnerability_finding_id)
        .where(VF.scan_id == big)
        .compile(bind=engine)
    )
    plan = "\n".join(
        row[0]
        for row in world.s.connection().exec_driver_sql(
            "EXPLAIN " + str(statement), statement.params
        )
    )
    # Flattened into joins: no subquery evaluated per row.
    assert "SubPlan" not in plan, plan
    assert "Join" in plan, plan
    assert "SubPlan" not in plan, plan


# ---------------------------------------------------------------------------
# Write side
# ---------------------------------------------------------------------------


def _audit(session: Session, table: str, row_ids: list[uuid.UUID]) -> list[AuditLog]:
    session.expire_all()
    return list(
        session.execute(
            select(AuditLog)
            .where(
                AuditLog.target_table == table,
                AuditLog.target_id.in_([str(i) for i in row_ids]),
                AuditLog.diff["reason"].astext == sca_verdict.AUDIT_REASON,
            )
            .order_by(AuditLog.created_at)
        ).scalars()
    )


async def _write(
    factory: async_sessionmaker[Any],
    world: World,
    ids: list[uuid.UUID],
    target: str,
    **kwargs: Any,
) -> list[sca_verdict.VerdictWritten]:
    async with factory() as session:
        written = await sca_verdict.write_verdicts(
            session,
            project_id=world.project.id,
            check_type="sca",
            snapshot_ids=ids,
            change=sca_verdict.VerdictChange(
                target=target,
                analyst_id=world.user.id,
                justification=kwargs.pop("justification", None),
                expected=kwargs.pop("expected", None),
                vex=kwargs.pop("vex", None),
            ),
            **kwargs,
        )
        await session.commit()
    return written


async def test_a_pair_not_cut_over_writes_the_snapshot(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    main = world.scan(ref="main")
    rows = world.persist(main, _report())
    identities = world.link(rows)
    axios = sorted(k for k in rows if k[1] == AXIOS)[:3]
    ids = [rows[k] for k in axios]
    findings_before = {
        fid: world.s.execute(select(F.verdict_status, F.status).where(F.id == fid)).one()
        for fid in identities.values()
    }

    written = await _write(
        db_factory, world, ids, "analyzing", justification="Looking at the call graph now."
    )

    assert {w.layer for w in written} == {"snapshot"}
    assert [w.row_id for w in written] == sorted(ids)
    assert all(w.changed and w.previous == "new" for w in written)
    after = _snapshot_columns(world.s, main)
    for vid in ids:
        assert after[vid]["status"] == "analyzing"
        assert after[vid]["analysis_state"] == "analyzing"
        assert after[vid]["analysis_justification"] == "Looking at the call graph now."
        assert after[vid]["analyst_user_id"] == world.user.id
    untouched = set(after) - set(ids)
    assert {after[vid]["status"] for vid in untouched} == {"new"}
    # The identity rows are not the truth yet and take no write.
    for fid, before in findings_before.items():
        now = world.s.execute(select(F.verdict_status, F.status).where(F.id == fid)).one()
        assert now == before
    audit = _audit(world.s, "vulnerability_findings", ids)
    assert len(audit) == 3
    for row in audit:
        assert row.diff is not None
        assert row.diff["status"] == "analyzing"  # the status history reads this key
        assert row.diff["previous"] == {"status": "new"}
        assert row.diff["layer"] == "snapshot"
        assert row.actor_user_id == world.user.id
        assert row.group_id == world.group.id
    assert _audit(world.s, "security_findings", list(identities.values())) == []


async def test_a_cut_over_pair_writes_the_identity_rows_only(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    pr = world.scan(ref="feature/w")
    rows = world.persist(pr, _report())
    identities = world.link(rows)
    world.cut_over()
    lodash = sorted(k for k in rows if k[1] == LODASH)
    tracked, pr_only, auto = lodash[0], lodash[1], lodash[2]
    resolved = datetime(2026, 12, 1, tzinfo=UTC)
    world.set_finding(identities[tracked], status="new")
    world.set_finding(identities[pr_only], status=None)
    world.set_finding(
        identities[auto], status="fixed", resolved_at=resolved, resolution_context="general"
    )
    snapshot_before = _snapshot_columns(world.s, pr)
    ids = [rows[tracked], rows[pr_only], rows[auto]]

    written = await _write(db_factory, world, ids, "analyzing")

    by_snapshot = {w.snapshot_id: w for w in written}
    assert {w.layer for w in written} == {"finding"}
    assert by_snapshot[rows[tracked]].row_id == identities[tracked]
    assert by_snapshot[rows[tracked]].lifecycle_written is True
    assert by_snapshot[rows[pr_only]].lifecycle_written is False
    assert by_snapshot[rows[auto]].lifecycle_written is False
    world.s.expire_all()

    def finding(key: Key) -> Any:
        return world.s.execute(
            select(
                F.verdict_status,
                F.status,
                F.resolved_at,
                F.resolution_context,
                F.analysis_state,
                F.analyst_user_id,
            ).where(F.id == identities[key])
        ).one()

    assert tuple(finding(tracked))[:2] == ("analyzing", "analyzing")
    assert tuple(finding(pr_only))[:2] == ("analyzing", None)
    # Resolved automatically: the person's verdict moves, the lifecycle stays.
    assert tuple(finding(auto))[:4] == ("analyzing", "fixed", resolved, "general")
    assert {finding(k).analysis_state for k in (tracked, pr_only, auto)} == {"analyzing"}
    assert {finding(k).analyst_user_id for k in (tracked, pr_only, auto)} == {world.user.id}
    # The snapshot copy is not written once the pair is cut over.
    assert _snapshot_columns(world.s, pr) == snapshot_before
    audit = _audit(world.s, "security_findings", [identities[k] for k in (tracked, pr_only, auto)])
    assert len(audit) == 3
    by_target: dict[str | None, dict[str, Any]] = {row.target_id: row.diff or {} for row in audit}
    tracked_diff = by_target[str(identities[tracked])]
    assert tracked_diff["verdict_status"] == "analyzing"
    assert tracked_diff["status"] == "analyzing"
    assert tracked_diff["previous"] == {"verdict_status": None, "status": "new"}
    assert tracked_diff["snapshot_ids"] == [str(rows[tracked])]
    assert "status" not in by_target[str(identities[auto])]
    assert by_target[str(identities[auto])]["lifecycle_written"] is False
    assert _audit(world.s, "vulnerability_findings", ids) == []
    # Read back through the accessor: both modes see what was written.
    assert world.read(pr, "scan_pinned")[rows[auto]].status == "analyzing"
    assert world.read(pr, "current")[rows[auto]].status == "fixed"


async def test_the_check_reads_the_persons_verdict_not_the_lifecycle(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """D2b-23. ``suppressed`` is reachable from ``new`` and not from
    ``fixed``: an automatically resolved row nobody decided on takes it."""
    pr = world.scan(ref="feature/d")
    rows = world.persist(pr, _report())
    identities = world.link(rows)
    world.cut_over()
    key = sorted(k for k in rows if k[1] == MINIMIST)[0]
    resolved = datetime(2026, 12, 2, tzinfo=UTC)
    world.set_finding(identities[key], status="fixed", resolved_at=resolved)
    seen: list[tuple[str, str]] = []

    def check(current: str, target: str) -> None:
        seen.append((current, target))
        sca_verdict.assert_matrix(current, target)

    written = await _write(
        db_factory, world, [rows[key]], "suppressed", check=check, expected="new"
    )
    assert seen == [("new", "suppressed")]
    assert written[0].previous == "new"
    world.s.expire_all()
    got = world.s.execute(
        select(F.verdict_status, F.status, F.resolved_at).where(F.id == identities[key])
    ).one()
    assert tuple(got) == ("suppressed", "fixed", resolved)


async def test_a_tracked_rows_fixed_records_the_resolution_and_reopening_clears_it(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    pr = world.scan(ref="feature/f")
    rows = world.persist(pr, _report())
    identities = world.link(rows)
    world.cut_over()
    key = sorted(k for k in rows if k[1] == AXIOS)[0]
    world.set_finding(identities[key], status="analyzing", verdict_status="analyzing")
    before = datetime.now(tz=UTC)
    await _write(db_factory, world, [rows[key]], "fixed")
    world.s.expire_all()
    got = world.s.execute(
        select(F.verdict_status, F.status, F.resolved_at, F.resolution_context).where(
            F.id == identities[key]
        )
    ).one()
    assert (got.verdict_status, got.status, got.resolution_context) == ("fixed", "fixed", None)
    assert got.resolved_at is not None and got.resolved_at >= before - timedelta(seconds=5)
    # A person's fixed is not an automatic resolution: moving it moves the
    # lifecycle too, and the resolution is cleared.
    await _write(db_factory, world, [rows[key]], "analyzing")
    world.s.expire_all()
    reopened = world.s.execute(
        select(F.verdict_status, F.status, F.resolved_at).where(F.id == identities[key])
    ).one()
    assert tuple(reopened) == ("analyzing", "analyzing", None)


@pytest.mark.parametrize("cut", [False, True])
async def test_refusals_write_nothing(
    world: World, db_factory: async_sessionmaker[Any], cut: bool
) -> None:
    pr = world.scan(ref="feature/r")
    rows = world.persist(pr, _report())
    identities = world.link(rows)
    if cut:
        world.cut_over()
    keys = sorted(k for k in rows if k[1] == AXIOS)[:2]
    ids = [rows[k] for k in keys]
    other_scan = world.scan(ref="main", project=world.other)
    other_rows = world.persist(other_scan, _report())

    def state() -> tuple[Any, ...]:
        world.s.expire_all()
        return (
            _snapshot_columns(world.s, pr),
            world.s.execute(
                select(F.id, F.verdict_status, F.status).where(F.id.in_(list(identities.values())))
            ).all(),
        )

    before = state()
    # Not in the matrix: new -> fixed.
    with pytest.raises(sca_verdict.VerdictTransitionInvalid):
        await _write(db_factory, world, ids, "fixed")
    # Not what the caller read.
    with pytest.raises(sca_verdict.VerdictChanged) as changed:
        await _write(db_factory, world, ids, "analyzing", expected="exploitable")
    assert changed.value.current == "new"
    # Another project's row, whatever its id.
    with pytest.raises(sca_verdict.VerdictSubjectNotFound):
        await _write(db_factory, world, [ids[0], next(iter(other_rows.values()))], "analyzing")
    # A gate the row is not of.
    async with db_factory() as session:
        with pytest.raises(sca_verdict.VerdictSubjectNotFound):
            await sca_verdict.write_verdicts(
                session,
                project_id=world.project.id,
                check_type="container",
                snapshot_ids=ids,
                change=sca_verdict.VerdictChange(target="analyzing", analyst_id=world.user.id),
            )
    assert state() == before
    assert _audit(world.s, "vulnerability_findings", ids) == []
    assert _audit(world.s, "security_findings", list(identities.values())) == []


async def test_an_unlinked_row_of_a_cut_over_pair_is_refused(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    pr = world.scan(ref="feature/u")
    rows = world.persist(pr, _report())
    skip = {sorted(rows)[0]}
    world.link(rows, skip=skip)
    world.cut_over()
    with pytest.raises(sca_verdict.VerdictUnlinked):
        await _write(db_factory, world, [rows[sorted(rows)[0]]], "analyzing")
    world.s.expire_all()
    status = world.s.execute(select(VF.status).where(VF.id == rows[sorted(rows)[0]])).scalar_one()
    assert status == "new"


async def test_a_noop_row_writes_no_audit_row(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    pr = world.scan(ref="feature/n")
    rows = world.persist(pr, _report())
    identities = world.link(rows)
    world.cut_over()
    a, b = sorted(k for k in rows if k[1] == MINIMIST)
    world.set_finding(identities[a], verdict_status="analyzing")
    written = await _write(db_factory, world, [rows[a], rows[b]], "analyzing")
    assert {w.snapshot_id: w.changed for w in written} == {rows[a]: False, rows[b]: True}
    audit = _audit(world.s, "security_findings", [identities[a], identities[b]])
    assert [row.target_id for row in audit] == [str(identities[b])]


def _hold_lock(world: World, sync_engine: sa.Engine) -> Any:
    conn = sync_engine.connect()
    tx = conn.begin()
    conn.execute(
        sa.text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"),
        {"c": ADVISORY_LOCK_CLASS, "k": f"{world.project.id}:sca"},
    )
    return conn, tx


async def test_a_held_judgment_lock_answers_busy(
    world: World, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    pr = world.scan(ref="feature/b")
    rows = world.persist(pr, _report())
    world.link(rows)
    vid = next(iter(rows.values()))
    monkeypatch.setattr(sca_verdict, "security_finding_api_lock_timeout_seconds", lambda: 1)
    conn, tx = _hold_lock(world, world.s.get_bind())  # type: ignore[arg-type]
    try:
        async with db_factory() as session:
            with pytest.raises(FindingBusy):
                await sca_verdict.write_verdicts(
                    session,
                    project_id=world.project.id,
                    check_type="sca",
                    snapshot_ids=[vid],
                    change=sca_verdict.VerdictChange(target="analyzing", analyst_id=world.user.id),
                )
            # Rolled back: the session is usable and holds nothing.
            assert (await session.execute(select(sa.literal(1)))).scalar_one() == 1
    finally:
        tx.rollback()
        conn.close()
    world.s.expire_all()
    assert world.s.execute(select(VF.status).where(VF.id == vid)).scalar_one() == "new"


async def test_the_cutover_state_is_read_under_the_lock(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """A cutover that commits while a write waits for the lock decides the
    layer of that write: the write reads the pair state after the lock."""
    pr = world.scan(ref="feature/c")
    rows = world.persist(pr, _report())
    identities = world.link(rows)
    key = sorted(rows)[0]
    conn, tx = _hold_lock(world, world.s.get_bind())  # type: ignore[arg-type]
    conn.execute(
        sa.text(
            "INSERT INTO security_check_judgment_states (project_id, check_type, "
            "sca_verdict_cutover_at) VALUES (:p, 'sca', now()) "
            "ON CONFLICT (project_id, check_type) DO UPDATE SET sca_verdict_cutover_at = now()"
        ),
        {"p": world.project.id},
    )
    timer = threading.Timer(0.5, tx.commit)
    timer.start()
    try:
        written = await _write(db_factory, world, [rows[key]], "analyzing")
    finally:
        timer.join()
        conn.close()
    assert [w.layer for w in written] == ["finding"]
    world.s.expire_all()
    assert (
        world.s.execute(select(F.verdict_status).where(F.id == identities[key])).scalar_one()
        == "analyzing"
    )
    assert world.s.execute(select(VF.status).where(VF.id == rows[key])).scalar_one() == "new"


@pytest.mark.parametrize("cut", [False, True])
async def test_the_write_statement_count_does_not_grow(
    world: World, db_factory: async_sessionmaker[Any], cut: bool
) -> None:
    pr = world.scan(ref="feature/q")
    rows = world.persist(pr, _report())
    world.link(rows)
    if cut:
        world.cut_over()
    axios = sorted(k for k in rows if k[1] == AXIOS)
    counts: dict[int, int] = {}
    for size, target in ((1, "analyzing"), (20, "exploitable")):
        keys = axios[:size] if target == "analyzing" else axios[:20]
        if target == "exploitable":
            await _write(db_factory, world, [rows[k] for k in keys], "analyzing")
        async with db_factory() as session:
            statements: list[str] = []

            def _record(*args: Any) -> None:
                statements.append(args[2])

            engine = session.bind.sync_engine  # type: ignore[union-attr]
            event.listen(engine, "before_cursor_execute", _record)
            try:
                await sca_verdict.write_verdicts(
                    session,
                    project_id=world.project.id,
                    check_type="sca",
                    snapshot_ids=[rows[k] for k in keys],
                    change=sca_verdict.VerdictChange(
                        target=target,
                        analyst_id=world.user.id,
                        justification="Reachable from the upload handler.",
                    ),
                )
                await session.commit()
            finally:
                event.remove(engine, "before_cursor_execute", _record)
        counts[size] = len([s for s in statements if not s.startswith(("BEGIN", "COMMIT"))])
    assert counts[1] == counts[20], counts


# ---------------------------------------------------------------------------
# Isolation without the link triggers (hardening rule 8)
# ---------------------------------------------------------------------------

# Written out: no SQL is formatted in this file.
_DISABLE_LINK_TRIGGERS = (
    "ALTER TABLE vulnerability_findings DISABLE TRIGGER "
    "trg_vulnerability_findings_security_finding_scope_insert",
    "ALTER TABLE vulnerability_findings DISABLE TRIGGER "
    "trg_vulnerability_findings_security_finding_scope_update",
)
_ENABLE_LINK_TRIGGERS = tuple(
    statement.replace(" DISABLE ", " ENABLE ") for statement in _DISABLE_LINK_TRIGGERS
)


def _foreign_link(world: World, vid: uuid.UUID, *, cross: str) -> uuid.UUID:
    """Point ``vid`` at an identity row outside its pair, with the link
    triggers off for that one statement, and commit: the triggers are back on
    before the commit, so nothing else runs without them. Returns the foreign
    identity row, which carries a decided, resolved verdict."""
    now = datetime.now(tz=UTC)
    table = F.__table__
    project = world.other if cross == "project" else world.project
    check_type = "sca" if cross == "project" else "container"
    foreign = world.s.execute(
        sa.insert(table)
        .values(
            project_id=project.id,
            check_type=check_type,
            fingerprint=uuid.uuid4().hex * 2,
            fingerprint_version=FINGERPRINT_VERSION,
            rule_id="CVE-2021-3749",
            fingerprint_basis="package",
            severity="high",
            first_seen_at=now,
            last_seen_at=now,
            status="fixed",
            resolved_at=now,
            verdict_status="not_affected",
            analysis_justification="Another pair's decision.",
            ticket_key="OTHER-1",
        )
        .returning(table.c.id)
    ).scalar_one()
    for statement in _DISABLE_LINK_TRIGGERS:
        world.s.execute(sa.text(statement))
    world.s.execute(sa.update(VF).where(VF.id == vid).values(security_finding_id=foreign))
    # Run the deferred FK check now: ALTER TABLE refuses pending trigger events.
    world.s.execute(sa.text("SET CONSTRAINTS ALL IMMEDIATE"))
    for statement in _ENABLE_LINK_TRIGGERS:
        world.s.execute(sa.text(statement))
    world.s.commit()
    assert isinstance(foreign, uuid.UUID)
    return foreign


def _unlink(world: World, vid: uuid.UUID) -> None:
    world.s.rollback()
    world.s.execute(sa.update(VF).where(VF.id == vid).values(security_finding_id=None))
    world.s.commit()


def _foreign_state(world: World, fid: uuid.UUID) -> tuple[Any, ...]:
    world.s.expire_all()
    return tuple(
        world.s.execute(
            select(F.status, F.verdict_status, F.analysis_justification, F.updated_at).where(
                F.id == fid
            )
        ).one()
    )


@pytest.mark.parametrize("cross", ["project", "gate"])
@pytest.mark.parametrize("mode", ["scan_pinned", "current"])
def test_a_link_outside_the_pair_reads_nothing_of_it(world: World, cross: str, mode: str) -> None:
    """The view's own project and gate conditions, alone: a snapshot row
    pointed at another project's, or another gate's, identity row reads none
    of its verdict or lifecycle."""
    pr = world.scan(ref="feature/t")
    rows = world.persist(pr, _report())
    world.cut_over()
    vid = rows[sorted(rows)[0]]
    _foreign_link(world, vid, cross=cross)
    try:
        row = world.read(pr, mode)[vid]
        assert row.cut_over is True
        assert row.status == "new"
        assert row.security_finding_id is None
        assert row.resolved_at is None
        assert row.analysis_justification is None
        assert row.ticket_key is None
        assert world.open_count(pr, mode) == 34
    finally:
        _unlink(world, vid)


@pytest.mark.parametrize("cross", ["project", "gate"])
async def test_a_write_through_a_link_outside_the_pair_is_refused(
    world: World, db_factory: async_sessionmaker[Any], cross: str
) -> None:
    pr = world.scan(ref="feature/v")
    rows = world.persist(pr, _report())
    world.cut_over()
    vid = rows[sorted(rows)[0]]
    foreign = _foreign_link(world, vid, cross=cross)
    before = _foreign_state(world, foreign)
    try:
        with pytest.raises(sca_verdict.VerdictUnlinked):
            await _write(db_factory, world, [vid], "analyzing")
        assert _foreign_state(world, foreign) == before
        assert _audit(world.s, "security_findings", [foreign]) == []
        assert _audit(world.s, "vulnerability_findings", [vid]) == []
        world.s.expire_all()
        assert world.s.execute(select(VF.status).where(VF.id == vid)).scalar_one() == "new"
    finally:
        _unlink(world, vid)


# ---------------------------------------------------------------------------
# Audit rows: request context and the approval path
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cut", [False, True])
async def test_audit_rows_carry_the_request_context_as_the_listener_does(
    world: World, db_factory: async_sessionmaker[Any], cut: bool
) -> None:
    from core.audit import audit_context, install_audit_listeners

    # As the app does at startup; idempotent.
    install_audit_listeners(db_factory)
    pr = world.scan(ref="feature/a")
    rows = world.persist(pr, _report())
    identities = world.link(rows)
    if cut:
        world.cut_over()
    a, b = sorted(k for k in rows if k[1] == MINIMIST)
    request_id = f"req-{uuid.uuid4().hex[:12]}"
    token = audit_context.set(
        {"request_id": request_id, "ip": "203.0.113.7", "user_agent": "verdict-test/1.0"}
    )
    try:
        await _write(db_factory, world, [rows[a]], "analyzing")
        # The listener's row for an ORM change in the same context.
        async with db_factory() as session:
            snapshot = await session.get(VF, rows[b])
            assert snapshot is not None
            snapshot.reachable = True
            await session.commit()
    finally:
        audit_context.reset(token)
    table = "security_findings" if cut else "vulnerability_findings"
    target = identities[a] if cut else rows[a]
    [ours] = _audit(world.s, table, [target])
    [listener] = world.s.execute(
        select(AuditLog).where(
            AuditLog.target_table == "vulnerability_findings",
            AuditLog.target_id == str(rows[b]),
            AuditLog.request_id == request_id,
        )
    ).scalars()
    expected = (request_id, "203.0.113.7", "verdict-test/1.0")
    assert (ours.request_id, ours.ip, ours.user_agent) == expected
    assert (listener.request_id, listener.ip, listener.user_agent) == expected


@pytest.mark.parametrize("cut", [False, True])
async def test_the_approval_path_records_actor_and_approval(
    world: World, db_factory: async_sessionmaker[Any], cut: bool
) -> None:
    """Unit 2b-08c applies an asker's verdict on a decider's request: the
    audit actor is the decider, the analyst stays the asker."""
    decider = User(
        email=f"decider-{uuid.uuid4().hex[:8]}@example.com", hashed_password="x", full_name="D"
    )
    world.s.add(decider)
    world.s.commit()
    pr = world.scan(ref="feature/p")
    rows = world.persist(pr, _report())
    identities = world.link(rows)
    if cut:
        world.cut_over()
    key = sorted(rows)[0]
    approval_id = uuid.uuid4()
    async with db_factory() as session:
        await sca_verdict.write_verdicts(
            session,
            project_id=world.project.id,
            check_type="sca",
            snapshot_ids=[rows[key]],
            change=sca_verdict.VerdictChange(
                target="analyzing",
                analyst_id=world.user.id,
                actor_id=decider.id,
                approval_id=approval_id,
                confirmed_by=decider.id,
            ),
        )
        await session.commit()
    table = "security_findings" if cut else "vulnerability_findings"
    [row] = _audit(world.s, table, [identities[key] if cut else rows[key]])
    assert row.actor_user_id == decider.id
    assert row.diff is not None
    assert row.diff["approval_id"] == str(approval_id)
    assert row.diff["confirmed_by"] == str(decider.id)
    analyst = "analyst_user_id"
    assert row.diff[analyst] == str(world.user.id)


@pytest.mark.parametrize("kind", ["source", "sbom", "container", "unknown"])
def test_the_inline_gate_is_the_trigger_function(world: World, kind: str) -> None:
    """The reads map a scan kind to its gate with an inline ``CASE``; the link
    triggers use ``security_check_type_of_scan_kind``. Same answer for every
    kind, NULL included."""
    ours, theirs = world.s.execute(
        select(
            sca_verdict.scan_gate(sa.literal(kind)),
            func.public.security_check_type_of_scan_kind(kind),
        )
    ).one()
    assert ours == theirs
    assert (ours is None) is (kind == "unknown")
