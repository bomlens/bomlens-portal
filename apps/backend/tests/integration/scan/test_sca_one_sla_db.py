# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""One SLA for a cut-over SCA or container pair (stage 2b-09b) on real
Postgres.

Every finding comes from a recorded Trivy output
(``tests/fixtures/trivy/PROVENANCE.md``, rule 3), or one advisory of it, saved
through the real ingest and judged by the portal's own judgment
(``claim_success``). The cutover itself is written straight into the test
database, with the columns 2b-10a will copy (first detection, committed day),
as the 2b-09a tests do; 2b-10a and 2b-12 come later.

What is held here:

* ``refresh_pair`` gives a portal-judged row its deadline: the gate's window
  (``SECURITY_FINDING_SLA_DAYS_SCA_*`` / ``CONTAINER_*``, then
  ``VULN_SLA_DAYS_*``) from ``sla_started_at`` in whole UTC days, paused by an
  exception up to its last day, and the earlier of that and the committed day;
* rows outside it: a pull-request-only row, a row with no SLA start, a row
  only an upload reported;
* the hand-over at the cutover time, run as a sequence of daily sweeps before
  and after it (rule 5): each finding is reported exactly once, by the sweep
  the boundary gives it;
* the sweep and refresh entry points, which commit (rule 6).
"""

from __future__ import annotations

import copy
import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from core.config import security_finding_sla_days
from core.db import sync_session_scope
from models import (
    FindingException,
    Membership,
    Organization,
    Project,
    Scan,
    ScanComponent,
    SecurityCheckJudgmentState,
    SecurityFinding,
    Team,
    User,
    VulnerabilityFinding,
)
from services import sca_portal_judgment as portal
from services.due_date import security_finding_committed_due_on, security_finding_due_on
from services.scan_service import normalize_ref
from services.security_check_ingest_service import acquire_judgment_lock
from services.security_finding_sla import refresh_pair
from services.vulnerability_matching import (
    _build_purl,
    _purl_from_identifier,
    persist_trivy_findings,
)
from tasks import _scan_pipeline as pipeline
from tasks import security_finding_sla as finding_sweep
from tasks import vuln_sla_sweep as sca_sweep
from tasks.scan_container import (
    _get_or_create_component,
    _get_or_create_component_version,
    _persist_trivy_report,
)
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "trivy"
NPM = "npm-lockfile-source-report.json"
ALPINE = "alpine-3.19-image-report.json"
#: minimist 1.2.0, CRITICAL in the recorded report.
CRITICAL_ID = "CVE-2021-44906"
#: lodash 4.17.15, HIGH in the recorded report.
HIGH_ID = "CVE-2020-8203"

F = SecurityFinding
VF = VulnerabilityFinding


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """The finding layer on, the SLA windows at their defaults, and the link
    task never sent to a broker."""
    from tasks import sca_identity_link as task_mod

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("VULN_SLA_ALERTS_ENABLED", "true")
    for gate in ("SCA", "CONTAINER"):
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            monkeypatch.delenv(f"SECURITY_FINDING_SLA_DAYS_{gate}_{severity}", raising=False)
            monkeypatch.delenv(f"VULN_SLA_DAYS_{severity}", raising=False)
    monkeypatch.setattr(task_mod, "enqueue_link", lambda _scan_id: None)


def load(name: str) -> dict[str, Any]:
    report: dict[str, Any] = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return report


def only(report: dict[str, Any], *ids: str) -> dict[str, Any]:
    """The recorded report with only these advisories left."""
    trimmed = copy.deepcopy(report)
    for result in trimmed["Results"]:
        result["Vulnerabilities"] = [
            v for v in result.get("Vulnerabilities") or [] if v["VulnerabilityID"] in ids
        ]
    return trimmed


def entries(report: dict[str, Any]) -> list[tuple[str | None, dict[str, Any]]]:
    return [(r.get("Type"), v) for r in report["Results"] for v in r.get("Vulnerabilities") or []]


# ---------------------------------------------------------------------------
# Seeding
# ---------------------------------------------------------------------------


class World:
    """One organization, group and project, with a member who gets alerts."""

    def __init__(self, session: Session, *, timezone: str | None = None) -> None:
        self.s = session
        suffix = uuid.uuid4().hex[:10]
        org = Organization(name=f"Org {suffix}", slug=f"org-{suffix}")
        if timezone is not None:
            org.timezone = timezone
        session.add(org)
        session.flush()
        self.team = Team(organization_id=org.id, name=f"G {suffix}", slug=f"g-{suffix}")
        session.add(self.team)
        session.flush()
        self.project = Project(team_id=self.team.id, name=f"P {suffix}", slug=f"p-{suffix}")
        self.member = User(
            email=f"member-{suffix}@example.com", hashed_password="x", full_name="Member"
        )
        self.admin = User(email=f"admin-{suffix}@example.com", hashed_password="x", full_name="A")
        session.add_all([self.project, self.member, self.admin])
        session.flush()
        session.add(Membership(user_id=self.member.id, team_id=self.team.id, role="developer"))
        session.commit()

    def cut_over(self, gate: str, at: datetime | None = None) -> None:
        statement = pg_insert(SecurityCheckJudgmentState).values(
            project_id=self.project.id,
            check_type=gate,
            sca_verdict_cutover_at=at or datetime.now(tz=UTC),
        )
        self.s.execute(
            statement.on_conflict_do_update(
                index_elements=["project_id", "check_type"],
                set_={"sca_verdict_cutover_at": statement.excluded.sca_verdict_cutover_at},
            )
        )
        self.s.commit()

    def scan(self, kind: str, *, ref: str | None = None, image: str | None = None) -> uuid.UUID:
        metadata: dict[str, Any] = {}
        if image:
            metadata["image_ref"] = image
        if ref is not None:
            metadata["ref"] = ref
        scan_id: uuid.UUID = self.s.execute(
            sa.text(
                "INSERT INTO scans (project_id, kind, status, ref, metadata) "
                "VALUES (:p, CAST(:k AS scan_kind), 'running', :r, CAST(:m AS jsonb)) "
                "RETURNING id"
            ),
            {
                "p": self.project.id,
                "k": kind,
                "r": normalize_ref(ref),
                "m": json.dumps(metadata),
            },
        ).scalar_one()
        self.s.commit()
        return scan_id

    def components(self, scan_id: uuid.UUID, report: dict[str, Any]) -> None:
        seen: set[uuid.UUID] = set()
        for ecosystem, vuln in entries(report):
            purl = (vuln.get("PkgIdentifier") or {}).get("PURL") or _build_purl(
                ecosystem, vuln["PkgName"], vuln["InstalledVersion"]
            )
            assert purl, vuln
            base = (_purl_from_identifier(vuln) or purl).rpartition("@")[0]
            component = _get_or_create_component(
                self.s, purl=base, name=vuln["PkgName"], package_type=base[4:].split("/")[0]
            )
            cv = _get_or_create_component_version(
                self.s,
                component=component,
                version=vuln["InstalledVersion"],
                purl_with_version=purl,
            )
            if cv.id not in seen:
                seen.add(cv.id)
                self.s.add(
                    ScanComponent(scan_id=scan_id, component_version_id=cv.id, dependency_path=purl)
                )
        self.s.commit()

    def run(self, kind: str, report: dict[str, Any], **scan: Any) -> uuid.UUID:
        """Save and succeed a scan through the real entry points."""
        scan_id = self.scan(kind, **scan)
        if kind == "container":
            _persist_trivy_report(self.s, scan_uuid=scan_id, report=report)
        else:
            self.components(scan_id, report)
            persist_trivy_findings(self.s, scan_uuid=scan_id, trivy_report=report)
        self.s.commit()
        found = self.s.get(Scan, scan_id)
        assert found is not None
        assert pipeline.claim_success(self.s, found)
        self.s.commit()
        return scan_id

    def judge(self, scan_id: uuid.UUID, gate: str) -> None:
        """The portal's judgment of an already succeeded scan, as the link
        task gives it."""
        acquire_judgment_lock(self.s, self.project.id, gate)
        outcome = portal.judge_scan(self.s, scan_id)
        assert outcome.status == "judged", outcome
        self.s.commit()

    def refresh(self, gate: str, today: date) -> None:
        acquire_judgment_lock(self.s, self.project.id, gate)
        refresh_pair(self.s, self.project.id, gate, today=today)
        self.s.commit()

    def set_finding(self, finding_id: uuid.UUID, **values: Any) -> None:
        self.s.execute(update(F).where(F.id == finding_id).values(**values))
        self.s.commit()


@pytest.fixture
def world(sync_session: Session) -> World:
    return World(sync_session)


def rows(project_id: uuid.UUID, gate: str | None = None) -> list[SecurityFinding]:
    """The identity rows as committed, read on a session of their own."""
    with sync_session_scope() as session:
        statement = select(F).where(F.project_id == project_id).order_by(F.id)
        if gate is not None:
            statement = statement.where(F.check_type == gate)
        found = list(session.execute(statement).scalars())
        session.expunge_all()
    return found


def one(project_id: uuid.UUID) -> SecurityFinding:
    (row,) = rows(project_id)
    return row


def expected_due(row: SecurityFinding, gate: str) -> date | None:
    """The Python twins: the computed day, then the earlier of it and the
    committed day."""
    computed = security_finding_due_on(
        sla_started_at=row.sla_started_at,
        days=security_finding_sla_days(gate, row.severity),
        paused_days=row.sla_paused_days,
    )
    return security_finding_committed_due_on(
        computed=computed, committed_due_on=row.committed_due_on
    )


# ---------------------------------------------------------------------------
# The deadline of a cut-over pair
# ---------------------------------------------------------------------------


def test_the_judgment_gives_every_portal_row_its_deadline(world: World) -> None:
    """The success of a baseline scan judges the rows and refreshes the pair in
    the same transaction; the deadlines are committed (rule 6)."""
    world.cut_over("sca")
    world.run("source", load(NPM))

    found = rows(world.project.id)
    assert len(found) == 34
    for row in found:
        assert row.status == "new" and row.sla_started_at is not None
        assert row.due_on is not None
        assert row.due_on == expected_due(row, "sca")
    by_severity = {row.severity: row for row in found}
    started = by_severity["critical"].sla_started_at
    assert started is not None
    assert by_severity["critical"].due_on == started.astimezone(UTC).date() + timedelta(days=7)
    assert by_severity["low"].due_on == started.astimezone(UTC).date() + timedelta(days=180)




def test_a_container_pair_reads_the_container_windows(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The fallback chain on real rows: the gate key, else ``VULN_SLA_DAYS``."""
    world.cut_over("container")
    world.run("container", load(ALPINE), image="docker.io/library/alpine:3.19")
    found = rows(world.project.id, "container")
    assert found
    today = datetime.now(tz=UTC).date()

    monkeypatch.setenv("VULN_SLA_DAYS_HIGH", "11")
    monkeypatch.setenv("VULN_SLA_DAYS_MEDIUM", "12")
    world.refresh("container", today)
    for row in rows(world.project.id, "container"):
        assert row.sla_started_at is not None
        start = row.sla_started_at.astimezone(UTC).date()
        if row.severity == "high":
            assert row.due_on == start + timedelta(days=11)
        if row.severity == "medium":
            assert row.due_on == start + timedelta(days=12)

    # The gate's own key wins over the fallback, for that gate only.
    monkeypatch.setenv("SECURITY_FINDING_SLA_DAYS_CONTAINER_HIGH", "4")
    monkeypatch.setenv("SECURITY_FINDING_SLA_DAYS_SCA_MEDIUM", "2")
    world.refresh("container", today)
    severities = set()
    for row in rows(world.project.id, "container"):
        assert row.sla_started_at is not None
        start = row.sla_started_at.astimezone(UTC).date()
        severities.add(row.severity)
        if row.severity == "high":
            assert row.due_on == start + timedelta(days=4)
        if row.severity == "medium":
            assert row.due_on == start + timedelta(days=12)
        assert row.due_on == expected_due(row, "container")
    assert {"high", "medium"} <= severities


def test_the_sca_key_and_its_fallback(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    world.cut_over("sca")
    world.run("source", only(load(NPM), CRITICAL_ID))
    row = one(world.project.id)
    assert row.sla_started_at is not None
    start = row.sla_started_at.astimezone(UTC).date()
    today = datetime.now(tz=UTC).date()

    monkeypatch.setenv("VULN_SLA_DAYS_CRITICAL", "3")
    world.refresh("sca", today)
    assert one(world.project.id).due_on == start + timedelta(days=3)
    monkeypatch.setenv("SECURITY_FINDING_SLA_DAYS_SCA_CRITICAL", "2")
    world.refresh("sca", today)
    assert one(world.project.id).due_on == start + timedelta(days=2)
    monkeypatch.setenv("SECURITY_FINDING_SLA_DAYS_SCA_CRITICAL", "not-a-number")
    world.refresh("sca", today)
    assert one(world.project.id).due_on == start + timedelta(days=3)


def test_the_day_is_the_utc_day_of_the_start(world: World) -> None:
    """23:30 at UTC-5 on the 1st is the 2nd in UTC."""
    world.cut_over("sca")
    world.run("source", only(load(NPM), CRITICAL_ID))
    row = one(world.project.id)
    start = datetime(2026, 12, 2, 4, 30, tzinfo=UTC)
    world.set_finding(row.id, sla_started_at=start, first_detected_at=start)
    world.refresh("sca", date(2026, 12, 3))
    assert one(world.project.id).due_on == date(2026, 12, 9)


@pytest.mark.parametrize(
    ("offset", "governs"),
    [(-3, "committed"), (0, "computed"), (5, "computed"), (None, "computed")],
)
def test_the_committed_day_wins_only_when_earlier(
    world: World, offset: int | None, governs: str
) -> None:
    world.cut_over("sca")
    world.run("source", only(load(NPM), CRITICAL_ID))
    row = one(world.project.id)
    assert row.sla_started_at is not None
    computed = row.sla_started_at.astimezone(UTC).date() + timedelta(days=7)
    committed = None if offset is None else computed + timedelta(days=offset)
    world.set_finding(row.id, committed_due_on=committed)
    world.refresh("sca", datetime.now(tz=UTC).date())

    after = one(world.project.id)
    assert after.due_on == (committed if governs == "committed" else computed)
    assert after.due_on == expected_due(after, "sca")


def test_a_committed_day_gives_a_severity_without_a_window_a_deadline(world: World) -> None:
    world.cut_over("sca")
    world.run("source", only(load(NPM), CRITICAL_ID))
    row = one(world.project.id)
    world.set_finding(row.id, severity="info")
    world.refresh("sca", datetime.now(tz=UTC).date())
    assert one(world.project.id).due_on is None

    committed = date(2027, 1, 5)
    world.set_finding(row.id, committed_due_on=committed)
    world.refresh("sca", datetime.now(tz=UTC).date())
    after = one(world.project.id)
    assert after.due_on == committed == expected_due(after, "sca")


def test_a_pull_request_only_row_has_no_deadline(world: World) -> None:
    """D2b-7: what only a pull request scan saw has no state and no SLA, even
    in a cut-over pair; the first baseline scan starts its clock."""
    world.cut_over("sca")
    report = only(load(NPM), CRITICAL_ID)
    world.run("source", report, ref="refs/pull/7/head")
    row = one(world.project.id)
    assert (row.status, row.sla_started_at, row.due_on) == (None, None, None)
    world.set_finding(row.id, committed_due_on=date(2027, 1, 5))
    world.refresh("sca", datetime.now(tz=UTC).date())
    assert one(world.project.id).due_on is None

    world.run("source", report, ref="main")
    after = one(world.project.id)
    assert after.status == "new" and after.due_on is not None


def test_a_tracked_package_row_without_an_sla_start_has_no_deadline(world: World) -> None:
    """The first detection is not a stand-in for a package row's clock."""
    world.cut_over("sca")
    world.run("source", only(load(NPM), CRITICAL_ID))
    row = one(world.project.id)
    assert row.first_detected_at is not None
    world.set_finding(row.id, sla_started_at=None, committed_due_on=date(2027, 1, 5))
    world.refresh("sca", datetime.now(tz=UTC).date())
    assert one(world.project.id).due_on is None


def test_a_row_only_an_upload_reported_stays_the_secondary_sources(world: World) -> None:
    """In a pair the portal judges, a row the portal never saw has no SLA."""
    world.cut_over("sca")
    world.run("source", only(load(NPM), CRITICAL_ID))
    row = one(world.project.id)
    assert row.due_on is not None
    world.set_finding(row.id, observed_by=["sarif"])
    world.refresh("sca", datetime.now(tz=UTC).date())
    assert one(world.project.id).due_on is None


def test_an_exception_pauses_the_clock_up_to_its_last_day(world: World) -> None:
    """The pause stops the clock and the days it took, never past the
    exception's last day, move the deadline. The exception is recorded on
    the row directly: recording it on a portal-judged pair is unit 2b-11's."""
    world.cut_over("sca")
    world.run("source", only(load(NPM), CRITICAL_ID))
    row = one(world.project.id)
    today = datetime.now(tz=UTC).date()
    start = datetime.combine(today - timedelta(days=3), time(9), tzinfo=UTC)
    world.set_finding(row.id, sla_started_at=start, first_detected_at=start)
    paused_on = today
    last_day = today + timedelta(days=5)
    exception = FindingException(
        scope_kind="finding",
        project_id=world.project.id,
        check_type="sca",
        security_finding_id=row.id,
        justification="Recorded exception that pauses the SLA for this test.",
        decision_kind="accept",
        requested_by_user_id=world.member.id,
        approver_user_id=world.admin.id,
        status="approved",
        approved_at=datetime.now(tz=UTC),
        pauses_sla=True,
        expires_on=last_day,
    )
    world.s.add(exception)
    world.s.commit()
    world.set_finding(row.id, active_exception_id=exception.id)

    world.refresh("sca", paused_on)
    paused = one(world.project.id)
    assert (paused.due_on, paused.sla_paused_on, paused.sla_paused_until) == (
        None,
        paused_on,
        last_day,
    )

    # Seen weeks later: only the days through the last day count (today to
    # the fifth day after, inclusive, is six days).
    world.refresh("sca", today + timedelta(days=30))
    resumed = one(world.project.id)
    assert resumed.sla_paused_days == 6
    assert resumed.sla_paused_on is None
    assert resumed.due_on == start.date() + timedelta(days=7 + 6)
    assert resumed.due_on == expected_due(resumed, "sca")

    # A committed day earlier than the moved deadline still wins.
    committed = start.date() + timedelta(days=8)
    world.set_finding(row.id, committed_due_on=committed)
    world.refresh("sca", today + timedelta(days=30))
    assert one(world.project.id).due_on == committed


# ---------------------------------------------------------------------------
# The hand-over at the cutover time (plan 4.4)
# ---------------------------------------------------------------------------

#: Day 0 of the sequence, at midnight UTC, well before today.
T0 = datetime.combine(datetime.now(tz=UTC).date() - timedelta(days=60), time.min, tzinfo=UTC)
CUTOVER = T0 + timedelta(days=10, hours=10)
SCA_RUN = time(2, 45)
FINDING_RUN = time(3, 5)
DAYS = 22


@dataclass
class Case:
    name: str
    advisory: str
    first_detected: datetime
    #: Which sweep reports it, once each; empty for never.
    expected: list[str]
    committed: date | None = None
    timezone: str | None = None
    cut_over: bool = True
    status: str = "new"
    resolved: bool = False
    world: World | None = None
    scan_id: uuid.UUID | None = None
    reported: list[tuple[str, datetime]] = field(default_factory=list)


def _cases() -> list[Case]:
    return [
        # Deadline (T0+7d 12:00) long before the cutover: reported before it.
        Case("early", CRITICAL_ID, T0 + timedelta(hours=12), ["sca"]),
        # Deadline at T0+10d 06:00, after the SCA sweep's last run before the
        # cutover and before the cutover: the SCA sweep reports it on its
        # first run after. The finding layer's day (T0+11d) is after the
        # cutover, so without the split both would.
        Case("just_before", CRITICAL_ID, T0 + timedelta(days=3, hours=6), ["sca"]),
        # Deadline after the cutover: the finding sweep's.
        Case("after", CRITICAL_ID, T0 + timedelta(days=5, hours=6), ["finding"]),
        # A person's suppressed is open work while unresolved...
        Case(
            "suppressed",
            CRITICAL_ID,
            T0 + timedelta(days=5, hours=6),
            ["finding"],
            status="suppressed",
        ),
        # ... and not once a recurrence recorded a resolution time.
        Case(
            "suppressed_resolved",
            CRITICAL_ID,
            T0 + timedelta(days=5, hours=6),
            [],
            status="suppressed",
            resolved=True,
        ),
        # A committed 9th read at UTC-12 ends after the cutover for the SCA
        # rule, but the finding layer's UTC day ended before it: reported by
        # the finding sweep at the cutover, not lost between the two.
        Case(
            "committed_west",
            CRITICAL_ID,
            T0 + timedelta(days=5, hours=6),
            ["finding"],
            committed=(T0 + timedelta(days=9)).date(),
            timezone="Etc/GMT+12",
        ),
        # A shorter window for the finding layer (SCA_HIGH=3 against the
        # 30-day VULN_SLA_DAYS_HIGH): overdue there weeks before the cutover,
        # not yet for the SCA rule. Reported once, at the cutover.
        Case("shorter_window", HIGH_ID, T0 - timedelta(days=15, hours=-6), ["finding"]),
        # The SCA sweep's own side reads the lifecycle now: a suppressed
        # finding that a recurrence gave a resolution time before its
        # deadline (T0+10d 06:00) passed is not open work.
        Case(
            "suppressed_resolved_kept",
            CRITICAL_ID,
            T0 + timedelta(days=3, hours=6),
            [],
            status="suppressed",
            resolved=True,
        ),
    ]


def _seed(session: Session, case: Case) -> None:
    """A pair cut over at ``CUTOVER``: its first save started it finalized
    (stage 2b-17), and the cutover time is set to the one the sequence
    crosses. What the SCA sweep reads before the cutover time is the
    identity row's first detection, committed day and person's verdict,
    which the cutover copied from the scan rows in 0.30.x."""
    case.world = World(session, timezone=case.timezone)
    case.scan_id = case.world.run("source", only(load(NPM), case.advisory))
    case.world.cut_over("sca", CUTOVER)
    row = one(case.world.project.id)
    case.world.set_finding(
        row.id,
        first_detected_at=case.first_detected,
        committed_due_on=case.committed,
        verdict_status=case.status,
    )


def _cut_over(case: Case) -> None:
    """What 2b-10a does at the cutover time, written straight in: the cutover
    time, the judgment, and the columns copied from the snapshot."""
    world, scan_id = case.world, case.scan_id
    assert world is not None and scan_id is not None
    world.cut_over("sca", CUTOVER)
    world.judge(scan_id, "sca")
    row = one(world.project.id)
    values: dict[str, Any] = {
        "first_detected_at": case.first_detected,
        "sla_started_at": case.first_detected,
        "committed_due_on": case.committed,
        "status": case.status,
    }
    if case.resolved:
        values["resolved_at"] = CUTOVER - timedelta(days=1)
    world.set_finding(row.id, **values)


def _sweep_sequence(session: Session, cases: list[Case]) -> None:
    """Both sweeps daily at their beat times, the cutover in between; each
    window starts where that sweep's previous one ended."""
    projects = {case.world.project.id: case for case in cases if case.world is not None}
    events: list[tuple[datetime, str]] = [(CUTOVER, "cutover")]
    for day in range(DAYS):
        midnight = T0 + timedelta(days=day)
        events.append((datetime.combine(midnight.date(), SCA_RUN, tzinfo=UTC), "sca"))
        events.append((datetime.combine(midnight.date(), FINDING_RUN, tzinfo=UTC), "finding"))
    events.sort()
    previous = {"sca": T0 - timedelta(hours=21, minutes=15), "finding": T0 - timedelta(hours=21)}
    for at, kind in events:
        if kind == "cutover":
            for case in cases:
                if case.cut_over:
                    _cut_over(case)
            continue
        start, previous[kind] = previous[kind], at
        if kind == "sca":
            breached = sca_sweep._breached_counts(session, window_start=start, now=at)
            for project_id, (_name, _team, by_severity) in breached.items():
                if project_id in projects:
                    for _ in range(sum(by_severity.values())):
                        projects[project_id].reported.append(("sca", at))
        else:
            for case in cases:
                if case.cut_over and at > CUTOVER:
                    assert case.world is not None
                    case.world.refresh("sca", at.date())
            for project_id, _name, _team, count in finding_sweep.crossed_counts(
                session, start=start, now=at, today=at.date()
            ):
                if project_id in projects:
                    for _ in range(count):
                        projects[project_id].reported.append(("finding", at))
        session.rollback()


def test_each_finding_is_reported_once_across_the_cutover(
    sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rule 5, a lifecycle sequence: sweeps before the cutover, the cutover,
    sweeps after it. No finding is reported twice and none is lost."""
    monkeypatch.setenv("SECURITY_FINDING_SLA_DAYS_SCA_HIGH", "3")
    cases = _cases()
    for case in cases:
        _seed(sync_session, case)
    _sweep_sequence(sync_session, cases)

    got = {case.name: [kind for kind, _at in case.reported] for case in cases}
    assert got == {case.name: case.expected for case in cases}
    when = {case.name: [at for _kind, at in case.reported] for case in cases}
    first_after = datetime.combine((CUTOVER + timedelta(days=1)).date(), FINDING_RUN, tzinfo=UTC)
    # Reported at the cutover: the finding sweep's first run after it.
    assert when["committed_west"] == when["shorter_window"] == [first_after]
    assert when["just_before"] == [
        datetime.combine((CUTOVER + timedelta(days=1)).date(), SCA_RUN, tzinfo=UTC)
    ]
    assert when["after"] == [datetime.combine((T0 + timedelta(days=13)).date(), FINDING_RUN, UTC)]


def test_with_the_finding_layer_off_the_sca_sweep_keeps_a_cut_over_pair(
    sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With ``SECURITY_FINDING_STATES_ENABLED`` off the finding sweep reports
    nothing, so the SCA sweep keeps every finding of a cut-over pair."""
    case = Case("after", CRITICAL_ID, T0 + timedelta(days=5, hours=6), ["sca"])
    _seed(sync_session, case)
    _cut_over(case)
    assert case.world is not None
    case.world.refresh("sca", CUTOVER.date())
    legacy = case.first_detected + timedelta(days=7)
    window = {"window_start": legacy - timedelta(hours=1), "now": legacy + timedelta(hours=1)}

    on = sca_sweep._breached_counts(sync_session, **window)
    assert case.world.project.id not in on
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    off = sca_sweep._breached_counts(sync_session, **window)
    assert sum(off[case.world.project.id][2].values()) == 1


def test_the_sca_sweep_reads_a_cut_over_finding_off_its_identity_row(
    sync_session: Session,
) -> None:
    """On a cut-over pair the SCA sweep's rule is applied to the identity row,
    severity included, so the two sweeps split the pair by one value. Here the
    identity row's severity is not the catalog's (an upload owns it in a pair
    it judges, D2b-22): the SCA sweep follows the identity row."""
    first = T0 - timedelta(days=25) + timedelta(hours=12)
    case = Case("identity", CRITICAL_ID, first, ["sca"])
    _seed(sync_session, case)
    _cut_over(case)
    assert case.world is not None
    case.world.set_finding(one(case.world.project.id).id, severity="high")

    def reported(due: datetime) -> int:
        breached = sca_sweep._breached_counts(
            sync_session, window_start=due - timedelta(hours=1), now=due + timedelta(hours=1)
        )
        assert case.world is not None
        found = breached.get(case.world.project.id)
        return 0 if found is None else sum(found[2].values())

    # The identity row's 30-day high window, before the cutover: reported.
    assert reported(first + timedelta(days=30)) == 1
    # The catalog's 7-day critical window: not this finding's deadline.
    assert reported(first + timedelta(days=7)) == 0


def test_without_a_copied_detection_the_sca_sweep_reads_the_first_sighting(
    sync_session: Session,
) -> None:
    """Stage 2b-17: a finding the link made after the cutover has no copied
    first detection; the SCA sweep's rule starts at the identity row's first
    sighting, as the screens do, not never."""
    first = T0 - timedelta(days=25) + timedelta(hours=12)
    case = Case("sighted", CRITICAL_ID, first, ["sca"])
    _seed(sync_session, case)
    assert case.world is not None
    case.world.set_finding(
        one(case.world.project.id).id, first_detected_at=None, first_seen_at=first
    )

    def reported(due: datetime) -> int:
        breached = sca_sweep._breached_counts(
            sync_session, window_start=due - timedelta(hours=1), now=due + timedelta(hours=1)
        )
        assert case.world is not None
        found = breached.get(case.world.project.id)
        return 0 if found is None else sum(found[2].values())

    # The catalog's 7-day critical window from the first sighting.
    assert reported(first + timedelta(days=7)) == 1


# ---------------------------------------------------------------------------
# The entry points (rule 6)
# ---------------------------------------------------------------------------


@pytest.fixture
def notified(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """What both sweeps hand to the notification task."""
    from tasks.notify import send_notification_task

    calls: list[dict[str, Any]] = []

    def _delay(*args: Any, **kwargs: Any) -> None:
        calls.append({"args": args, **kwargs})

    monkeypatch.setattr(send_notification_task, "delay", _delay)
    return calls


def test_the_refresh_task_commits_a_cut_over_pairs_deadlines(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    world.cut_over("sca")
    world.run("source", only(load(NPM), CRITICAL_ID))
    row = one(world.project.id)
    assert row.sla_started_at is not None
    monkeypatch.setenv("VULN_SLA_DAYS_CRITICAL", "2")

    result = finding_sweep.security_finding_sla_refresh_task.apply().result
    assert result["enabled"] is True and result["failed"] == 0
    assert one(world.project.id).due_on == row.sla_started_at.astimezone(UTC).date() + timedelta(
        days=2
    )


def test_the_sweep_tasks_alert_the_owner_of_each_side(
    sync_session: Session, notified: list[dict[str, Any]]
) -> None:
    """Both sweep bodies end to end: the cut-over pair's finding whose deadline
    is after the cutover goes to the finding sweep, the one before it to the
    SCA sweep; each project's member gets one alert from one of them."""
    handed = Case("after", CRITICAL_ID, T0 + timedelta(days=5, hours=6), ["finding"])
    kept = Case("just_before", CRITICAL_ID, T0 + timedelta(days=3, hours=6), ["sca"])
    for case in (handed, kept):
        _seed(sync_session, case)
        _cut_over(case)
    assert handed.world is not None and kept.world is not None
    day_after = datetime.combine((CUTOVER + timedelta(days=1)).date(), SCA_RUN, tzinfo=UTC)
    day_13 = datetime.combine((T0 + timedelta(days=13)).date(), FINDING_RUN, tzinfo=UTC)

    for now in (day_after, day_13):
        sca_sweep._run_sweep(now=now)
        summary = finding_sweep.run_sweep(now=now + timedelta(minutes=20))
        assert summary["refresh"]["failed"] == 0

    def alerts(world: World, key: str) -> int:
        return sum(
            1
            for call in notified
            if call.get("user_id") == str(world.member.id) and call.get("in_app_message_key") == key
        )

    assert (
        alerts(kept.world, "vuln_sla_breach"),
        alerts(kept.world, "security_finding_sla_breach"),
    ) == (1, 0)
    assert (
        alerts(handed.world, "vuln_sla_breach"),
        alerts(handed.world, "security_finding_sla_breach"),
    ) == (0, 1)
    # The finding sweep's refresh committed the handed-over row's deadline.
    assert one(handed.world.project.id).due_on == (T0 + timedelta(days=12)).date()
