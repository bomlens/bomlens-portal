# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A world for the verdict read sites (units 2b-05a and 2b-05b).

The snapshot rows come from captured Trivy output persisted through the real
persist path (``tests/fixtures/trivy/npm-lockfile-source-report.json``:
axios 0.21.0 carries 25 CVEs, lodash 4.17.15 7, minimist 1.2.0 2, one
critical on minimist), so every identity row has the density the pipeline
produces (hardening rule 3). The advisory ids get a per-world suffix so the
catalogue rows are this world's own: a test can mark one KEV, or give it an
EPSS score, without touching another test's rows, and a lookup by advisory id
(inventory, search) sees only this world.

Identity rows and links are made here as unit 2b-02 makes them, and the
cutover is a timestamp on the pair's judgment state, as unit 2b-10a will set
it: no pair is cut over by the product yet, so this is the only way to reach
the cut-over branch of the accessor.

:func:`pin_mode` replaces a read site's mode with the other one, which is how
the two-mode parity tests ask "would the answer differ in the other mode".
:class:`StatementCounter` counts the statements a call sends.
"""

from __future__ import annotations

import copy
import json
import uuid
from collections.abc import Collection, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import event, func, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from core.security import CurrentUser
from integrations.sarif.fingerprint import FINGERPRINT_VERSION, portal_package_fingerprint
from models import (
    Component,
    ComponentVersion,
    Membership,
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
from services.vulnerability_matching import persist_trivy_findings
from tests._helpers import principal_for

VF = VulnerabilityFinding
F = SecurityFinding

REPORT = (
    Path(__file__).resolve().parents[1] / "fixtures" / "trivy" / "npm-lockfile-source-report.json"
)
AXIOS = "pkg:npm/axios@0.21.0"
LODASH = "pkg:npm/lodash@4.17.15"
MINIMIST = "pkg:npm/minimist@1.2.0"
#: The report's one critical (on minimist), without the world's suffix.
CRITICAL = "CVE-2021-44906"

Key = tuple[str, str]  # (advisory id as persisted, purl_with_version)


def report_with_suffix(suffix: str) -> dict[str, Any]:
    """The captured report with every advisory id made this world's own."""
    report: dict[str, Any] = json.loads(REPORT.read_text(encoding="utf-8"))
    report = copy.deepcopy(report)
    for result in report["Results"]:
        for vuln in result.get("Vulnerabilities") or []:
            vuln["VulnerabilityID"] = f"{vuln['VulnerabilityID']}-{suffix}"
    return report


def pairs(report: dict[str, Any]) -> set[Key]:
    return {
        (v["VulnerabilityID"], v["PkgIdentifier"]["PURL"])
        for r in report["Results"]
        for v in r.get("Vulnerabilities") or []
    }


class World:
    """An organization, a group with a member and a project, committed."""

    def __init__(self, session: Session) -> None:
        self.s = session
        self.suffix = uuid.uuid4().hex[:8].upper()
        self.report = report_with_suffix(self.suffix)
        suffix = self.suffix.lower()
        org = Organization(name=f"Org {suffix}", slug=f"org-{suffix}")
        session.add(org)
        session.flush()
        self.group = Team(organization_id=org.id, name=f"G {suffix}", slug=f"g-{suffix}")
        session.add(self.group)
        session.flush()
        self.project = Project(
            team_id=self.group.id, name=f"P {suffix}", slug=f"p-{suffix}", visibility="team"
        )
        self.member = User(
            email=f"member-{suffix}@example.com", hashed_password="x", full_name="Member"
        )
        self.stranger = User(
            email=f"stranger-{suffix}@example.com", hashed_password="x", full_name="Stranger"
        )
        session.add_all([self.project, self.member, self.stranger])
        session.flush()
        session.add(Membership(user_id=self.member.id, team_id=self.group.id, role="developer"))
        session.commit()

    def cve(self, base: str) -> str:
        """The persisted advisory id of a report id."""
        return f"{base}-{self.suffix}"

    @property
    def actor(self) -> CurrentUser:
        return principal_for(self.member, team_ids=[self.group.id])

    def scan(
        self,
        *,
        ref: str | None = "main",
        kind: str = "source",
        created_at: datetime | None = None,
        release: str | None = None,
    ) -> uuid.UUID:
        scan = Scan(
            project_id=self.project.id,
            kind=kind,
            status="succeeded",
            progress_percent=0,
            ref=ref,
            scan_metadata={"release": release} if release else {},
        )
        if created_at is not None:
            scan.created_at = created_at
        self.s.add(scan)
        self.s.flush()
        self.project.latest_scan_id = scan.id
        self.s.commit()
        return scan.id

    def persist(self, scan_id: uuid.UUID, *, drop: Collection[str] = ()) -> dict[Key, uuid.UUID]:
        """Persist the captured report onto the scan through the real path,
        without the packages in ``drop`` (a scan after they were upgraded)."""
        report = copy.deepcopy(self.report)
        for result in report["Results"]:
            result["Vulnerabilities"] = [
                v
                for v in result.get("Vulnerabilities") or []
                if v["PkgIdentifier"]["PURL"] not in drop
            ]
        for _, purl_with_version in pairs(report):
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
                self.s.add(
                    ScanComponent(
                        scan_id=scan_id, component_version_id=cv.id, direct=True, depth=1
                    )
                )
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
        self,
        snapshot: dict[Key, uuid.UUID],
        *,
        skip: Collection[Key] = (),
        gate: str = "sca",
    ) -> dict[Key, uuid.UUID]:
        """An identity row per pair (made once per project), and the links.

        A key in ``skip`` is left unlinked, the state a save whose link was
        deferred leaves.
        """
        now = datetime.now(tz=UTC)
        identities: dict[Key, uuid.UUID] = {}
        for key, vid in sorted(snapshot.items()):
            if key in skip:
                self.s.execute(sa.update(VF).where(VF.id == vid).values(security_finding_id=None))
                continue
            cve, purl = key
            fingerprint = portal_package_fingerprint(gate, purl, cve)
            assert fingerprint is not None
            fid = self.s.execute(
                select(F.id).where(
                    F.project_id == self.project.id,
                    F.check_type == gate,
                    F.fingerprint == fingerprint,
                )
            ).scalar_one_or_none()
            if fid is None:
                table = F.__table__
                fid = self.s.execute(
                    sa.insert(table)
                    .values(
                        project_id=self.project.id,
                        check_type=gate,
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

    def cut_over(self, gate: str = "sca") -> None:
        table = SecurityCheckJudgmentState.__table__
        self.s.execute(
            sa.dialects.postgresql.insert(table)
            .values(project_id=self.project.id, check_type=gate, sca_verdict_cutover_at=func.now())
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

    def set_vulnerability(self, external_id: str, **values: Any) -> None:
        """Change this world's own catalogue row (a persisted advisory id)."""
        assert external_id.endswith(f"-{self.suffix}"), external_id
        self.s.execute(
            sa.update(Vulnerability)
            .where(Vulnerability.external_id == external_id)
            .values(**values)
        )
        self.s.commit()


@contextmanager
def cutover_held_aside(
    session: Session, project_id: uuid.UUID, gate: str = "sca"
) -> Iterator[None]:
    """Snapshot writes made inside stand for writes made before the pair's
    cutover, which the write ban (migration 0114) refuses after it.

    The pair's cutover time is cleared for the duration and put back, the
    way the reverse sync clears it before it writes the snapshot rows. A
    pair not cut over is left alone. Writes inside may commit; the time is
    restored and committed at the end."""
    table = SecurityCheckJudgmentState.__table__
    where = (table.c.project_id == project_id) & (table.c.check_type == gate)
    saved = session.execute(
        sa.select(table.c.sca_verdict_cutover_at).where(where)
    ).scalar_one_or_none()
    if saved is not None:
        session.execute(sa.update(table).where(where).values(sca_verdict_cutover_at=None))
    try:
        yield
    finally:
        if saved is not None:
            session.execute(sa.update(table).where(where).values(sca_verdict_cutover_at=saved))
        session.commit()


def keys_of(rows: dict[Key, uuid.UUID], purl: str) -> list[Key]:
    return sorted(k for k in rows if k[1] == purl)


#: A date far from any the snapshot holds: a site that read an identity row
#: before the cutover would report it.
IDENTITY_ANALYZED_AT = datetime(2031, 1, 1, tzinfo=UTC)
SNAPSHOT_ANALYZED_AT = datetime(2026, 11, 2, 9, tzinfo=UTC)
PERSON_ANALYZED_AT = datetime(2026, 12, 9, 15, tzinfo=UTC)


# ---------------------------------------------------------------------------
# The two states
# ---------------------------------------------------------------------------


class State:
    """What a test needs to know about the world it built."""

    def __init__(self, world: World, scan_id: uuid.UUID, rows: dict[Key, uuid.UUID]) -> None:
        self.world = world
        self.scan_id = scan_id
        self.rows = rows
        self.axios = keys_of(rows, AXIOS)
        self.lodash = keys_of(rows, LODASH)
        self.minimist = keys_of(rows, MINIMIST)
        assert (len(self.axios), len(self.lodash), len(self.minimist)) == (25, 7, 2)
        self.identities: dict[Key, uuid.UUID] = {}

    def key(self, base: str) -> Key:
        cve = self.world.cve(base)
        (found,) = [k for k in self.rows if k[0] == cve]
        return found


def _decide_snapshots(world: World, state: State) -> None:
    """The snapshot decisions both states start from: two closed (lodash 0
    ``false_positive``, axios 0 ``not_affected``), one ``suppressed`` (open
    for the gate, closed for the trend), one ``analyzing``."""
    rows = state.rows
    world.set_snapshot(
        rows[state.axios[0]],
        status="not_affected",
        analysis_state="not_affected",
        analyzed_at=SNAPSHOT_ANALYZED_AT,
    )
    world.set_snapshot(rows[state.axios[1]], status="suppressed")
    world.set_snapshot(rows[state.axios[2]], status="analyzing")
    world.set_snapshot(rows[state.lodash[0]], status="false_positive")


def _signals(world: World, state: State) -> None:
    """EPSS on two findings, KEV deadlines on three (one overdue on axios,
    one due soon on lodash, one overdue on the lodash finding a person
    closes), all on this world's own catalogue rows."""
    today = datetime.now(tz=UTC).date()
    world.set_vulnerability(state.axios[3][0], epss_score=0.9)
    world.set_vulnerability(state.lodash[2][0], epss_score=0.9)
    world.set_vulnerability(
        state.axios[4][0], kev=True, kev_due_date=today - timedelta(days=2)
    )
    world.set_vulnerability(
        state.lodash[3][0], kev=True, kev_due_date=today + timedelta(days=3)
    )
    world.set_vulnerability(
        state.lodash[0][0], kev=True, kev_due_date=today - timedelta(days=5)
    )


def before_cutover(world: World, *, created_at: datetime | None = None) -> State:
    """Snapshot decisions, every row linked, identity rows that disagree."""
    scan_id = world.scan(ref="main", created_at=created_at)
    state = State(world, scan_id, world.persist(scan_id))
    _decide_snapshots(world, state)
    _signals(world, state)
    state.identities = world.link(state.rows)
    for fid in state.identities.values():
        world.set_finding(
            fid,
            status="fixed",
            verdict_status="not_affected",
            resolved_at=IDENTITY_ANALYZED_AT,
            resolution_context="general",
            analyzed_at=IDENTITY_ANALYZED_AT,
        )
    return state


def after_cutover(world: World, *, created_at: datetime | None = None) -> State:
    """The same snapshot decisions, then a cutover: axios and minimist
    resolved automatically, lodash 0 ``not_affected`` by a person, lodash 1
    unlinked (its snapshot ``not_affected`` is not the truth any more).

    Called again on a world already cut over (a second scan), the snapshot
    decisions stand for ones made before the cutover and are written with the
    cutover time held aside (:func:`cutover_held_aside`).

    The scan is a baseline scan (it asked for ``main``, as the scan service
    records it): on a cut-over pair the current list shows the lifecycle
    only on one (unit 2b-12b)."""
    scan_id = world.scan(ref="main", created_at=created_at)
    world.s.execute(sa.update(Scan).where(Scan.id == scan_id).values(scan_metadata={"ref": "main"}))
    world.s.commit()
    state = State(world, scan_id, world.persist(scan_id))
    with cutover_held_aside(world.s, world.project.id):
        _decide_snapshots(world, state)
        world.set_snapshot(state.rows[state.lodash[1]], status="not_affected")
    _signals(world, state)
    state.identities = world.link(state.rows, skip={state.lodash[1]})
    world.cut_over()
    resolved = datetime.now(tz=UTC) - timedelta(hours=1)
    for key, fid in state.identities.items():
        if key[1] in (AXIOS, MINIMIST):
            world.set_finding(
                fid, status="fixed", resolved_at=resolved, resolution_context="general"
            )
        else:
            world.set_finding(fid, status="new")
    world.set_finding(
        state.identities[state.lodash[0]],
        status="not_affected",
        verdict_status="not_affected",
        analysis_state="not_affected",
        analyzed_at=PERSON_ANALYZED_AT,
    )
    return state


#: Open findings of one scan, by the gate's open set.
PRE_OPEN = 34 - 2  # axios 0 and lodash 0 are closed; suppressed stays open
POST_OPEN = {"scan_pinned": 34 - 1, "current": 34 - 25 - 2 - 1}


# ---------------------------------------------------------------------------
# Read mode and statement count
# ---------------------------------------------------------------------------

_REAL_VIEW = sca_verdict.verdict_view
_REAL_SELECT = sca_verdict.verdict_select


def pin_mode(monkeypatch: pytest.MonkeyPatch, module: ModuleType, mode: str) -> None:
    """Make every call of the view in ``module`` read ``mode``, whatever mode
    the module asks for."""
    patched = False
    if hasattr(module, "verdict_view"):
        monkeypatch.setattr(
            module, "verdict_view", lambda _mode, **kw: _REAL_VIEW(mode, **kw)  # type: ignore[arg-type]
        )
        patched = True
    if hasattr(module, "verdict_select"):
        monkeypatch.setattr(
            module, "verdict_select", lambda _mode: _REAL_SELECT(mode)  # type: ignore[arg-type]
        )
        patched = True
    assert patched, f"{module.__name__} does not read through the verdict view"


class StatementCounter:
    """Counts the statements sent through an engine while active."""

    def __init__(self) -> None:
        self.statements: list[str] = []

    def _record(self, conn: Any, cursor: Any, statement: str, *_: Any) -> None:
        self.statements.append(statement)

    @contextmanager
    def watching(self, engine: Engine) -> Iterator[StatementCounter]:
        self.statements = []
        event.listen(engine, "before_cursor_execute", self._record)
        try:
            yield self
        finally:
            event.remove(engine, "before_cursor_execute", self._record)

    @property
    def count(self) -> int:
        return len(self.statements)
