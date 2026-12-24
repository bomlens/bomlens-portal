# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Finding identities of the portal's own scans (stage 2b-02) on real Postgres.

The scan save writes a scan's snapshot rows and, at the end of the same
transaction, creates the finding identity of each one in ``security_findings``
and links the row to it. Every report here is a recorded Trivy output
(``tests/fixtures/trivy/PROVENANCE.md``, rule 3): an npm source scan, a
CentOS SBOM and a Rocky image whose rpm packages carry an epoch.

What this pins:

* every snapshot row of a source, SBOM and container scan is linked, to an
  identity of its scan's project and gate whose columns are those the plan
  names (no status, no verdict, ``package`` basis, ``observed_by = {portal}``)
  and whose fingerprint can be recomputed from the stored columns;
* the sequence scan, rescan, rematch, retention (rule 5);
* the judgment lock: a busy lock defers the link of a pair that is not cut
  over to a task that runs after the commit, refuses to commit unlinked rows
  of a cut-over pair, and an upload of the same pair shares the row;
* column ownership between an upload and the portal (D2b-22);
* nothing crosses projects;
* the statements a link spends do not grow with the rows.
"""

from __future__ import annotations

import asyncio
import copy
import json
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import event, select, update
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from integrations.sarif import portal_package_fingerprint
from integrations.sarif.fingerprint import package_fingerprint
from models import (
    ComponentVersion,
    Organization,
    Project,
    ScanComponent,
    SecurityCheckJudgmentState,
    SecurityFinding,
    Team,
    Vulnerability,
    VulnerabilityFinding,
)
from services import sca_identity_link as link_mod
from services.sca_identity_link import ScanIdentityLinkBusy, link_scan_findings
from services.security_check_ingest_service import acquire_judgment_lock
from services.vulnerability_matching import (
    _build_purl,
    _purl_from_identifier,
    persist_trivy_findings,
)
from tasks.scan_container import (
    _get_or_create_component,
    _get_or_create_component_version,
    _persist_trivy_report,
)
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "trivy"
NPM = "npm-lockfile-source-report.json"
CENTOS = "centos7-rpm-sbom-report.json"
ROCKY = "rocky-9-image-report.json"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def sent(monkeypatch: pytest.MonkeyPatch) -> list[tuple[uuid.UUID, int]]:
    """The link task, never sent to a broker here: ``(scan, rows unlinked and
    committed when it was sent)``."""
    from tasks import sca_identity_link as task_mod

    calls: list[tuple[uuid.UUID, int]] = []
    monkeypatch.setattr(
        task_mod,
        "enqueue_link",
        lambda scan_id: calls.append((scan_id, _unlinked_committed(scan_id))),
    )
    return calls


def load(name: str) -> dict[str, Any]:
    report: dict[str, Any] = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return report


def entries(report: dict[str, Any]) -> list[tuple[str | None, dict[str, Any]]]:
    return [(r.get("Type"), v) for r in report["Results"] for v in r.get("Vulnerabilities") or []]


# ---------------------------------------------------------------------------
# Seeding
# ---------------------------------------------------------------------------


class World:
    def __init__(self, session: Session) -> None:
        self.s = session
        suffix = uuid.uuid4().hex[:10]
        org = Organization(name=f"Org {suffix}", slug=f"org-{suffix}")
        session.add(org)
        session.flush()
        team = Team(organization_id=org.id, name=f"G {suffix}", slug=f"g-{suffix}")
        session.add(team)
        session.flush()
        self.project = Project(team_id=team.id, name=f"P {suffix}", slug=f"p-{suffix}")
        self.other = Project(team_id=team.id, name=f"O {suffix}", slug=f"o-{suffix}")
        session.add_all([self.project, self.other])
        session.commit()

    def scan(self, kind: str, project: Project | None = None) -> uuid.UUID:
        scan_id: uuid.UUID = self.s.execute(
            sa.text(
                "INSERT INTO scans (project_id, kind, status) "
                "VALUES (:p, CAST(:k AS scan_kind), 'succeeded') RETURNING id"
            ),
            {"p": (project or self.project).id, "k": kind},
        ).scalar_one()
        self.s.commit()
        return scan_id

    def components(self, scan_id: uuid.UUID, report: dict[str, Any]) -> None:
        """What cdxgen leaves for a source or SBOM scan: the reported purl,
        qualifiers and all, as a component of the scan."""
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

    def persist(self, scan_id: uuid.UUID, report: dict[str, Any], kind: str) -> None:
        if kind == "container":
            _persist_trivy_report(self.s, scan_uuid=scan_id, report=report)
        else:
            persist_trivy_findings(self.s, scan_uuid=scan_id, trivy_report=report)
        self.s.commit()


@pytest.fixture
def world(sync_session: Session) -> World:
    return World(sync_session)


def snapshot(session: Session, scan_id: uuid.UUID) -> list[Any]:
    session.expire_all()
    return list(
        session.execute(
            select(
                VulnerabilityFinding.id,
                VulnerabilityFinding.security_finding_id,
                VulnerabilityFinding.analysis_response,
                Vulnerability.external_id,
                Vulnerability.severity,
                ComponentVersion.purl_with_version,
            )
            .join(Vulnerability, Vulnerability.id == VulnerabilityFinding.vulnerability_id)
            .join(
                ComponentVersion, ComponentVersion.id == VulnerabilityFinding.component_version_id
            )
            .where(VulnerabilityFinding.scan_id == scan_id)
        ).all()
    )


def identities(session: Session, project_id: uuid.UUID) -> dict[uuid.UUID, SecurityFinding]:
    session.expire_all()
    rows = session.execute(
        select(SecurityFinding).where(SecurityFinding.project_id == project_id)
    ).scalars()
    return {row.id: row for row in rows}


# ---------------------------------------------------------------------------
# One scan
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "kind", "gate"),
    [(NPM, "source", "sca"), (CENTOS, "sbom", "sca"), (ROCKY, "container", "container")],
)
def test_every_row_is_linked_to_a_portal_identity(
    world: World, name: str, kind: str, gate: str
) -> None:
    report = load(name)
    scan_id = world.scan(kind)
    if kind != "container":
        world.components(scan_id, report)
    world.persist(scan_id, report, kind)

    rows = snapshot(world.s, scan_id)
    found = identities(world.s, world.project.id)
    assert rows, "the recorded report produced no findings"
    assert all(row.security_finding_id is not None for row in rows)
    assert {row.security_finding_id for row in rows} == set(found)
    for row in rows:
        identity = found[row.security_finding_id]
        reported = (row.analysis_response.get("PkgIdentifier") or {}).get("PURL")
        purl = link_mod.identity_purl(row.purl_with_version, reported)
        assert identity.fingerprint == portal_package_fingerprint(gate, purl, row.external_id)
        assert identity.check_type == gate
        assert identity.rule_id == row.external_id
        assert identity.severity == row.severity
        assert identity.observed_by == ["portal"]
        assert identity.fingerprint_basis == "package"
        assert identity.status is None and identity.verdict_status is None
        assert identity.analysis_state is None and identity.assignee_user_id is None
        assert identity.portal_last_seen_scan_id == scan_id
        assert identity.first_seen_at == identity.last_seen_at == identity.portal_last_seen_at
        assert identity.first_seen_baseline_at is None and identity.first_seen_run_id is None
        # Recomputable from what the row stores (a later rule change needs it).
        assert identity.fingerprint == package_fingerprint(
            gate, "purl", identity.package_purl, identity.vulnerability_ref
        )


def test_the_container_identity_keeps_the_rpm_epoch(world: World) -> None:
    report = load(ROCKY)
    scan_id = world.scan("container")
    world.persist(scan_id, report, "container")
    purls = {row.package_purl for row in identities(world.s, world.project.id).values()}
    with_epoch = {
        v["PkgIdentifier"]["PURL"]
        for _, v in entries(report)
        if "epoch=1" in v["PkgIdentifier"]["PURL"]
    }
    assert with_epoch
    assert "pkg:rpm/rocky/openssl@1:3.0.7-24.el9" in purls
    assert "pkg:rpm/rocky/openssl@3.0.7-24.el9" not in purls


def test_a_second_link_changes_nothing(world: World) -> None:
    report = load(NPM)
    scan_id = world.scan("source")
    world.components(scan_id, report)
    world.persist(scan_id, report, "source")
    before = {row.id: row.security_finding_id for row in snapshot(world.s, scan_id)}
    again = link_scan_findings(world.s, scan_uuid=scan_id)
    world.s.commit()
    assert (again.status, again.created, again.linked) == ("linked", 0, 0)
    assert again.identities == len(set(before.values()))
    assert {row.id: row.security_finding_id for row in snapshot(world.s, scan_id)} == before


# ---------------------------------------------------------------------------
# Lifecycle: scan, rescan, rematch, retention
# ---------------------------------------------------------------------------


def _without_package(report: dict[str, Any], pkg_name: str) -> dict[str, Any]:
    trimmed = copy.deepcopy(report)
    for result in trimmed["Results"]:
        result["Vulnerabilities"] = [
            v for v in result.get("Vulnerabilities") or [] if v["PkgName"] != pkg_name
        ]
    return trimmed


def test_scan_rescan_rematch_retention(world: World) -> None:
    from services.security_check_retention import delete_old_findings

    report = load(NPM)
    first = world.scan("source")
    world.components(first, report)
    world.persist(first, report, "source")
    created = identities(world.s, world.project.id)
    first_seen = {i: row.first_seen_at for i, row in created.items()}

    # Rescan: the same identities, observed again by the new scan only.
    second = world.scan("source")
    world.components(second, report)
    world.persist(second, report, "source")
    after = identities(world.s, world.project.id)
    assert set(after) == set(created)
    for finding_id, row in after.items():
        assert row.first_seen_at == row.last_seen_at == first_seen[finding_id]
        assert row.portal_last_seen_scan_id == second
        assert row.portal_last_seen_at is not None
        assert row.portal_last_seen_at > first_seen[finding_id]
        assert row.observed_by == ["portal"]
    assert {r.security_finding_id for r in snapshot(world.s, second)} == set(created)

    # Rematch of the rescan without one package: its rows go, the rest stay
    # linked, and no identity is lost (the first scan still links them).
    gone = "axios"
    world.persist(second, _without_package(report, gone), "source")
    kept = snapshot(world.s, second)
    assert kept and all(r.security_finding_id is not None for r in kept)
    assert not any("/axios@" in r.purl_with_version for r in kept)
    assert set(identities(world.s, world.project.id)) == set(created)

    # Retention: an identity a scan still links stays; once its scans are
    # gone it is deleted with them (D2b-24).
    later = datetime.now(tz=UTC) + timedelta(days=3650)
    assert delete_old_findings(world.s, world.project.id, "sca", later) == 0
    world.s.rollback()
    world.s.execute(sa.text("DELETE FROM scans WHERE id = :s"), {"s": first})
    world.s.commit()
    still_linked = {r.security_finding_id for r in snapshot(world.s, second)}
    removed = delete_old_findings(world.s, world.project.id, "sca", later)
    world.s.commit()
    assert set(identities(world.s, world.project.id)) == still_linked
    assert removed == len(created) - len(still_linked) > 0


# ---------------------------------------------------------------------------
# The judgment lock
# ---------------------------------------------------------------------------


@pytest.fixture
def short_lock(monkeypatch: pytest.MonkeyPatch) -> None:
    from services import security_check_ingest_service

    monkeypatch.setattr(
        security_check_ingest_service, "security_check_ingest_lock_timeout_seconds", lambda: 1
    )


class Holder:
    """Holds the pair's judgment lock on a connection of its own, as an upload
    of the same pair does while it writes the findings."""

    def __init__(self, project_id: uuid.UUID, gate: str) -> None:
        self.project_id, self.gate = project_id, gate

    def __enter__(self) -> Holder:
        self._scope = sync_session_scope()
        self.session = self._scope.__enter__()
        acquire_judgment_lock(self.session, self.project_id, self.gate)
        return self

    def __exit__(self, *exc: object) -> None:
        self.session.rollback()
        self._scope.__exit__(None, None, None)




def _committed_unlinked(world: World, scan_id: uuid.UUID, report: dict[str, Any]) -> None:
    """Rows committed without their link, as a scan saved before the 0.30
    link left them: since stage 2b-17 no save commits such rows (a busy
    lock fails the save), so the rows are saved and unlinked by hand."""
    world.persist(scan_id, report, "source")
    world.s.execute(
        sa.update(VulnerabilityFinding)
        .where(VulnerabilityFinding.scan_id == scan_id)
        .values(security_finding_id=None)
    )
    world.s.commit()
    assert _unlinked_committed(scan_id) > 0


def _unlinked_committed(scan_id: uuid.UUID) -> int:
    with sync_session_scope() as session:
        return link_mod.scan_link_state(session, scan_id)[1]


def test_the_link_task_retries_while_the_lock_is_busy(world: World, short_lock: None) -> None:
    from tasks import sca_identity_link as task_mod

    report = load(NPM)
    scan_id = world.scan("source")
    world.components(scan_id, report)
    _committed_unlinked(world, scan_id, report)
    with Holder(world.project.id, "sca"):
        with pytest.raises(ScanIdentityLinkBusy):
            task_mod.run_link(scan_id)
    # The task, once the lock is free, links them all.
    summary = task_mod.run_link(scan_id)
    assert summary["status"] == "linked" and summary["linked"] > 0
    assert _unlinked_committed(scan_id) == 0
    assert task_mod.sca_identity_link_task.autoretry_for == (ScanIdentityLinkBusy,)
    assert task_mod.sca_identity_link_task.max_retries == task_mod.MAX_RETRIES


def test_a_save_never_commits_unlinked_rows(world: World, short_lock: None) -> None:
    """A busy lock fails the save (the step is retried); until 0.31.0 a pair
    not cut over yet committed its rows unlinked instead."""
    report = load(NPM)
    scan_id = world.scan("source")
    world.components(scan_id, report)
    with Holder(world.project.id, "sca"):
        with pytest.raises(ScanIdentityLinkBusy):
            persist_trivy_findings(world.s, scan_uuid=scan_id, trivy_report=report)
        world.s.rollback()
    assert snapshot(world.s, scan_id) == []
    # The save run again with the lock free links everything.
    world.persist(scan_id, report, "source")
    rows = snapshot(world.s, scan_id)
    assert rows and all(r.security_finding_id is not None for r in rows)


def test_the_save_waits_for_an_upload_holding_the_lock(world: World) -> None:
    """With the default wait, a save that meets the lock waits and links."""
    report = load(NPM)
    scan_id = world.scan("source")
    world.components(scan_id, report)
    holder = Holder(world.project.id, "sca").__enter__()
    released = threading.Timer(1.0, lambda: holder.__exit__(None, None, None))
    released.start()
    try:
        world.persist(scan_id, report, "source")
    finally:
        released.join()
    rows = snapshot(world.s, scan_id)
    assert rows and all(r.security_finding_id is not None for r in rows)


def _with_new_responses(report: dict[str, Any]) -> dict[str, Any]:
    """The same pairs with a changed Trivy entry, so a re-persist updates
    every existing snapshot row."""
    changed = copy.deepcopy(report)
    for _, vuln in entries(changed):
        vuln["Title"] = f"{vuln.get('Title') or ''} (rematched)"
    return changed


def _waiting_on_advisory_lock(application_pids: set[int]) -> bool:
    with sync_session_scope() as session:
        found = session.execute(
            sa.text(
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
                "AND NOT granted AND pid = ANY(:pids)"
            ),
            {"pids": list(application_pids)},
        ).scalar_one()
    return bool(found)


def test_a_save_takes_the_judgment_lock_before_any_snapshot_row(world: World) -> None:
    """Lock order (2b-04 review): a verdict write holds the pair's judgment
    lock and then locks the snapshot rows ``FOR UPDATE``. A save that met the
    lock after it had updated its rows would hold those rows while waiting,
    and the two would deadlock. Here the holder takes the lock, the rematch of
    a scan with existing rows starts and waits, and the holder can still lock
    every snapshot row of the scan without waiting; then the save completes."""
    report = load(NPM)
    scan_id = world.scan("source")
    world.components(scan_id, report)
    world.persist(scan_id, report, "source")
    count = len(snapshot(world.s, scan_id))

    errors: list[BaseException] = []
    pids: set[int] = set()

    def save() -> None:
        try:
            with sync_session_scope() as session:
                pids.add(session.execute(sa.text("SELECT pg_backend_pid()")).scalar_one())
                persist_trivy_findings(
                    session, scan_uuid=scan_id, trivy_report=_with_new_responses(report)
                )
                session.commit()
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    with Holder(world.project.id, "sca") as holder:
        worker = threading.Thread(target=save)
        worker.start()
        deadline = datetime.now(tz=UTC) + timedelta(seconds=20)
        while not (pids and _waiting_on_advisory_lock(pids)):
            assert datetime.now(tz=UTC) < deadline, "the save never waited for the lock"
            threading.Event().wait(0.05)
        # What the verdict accessor does next: lock the rows. NOWAIT, so a
        # row the waiting save already holds fails here instead of hanging.
        holder.session.execute(sa.text("SET LOCAL lock_timeout = 0"))
        locked = holder.session.execute(
            sa.text("SELECT id FROM vulnerability_findings WHERE scan_id = :s FOR UPDATE NOWAIT"),
            {"s": scan_id},
        ).all()
        assert len(locked) == count
    worker.join(timeout=30)
    assert not worker.is_alive() and errors == []
    rows = snapshot(world.s, scan_id)
    assert all(r.security_finding_id is not None for r in rows)
    assert all("(rematched)" in str(r.analysis_response.get("Title")) for r in rows)


def test_a_busy_link_task_attempt_gives_up_in_seconds(world: World, short_lock: None) -> None:
    """The task waits its own couple of seconds: not the ingest's wait (one
    second here, two minutes in production). The backoff does the waiting,
    not a worker."""
    from tasks import sca_identity_link as task_mod

    report = load(NPM)
    scan_id = world.scan("source")
    world.components(scan_id, report)
    _committed_unlinked(world, scan_id, report)
    with Holder(world.project.id, "sca"):
        started = time.monotonic()
        with pytest.raises(ScanIdentityLinkBusy):
            task_mod.run_link(scan_id)
        waited = time.monotonic() - started
    assert task_mod.LOCK_TIMEOUT_SECONDS < waited < task_mod.LOCK_TIMEOUT_SECONDS + 3


def test_the_catalog_is_written_before_the_lock_is_awaited(world: World) -> None:
    """The pair's lock covers the snapshot rows and the link only: by the time
    a save waits for it, its catalog rows are already written (review 2b-02).
    A catalog insert of the same id from elsewhere then has to wait for the
    save's transaction, which it does not do when the save is still before
    its catalog work."""
    report = copy.deepcopy(load(NPM))
    fresh = f"CVE-2099-{uuid.uuid4().int % 10**8:08d}"
    first = report["Results"][0]["Vulnerabilities"][0]
    first["VulnerabilityID"] = fresh
    scan_id = world.scan("source")
    world.components(scan_id, report)
    errors: list[BaseException] = []
    pids: set[int] = set()

    def save() -> None:
        try:
            with sync_session_scope() as session:
                pids.add(session.execute(sa.text("SELECT pg_backend_pid()")).scalar_one())
                persist_trivy_findings(session, scan_uuid=scan_id, trivy_report=report)
                session.commit()
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    with Holder(world.project.id, "sca") as holder:
        worker = threading.Thread(target=save)
        worker.start()
        deadline = time.monotonic() + 20
        while not (pids and _waiting_on_advisory_lock(pids)):
            assert time.monotonic() < deadline, "the save never waited for the lock"
            time.sleep(0.05)
        holder.session.execute(sa.text("SAVEPOINT probe"))
        holder.session.execute(sa.text("SET LOCAL lock_timeout = '200ms'"))
        with pytest.raises(sa.exc.OperationalError, match="lock timeout"):
            holder.session.execute(
                sa.text(
                    "INSERT INTO vulnerabilities (external_id, source, severity) "
                    "VALUES (:e, 'trivy', 'low') ON CONFLICT (external_id) DO NOTHING"
                ),
                {"e": fresh},
            )
        holder.session.execute(sa.text("ROLLBACK TO SAVEPOINT probe"))
    worker.join(timeout=30)
    assert not worker.is_alive() and errors == []
    assert all(r.security_finding_id is not None for r in snapshot(world.s, scan_id))


# ---------------------------------------------------------------------------
# A SARIF upload of the same pair
# ---------------------------------------------------------------------------

LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
CVE = "CVE-2021-44228"


@pytest.fixture
def storage(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))


@pytest.fixture
def low_catalog_severity(sync_session: Session) -> Iterator[None]:
    """The catalog's severity for the CVE, set apart from grype's (critical),
    so an assertion on the owner can tell the two values apart."""
    table = Vulnerability.__table__
    found = sync_session.execute(
        select(Vulnerability.severity).where(Vulnerability.external_id == CVE)
    ).scalar_one_or_none()
    if found is None:
        sync_session.execute(
            sa.insert(table).values(external_id=CVE, source="trivy", severity="low")
        )
    else:
        sync_session.execute(
            update(Vulnerability).where(Vulnerability.external_id == CVE).values(severity="low")
        )
    sync_session.commit()
    yield
    if found is not None:
        sync_session.execute(
            update(Vulnerability).where(Vulnerability.external_id == CVE).values(severity=found)
        )
        sync_session.commit()


def _portal_log4j(world: World) -> uuid.UUID:
    """A source scan whose one finding is the log4j CVE grype also reports."""
    scan_id = world.scan("source")
    component = _get_or_create_component(
        world.s,
        purl="pkg:maven/org.apache.logging.log4j/log4j-core",
        name="log4j-core",
        package_type="maven",
    )
    cv = _get_or_create_component_version(
        world.s, component=component, version="2.14.1", purl_with_version=f"{LOG4J}?type=jar"
    )
    vuln_id = world.s.execute(
        select(Vulnerability.id).where(Vulnerability.external_id == CVE)
    ).scalar_one()
    world.s.add(ScanComponent(scan_id=scan_id, component_version_id=cv.id))
    world.s.add(
        VulnerabilityFinding(
            scan_id=scan_id,
            component_version_id=cv.id,
            vulnerability_id=vuln_id,
            analysis_response={},
        )
    )
    world.s.commit()
    assert link_scan_findings(world.s, scan_uuid=scan_id).status == "linked"
    world.s.commit()
    return scan_id


def _upload_grype(project_id: uuid.UUID, received_at: datetime | None = None) -> uuid.UUID:
    from tests._security_check_ingest import ingest_run, seed_upload
    from tests.unit.integrations.sarif import _fixtures as fx

    run_id = seed_upload(
        project_id,
        (fx.FIXTURES / fx.GRYPE_CVE).read_bytes(),
        check_type="sca",
        ref="main",
        received_at=received_at,
    )
    assert ingest_run(run_id)["status"] == "completed"
    return run_id


def _shared(world: World) -> SecurityFinding:
    fingerprint = portal_package_fingerprint("sca", LOG4J, CVE)
    world.s.expire_all()
    return world.s.execute(
        select(SecurityFinding).where(
            SecurityFinding.project_id == world.project.id,
            SecurityFinding.fingerprint == fingerprint,
        )
    ).scalar_one()


@pytest.mark.parametrize("received_early", [False, True], ids=["in_order", "received_early"])
def test_portal_then_upload_share_one_row(
    world: World, storage: None, low_catalog_severity: None, received_early: bool
) -> None:
    scan_id = _portal_log4j(world)
    portal = _shared(world)
    assert (portal.observed_by, portal.severity, portal.rule_id) == (["portal"], "low", CVE)

    # Received after the portal saw it, or before (an upload processed late):
    # either way the upload's first observation of the row, not an older one
    # to ignore.
    portal_id, portal_seen = portal.id, portal.first_seen_at
    received = portal_seen + timedelta(hours=-1 if received_early else 1)
    run_id = _upload_grype(world.project.id, received_at=received)
    shared = _shared(world)
    assert shared.id == portal_id
    assert shared.observed_by == ["portal", "sarif"]
    # The upload's first observation of the row: its own count and runs.
    assert shared.seen_run_count == 1
    assert shared.first_seen_run_id == run_id and shared.last_seen_run_id == run_id
    # The upload judges the pair (not cut over): its severity and rule.
    assert (shared.severity, shared.rule_id) == ("critical", f"{CVE}-log4j-core")
    # The portal's observation columns are its own.
    assert shared.portal_last_seen_scan_id == scan_id
    # The earliest observation by either path.
    assert shared.first_seen_at == min(received, portal_seen)

    # The portal seeing it again leaves the upload's values (D2b-22).
    rescan = _portal_log4j(world)
    again = _shared(world)
    assert (again.severity, again.rule_id) == ("critical", f"{CVE}-log4j-core")
    assert again.observed_by == ["portal", "sarif"]
    assert again.portal_last_seen_scan_id == rescan
    assert again.last_seen_run_id == run_id


def test_upload_then_portal_share_one_row(
    world: World, storage: None, low_catalog_severity: None
) -> None:
    run_id = _upload_grype(world.project.id)
    upload = _shared(world)
    assert upload.observed_by == ["sarif"]
    _portal_log4j(world)
    shared = _shared(world)
    assert shared.id == upload.id
    assert shared.observed_by == ["sarif", "portal"]
    assert (shared.severity, shared.rule_id) == ("critical", f"{CVE}-log4j-core")
    assert (shared.seen_run_count, shared.last_seen_run_id) == (1, run_id)
    assert shared.status == upload.status


def test_the_portal_owns_the_row_of_a_pair_it_judges(
    world: World, storage: None, low_catalog_severity: None
) -> None:
    from models import ProjectSecurityCheckSetting

    run_id = _upload_grype(world.project.id)
    now = datetime.now(tz=UTC)
    # The upload recorded the automatic answer; a Team Admin pins the scan.
    world.s.execute(
        update(ProjectSecurityCheckSetting)
        .where(
            ProjectSecurityCheckSetting.project_id == world.project.id,
            ProjectSecurityCheckSetting.check_type == "sca",
        )
        .values(
            baseline_source="self_scan",
            baseline_source_origin="pinned",
            baseline_source_reason="The portal's scan is the baseline",
            baseline_source_changed_at=now,
        )
    )
    world.s.execute(
        update(SecurityCheckJudgmentState)
        .where(
            SecurityCheckJudgmentState.project_id == world.project.id,
            SecurityCheckJudgmentState.check_type == "sca",
        )
        .values(sca_verdict_cutover_at=now)
    )
    world.s.commit()
    _portal_log4j(world)
    owned = _shared(world)
    assert (owned.severity, owned.rule_id) == ("low", CVE)
    portal_values = _descriptive(owned)
    # Unit 2b-11: the package and advisory the list shows are the judging
    # path's too. Values neither path writes show which one wrote last.
    _set_descriptive(world, owned.id, SENTINEL)
    # The upload, now secondary for the row, records its observation only.
    second = _upload_grype(world.project.id)
    after = _shared(world)
    assert (after.severity, after.rule_id) == ("low", CVE)
    assert _descriptive(after) == SENTINEL
    assert after.last_seen_run_id == second != run_id
    assert after.seen_run_count == 2
    # The portal's next scan writes its own values back.
    _portal_log4j(world)
    assert _descriptive(_shared(world)) == portal_values


#: Package and advisory values no path produces (unit 2b-11 ownership).
SENTINEL = ("pkg:generic/sentinel@0", None, "SENTINEL-0")


def _descriptive(row: SecurityFinding) -> tuple[str | None, str | None, str | None]:
    return (row.package_purl, row.package_ref, row.vulnerability_ref)


def _set_descriptive(
    world: World, finding_id: uuid.UUID, values: tuple[str | None, str | None, str | None]
) -> None:
    world.s.execute(
        update(SecurityFinding)
        .where(SecurityFinding.id == finding_id)
        .values(package_purl=values[0], package_ref=values[1], vulnerability_ref=values[2])
    )
    world.s.commit()


def test_the_upload_owns_the_descriptive_columns_of_a_pair_it_judges(
    world: World, storage: None, low_catalog_severity: None
) -> None:
    """Unit 2b-11: while the upload judges the pair, the portal seeing a
    shared row leaves the package and advisory as the upload wrote them, and
    the upload's next run writes them."""
    _upload_grype(world.project.id)
    _portal_log4j(world)
    shared = _shared(world)
    upload_values = _descriptive(shared)
    _set_descriptive(world, shared.id, SENTINEL)
    _portal_log4j(world)
    assert _descriptive(_shared(world)) == SENTINEL
    _upload_grype(world.project.id)
    assert _descriptive(_shared(world)) == upload_values


# ---------------------------------------------------------------------------
# Tenants
# ---------------------------------------------------------------------------


def test_another_project_with_the_same_identity_is_never_touched(world: World) -> None:
    report = load(NPM)
    theirs = world.scan("source", world.other)
    world.components(theirs, report)
    world.persist(theirs, report, "source")
    before = {
        i: (r.observed_by, r.portal_last_seen_at, r.portal_last_seen_scan_id)
        for i, r in identities(world.s, world.other.id).items()
    }

    mine = world.scan("source")
    world.components(mine, report)
    world.persist(mine, report, "source")
    after = identities(world.s, world.other.id)
    assert {
        i: (r.observed_by, r.portal_last_seen_at, r.portal_last_seen_scan_id)
        for i, r in after.items()
    } == before
    own = identities(world.s, world.project.id)
    assert {r.fingerprint for r in own.values()} == {r.fingerprint for r in after.values()}
    assert not set(own) & set(after)
    assert {r.security_finding_id for r in snapshot(world.s, mine)} == set(own)


def test_rows_of_another_scan_are_not_linked_through_this_one(world: World) -> None:
    report = load(NPM)
    theirs = world.scan("source", world.other)
    world.components(theirs, report)
    world.persist(theirs, report, "source")
    world.s.execute(
        update(VulnerabilityFinding)
        .where(VulnerabilityFinding.scan_id == theirs)
        .values(security_finding_id=None)
    )
    world.s.commit()
    foreign = list(
        world.s.execute(
            select(VulnerabilityFinding).where(VulnerabilityFinding.scan_id == theirs)
        ).scalars()
    )
    mine = world.scan("source")
    result = link_scan_findings(world.s, scan_uuid=mine, rows=foreign)
    world.s.commit()
    assert (result.status, result.reason) == ("skipped", "no_findings")
    assert all(r.security_finding_id is None for r in snapshot(world.s, theirs))
    assert identities(world.s, world.project.id) == {}


def test_the_link_statement_names_the_scan(world: World) -> None:
    """Second layer: the link UPDATE only touches rows of the scan, whatever
    rows it is handed (the first layer, the row filter, is bypassed here)."""
    report = load(NPM)
    theirs, mine = world.scan("source"), world.scan("source")
    world.components(theirs, report)
    world.persist(theirs, report, "source")
    world.s.execute(
        update(VulnerabilityFinding)
        .where(VulnerabilityFinding.scan_id == theirs)
        .values(security_finding_id=None)
    )
    world.s.commit()
    foreign = list(
        world.s.execute(
            select(VulnerabilityFinding).where(VulnerabilityFinding.scan_id == theirs)
        ).scalars()
    )
    planned = link_mod._plan(
        world.s, scan_uuid=mine, project_id=world.project.id, check_type="sca", rows=foreign
    )
    result = link_mod.LinkResult("linked")
    link_mod._write(
        world.s,
        scan_uuid=mine,
        project_id=world.project.id,
        check_type="sca",
        planned=planned,
        rows=foreign,
        result=result,
    )
    world.s.commit()
    assert result.identities == len(foreign)
    assert all(r.security_finding_id is None for r in snapshot(world.s, theirs))


def test_the_save_keeps_its_own_lock_timeout(world: World) -> None:
    report = load(NPM)
    scan_id = world.scan("source")
    world.components(scan_id, report)
    world.s.execute(sa.text("SET LOCAL lock_timeout = '7s'"))
    persist_trivy_findings(world.s, scan_uuid=scan_id, trivy_report=report)
    assert world.s.execute(sa.text("SHOW lock_timeout")).scalar_one() == "7s"
    world.s.commit()
    assert all(r.security_finding_id is not None for r in snapshot(world.s, scan_id))


# ---------------------------------------------------------------------------
# Statement budget
# ---------------------------------------------------------------------------


def _count_statements(session: Session, scan_id: uuid.UUID) -> int:
    statements: list[str] = []
    engine = session.get_bind()

    def record(_conn: Any, _cursor: Any, statement: str, *_: Any) -> None:
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", record)
    try:
        session.execute(
            update(VulnerabilityFinding)
            .where(VulnerabilityFinding.scan_id == scan_id)
            .values(security_finding_id=None)
        )
        statements.clear()
        result = link_scan_findings(session, scan_uuid=scan_id)
        assert result.status == "linked"
    finally:
        event.remove(engine, "before_cursor_execute", record)
        session.rollback()
    return len(statements)


@pytest.mark.parametrize(("priority", "expected"), [("false", 14), ("true", 24)])
def test_the_link_spends_the_same_statements_for_few_rows_and_many(
    world: World, monkeypatch: pytest.MonkeyPatch, priority: str, expected: int
) -> None:
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", priority)
    small = load(CENTOS)
    large = load(NPM)
    a, b = world.scan("sbom"), world.scan("source")
    world.components(a, small)
    world.components(b, large)
    world.persist(a, small, "sbom")
    world.persist(b, large, "source")
    few = len(snapshot(world.s, a))
    many = len(snapshot(world.s, b))
    assert few < many
    budget = _count_statements(world.s, a)
    assert _count_statements(world.s, b) == budget
    # The scan, its rows, components, vulnerabilities; SAVEPOINT, the
    # lock_timeout read, the lock (timeout, lock), the pair state, one upsert,
    # one link, the timeout restored, the priority debt of the pair (unit 4-23,
    # one UPDATE while stored priorities are off), RELEASE. The reconciler passes its rows
    # and spends one fewer. With stored priorities on (the default since 0.31.1)
    # the priority hook adds 10.
    assert budget == expected


# ---------------------------------------------------------------------------
# The verdict accessor of the same pair (unit 2b-04)
# ---------------------------------------------------------------------------


async def _analyst(db_factory: Any) -> uuid.UUID:
    from tests._helpers import make_user

    async with db_factory() as s:
        user = await make_user(s)
        return user.id


def _scan_with_rows(world: World) -> tuple[uuid.UUID, dict[str, Any], list[uuid.UUID]]:
    report = load(NPM)
    scan_id = world.scan("source")
    world.components(scan_id, report)
    world.persist(scan_id, report, "source")
    return scan_id, report, [r.id for r in snapshot(world.s, scan_id)]


def _statuses(world: World, scan_id: uuid.UUID) -> set[str]:
    world.s.expire_all()
    return set(
        world.s.execute(
            select(SecurityFinding.verdict_status)
            .join(
                VulnerabilityFinding,
                VulnerabilityFinding.security_finding_id == SecurityFinding.id,
            )
            .where(VulnerabilityFinding.scan_id == scan_id)
        ).scalars()
    )


def _start_save(
    scan_id: uuid.UUID, report: dict[str, Any], errors: list[BaseException], pids: set[int]
) -> threading.Thread:
    def save() -> None:
        try:
            with sync_session_scope() as session:
                pids.add(session.execute(sa.text("SELECT pg_backend_pid()")).scalar_one())
                persist_trivy_findings(
                    session, scan_uuid=scan_id, trivy_report=_with_new_responses(report)
                )
                session.commit()
        except BaseException as exc:  # noqa: BLE001 - reported by the caller
            errors.append(exc)

    worker = threading.Thread(target=save)
    worker.start()
    return worker


async def test_a_verdict_write_then_a_scan_save_on_the_same_pair(
    world: World, db_factory: Any
) -> None:
    """The verdict accessor holds the judgment lock and the snapshot rows
    ``FOR UPDATE``; a rematch of the scan waits for the lock (not for a row)
    and completes once the verdict commits. No deadlock, nothing lost."""
    from services import sca_verdict

    analyst = await _analyst(db_factory)
    scan_id, report, ids = _scan_with_rows(world)
    errors: list[BaseException] = []
    pids: set[int] = set()
    async with db_factory() as verdict_session:
        await sca_verdict.write_verdicts(
            verdict_session,
            project_id=world.project.id,
            check_type="sca",
            snapshot_ids=ids,
            change=sca_verdict.VerdictChange(target="analyzing", analyst_id=analyst),
        )
        worker = _start_save(scan_id, report, errors, pids)
        deadline = time.monotonic() + 20
        while not (pids and _waiting_on_advisory_lock(pids)):
            assert time.monotonic() < deadline, "the save never waited for the judgment lock"
            await asyncio.sleep(0.05)
        await verdict_session.commit()
    worker.join(timeout=30)
    assert not worker.is_alive() and errors == []
    assert _statuses(world, scan_id) == {"analyzing"}
    rows = snapshot(world.s, scan_id)
    assert all(r.security_finding_id is not None for r in rows)
    assert all("(rematched)" in str(r.analysis_response.get("Title")) for r in rows)


async def test_a_scan_save_then_a_verdict_write_on_the_same_pair(
    world: World, db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other order: a save inside its locked span (paused before the
    link) makes the verdict write wait for the lock; once the save commits,
    the write locks the rows and lands. No deadlock, nothing lost."""
    from services import sca_verdict

    analyst = await _analyst(db_factory)
    scan_id, report, ids = _scan_with_rows(world)
    entered, release = threading.Event(), threading.Event()
    original = link_mod._write

    def paused(*args: Any, **kwargs: Any) -> None:
        entered.set()
        assert release.wait(30)
        original(*args, **kwargs)

    monkeypatch.setattr(link_mod, "_write", paused)
    errors: list[BaseException] = []
    worker = _start_save(scan_id, report, errors, set())
    assert await asyncio.to_thread(entered.wait, 20), "the save never reached the link"

    async def verdict() -> list[Any]:
        async with db_factory() as session:
            pid = (await session.execute(sa.text("SELECT pg_backend_pid()"))).scalar_one()
            writer_pids.add(pid)
            written = await sca_verdict.write_verdicts(
                session,
                project_id=world.project.id,
                check_type="sca",
                snapshot_ids=ids,
                change=sca_verdict.VerdictChange(target="analyzing", analyst_id=analyst),
            )
            await session.commit()
            return written

    writer_pids: set[int] = set()
    task = asyncio.create_task(verdict())
    deadline = time.monotonic() + 20
    while not (writer_pids and _waiting_on_advisory_lock(writer_pids)):
        assert time.monotonic() < deadline, "the verdict write never waited for the lock"
        await asyncio.sleep(0.05)
    release.set()
    written = await task
    worker.join(timeout=30)
    assert not worker.is_alive() and errors == []
    assert len(written) == len(ids) and all(w.changed for w in written)
    assert _statuses(world, scan_id) == {"analyzing"}
    assert all(r.security_finding_id is not None for r in snapshot(world.s, scan_id))
