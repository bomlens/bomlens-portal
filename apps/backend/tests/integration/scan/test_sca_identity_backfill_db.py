# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Package rule 2 for stored findings and the link backfill (stage 2b-03).

On real Postgres, with recorded tool output (rule 3): a grype upload of a
Rocky Linux SBOM whose ``openssl`` carries ``epoch=1``, and the Trivy report
of the image the purls come from. A rule 1 upload is what the ingest stored
before this unit: the same upload, its package rows written back in the rule
1 form (:func:`to_rule_1`), as a recompute would find them.

What this pins:

* the upload row and the portal row of one rpm package meet on one row; the
  upload row survives with its id, state and audit history, the portal row's
  snapshot rows follow it, and the portal row goes (the merge rule);
* two anchored rows are never merged (a conflict, nothing written);
* portal identities rule 1 merged split again, each snapshot row linked to
  its own;
* an upload into a pair still under rule 1 moves the pair first and meets its
  rows;
* the link backfill links what a save left, with the scan's own time;
* a second pass changes nothing; a busy pair waits; nothing crosses projects;
* every FK into ``security_findings`` is placed in the merge's lists.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import func, select, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from integrations.sarif import portal_package_fingerprint
from integrations.sarif.fingerprint import (
    PACKAGE_FINGERPRINT_VERSION,
    normalize_purl_v1,
    package_fingerprint,
    scrub_purl_input,
)
from models import (
    AuditLog,
    Organization,
    Project,
    ScanComponent,
    SecurityCheckResult,
    SecurityFinding,
    Team,
    Vulnerability,
    VulnerabilityFinding,
)
from services import sca_identity_backfill as backfill
from services.sca_identity_link import link_scan_findings
from services.security_check_ingest_service import acquire_judgment_lock
from services.security_finding_ingest import AuditBatch
from tasks.scan_container import (
    _get_or_create_component,
    _get_or_create_component_version,
    _persist_trivy_report,
)
from tests._db_required import migrate_to_head
from tests._security_check_ingest import ingest_run, seed_upload
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

ROCKY = Path(__file__).resolve().parents[2] / "fixtures" / "trivy" / "rocky-9-image-report.json"
OPENSSL = "pkg:rpm/rocky/openssl@1:3.0.7-24.el9"
CVE = "CVE-2024-12797"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def storage(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))


@pytest.fixture(autouse=True)
def no_link_task(monkeypatch: pytest.MonkeyPatch) -> None:
    from tasks import sca_identity_link as task_mod

    monkeypatch.setattr(task_mod, "enqueue_link", lambda scan_id: None)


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

    def scan(self, kind: str, project: Project | None = None, *, minutes_ago: int = 0) -> uuid.UUID:
        scan_id: uuid.UUID = self.s.execute(
            sa.text(
                "INSERT INTO scans (project_id, kind, status, completed_at) "
                "VALUES (:p, CAST(:k AS scan_kind), 'succeeded', "
                "now() - make_interval(mins => :m)) "
                "RETURNING id"
            ),
            {"p": (project or self.project).id, "k": kind, "m": minutes_ago},
        ).scalar_one()
        self.s.commit()
        return scan_id

    def rocky_scan(self, project: Project | None = None, *, minutes_ago: int = 0) -> uuid.UUID:
        scan_id = self.scan("container", project, minutes_ago=minutes_ago)
        report = json.loads(ROCKY.read_text(encoding="utf-8"))
        _persist_trivy_report(self.s, scan_uuid=scan_id, report=report)
        self.s.commit()
        return scan_id


@pytest.fixture
def world(sync_session: Session) -> World:
    return World(sync_session)


def upload_rocky(project_id: uuid.UUID) -> uuid.UUID:
    run_id = seed_upload(
        project_id,
        (fx.FIXTURES / fx.GRYPE_EPOCH).read_bytes(),
        check_type="container",
        ref="main",
    )
    assert ingest_run(run_id)["status"] == "completed"
    return run_id


def to_rule_1(session: Session, project_id: uuid.UUID) -> int:
    """Write the project's package rows back as the ingest and the link stored
    them before unit 2b-03: an upload row in the rule 1 form, every package
    row at ``fingerprint_version`` 1."""
    session.expire_all()
    rows = session.execute(
        select(SecurityFinding).where(
            SecurityFinding.project_id == project_id,
            SecurityFinding.fingerprint_basis == "package",
        )
    ).scalars()
    moved = 0
    for row in list(rows):
        raw = (row.raw_inputs or {}).get("purl")
        values: dict[str, Any] = {"fingerprint_version": 1}
        if "sarif" in row.observed_by and isinstance(raw, str):
            legacy = normalize_purl_v1(raw)
            assert legacy is not None
            values["package_purl"] = legacy[0]
            values["fingerprint"] = package_fingerprint(
                row.check_type, "purl", legacy[0], row.vulnerability_ref or ""
            )
            moved += values["fingerprint"] != row.fingerprint
        session.execute(
            update(SecurityFinding).where(SecurityFinding.id == row.id).values(**values)
        )
        result_values = {k: v for k, v in values.items() if k != "package_purl"}
        if "package_purl" in values:
            result_values["package_purl"] = values["package_purl"]
        session.execute(
            update(SecurityCheckResult)
            .where(SecurityCheckResult.finding_id == row.id)
            .values(**result_values)
        )
    session.commit()
    return moved


def findings(session: Session, project_id: uuid.UUID) -> dict[uuid.UUID, SecurityFinding]:
    session.expire_all()
    return {
        row.id: row
        for row in session.execute(
            select(SecurityFinding).where(SecurityFinding.project_id == project_id)
        ).scalars()
    }


def at(session: Session, project_id: uuid.UUID, fingerprint: str) -> SecurityFinding | None:
    session.expire_all()
    return session.execute(
        select(SecurityFinding).where(
            SecurityFinding.project_id == project_id, SecurityFinding.fingerprint == fingerprint
        )
    ).scalar_one_or_none()


def links(session: Session, scan_id: uuid.UUID) -> dict[uuid.UUID, uuid.UUID | None]:
    session.expire_all()
    return dict(
        session.execute(
            select(VulnerabilityFinding.id, VulnerabilityFinding.security_finding_id).where(
                VulnerabilityFinding.scan_id == scan_id
            )
        ).all()
    )


def audits(session: Session, target_ids: list[uuid.UUID]) -> list[AuditLog]:
    session.expire_all()
    return list(
        session.execute(
            select(AuditLog)
            .where(AuditLog.target_id.in_([str(i) for i in target_ids]))
            .order_by(AuditLog.created_at, AuditLog.id)
        ).scalars()
    )


def recompute(session: Session, project_id: uuid.UUID, gate: str = "container") -> Any:
    audit = AuditBatch(None)
    acquire_judgment_lock(session, project_id, gate)
    outcome = backfill.recompute_pair(session, project_id, gate, audit)
    audit.flush(session)
    session.commit()
    return outcome


def rule_2(cve: str = CVE) -> str:
    fingerprint = portal_package_fingerprint("container", OPENSSL, cve)
    assert fingerprint is not None
    return fingerprint


def rule_1(cve: str = CVE) -> str:
    return package_fingerprint("container", "purl", "pkg:rpm/rocky/openssl@3.0.7-24.el9", cve)


@pytest.fixture
def rule_1_world(world: World) -> tuple[World, uuid.UUID, uuid.UUID]:
    """An upload stored under rule 1, then a portal scan of the same image."""
    run_id = upload_rocky(world.project.id)
    assert to_rule_1(world.s, world.project.id) == 2  # the two openssl rows
    scan_id = world.rocky_scan()
    to_rule_1(world.s, world.project.id)
    return world, run_id, scan_id


# ---------------------------------------------------------------------------
# The merge
# ---------------------------------------------------------------------------


def test_an_upload_and_a_portal_scan_of_an_rpm_meet_on_the_upload_row(
    rule_1_world: tuple[World, uuid.UUID, uuid.UUID],
) -> None:
    world, run_id, scan_id = rule_1_world
    upload_row = at(world.s, world.project.id, rule_1())
    portal_row = at(world.s, world.project.id, rule_2())
    assert upload_row is not None and portal_row is not None
    assert upload_row.observed_by == ["sarif"] and portal_row.observed_by == ["portal"]
    upload_id, portal_id = upload_row.id, portal_row.id
    portal_links = [vf for vf, f in links(world.s, scan_id).items() if f == portal_id]
    assert portal_links
    rows_before = len(findings(world.s, world.project.id))

    outcome = recompute(world.s, world.project.id)

    assert (outcome.merged, outcome.conflicts) == (2, 0)  # CVE-2024-12797, CVE-2025-15467
    assert outcome.changed == 4  # two upload rows moved, two portal rows merged away
    shared = at(world.s, world.project.id, rule_2())
    assert shared is not None and shared.id == upload_id
    assert shared.observed_by == ["sarif", "portal"]
    assert shared.package_purl == OPENSSL
    assert shared.fingerprint_version == PACKAGE_FINGERPRINT_VERSION
    assert shared.portal_last_seen_scan_id == scan_id
    assert shared.last_seen_run_id == run_id and shared.seen_run_count == 1
    assert at(world.s, world.project.id, rule_1()) is None
    assert world.s.get(SecurityFinding, portal_id) is None
    after = links(world.s, scan_id)
    assert all(after[vf] == upload_id for vf in portal_links)
    assert len(findings(world.s, world.project.id)) == rows_before - 2
    # The occurrences carry the new fingerprint of their finding.
    world.s.expire_all()
    results = (
        world.s.execute(
            select(SecurityCheckResult).where(SecurityCheckResult.finding_id == upload_id)
        )
        .scalars()
        .all()
    )
    assert results and {r.fingerprint for r in results} == {rule_2()}
    assert {r.fingerprint_version for r in results} == {PACKAGE_FINGERPRINT_VERSION}
    # Nothing left under rule 1 in the pair.
    assert not backfill.pair_pending(world.s, world.project.id, "container")
    assert all(
        f.fingerprint_version == PACKAGE_FINGERPRINT_VERSION
        for f in findings(world.s, world.project.id).values()
    )
    # Audit: the merge on the survivor, the deletion, the moved fingerprint.
    rows = audits(world.s, [upload_id, portal_id])
    events = {(r.action, (r.diff or {}).get("event")) for r in rows}
    assert ("delete", "merged_into") in events
    assert ("update", "merged") in events
    assert ("update", "fingerprint_changed") in events
    merged = [r for r in rows if (r.diff or {}).get("event") == "merged"]
    assert (merged[0].diff or {})["merged_finding_id"] == str(portal_id)


def test_a_merge_leaves_the_pair_owing_its_priorities(
    rule_1_world: tuple[World, uuid.UUID, uuid.UUID], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unit 4-23: a merged finding reads another row's snapshot facts, so its
    stored tier is from before. A pass that changes nothing asks nothing."""
    from services import finding_priority_store, priority_debt

    asked: list[dict[str, Any]] = []
    monkeypatch.setattr(finding_priority_store, "request_recompute", lambda **kw: asked.append(kw))
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    world, _, _ = rule_1_world

    def settle() -> None:
        debt = priority_debt.read(world.s, world.project.id, "container")
        priority_debt.settle(world.s, world.project.id, "container", debt)
        world.s.commit()

    settle()
    world.s.commit()
    backfill._recompute_one(world.project.id, "container")
    assert not priority_debt.read(world.s, world.project.id, "container").settled
    assert "identity_recompute" in [c["cause"] for c in asked]
    settle()
    asked.clear()
    backfill._recompute_one(world.project.id, "container")
    assert priority_debt.read(world.s, world.project.id, "container").settled
    assert asked == []


def test_a_second_pass_changes_nothing(rule_1_world: tuple[World, uuid.UUID, uuid.UUID]) -> None:
    world, _, scan_id = rule_1_world
    recompute(world.s, world.project.id)
    before = {
        i: (f.fingerprint, f.observed_by, f.updated_at)
        for i, f in findings(world.s, world.project.id).items()
    }
    linked = links(world.s, scan_id)
    audit_count = len(audits(world.s, list(before)))

    again = recompute(world.s, world.project.id)

    assert again.as_dict() == backfill.PairRecompute().as_dict()
    after = {
        i: (f.fingerprint, f.observed_by, f.updated_at)
        for i, f in findings(world.s, world.project.id).items()
    }
    assert after == before
    assert links(world.s, scan_id) == linked
    assert len(audits(world.s, list(before))) == audit_count


def test_the_judged_upload_row_keeps_its_state_and_audit_history(
    rule_1_world: tuple[World, uuid.UUID, uuid.UUID],
) -> None:
    world, _, _ = rule_1_world
    upload_row = at(world.s, world.project.id, rule_1())
    assert upload_row is not None
    upload_id = upload_row.id
    judged_at = datetime(2026, 12, 1, tzinfo=UTC)
    world.s.execute(
        update(SecurityFinding)
        .where(SecurityFinding.id == upload_id)
        .values(
            status="exploitable",
            analysis_justification="reachable in the login path",
            analyzed_at=judged_at,
            first_detected_at=judged_at,
            reopened_count=1,
        )
    )
    world.s.add(
        AuditLog(
            action="update",
            target_table="security_findings",
            target_id=str(upload_id),
            request_id="before-the-recompute",
            diff={"status": "exploitable"},
        )
    )
    world.s.commit()
    history_before = [r.id for r in audits(world.s, [upload_id])]
    assert len(history_before) >= 2  # the ingest's judgment and the row above

    recompute(world.s, world.project.id)

    shared = at(world.s, world.project.id, rule_2())
    assert shared is not None and shared.id == upload_id
    assert (shared.status, shared.analysis_justification) == (
        "exploitable",
        "reachable in the login path",
    )
    assert (shared.analyzed_at, shared.first_detected_at, shared.reopened_count) == (
        judged_at,
        judged_at,
        1,
    )
    history = [r.id for r in audits(world.s, [upload_id])]
    # Every row written under the survivor's id is still there, then the merge.
    assert history[: len(history_before)] == history_before
    assert len(history) > len(history_before)


def conflict_audits(session: Session, project_id: uuid.UUID) -> list[AuditLog]:
    session.expire_all()
    return list(
        session.execute(
            select(AuditLog).where(
                AuditLog.diff["event"].astext == backfill.CONFLICT_EVENT,
                AuditLog.diff["project_id"].astext == str(project_id),
            )
        ).scalars()
    )


def test_two_anchored_rows_are_never_merged_and_the_rest_moves(
    rule_1_world: tuple[World, uuid.UUID, uuid.UUID], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A portal row with a verdict of its own meets the upload row: neither
    may go. The pair's other group still merges, the conflicting rows keep
    their fingerprints and are done, and the conflict is reported once."""
    world, _, _ = rule_1_world
    portal_row = at(world.s, world.project.id, rule_2())
    upload_row = at(world.s, world.project.id, rule_1())
    other_upload = at(world.s, world.project.id, rule_1("CVE-2025-15467"))
    assert portal_row is not None and upload_row is not None and other_upload is not None
    world.s.execute(
        update(SecurityFinding)
        .where(SecurityFinding.id == portal_row.id)
        .values(verdict_status="not_affected", analysis_state="not_affected")
    )
    world.s.commit()
    from scripts.sca_identity_backfill import main

    with sync_session_scope() as session:
        open_before = backfill.open_conflicts(session)

    outcome = recompute(world.s, world.project.id)

    assert (outcome.conflicts, outcome.merged) == (1, 1)
    # The conflicting rows keep their fingerprints.
    assert at(world.s, world.project.id, rule_1()) is not None
    kept = at(world.s, world.project.id, rule_2())
    assert kept is not None and kept.id == portal_row.id
    # The other group moved and merged.
    moved = at(world.s, world.project.id, rule_2("CVE-2025-15467"))
    assert moved is not None and moved.id == other_upload.id
    assert moved.observed_by == ["sarif", "portal"]
    # Done: nothing of the pair is pending any more.
    assert not backfill.pair_pending(world.s, world.project.id, "container")
    assert all(
        f.fingerprint_version == PACKAGE_FINGERPRINT_VERSION
        for f in findings(world.s, world.project.id).values()
    )
    conflict = conflict_audits(world.s, world.project.id)
    assert len(conflict) == 1
    assert set((conflict[0].diff or {})["finding_ids"]) == {str(portal_row.id), str(upload_row.id)}
    with sync_session_scope() as session:
        assert backfill.open_conflicts(session) == open_before + 1
    assert main(["--check"]) == 1

    # A second pass and a second upload recompute nothing and write no audit.
    calls: list[Any] = []
    real = backfill.recompute_pair

    def counting(*args: Any, **kwargs: Any) -> Any:
        calls.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr(backfill, "recompute_pair", counting)
    ids = [portal_row.id, upload_row.id, other_upload.id]

    def recompute_audits() -> int:
        return sum(
            1 for r in audits(world.s, ids) if (r.diff or {}).get("reason") == backfill.AUDIT_REASON
        )

    audit_count = recompute_audits()
    assert audit_count > 0
    backfill.run_backfill()
    upload_rocky(world.project.id)
    assert [c for c in calls if c[1] == world.project.id] == []
    assert len(conflict_audits(world.s, world.project.id)) == 1
    assert recompute_audits() == audit_count
    # The conflict closes when one of its rows goes.
    world.s.execute(
        update(VulnerabilityFinding)
        .where(VulnerabilityFinding.security_finding_id == portal_row.id)
        .values(security_finding_id=None)
    )
    world.s.execute(sa.delete(SecurityFinding).where(SecurityFinding.id == portal_row.id))
    world.s.commit()
    with sync_session_scope() as session:
        assert backfill.open_conflicts(session) == open_before


@pytest.mark.parametrize("ids", [None, "text", [], {}, ["OPEN", "not-a-uuid"], ["OPEN", None]])
def test_a_conflict_row_without_usable_ids_counts_nothing(world: World, ids: Any) -> None:
    upload_rocky(world.project.id)
    row_id = next(iter(findings(world.s, world.project.id)))
    with sync_session_scope() as session:
        before = backfill.open_conflicts(session)

    def conflict(finding_ids: Any) -> None:
        world.s.add(
            AuditLog(
                action="update",
                target_table="security_findings",
                target_id=str(row_id),
                diff={
                    "reason": backfill.AUDIT_REASON,
                    "event": backfill.CONFLICT_EVENT,
                    "project_id": str(world.project.id),
                    "check_type": "container",
                    "finding_ids": finding_ids,
                },
            )
        )
        world.s.commit()

    conflict([str(row_id) if i == "OPEN" else i for i in ids] if isinstance(ids, list) else ids)
    # A usable row beside it still counts.
    conflict([str(row_id)])
    with sync_session_scope() as session:
        assert backfill.open_conflicts(session) == before + 1


def test_two_upload_rows_rule_1_kept_apart_are_a_conflict(world: World) -> None:
    """``bash@5.1?epoch=1`` and ``bash@1:5.1`` are two rows under rule 1 and
    one value under rule 2; both are upload rows, so neither goes."""
    cve = "CVE-2026-0300"
    rows = {}
    for raw in ("pkg:rpm/rocky/bash@5.1?epoch=1", "pkg:rpm/rocky/bash@1:5.1"):
        legacy = normalize_purl_v1(raw)
        assert legacy is not None
        finding = SecurityFinding(
            project_id=world.project.id,
            check_type="container",
            fingerprint=package_fingerprint("container", "purl", legacy[0], cve),
            fingerprint_version=1,
            rule_id=f"{cve}-bash",
            package_purl=legacy[0],
            vulnerability_ref=cve,
            raw_inputs={"purl": raw},
            fingerprint_basis="package",
            severity="high",
            first_seen_at=sa.func.now(),
            last_seen_at=sa.func.now(),
        )
        world.s.add(finding)
        world.s.flush()
        rows[raw] = (finding.id, finding.fingerprint)
    world.s.commit()
    assert len({fp for _, fp in rows.values()}) == 2

    outcome = recompute(world.s, world.project.id)

    assert (outcome.conflicts, outcome.merged) == (1, 0)
    world.s.expire_all()
    for finding_id, fingerprint in rows.values():
        row = world.s.get(SecurityFinding, finding_id)
        assert row is not None and row.fingerprint == fingerprint
        assert row.fingerprint_version == PACKAGE_FINGERPRINT_VERSION
    assert len(conflict_audits(world.s, world.project.id)) == 1


def test_a_portal_only_row_with_nothing_but_observations_is_not_anchored(
    rule_1_world: tuple[World, uuid.UUID, uuid.UUID],
) -> None:
    """The condition the merge reads, row by row: the upload row is anchored
    (an upload saw it), the portal row is not until it carries a verdict."""
    world, _, _ = rule_1_world
    upload_row = at(world.s, world.project.id, rule_1())
    portal_row = at(world.s, world.project.id, rule_2())
    assert upload_row is not None and portal_row is not None

    def anchored(finding_id: uuid.UUID) -> bool:
        return bool(
            world.s.execute(
                select(backfill._anchored_condition()).where(SecurityFinding.id == finding_id)
            ).scalar_one()
        )

    assert anchored(upload_row.id) and not anchored(portal_row.id)
    world.s.execute(
        update(SecurityFinding)
        .where(SecurityFinding.id == portal_row.id)
        .values(assignee_user_id=None, committed_due_on=datetime(2027, 1, 1).date())
    )
    world.s.commit()
    assert anchored(portal_row.id)


# ---------------------------------------------------------------------------
# Portal identities rule 1 merged
# ---------------------------------------------------------------------------


def _slash_scan(world: World) -> tuple[uuid.UUID, dict[str, uuid.UUID]]:
    """A source scan of two npm packages rule 1 could not tell apart:
    ``a%2Fb`` (one name with a slash) and ``a/b`` (namespace and name)."""
    cve = "CVE-2026-0203"
    vuln = world.s.execute(
        select(Vulnerability.id).where(Vulnerability.external_id == cve)
    ).scalar_one_or_none()
    if vuln is None:
        world.s.execute(
            sa.insert(Vulnerability).values(external_id=cve, source="trivy", severity="high")
        )
        vuln = world.s.execute(
            select(Vulnerability.id).where(Vulnerability.external_id == cve)
        ).scalar_one()
    scan_id = world.scan("source")
    rows: dict[str, uuid.UUID] = {}
    for base, purl in (
        ("pkg:npm/a%2Fb", "pkg:npm/a%2Fb@1.0.0"),
        ("pkg:npm/a/b", "pkg:npm/a/b@1.0.0"),
    ):
        component = _get_or_create_component(world.s, purl=base, name="b", package_type="npm")
        cv = _get_or_create_component_version(
            world.s, component=component, version="1.0.0", purl_with_version=purl
        )
        world.s.add(ScanComponent(scan_id=scan_id, component_version_id=cv.id))
        finding = VulnerabilityFinding(
            scan_id=scan_id,
            component_version_id=cv.id,
            vulnerability_id=vuln,
            analysis_response={},
        )
        world.s.add(finding)
        world.s.flush()
        rows[purl] = finding.id
    world.s.commit()
    assert link_scan_findings(world.s, scan_uuid=scan_id).status == "linked"
    world.s.commit()
    return scan_id, rows


def _rule_1_merged(world: World, *, keep_other: bool) -> tuple[uuid.UUID, dict[str, Any]]:
    """The slash scan as the 2b-02 link stored it: both snapshot rows on one
    identity in the rule 1 form. ``keep_other`` keeps the a%2Fb identity row
    (linked to nothing), so the split has a row to point at."""
    scan_id, rows = _slash_scan(world)
    cve = "CVE-2026-0203"
    split = {purl: portal_package_fingerprint("sca", purl, cve) for purl in rows}
    assert len(set(split.values())) == 2
    merged_purl = "pkg:npm/a/b@1.0.0"
    keep = at(world.s, world.project.id, split[merged_purl])
    other = at(world.s, world.project.id, split["pkg:npm/a%2Fb@1.0.0"])
    assert keep is not None and other is not None
    world.s.execute(
        update(VulnerabilityFinding)
        .where(VulnerabilityFinding.scan_id == scan_id)
        .values(security_finding_id=keep.id)
    )
    if keep_other:
        world.s.execute(
            update(SecurityFinding)
            .where(SecurityFinding.id == other.id)
            .values(fingerprint_version=PACKAGE_FINGERPRINT_VERSION)
        )
    else:
        world.s.execute(sa.delete(SecurityFinding).where(SecurityFinding.id == other.id))
    # Rule 1 wrote a/b and a%2Fb@1.0.0 alike, and so does rule 2 for a/b.
    world.s.execute(
        update(SecurityFinding)
        .where(SecurityFinding.id == keep.id)
        .values(fingerprint=package_fingerprint("sca", "purl", merged_purl, cve))
        .values(fingerprint_version=1)
    )
    world.s.commit()
    legacy = normalize_purl_v1("pkg:npm/a%2Fb@1.0.0")
    assert legacy is not None and legacy[0] == merged_purl
    return scan_id, {"rows": rows, "split": split, "keep": keep.id, "other": other.id}


def _assert_split(world: World, scan_id: uuid.UUID, case: dict[str, Any]) -> None:
    linked = links(world.s, scan_id)
    for purl, snapshot_id in case["rows"].items():
        identity = world.s.get(SecurityFinding, linked[snapshot_id])
        assert identity is not None and identity.fingerprint == case["split"][purl], purl
    assert linked[case["rows"]["pkg:npm/a/b@1.0.0"]] == case["keep"]


def test_a_split_into_a_new_identity_is_linked_by_the_beat(world: World) -> None:
    scan_id, case = _rule_1_merged(world, keep_other=False)

    outcome = recompute(world.s, world.project.id, "sca")

    assert (outcome.relinked_scans, outcome.deferred_scans, outcome.conflicts) == (1, 0, 0)
    _assert_split(world, scan_id, case)


def test_an_upload_never_links_a_scan_under_its_lock(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The upload path points changed rows only; a split that needs a new
    identity row goes to the link task after the commit."""
    from tasks import sca_identity_link as task_mod

    scan_id, case = _rule_1_merged(world, keep_other=False)
    sent: list[uuid.UUID] = []
    monkeypatch.setattr(task_mod, "enqueue_link", sent.append)

    def refused(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("a whole scan linked under the upload's lock")

    monkeypatch.setattr(backfill, "link_scan_findings", refused)
    acquire_judgment_lock(world.s, world.project.id, "sca")
    audit = AuditBatch(None)
    outcome = backfill.recompute_pair(
        world.s, world.project.id, "sca", audit, link_scans_here=False
    )
    audit.flush(world.s)
    assert sent == []  # only after the commit
    world.s.commit()
    assert (outcome.relinked_scans, outcome.deferred_scans) == (0, 1)
    assert sent == [scan_id]
    monkeypatch.undo()
    task_mod.run_link(scan_id)
    _assert_split(world, scan_id, case)


def test_a_split_onto_an_existing_identity_moves_only_the_changed_row(world: World) -> None:
    scan_id, case = _rule_1_merged(world, keep_other=True)
    before = links(world.s, scan_id)

    outcome = recompute(world.s, world.project.id, "sca")

    assert (outcome.relinked_rows, outcome.relinked_scans, outcome.deferred_scans) == (1, 0, 0)
    _assert_split(world, scan_id, case)
    after = links(world.s, scan_id)
    changed = {vf for vf in after if after[vf] != before[vf]}
    assert changed == {case["rows"]["pkg:npm/a%2Fb@1.0.0"]}
    assert after[case["rows"]["pkg:npm/a%2Fb@1.0.0"]] == case["other"]


# ---------------------------------------------------------------------------
# An upload into a pair still under rule 1
# ---------------------------------------------------------------------------


def test_an_upload_moves_its_pair_first_and_meets_the_old_rows(world: World) -> None:
    run_id = upload_rocky(world.project.id)
    to_rule_1(world.s, world.project.id)
    old = at(world.s, world.project.id, rule_1())
    assert old is not None
    count = len(findings(world.s, world.project.id))

    second = upload_rocky(world.project.id)

    row = at(world.s, world.project.id, rule_2())
    assert row is not None and row.id == old.id
    assert row.seen_run_count == 2 and row.last_seen_run_id == second != run_id
    assert len(findings(world.s, world.project.id)) == count
    assert not backfill.pair_pending(world.s, world.project.id, "container")


# ---------------------------------------------------------------------------
# Tenancy
# ---------------------------------------------------------------------------


def test_another_project_with_the_same_rows_is_left_alone(world: World) -> None:
    upload_rocky(world.project.id)
    upload_rocky(world.other.id)
    to_rule_1(world.s, world.project.id)
    to_rule_1(world.s, world.other.id)
    world.rocky_scan()
    world.rocky_scan(world.other)
    to_rule_1(world.s, world.project.id)
    to_rule_1(world.s, world.other.id)
    others = {
        i: (f.fingerprint, f.fingerprint_version, f.observed_by)
        for i, f in findings(world.s, world.other.id).items()
    }

    outcome = recompute(world.s, world.project.id)

    assert outcome.merged == 2
    assert {
        i: (f.fingerprint, f.fingerprint_version, f.observed_by)
        for i, f in findings(world.s, world.other.id).items()
    } == others


def test_the_database_refuses_a_merge_across_projects(world: World) -> None:
    """The trigger behind the query's project condition (0110)."""
    upload_rocky(world.project.id)
    scan_id = world.rocky_scan(world.other)
    foreign = next(iter(findings(world.s, world.project.id)))
    with pytest.raises(DBAPIError):
        world.s.execute(
            update(VulnerabilityFinding)
            .where(VulnerabilityFinding.scan_id == scan_id)
            .values(security_finding_id=foreign)
        )
        world.s.flush()
    world.s.rollback()


# ---------------------------------------------------------------------------
# The link backfill
# ---------------------------------------------------------------------------


def _unlink(session: Session, scan_id: uuid.UUID) -> None:
    session.execute(
        update(VulnerabilityFinding)
        .where(VulnerabilityFinding.scan_id == scan_id)
        .values(security_finding_id=None)
    )
    session.commit()


def test_the_backfill_links_what_a_save_left_with_the_scan_time(world: World) -> None:
    older = world.rocky_scan(minutes_ago=120)
    newer = world.rocky_scan(minutes_ago=5)
    _unlink(world.s, older)
    identity = at(world.s, world.project.id, rule_2())
    assert identity is not None and identity.portal_last_seen_scan_id == newer
    seen_at = identity.portal_last_seen_at
    assert any(f is None for f in links(world.s, older).values())

    summary = backfill.run_backfill()

    assert summary.failed == 0
    assert all(f is not None for f in links(world.s, older).values())
    # The older scan does not become the row's last portal observation.
    identity = at(world.s, world.project.id, rule_2())
    assert identity is not None
    assert identity.portal_last_seen_scan_id == newer
    assert identity.portal_last_seen_at == seen_at
    with sync_session_scope() as session:
        assert backfill.unlinked_scans(session, limit=1000).count(older) == 0
    again = backfill.run_backfill()
    assert older not in again._attempted_scans


def test_a_row_first_seen_by_the_backfill_is_first_seen_at_its_scan(world: World) -> None:
    scan_id = world.rocky_scan(minutes_ago=600)
    _unlink(world.s, scan_id)
    world.s.execute(
        sa.delete(SecurityFinding).where(SecurityFinding.project_id == world.project.id)
    )
    world.s.commit()
    completed = world.s.execute(
        sa.text("SELECT completed_at FROM scans WHERE id = :s"), {"s": scan_id}
    ).scalar_one()

    backfill.run_backfill()

    identity = at(world.s, world.project.id, rule_2())
    assert identity is not None
    assert identity.first_seen_at == completed
    assert identity.portal_last_seen_at == completed
    assert identity.portal_last_seen_scan_id == scan_id


def test_a_busy_pair_waits_for_the_next_pass(world: World, sync_session: Session) -> None:
    upload_rocky(world.project.id)
    to_rule_1(world.s, world.project.id)
    with sync_session_scope() as holder:
        acquire_judgment_lock(holder, world.project.id, "container")
        summary = backfill.run_backfill()
        assert summary.busy >= 1
        assert backfill.pair_pending(world.s, world.project.id, "container")
        holder.rollback()
    summary = backfill.run_backfill()
    assert not backfill.pair_pending(world.s, world.project.id, "container")


def test_the_task_and_the_script_finish_the_work(world: World) -> None:
    from scripts.sca_identity_backfill import main
    from tasks.sca_identity_backfill import sca_identity_backfill_task

    upload_rocky(world.project.id)
    to_rule_1(world.s, world.project.id)
    scan_id = world.rocky_scan()
    _unlink(world.s, scan_id)
    summary = sca_identity_backfill_task.apply().get()
    assert summary["failed"] == 0 and summary["pairs_recomputed"] >= 1
    assert all(f is not None for f in links(world.s, scan_id).values())
    assert not backfill.pair_pending(world.s, world.project.id, "container")
    # The exit code says whether anything is left in the whole database (other
    # tests share it).
    with sync_session_scope() as session:
        left = any(backfill.remaining(session).values())
    assert main(["--check"]) == (1 if left else 0)


# ---------------------------------------------------------------------------
# The FKs a merge handles
# ---------------------------------------------------------------------------


def test_every_fk_into_findings_is_placed(sync_session: Session) -> None:
    names = set(
        sync_session.execute(
            sa.text(
                "SELECT conname FROM pg_constraint "
                "WHERE contype = 'f' AND confrelid = 'security_findings'::regclass "
                "AND conrelid <> 'security_findings'::regclass"
            )
        ).scalars()
    )
    assert names == backfill.MERGE_MOVED_FOREIGN_KEYS | backfill.MERGE_BLOCKING_FOREIGN_KEYS
    assert not backfill.MERGE_MOVED_FOREIGN_KEYS & backfill.MERGE_BLOCKING_FOREIGN_KEYS


def test_counted_rows_are_the_pairs_rows(world: World) -> None:
    upload_rocky(world.project.id)
    to_rule_1(world.s, world.project.id)
    total = world.s.execute(
        select(func.count()).where(
            SecurityFinding.project_id == world.project.id,
            SecurityFinding.check_type == "container",
        )
    ).scalar_one()
    outcome = recompute(world.s, world.project.id)
    assert outcome.rows == total
    assert outcome.changed == 2 and outcome.merged == 0


# ---------------------------------------------------------------------------
# Security re-review of 2b-03
# ---------------------------------------------------------------------------


def test_no_audit_row_keeps_a_credential_rule_1_stored(world: World) -> None:
    """Rule 1 stored a one-slash URL's userinfo in ``package_purl``
    (``https://`` collapsed by the path split). The recompute moves the row
    and writes the old and new purl into an audit row, which is kept and
    exported: neither may carry the token."""
    received = "pkg:generic/https://user:tok@host.example/x@1"
    stored = normalize_purl_v1(received)
    assert stored is not None and "tok" in stored[0]  # the case is real
    cve = "CVE-2026-0310"
    finding = SecurityFinding(
        project_id=world.project.id,
        check_type="sca",
        fingerprint=package_fingerprint("sca", "purl", stored[0], cve),
        fingerprint_version=1,
        rule_id=f"{cve}-x",
        package_purl=stored[0],
        vulnerability_ref=cve,
        raw_inputs={"purl": scrub_purl_input(received)},
        fingerprint_basis="package",
        severity="high",
        first_seen_at=sa.func.now(),
        last_seen_at=sa.func.now(),
    )
    world.s.add(finding)
    world.s.commit()

    outcome = recompute(world.s, world.project.id, "sca")

    assert outcome.changed == 1
    world.s.expire_all()
    moved = world.s.get(SecurityFinding, finding.id)
    assert moved is not None and moved.package_purl is not None
    assert "tok" not in moved.package_purl
    written = audits(world.s, [finding.id])
    changed = [r for r in written if (r.diff or {}).get("event") == "fingerprint_changed"]
    assert len(changed) == 1
    assert (changed[0].diff or {}).get("previous_package_purl")
    for row in written:
        assert "tok" not in json.dumps(row.diff), row.diff


def test_rows_left_to_a_link_task_that_never_runs_are_linked_by_the_next_pass(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tasks import sca_identity_link as task_mod

    scan_id, case = _rule_1_merged(world, keep_other=False)

    def broker_down(_scan_id: uuid.UUID) -> None:
        raise ConnectionError("broker down")

    monkeypatch.setattr(task_mod, "enqueue_link", broker_down)
    acquire_judgment_lock(world.s, world.project.id, "sca")
    audit = AuditBatch(None)
    outcome = backfill.recompute_pair(
        world.s, world.project.id, "sca", audit, link_scans_here=False
    )
    audit.flush(world.s)
    world.s.commit()
    assert outcome.deferred_scans == 1
    assert not backfill.pair_pending(world.s, world.project.id, "sca")
    # Handed to the task: unlinked, not left on the old identity.
    linked = links(world.s, scan_id)
    assert linked[case["rows"]["pkg:npm/a%2Fb@1.0.0"]] is None
    assert linked[case["rows"]["pkg:npm/a/b@1.0.0"]] == case["keep"]

    summary = backfill.run_backfill()

    assert summary.failed == 0
    _assert_split(world, scan_id, case)
