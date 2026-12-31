# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-10: retention and stored gate verdicts, against real Postgres.

* The scan retention's two reclaim steps (superseded, and aged including
  the 4-06 retirement of older pinned commits) leave alone a scan a head
  verdict inside the repost window names; a demoted verdict or one past the
  window does not protect it.
* The security check retention keeps the content and the row of a run a
  head verdict inside the window names.
* With no verdict rows both sweeps remove the same scans and runs as the
  pinned case removes besides the pinned ones (the table being empty changes
  nothing).
* The verdict prune removes rows older than the audit log retention (a head
  only once also past the repost window), writes an audit row for each, and
  keeps young rows, heads inside the window, and every row with retention 0.
* A sweep and a verdict write racing for the same scan or run, in both
  orders: the evidence a committed verdict names is never removed.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import AuditLog, GateVerdict, Organization, Project, Scan, Team
from services import gate_verdict_retention
from tasks.gate_verdict_retention import gate_verdict_retention_task
from tasks.scan_retention import _reclaim_aged, _reclaim_superseded
from tasks.security_check_retention import security_check_retention_task
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_team
from tests._security_check_ingest import get_run, ingest_run, results_of, seed_upload, set_run
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

SHA = hashlib.sha1(b"4-10 retention").hexdigest()
NAME = "bomlens-portal/app"
DOCUMENT = (fx.FIXTURES / fx.SEMGREP).read_bytes()


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "security-checks").mkdir()
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_CHECK_RESULT_RETENTION_DAYS", "7")
    monkeypatch.setenv("SECURITY_CHECK_RESULT_KEEP_RUNS", "2")
    monkeypatch.setenv("SECURITY_CHECK_RUN_RETENTION_DAYS", "30")
    monkeypatch.setenv("SECURITY_CHECK_TARGET_RETIRE_DAYS", "90")
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    monkeypatch.setenv("GATE_VERDICT_REPOST_WINDOW_DAYS", "30")
    monkeypatch.setenv("AUDIT_LOG_RETENTION_DAYS", "90")


def ago(days: float) -> datetime:
    return datetime.now(tz=UTC) - timedelta(days=days)


def verdict(
    session: Session,
    project_id: uuid.UUID,
    *,
    scan_id: uuid.UUID | None = None,
    run_ids: list[uuid.UUID] | None = None,
    is_head: bool = True,
    days: float = 1,
    commit_sha: str = SHA,
    window_days: float | None = None,
    other_scan_id: uuid.UUID | None = None,
) -> uuid.UUID:
    """A verdict row written directly, created ``days`` ago; its window was
    carried from ``window_days`` ago when given."""
    row = GateVerdict(
        project_id=project_id,
        commit_sha=commit_sha,
        status_name=NAME,
        is_head=is_head,
        checks=[],
        overall="fail",
        target_state="failure",
        evidence_scan_id=scan_id,
        evidence_run_ids=run_ids or [],
        asked_refs=(
            None
            if other_scan_id is None
            else [
                {"ref": None, "scan_id": None if scan_id is None else str(scan_id)},
                {"ref": "refs/heads/other", "scan_id": str(other_scan_id)},
            ]
        ),
    )
    session.add(row)
    session.flush()
    session.execute(
        update(GateVerdict)
        .where(GateVerdict.id == row.id)
        .values(
            created_at=ago(days),
            window_started_at=None if window_days is None else ago(window_days),
        )
    )
    session.commit()
    return row.id


# ---------------------------------------------------------------------------
# Scan retention
# ---------------------------------------------------------------------------


def _seed_project(session: Session) -> tuple[uuid.UUID, uuid.UUID]:
    suffix = uuid.uuid4().hex[:8]
    org = Organization(name=f"Org {suffix}", slug=f"org-{suffix}")
    session.add(org)
    session.flush()
    team = Team(organization_id=org.id, name=f"Team {suffix}", slug=f"team-{suffix}")
    session.add(team)
    session.flush()
    project = Project(team_id=team.id, name=f"Proj {suffix}", slug=f"proj-{suffix}")
    session.add(project)
    session.flush()
    session.commit()
    return project.id, team.id


def _scan(session: Session, project_id: uuid.UUID, **values: Any) -> uuid.UUID:
    created_at = values.pop("created_at", None)
    scan = Scan(
        project_id=project_id,
        kind="source",
        status=values.pop("status", "succeeded"),
        progress_percent=100,
        scan_metadata={},
        **values,
    )
    session.add(scan)
    session.flush()
    if created_at is not None:
        scan.created_at = created_at
        session.flush()
    session.commit()
    return scan.id


def _exists(session: Session, scan_id: uuid.UUID) -> bool:
    session.expire_all()
    return session.execute(select(Scan.id).where(Scan.id == scan_id)).first() is not None


def test_the_scans_of_every_ref_a_live_head_was_asked_for_are_kept(
    sync_session: Session,
) -> None:
    """Whichever of them its result is of."""
    pid, _ = _seed_project(sync_session)
    now = datetime.now(tz=UTC)
    aged = {"ref": "main", "superseded_at": now - timedelta(days=30)}
    result, other, demoted, stale = (_scan(sync_session, pid, **aged) for _ in range(4))
    _scan(sync_session, pid, ref="main")  # the current scan
    verdict(sync_session, pid, scan_id=result, other_scan_id=other)
    verdict(sync_session, pid, other_scan_id=demoted, is_head=False, commit_sha="b" * 40)
    verdict(sync_session, pid, other_scan_id=stale, days=31, commit_sha="c" * 40)

    _reclaim_superseded(sync_session, now=now, grace_days=7)

    kept = [_exists(sync_session, scan_id) for scan_id in (result, other, demoted, stale)]
    assert kept == [True, True, False, False]


def test_superseded_scans_a_live_head_stands_on_are_kept(sync_session: Session) -> None:
    pid, _ = _seed_project(sync_session)
    now = datetime.now(tz=UTC)
    old = now - timedelta(days=30)
    pinned = _scan(sync_session, pid, ref="main", superseded_at=old)
    demoted = _scan(sync_session, pid, ref="main", superseded_at=old)
    stale_head = _scan(sync_session, pid, ref="main", superseded_at=old)
    plain = _scan(sync_session, pid, ref="main", superseded_at=old)
    _scan(sync_session, pid, ref="main")  # the current scan
    verdict(sync_session, pid, scan_id=pinned, days=1)
    verdict(sync_session, pid, scan_id=demoted, is_head=False, days=1, commit_sha="b" * 40)
    verdict(sync_session, pid, scan_id=stale_head, days=31, commit_sha="c" * 40)

    reclaimed = _reclaim_superseded(sync_session, now=now, grace_days=7)

    assert reclaimed >= 3
    assert _exists(sync_session, pinned)
    for gone in (demoted, stale_head, plain):
        assert not _exists(sync_session, gone)
    # The verdicts whose scan went keep their state.
    states = sync_session.execute(
        select(GateVerdict.evidence_scan_id, GateVerdict.target_state).where(
            GateVerdict.project_id == pid
        )
    ).all()
    assert sorted((s is not None, t) for s, t in states) == [
        (False, "failure"),
        (False, "failure"),
        (True, "failure"),
    ]


def test_aged_scans_and_older_pinned_commits_a_live_head_stands_on_are_kept(
    sync_session: Session,
) -> None:
    pid, _ = _seed_project(sync_session)
    now = datetime.now(tz=UTC)
    old = now - timedelta(days=400)
    sha_old, sha_new = "1" * 40, "2" * 40
    # 4-06: pinned scans of an older commit of a ref, not the ref's current
    # result, are retired by the aged sweep.
    older_commit = _scan(
        sync_session,
        pid,
        ref="main",
        requested_sha=sha_old,
        scanned_sha=sha_old,
        sha_source="pinned",
        created_at=old,
    )
    _scan(
        sync_session,
        pid,
        ref="main",
        requested_sha=sha_new,
        scanned_sha=sha_new,
        ref_tip_sha=sha_new,  # the current scan
        sha_source="pinned",
        created_at=now - timedelta(days=1),
    )
    adhoc_pinned = _scan(sync_session, pid, created_at=old)
    adhoc_plain = _scan(sync_session, pid, created_at=old)
    failed = _scan(sync_session, pid, status="failed", created_at=old)
    verdict(sync_session, pid, scan_id=older_commit, commit_sha=sha_old)
    verdict(sync_session, pid, scan_id=adhoc_pinned, commit_sha="3" * 40)

    reclaimed = _reclaim_aged(sync_session, now=now, keep_last=0, max_age_days=180)

    assert _exists(sync_session, older_commit)
    assert _exists(sync_session, adhoc_pinned)
    assert not _exists(sync_session, adhoc_plain)
    assert not _exists(sync_session, failed)
    # The sweep is global: other tests' scans may go too.
    assert reclaimed >= 2


def test_the_window_decides_how_long_a_head_pins(
    sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid, _ = _seed_project(sync_session)
    now = datetime.now(tz=UTC)
    scan = _scan(sync_session, pid, created_at=now - timedelta(days=400))
    _scan(sync_session, pid)  # the current scan
    verdict(sync_session, pid, scan_id=scan, days=10)
    monkeypatch.setenv("GATE_VERDICT_REPOST_WINDOW_DAYS", "5")

    _reclaim_aged(sync_session, now=now, keep_last=0, max_age_days=180)

    assert not _exists(sync_session, scan)


def test_with_no_verdicts_the_scan_sweeps_remove_what_they_did(sync_session: Session) -> None:
    pid, _ = _seed_project(sync_session)
    now = datetime.now(tz=UTC)
    superseded = [
        _scan(sync_session, pid, ref="main", superseded_at=now - timedelta(days=30))
        for _ in range(2)
    ]
    aged = [_scan(sync_session, pid, created_at=now - timedelta(days=400)) for _ in range(2)]
    _scan(sync_session, pid, ref="main")  # the current scan
    assert (
        sync_session.scalar(
            select(func.count()).select_from(GateVerdict).where(GateVerdict.project_id == pid)
        )
        == 0
    )

    assert _reclaim_superseded(sync_session, now=now, grace_days=7) >= 2
    assert _reclaim_aged(sync_session, now=now, keep_last=0, max_age_days=180) >= 2
    assert not any(_exists(sync_session, s) for s in (*superseded, *aged))


# ---------------------------------------------------------------------------
# Security check retention
# ---------------------------------------------------------------------------


@pytest.fixture
async def project(db_factory: async_sessionmaker[Any]) -> Any:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        return await make_project(session, team=team)


def upload(project_id: uuid.UUID, *, days: float, **columns: Any) -> uuid.UUID:
    run_id = seed_upload(
        project_id,
        DOCUMENT,
        check_type="sast",
        reasons=("not_designated_key",),
        received_at=ago(days),
        **columns,
    )
    ingest_run(run_id)
    assert get_run(run_id).processing_status == "completed"
    return run_id


def exists_run(run_id: uuid.UUID) -> bool:
    from models import SecurityCheckRun

    with sync_session_scope() as session:
        return session.get(SecurityCheckRun, run_id) is not None


def test_runs_a_live_head_stands_on_keep_content_and_row(project: Any) -> None:
    # Content: two newest kept by count; the two older ones lose results.
    content_pinned, content_plain = upload(project.id, days=19), upload(project.id, days=18)
    upload(project.id, days=17)
    upload(project.id, days=16)
    # Rows: older than the 30-day run window.
    row_pinned, row_plain = upload(project.id, days=40), upload(project.id, days=41)
    stale = upload(project.id, days=42)
    with sync_session_scope() as session:
        verdict(session, project.id, run_ids=[content_pinned, row_pinned])
        verdict(session, project.id, run_ids=[stale], days=31, commit_sha="d" * 40)

    security_check_retention_task.apply().get()

    assert results_of(content_pinned)
    assert get_run(content_pinned).document_path is not None
    assert get_run(content_pinned).content_pruned_at is None
    assert not results_of(content_plain)
    assert get_run(content_plain).content_pruned_at is not None
    assert exists_run(row_pinned) and results_of(row_pinned)
    assert not exists_run(row_plain)
    assert not exists_run(stale)


def test_with_no_verdicts_the_check_sweep_removes_what_it_did(project: Any) -> None:
    old = upload(project.id, days=40)
    failed = seed_upload(project.id, DOCUMENT, check_type="sast", received_at=ago(40))
    set_run(
        failed,
        processing_status="failed",
        processing_failure_code="document_invalid",
        baseline_eligible=False,
        baseline_ineligible_reasons=["processing_failed"],
    )
    young = upload(project.id, days=1)

    security_check_retention_task.apply().get()

    assert not exists_run(old)
    assert not exists_run(failed)
    assert exists_run(young)


# ---------------------------------------------------------------------------
# Verdict rows
# ---------------------------------------------------------------------------


def test_old_verdicts_are_pruned_with_an_audit_row(
    sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Retention 10 days, repost window 30: a head between the two is kept.
    monkeypatch.setenv("AUDIT_LOG_RETENTION_DAYS", "10")
    pid, team_id = _seed_project(sync_session)
    old_demoted = verdict(sync_session, pid, is_head=False, days=20, commit_sha="1" * 40)
    head_in_window = verdict(sync_session, pid, days=20, commit_sha="2" * 40)
    young_demoted = verdict(sync_session, pid, is_head=False, days=5, commit_sha="3" * 40)
    head_past_window = verdict(sync_session, pid, days=31, commit_sha="4" * 40)
    young_head = verdict(sync_session, pid, days=5, commit_sha="5" * 40)

    result = gate_verdict_retention_task.apply().get()

    assert result["status"] == "ran"
    assert result["retention_days"] == 10
    assert result["deleted"] >= 2
    sync_session.expire_all()
    left = set(
        sync_session.execute(select(GateVerdict.id).where(GateVerdict.project_id == pid)).scalars()
    )
    assert left == {head_in_window, young_demoted, young_head}
    head_audit = sync_session.execute(
        select(AuditLog.diff).where(
            AuditLog.target_id == str(head_past_window),
            AuditLog.request_id == gate_verdict_retention.AUDIT_REQUEST_ID,
        )
    ).scalar_one()
    assert head_audit["is_head"] is True
    audit = sync_session.execute(
        select(AuditLog.action, AuditLog.team_id, AuditLog.actor_user_id, AuditLog.diff).where(
            AuditLog.target_table == "gate_verdicts",
            AuditLog.target_id == str(old_demoted),
            AuditLog.request_id == gate_verdict_retention.AUDIT_REQUEST_ID,
        )
    ).one()
    assert audit.action == "delete"
    assert audit.team_id == team_id
    assert audit.actor_user_id is None
    assert audit.diff["reason"] == "retention"
    assert audit.diff["commit_sha"] == "1" * 40
    assert audit.diff["target_state"] == "failure"
    assert audit.diff["is_head"] is False


def test_the_prune_runs_in_batches(sync_session: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    pid, _ = _seed_project(sync_session)
    ids = [
        verdict(sync_session, pid, is_head=False, days=100, commit_sha=f"{i:040x}")
        for i in range(5)
    ]
    monkeypatch.setattr(gate_verdict_retention, "PRUNE_BATCH", 2)

    removed = gate_verdict_retention.prune_old_verdicts(sync_session, retention_days=90)

    assert removed >= 5
    sync_session.expire_all()
    assert not sync_session.execute(select(GateVerdict.id).where(GateVerdict.id.in_(ids))).first()


def test_retention_zero_keeps_every_verdict(sync_session: Session) -> None:
    pid, _ = _seed_project(sync_session)
    row = verdict(sync_session, pid, is_head=False, days=5000)

    assert gate_verdict_retention.prune_old_verdicts(sync_session, retention_days=0) == 0

    assert sync_session.get(GateVerdict, row) is not None


def test_the_prune_reads_the_audit_retention_setting(
    sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid, _ = _seed_project(sync_session)
    row = verdict(sync_session, pid, is_head=False, days=20)
    monkeypatch.setenv("AUDIT_LOG_RETENTION_DAYS", "10")

    gate_verdict_retention.prune_old_verdicts(sync_session)

    sync_session.expire_all()
    assert sync_session.get(GateVerdict, row) is None


def test_a_carried_window_decides_the_pins_and_the_prune(
    sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unit 4-22a: a head written for a change of counts only is new, but its
    window started with an older verdict."""
    pid, _ = _seed_project(sync_session)
    now = datetime.now(tz=UTC)
    old = now - timedelta(days=400)
    inside = _scan(sync_session, pid, ref="main", superseded_at=old)
    outside = _scan(sync_session, pid, ref="main", superseded_at=old)
    _scan(sync_session, pid, ref="main")  # the current scan
    verdict(sync_session, pid, scan_id=inside, days=1, window_days=29)
    verdict(sync_session, pid, scan_id=outside, days=1, window_days=31, commit_sha="b" * 40)
    _reclaim_superseded(sync_session, now=now, grace_days=7)
    assert _exists(sync_session, inside) and not _exists(sync_session, outside)

    # A window longer than the row retention: only a closed head goes.
    monkeypatch.setenv("GATE_VERDICT_REPOST_WINDOW_DAYS", "365")
    kept = verdict(sync_session, pid, days=100, commit_sha="c" * 40)
    carried = verdict(sync_session, pid, days=100, window_days=300, commit_sha="d" * 40)
    closed = verdict(sync_session, pid, days=100, window_days=366, commit_sha="e" * 40)
    gate_verdict_retention.prune_old_verdicts(sync_session)
    left = set(
        sync_session.execute(select(GateVerdict.id).where(GateVerdict.project_id == pid)).scalars()
    )
    assert {kept, carried} <= left and closed not in left
