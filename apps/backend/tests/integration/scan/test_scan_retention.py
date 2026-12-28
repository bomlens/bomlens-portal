"""
Integration tests for DT-style scan retention — retire (Layer 1) + reclaim
(Layer 2) against live Postgres.

Covers the security review findings that drove the BLOCK:
  - ref-keyed retire supersedes prior same-ref succeeds, skips release-labelled
    snapshots, ignores other refs, and is a no-op for ref-less scans;
  - the reaper hard-deletes superseded-past-grace scans AND emits an AuditLog
    row per reclaim (Critical: bulk DELETE must not be audit-silent);
  - neither step removes the project's current scan, also when it became
    current between the read and the DELETE;
  - the keep-last/max-age sweep protects latest_scan_id / release / ref-live
    snapshots and re-asserts them in the DELETE predicate.

These exercise the sync-session code paths (retire runs in the scan finalize
path, the reaper in the beat), so the whole test drives a synchronous Session.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import AuditLog, Organization, Project, Scan, Team
from services import gate_verdict_retention
from services.scan_resolution import latest_succeeded_scan_id, latest_succeeded_scan_select
from services.scan_service import delete_scan
from tasks import scan_retention
from tasks.scan_retention import (
    _reclaim_aged,
    _reclaim_superseded,
    supersede_prior_ref_scans,
    supersede_prior_release_scans,
)
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
    principal_for,
)

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


# ---------------------------------------------------------------------------
# Seed helpers
# ---------------------------------------------------------------------------


def _seed_project(session: Session) -> tuple[uuid.UUID, uuid.UUID]:
    """Create org + team + project; return (project_id, team_id)."""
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
    return project.id, team.id


def _add_scan(
    session: Session,
    *,
    project_id: uuid.UUID,
    status: str = "succeeded",
    ref: str | None = None,
    release: str | None = None,
    created_at: datetime | None = None,
    superseded_at: datetime | None = None,
) -> uuid.UUID:
    metadata: dict[str, object] = {}
    if release is not None:
        metadata["release"] = release
    scan = Scan(
        project_id=project_id,
        kind="source",
        status=status,
        progress_percent=100 if status == "succeeded" else 0,
        scan_metadata=metadata,
        ref=ref,
        superseded_at=superseded_at,
    )
    session.add(scan)
    session.flush()
    if created_at is not None:
        scan.created_at = created_at
        session.flush()
    return scan.id


def _is_superseded(session: Session, scan_id: uuid.UUID) -> bool:
    row = session.execute(
        select(Scan.superseded_at).where(Scan.id == scan_id)
    ).scalar_one()
    return row is not None


def _exists(session: Session, scan_id: uuid.UUID) -> bool:
    return (
        session.execute(select(Scan.id).where(Scan.id == scan_id)).first() is not None
    )


def _audit_count_for(session: Session, scan_id: uuid.UUID) -> int:
    return int(
        session.execute(
            select(func.count())
            .select_from(AuditLog)
            .where(
                AuditLog.target_table == "scans",
                AuditLog.target_id == str(scan_id),
                AuditLog.action == "delete",
            )
        ).scalar_one()
    )


# ---------------------------------------------------------------------------
# Layer 1 — retire
# ---------------------------------------------------------------------------


def test_retire_supersedes_prior_same_ref(sync_session: Session) -> None:
    pid, _ = _seed_project(sync_session)
    old = _add_scan(sync_session, project_id=pid, ref="main")
    winner = _add_scan(sync_session, project_id=pid, ref="main")
    sync_session.commit()

    n = supersede_prior_ref_scans(
        sync_session, project_id=pid, winner_scan_id=winner, ref="main"
    )
    sync_session.commit()

    assert n == 1
    assert _is_superseded(sync_session, old)
    assert not _is_superseded(sync_session, winner)  # winner stays live


def test_retire_skips_release_labelled(sync_session: Session) -> None:
    pid, _ = _seed_project(sync_session)
    tagged = _add_scan(sync_session, project_id=pid, ref="main", release="v1.2.3")
    winner = _add_scan(sync_session, project_id=pid, ref="main")
    sync_session.commit()

    n = supersede_prior_ref_scans(
        sync_session, project_id=pid, winner_scan_id=winner, ref="main"
    )
    sync_session.commit()

    assert n == 0
    assert not _is_superseded(sync_session, tagged)  # release is immutable


def test_retire_ignores_other_ref(sync_session: Session) -> None:
    pid, _ = _seed_project(sync_session)
    other = _add_scan(sync_session, project_id=pid, ref="develop")
    winner = _add_scan(sync_session, project_id=pid, ref="main")
    sync_session.commit()

    supersede_prior_ref_scans(
        sync_session, project_id=pid, winner_scan_id=winner, ref="main"
    )
    sync_session.commit()

    assert not _is_superseded(sync_session, other)


def test_retire_noop_when_ref_none(sync_session: Session) -> None:
    pid, _ = _seed_project(sync_session)
    old = _add_scan(sync_session, project_id=pid, ref=None)
    winner = _add_scan(sync_session, project_id=pid, ref=None)
    sync_session.commit()

    n = supersede_prior_ref_scans(
        sync_session, project_id=pid, winner_scan_id=winner, ref=None
    )
    sync_session.commit()

    assert n == 0
    assert not _is_superseded(sync_session, old)


# ---------------------------------------------------------------------------
# Layer 1b — label-keyed retire ("which snapshot is version 4.0?")
# ---------------------------------------------------------------------------


def test_release_retire_supersedes_prior_same_label(sync_session: Session) -> None:
    # Rescanning a shipped version moves the label to the newer snapshot rather
    # than refusing the scan — a version names one snapshot, and which one it
    # names is allowed to change.
    pid, _ = _seed_project(sync_session)
    first = _add_scan(sync_session, project_id=pid, ref="main", release="4.0")
    winner = _add_scan(sync_session, project_id=pid, ref="main", release="4.0")
    sync_session.commit()

    n = supersede_prior_release_scans(
        sync_session, project_id=pid, winner_scan_id=winner, release="4.0"
    )
    sync_session.commit()

    assert n == 1
    assert _is_superseded(sync_session, first)
    assert not _is_superseded(sync_session, winner)


def test_release_retire_ignores_other_labels_and_unlabelled(
    sync_session: Session,
) -> None:
    pid, _ = _seed_project(sync_session)
    other_version = _add_scan(sync_session, project_id=pid, release="3.9")
    unlabelled = _add_scan(sync_session, project_id=pid, ref="main")
    winner = _add_scan(sync_session, project_id=pid, release="4.0")
    sync_session.commit()

    n = supersede_prior_release_scans(
        sync_session, project_id=pid, winner_scan_id=winner, release="4.0"
    )
    sync_session.commit()

    assert n == 0
    assert not _is_superseded(sync_session, other_version)
    assert not _is_superseded(sync_session, unlabelled)


def test_release_retire_matches_on_trimmed_label(sync_session: Session) -> None:
    # " 4.0" and "4.0" name the same version; the comparison and the index that
    # serves it both trim, so a stray space must not mint a second live 4.0.
    pid, _ = _seed_project(sync_session)
    first = _add_scan(sync_session, project_id=pid, release=" 4.0 ")
    winner = _add_scan(sync_session, project_id=pid, release="4.0")
    sync_session.commit()

    n = supersede_prior_release_scans(
        sync_session, project_id=pid, winner_scan_id=winner, release="4.0"
    )
    sync_session.commit()

    assert n == 1
    assert _is_superseded(sync_session, first)


def test_release_retire_ignores_other_projects(sync_session: Session) -> None:
    pid_a, _ = _seed_project(sync_session)
    pid_b, _ = _seed_project(sync_session)
    theirs = _add_scan(sync_session, project_id=pid_b, release="4.0")
    winner = _add_scan(sync_session, project_id=pid_a, release="4.0")
    sync_session.commit()

    n = supersede_prior_release_scans(
        sync_session, project_id=pid_a, winner_scan_id=winner, release="4.0"
    )
    sync_session.commit()

    assert n == 0
    assert not _is_superseded(sync_session, theirs)


def test_release_retire_noop_without_label(sync_session: Session) -> None:
    pid, _ = _seed_project(sync_session)
    old = _add_scan(sync_session, project_id=pid, ref="main")
    winner = _add_scan(sync_session, project_id=pid, ref="main")
    sync_session.commit()

    for label in (None, "", "   "):
        assert (
            supersede_prior_release_scans(
                sync_session, project_id=pid, winner_scan_id=winner, release=label
            )
            == 0
        )
    sync_session.commit()

    assert not _is_superseded(sync_session, old)


def test_release_retire_skips_already_superseded(sync_session: Session) -> None:
    # Idempotence: re-running finalize must not re-stamp a scan that already
    # lost the label, which would restart its (irrelevant) grace clock.
    pid, _ = _seed_project(sync_session)
    already = _add_scan(
        sync_session,
        project_id=pid,
        release="4.0",
        superseded_at=datetime.now(UTC) - timedelta(days=30),
    )
    winner = _add_scan(sync_session, project_id=pid, release="4.0")
    sync_session.commit()

    n = supersede_prior_release_scans(
        sync_session, project_id=pid, winner_scan_id=winner, release="4.0"
    )
    sync_session.commit()

    assert n == 0
    assert _is_superseded(sync_session, already)


# ---------------------------------------------------------------------------
# Layer 2 — reclaim superseded
# ---------------------------------------------------------------------------


def test_reclaim_superseded_past_grace_deletes_and_audits(
    sync_session: Session,
) -> None:
    pid, _ = _seed_project(sync_session)
    now = datetime.now(UTC)
    stale = _add_scan(
        sync_session,
        project_id=pid,
        ref="main",
        superseded_at=now - timedelta(days=30),
        created_at=now - timedelta(days=60),
    )
    _add_scan(sync_session, project_id=pid, ref="main")  # the scan that replaced it
    sync_session.commit()

    reclaimed = _reclaim_superseded(sync_session, now=now, grace_days=7)

    assert reclaimed == 1
    assert not _exists(sync_session, stale)
    # Critical finding: the hard delete must leave an audit trail.
    assert _audit_count_for(sync_session, stale) == 1


def test_reclaim_superseded_within_grace_kept(sync_session: Session) -> None:
    pid, _ = _seed_project(sync_session)
    now = datetime.now(UTC)
    fresh = _add_scan(
        sync_session,
        project_id=pid,
        ref="main",
        superseded_at=now - timedelta(days=1),
    )
    sync_session.commit()

    reclaimed = _reclaim_superseded(sync_session, now=now, grace_days=7)

    assert reclaimed == 0
    assert _exists(sync_session, fresh)


def test_reclaim_superseded_spares_release_labelled(sync_session: Session) -> None:
    # A labelled scan only becomes superseded by another scan claiming the same
    # version. That move picks a winner; it must not schedule a delete, or
    # rescanning 4.0 would silently destroy the 4.0 you actually shipped once
    # the grace period elapsed.
    pid, _ = _seed_project(sync_session)
    now = datetime.now(UTC)
    displaced = _add_scan(
        sync_session,
        project_id=pid,
        ref="main",
        release="4.0",
        superseded_at=now - timedelta(days=365),
    )
    sync_session.commit()

    reclaimed = _reclaim_superseded(sync_session, now=now, grace_days=7)

    assert reclaimed == 0
    assert _exists(sync_session, displaced)
    assert _audit_count_for(sync_session, displaced) == 0


# ---------------------------------------------------------------------------
# Layer 2 — reclaim aged (keep-last / max-age + protections)
# ---------------------------------------------------------------------------


def test_reclaim_aged_keeps_last_n_and_protects_latest(sync_session: Session) -> None:
    pid, _ = _seed_project(sync_session)
    now = datetime.now(UTC)
    old_time = now - timedelta(days=400)
    # Five ref-less failed scans, all well past max-age.
    ids = [
        _add_scan(
            sync_session,
            project_id=pid,
            status="failed",
            ref=None,
            created_at=old_time + timedelta(seconds=i),
        )
        for i in range(5)
    ]
    sync_session.commit()
    # Pin the newest as latest_scan_id — it must survive even past keep window.
    latest = ids[-1]
    sync_session.execute(
        update(Project).where(Project.id == pid).values(latest_scan_id=latest)
    )
    sync_session.commit()

    # keep_last=2 → 3 oldest are eligible; max_age=180 → all past cutoff.
    # _reclaim_aged is a global beat: it also reclaims other projects' aged
    # scans in the shared CI DB, so we assert this project's surviving set
    # (deterministic) rather than the global reclaim count.
    _reclaim_aged(sync_session, now=now, keep_last=2, max_age_days=180)

    # The 2 newest are kept by keep_last; one of the "kept" is also latest.
    surviving = {sid for sid in ids if _exists(sync_session, sid)}
    assert latest in surviving  # latest always protected
    assert len(surviving) == 2  # keep_last honored


def test_reclaim_aged_protects_release_and_ref_live(sync_session: Session) -> None:
    pid, _ = _seed_project(sync_session)
    now = datetime.now(UTC)
    old_time = now - timedelta(days=400)
    tagged = _add_scan(
        sync_session,
        project_id=pid,
        status="succeeded",
        ref=None,
        release="v9",
        created_at=old_time,
    )
    ref_live = _add_scan(
        sync_session,
        project_id=pid,
        status="succeeded",
        ref="main",  # ref-keyed live snapshot — retire owns it, not the sweep
        created_at=old_time,
    )
    sync_session.commit()

    # Most aggressive policy. _reclaim_aged is global (reclaims other projects'
    # aged scans too in the shared CI DB), so we assert our protected scans
    # survive rather than the global reclaim count.
    _reclaim_aged(sync_session, now=now, keep_last=0, max_age_days=0)

    # Neither protected scan is reclaimed even with the most aggressive policy.
    assert _exists(sync_session, tagged)
    assert _exists(sync_session, ref_live)


@pytest.mark.parametrize(
    ("pin", "reclaimed"),
    [
        ({"requested_sha": "a" * 40, "scanned_sha": "a" * 40, "ref_tip_sha": "b" * 40}, True),
        ({"requested_sha": "b" * 40, "scanned_sha": "b" * 40, "ref_tip_sha": "b" * 40}, False),
        ({}, False),
    ],
    ids=["older-commit-pin", "tip-pin", "unpinned"],
)
def test_reclaim_aged_retires_an_older_commits_pin_on_a_quiet_ref(
    sync_session: Session, pin: dict[str, str], reclaimed: bool
) -> None:
    """Unit 4-06: a pinned scan of an older commit of ``main`` is never
    superseded (it is not the ref's current result), so the keep-last sweep
    takes it under the normal policy even if ``main`` is never scanned again.
    A pin of the tip and an unpinned scan stay the ref's live snapshot,
    which retire owns."""
    pid, _ = _seed_project(sync_session)
    now = datetime.now(UTC)
    sid = _add_scan(
        sync_session,
        project_id=pid,
        status="succeeded",
        ref="main",
        created_at=now - timedelta(days=400),
    )
    sync_session.execute(
        update(Scan).where(Scan.id == sid).values(sha_source="pinned" if pin else None, **pin)
    )
    sync_session.commit()

    _reclaim_aged(sync_session, now=now, keep_last=0, max_age_days=180)

    assert _exists(sync_session, sid) is not reclaimed


# ---------------------------------------------------------------------------
# Layer 2 - the project's current scan
# ---------------------------------------------------------------------------


def _current(session: Session, project_id: uuid.UUID) -> uuid.UUID | None:
    row = session.execute(latest_succeeded_scan_select(Project.id == project_id)).first()
    return row.scan_id if row else None


def _delete_by_hand(scan_id: uuid.UUID) -> None:
    """In a transaction of its own, as the delete endpoint does it."""
    with sync_session_scope() as other:
        # A sweep that wrongly locked the scan fails the test, not hangs it.
        other.execute(text("SET LOCAL lock_timeout = '5s'"))
        other.execute(delete(Scan).where(Scan.id == scan_id))
        other.commit()


def _failures_after(
    session: Session, project_id: uuid.UUID, start: datetime, count: int
) -> list[uuid.UUID]:
    return [
        _add_scan(
            session,
            project_id=project_id,
            status="failed",
            created_at=start + timedelta(minutes=i + 1),
        )
        for i in range(count)
    ]


def test_the_last_success_stays_however_many_scans_failed_after_it(
    sync_session: Session,
) -> None:
    now = datetime.now(UTC)
    old = now - timedelta(days=400)
    pids = [_seed_project(sync_session)[0] for _ in range(3)]
    current, earlier, failures = {}, {}, {}
    for pid in pids:
        earlier[pid] = _add_scan(sync_session, project_id=pid, created_at=old - timedelta(days=1))
        current[pid] = _add_scan(sync_session, project_id=pid, created_at=old)
        failures[pid] = _failures_after(sync_session, pid, old, 4)
        # The last attempt, which is not the scan the pages read.
        sync_session.execute(
            update(Project).where(Project.id == pid).values(latest_scan_id=failures[pid][-1])
        )
    sync_session.commit()

    _reclaim_aged(sync_session, now=now, keep_last=2, max_age_days=180)

    for pid in pids:
        assert _current(sync_session, pid) == current[pid]
        assert not _exists(sync_session, earlier[pid])
        # The floor still counts the newest scans of any kind.
        assert [_exists(sync_session, s) for s in failures[pid]] == [False, False, True, True]
        assert _audit_count_for(sync_session, current[pid]) == 0


def test_a_former_current_scan_goes_once_a_newer_one_succeeded(sync_session: Session) -> None:
    pid, _ = _seed_project(sync_session)
    now = datetime.now(UTC)
    former = _add_scan(sync_session, project_id=pid, created_at=now - timedelta(days=400))
    sync_session.commit()
    _reclaim_aged(sync_session, now=now, keep_last=0, max_age_days=180)
    assert _exists(sync_session, former)

    newer = _add_scan(sync_session, project_id=pid, created_at=now - timedelta(days=300))
    sync_session.commit()
    _reclaim_aged(sync_session, now=now, keep_last=0, max_age_days=180)

    assert not _exists(sync_session, former)
    assert _exists(sync_session, newer)


def test_a_received_main_line_scan_stays_while_it_is_current(sync_session: Session) -> None:
    """The Scan button's scan of the default branch, in a project CI scans too:
    newer uploads do not make it old."""
    pid, _ = _seed_project(sync_session)
    now = datetime.now(UTC)
    old = now - timedelta(days=400)
    _add_scan(sync_session, project_id=pid, ref="main", created_at=old)
    button = _add_scan(sync_session, project_id=pid, created_at=old + timedelta(days=1))
    sync_session.execute(update(Scan).where(Scan.id == button).values(fetched_branch="main"))
    upload = _add_scan(sync_session, project_id=pid, created_at=old + timedelta(days=2))
    sync_session.commit()

    _reclaim_aged(sync_session, now=now, keep_last=0, max_age_days=180)

    assert _current(sync_session, pid) == button
    assert not _exists(sync_session, upload)


def test_a_superseded_scan_that_is_current_again_stays(
    sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid, _ = _seed_project(sync_session)
    now = datetime.now(UTC)
    oldest, previous = (
        _add_scan(
            sync_session,
            project_id=pid,
            ref="main",
            created_at=now - timedelta(days=days),
            superseded_at=now - timedelta(days=30),
        )
        for days in (60, 50)
    )
    winner = _add_scan(
        sync_session, project_id=pid, ref="main", created_at=now - timedelta(days=30)
    )
    # Another branch: what the pages would fall back to without ``previous``.
    _add_scan(sync_session, project_id=pid, ref="release/1.x")
    sync_session.commit()
    _delete_by_hand(winner)
    assert _current(sync_session, pid) == previous
    locked: list[uuid.UUID] = []

    def lock(session: Session, ids: list[uuid.UUID], at: datetime) -> list[uuid.UUID]:
        locked.extend(ids)
        return gate_verdict_retention.lock_removable_scans(session, ids, at)

    monkeypatch.setattr(scan_retention, "lock_removable_scans", lock)

    _reclaim_superseded(sync_session, now=now, grace_days=7)

    assert _current(sync_session, pid) == previous
    assert not _exists(sync_session, oldest)
    # Not locked either: somebody can delete it by hand while the sweep runs.
    assert oldest in locked
    assert previous not in locked

    # A new scan of the branch replaces it, and the next sweep takes it.
    _add_scan(sync_session, project_id=pid, ref="main")
    sync_session.commit()
    _reclaim_superseded(sync_session, now=now, grace_days=7)
    assert not _exists(sync_session, previous)


def _sweep_superseded(session: Session, now: datetime) -> None:
    _reclaim_superseded(session, now=now, grace_days=7)


def _sweep_aged(session: Session, now: datetime) -> None:
    _reclaim_aged(session, now=now, keep_last=0, max_age_days=180)


@pytest.mark.parametrize(
    ("ref", "sweep"),
    [("main", _sweep_superseded), (None, _sweep_aged)],
    ids=["superseded", "aged"],
)
def test_a_scan_that_becomes_current_before_the_delete_stays(
    sync_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    ref: str | None,
    sweep: Callable[[Session, datetime], None],
) -> None:
    """A person deletes the current scan after the sweep chose and locked the
    one before it: the DELETE reads the current scans again."""
    pid, _ = _seed_project(sync_session)
    now = datetime.now(UTC)
    old = now - timedelta(days=400)
    superseded_at = now - timedelta(days=30) if ref else None
    oldest, previous = (
        _add_scan(
            sync_session,
            project_id=pid,
            ref=ref,
            created_at=old + timedelta(days=day),
            superseded_at=superseded_at,
        )
        for day in (0, 1)
    )
    newest = _add_scan(sync_session, project_id=pid, ref=ref, created_at=old + timedelta(days=2))
    sync_session.commit()
    locked: list[uuid.UUID] = []

    def lock_then_lose_the_newest(
        session: Session, ids: list[uuid.UUID], at: datetime
    ) -> list[uuid.UUID]:
        got = gate_verdict_retention.lock_removable_scans(session, ids, at)
        if previous in got:
            locked.extend(got)
            _delete_by_hand(newest)
        return got

    monkeypatch.setattr(scan_retention, "lock_removable_scans", lock_then_lose_the_newest)

    sweep(sync_session, now)

    assert {oldest, previous} <= set(locked)
    assert not _exists(sync_session, newest)
    assert _current(sync_session, pid) == previous
    assert _audit_count_for(sync_session, previous) == 0
    assert not _exists(sync_session, oldest)


async def test_a_person_can_still_delete_the_current_scan(
    db_factory: async_sessionmaker[Any],
) -> None:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        user = await make_user(session)
        await make_membership(session, user=user, team=team, role="developer")
        scan = await make_scan(session, project=project, status="succeeded")
        actor = principal_for(user, team_ids=[team.id], role="developer")
        assert await latest_succeeded_scan_id(session, project.id) == scan.id

        await delete_scan(session, scan_id=scan.id, actor=actor)
        await session.commit()

        assert await latest_succeeded_scan_id(session, project.id) is None
