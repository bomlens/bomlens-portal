# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Follow-up scans for a newer pinned commit (unit 4-06, PR #851 review item 5).

A delivery whose accepted commit B was turned away by a scan of commit A on
the same ref leaves one ``scan_followups`` row for the ref, and
``tasks.scan_followup`` starts B's scan when the ref is free. Real Postgres
throughout; the task is executed (``scan_followup_task.apply``, rule 6) for
the path that writes a scan.

The webhook path itself (two pushes, the row, the switch-off golden) is in
``test_webhooks_commit_pinned.py``.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import ANY, MagicMock

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.db import sync_session_scope
from models import Project, Scan, ScanFollowup, WebhookDelivery
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_team, unique_suffix

pytestmark = pytest.mark.integration

SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_C = "c" * 40


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def db_session() -> AsyncIterator[AsyncSession]:
    from core.config import database_url

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def dispatched(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    def _record(*_args: Any, **kwargs: Any) -> None:
        calls.append(kwargs)

    monkeypatch.setattr("tasks.scan_followup.scan_followup_task.apply_async", _record)
    monkeypatch.setattr(
        "services.scan_service.enqueue_scan",
        MagicMock(return_value="celery-task-fake"),
        raising=False,
    )
    return calls


def _metadata(commit: str | None, *, ref: str = "refs/heads/main") -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "trigger": "webhook",
        "source": "webhook-github",
        "provider": "github",
        "event_type": "push",
        "delivery_id": f"delivery-{unique_suffix()}",
        "ref": ref,
    }
    if commit is not None:
        metadata["commit_sha"] = commit
    return metadata


async def _project_with_active_scan(
    session: AsyncSession, *, active_sha: str | None, status: str = "running"
) -> tuple[uuid.UUID, uuid.UUID]:
    org = await make_organization(session)
    team = await make_team(session, organization=org)
    project = await make_project(session, team=team)
    scan = Scan(
        project_id=project.id,
        kind="source",
        status=status,
        progress_percent=0,
        scan_metadata={"ref": "refs/heads/main"},
        ref="main",
        requested_sha=active_sha,
    )
    session.add(scan)
    await session.commit()
    return project.id, scan.id


def _queue(project_id: uuid.UUID, metadata: dict[str, Any]) -> bool:
    from services.scan_followup_service import queue_followup_scan_sync

    with sync_session_scope() as session:
        return queue_followup_scan_sync(session, project_id=project_id, metadata=metadata)


async def _rows(session: AsyncSession, project_id: uuid.UUID) -> list[tuple[str | None, str]]:
    session.expire_all()
    rows = await session.execute(
        select(ScanFollowup.ref, ScanFollowup.commit_sha).where(
            ScanFollowup.project_id == project_id
        )
    )
    return [(r.ref, r.commit_sha) for r in rows]


async def _scans(session: AsyncSession, project_id: uuid.UUID) -> list[Scan]:
    session.expire_all()
    result = await session.execute(
        select(Scan).where(Scan.project_id == project_id).order_by(Scan.created_at)
    )
    return list(result.scalars())


def _process(project_id: uuid.UUID, *, attempt: int = 0) -> dict[str, Any]:
    from tasks.scan_followup import process_followup

    with sync_session_scope() as session:
        return process_followup(session, project_id=project_id, ref="main", attempt=attempt)


async def _finish(session: AsyncSession, scan_id: uuid.UUID) -> None:
    await session.execute(update(Scan).where(Scan.id == scan_id).values(status="succeeded"))
    await session.commit()


# ---------------------------------------------------------------------------
# Queueing: one row per ref, the newest commit, nothing when covered
# ---------------------------------------------------------------------------


async def test_newer_commits_share_one_row_and_the_newest_wins(
    db_session: AsyncSession, dispatched: list[dict[str, Any]]
) -> None:
    project_id, _ = await _project_with_active_scan(db_session, active_sha=SHA_A)
    assert _queue(project_id, _metadata(SHA_B)) is True
    assert _queue(project_id, _metadata(SHA_C)) is True
    assert await _rows(db_session, project_id) == [("main", SHA_C)]
    assert [c["kwargs"] for c in dispatched] == [{"project_id": str(project_id), "ref": "main"}] * 2
    assert all(c["countdown"] == 60 for c in dispatched)


def _named(commit: str, previous: str) -> dict[str, Any]:
    return {**_metadata(commit), "previous_commit_sha": previous}


async def test_a_delivery_that_arrives_late_does_not_take_the_place(
    db_session: AsyncSession, dispatched: list[dict[str, Any]]
) -> None:
    """A push and its pull request are two deliveries of one commit."""
    named = _named
    project_id, active_id = await _project_with_active_scan(db_session, active_sha=SHA_A)
    # B was never waiting: only the delivery of C says that it came before.
    assert _queue(project_id, named(SHA_C, SHA_B)) is True
    assert _queue(project_id, named(SHA_B, SHA_A)) is True
    assert await _rows(db_session, project_id) == [("main", SHA_C)]
    assert _queue(project_id, _metadata(SHA_B)) is True
    assert await _rows(db_session, project_id) == [("main", SHA_C)]

    # B waited and was replaced.
    newest = "d" * 40
    _queue(project_id, named(newest, SHA_C))
    for late in (named(SHA_C, SHA_B), named(SHA_B, SHA_A)):
        _queue(project_id, late)
        assert await _rows(db_session, project_id) == [("main", newest)]
    # The branch was set back to C.
    back = named(SHA_C, newest)
    _queue(project_id, back)
    _queue(project_id, _metadata(newest))
    assert await _rows(db_session, project_id) == [("main", SHA_C)]

    await _finish(db_session, active_id)
    assert _process(project_id)["outcome"] == "enqueued"
    # What was known of the order is not the scan's.
    followup = (await _scans(db_session, project_id))[-1]
    assert followup.requested_sha == SHA_C
    assert followup.scan_metadata == {**back, "followup": True}


async def test_the_newest_commit_returns_after_an_unknown_one_took_its_place(
    db_session: AsyncSession, dispatched: list[dict[str, Any]]
) -> None:
    """Nothing says that a commit from further back is older, so it replaces the newest
    one. The second delivery of the newest puts that right."""
    newest, old, older = "d" * 40, "e" * 40, "f" * 40
    project_id, _ = await _project_with_active_scan(db_session, active_sha=SHA_A)
    _queue(project_id, _named(SHA_C, SHA_B))
    _queue(project_id, _named(old, older))
    assert await _rows(db_session, project_id) == [("main", old)]
    _queue(project_id, _named(SHA_C, SHA_B))
    assert await _rows(db_session, project_id) == [("main", SHA_C)]
    # What was known stays known.
    for late in (_named(SHA_B, SHA_A), _named(older, SHA_A)):
        _queue(project_id, late)
        assert await _rows(db_session, project_id) == [("main", SHA_C)]

    # The same for a commit that was older once, and that the branch was set back to.
    _queue(project_id, _named(newest, SHA_C))
    _queue(project_id, _named(SHA_C, newest))
    _queue(project_id, _named(old, "9" * 40))
    _queue(project_id, _named(SHA_C, newest))
    assert await _rows(db_session, project_id) == [("main", SHA_C)]


async def test_the_active_scans_own_commit_needs_no_follow_up(
    db_session: AsyncSession, dispatched: list[dict[str, Any]]
) -> None:
    project_id, _ = await _project_with_active_scan(db_session, active_sha=SHA_A)
    assert _queue(project_id, _metadata(SHA_A)) is False
    assert await _rows(db_session, project_id) == []
    assert dispatched == []


@pytest.mark.parametrize("commit", [None, "0" * 40, "a" * 39, "--upload-pack=x"])
async def test_a_delivery_without_an_accepted_commit_queues_nothing(
    db_session: AsyncSession, dispatched: list[dict[str, Any]], commit: str | None
) -> None:
    """A delivery accepted while the switch was off has no ``commit_sha`` and
    keeps the old ending; a value that is not a commit is not one either."""
    project_id, _ = await _project_with_active_scan(db_session, active_sha=SHA_A)
    assert _queue(project_id, _metadata(commit)) is False
    assert await _rows(db_session, project_id) == []
    assert dispatched == []


async def test_the_table_refuses_a_second_row_for_the_ref(db_session: AsyncSession) -> None:
    """The constraint, not only the upsert, keeps it to one per ref (NULL
    refs included: NULLS NOT DISTINCT)."""
    from sqlalchemy.exc import IntegrityError

    project_id, _ = await _project_with_active_scan(db_session, active_sha=SHA_A)
    for ref in ("main", None):
        db_session.add(
            ScanFollowup(project_id=project_id, ref=ref, commit_sha=SHA_B, scan_metadata={})
        )
        await db_session.commit()
        db_session.add(
            ScanFollowup(project_id=project_id, ref=ref, commit_sha=SHA_C, scan_metadata={})
        )
        with pytest.raises(IntegrityError, match="uq_scan_followups_project_ref"):
            await db_session.commit()
        await db_session.rollback()
    db_session.add(
        ScanFollowup(project_id=project_id, ref="x", commit_sha="B" * 40, scan_metadata={})
    )
    with pytest.raises(IntegrityError, match="ck_scan_followups_commit_sha"):
        await db_session.commit()
    await db_session.rollback()


# ---------------------------------------------------------------------------
# The task
# ---------------------------------------------------------------------------


async def test_it_waits_while_the_ref_is_busy_then_scans_the_newest_commit(
    db_session: AsyncSession, dispatched: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    from tasks.scan_followup import scan_followup_task

    project_id, active_id = await _project_with_active_scan(db_session, active_sha=SHA_A)
    metadata = _metadata(SHA_C)
    _queue(project_id, _metadata(SHA_B))
    _queue(project_id, metadata)

    assert _process(project_id) == {"outcome": "waiting", "reason": "active_scan"}
    assert await _rows(db_session, project_id) == [("main", SHA_C)]

    await _finish(db_session, active_id)
    # The switch is off by now: the delivery was accepted while it was on,
    # and the follow-up keeps that delivery's pin.
    monkeypatch.delenv("COMMIT_PINNED_SCANS_ENABLED", raising=False)
    result = scan_followup_task.apply(kwargs={"project_id": str(project_id), "ref": "main"})
    assert result.successful(), result.traceback
    assert result.result["outcome"] == "enqueued"

    scans = await _scans(db_session, project_id)
    assert [s.id for s in scans][0] == active_id
    followup = scans[-1]
    assert followup.id == result.result["scan_id"]
    assert (followup.status, followup.ref, followup.requested_sha) == ("queued", "main", SHA_C)
    assert followup.scan_metadata == {**metadata, "followup": True}
    assert followup.started_by_system is True
    assert await _rows(db_session, project_id) == []

    # A second task for the same ref (every delivery schedules one) finds
    # nothing left to do.
    assert _process(project_id) == {"outcome": "nothing_pending"}
    assert len(await _scans(db_session, project_id)) == 2


@pytest.mark.parametrize(
    ("columns", "status", "dropped"),
    [
        ({"scanned_sha": SHA_C, "sha_source": "ref_head"}, "succeeded", True),
        ({"requested_sha": SHA_B, "scanned_sha": SHA_B, "sha_source": "pinned"}, "succeeded",
         True),
        ({"scanned_sha": SHA_B, "sha_source": "ref_head"}, "succeeded", True),
        ({"scanned_sha": SHA_B, "sha_source": "ref_fallback"}, "succeeded", True),
        ({"scanned_sha": SHA_C, "sha_source": "ref_head"}, "failed", False),
        ({"requested_sha": SHA_B}, "failed", False),
        ({"requested_sha": SHA_C, "scanned_sha": SHA_C, "sha_source": "pinned"}, "succeeded",
         False),
        ({"requested_sha": SHA_A, "scanned_sha": SHA_A, "sha_source": "pinned"}, "succeeded",
         False),
        ({"scanned_sha": SHA_C, "sha_source": "ref_fallback"}, "succeeded", False),
        ({"scanned_sha": SHA_C, "sha_source": "default_branch"}, "succeeded", False),
        ({}, "succeeded", False),
    ],
    ids=["ref-head-ok", "same-pin-ok", "same-commit-ref-head-ok", "same-commit-fallback-ok",
         "ref-head-failed",
         "same-pin-failed", "other-pin", "older-pin", "ref-fallback", "default-branch",
         "no-commit"],
)  # fmt: skip
async def test_only_a_later_scan_that_covers_the_commit_drops_it(
    db_session: AsyncSession,
    dispatched: list[dict[str, Any]],
    columns: dict[str, str],
    status: str,
    dropped: bool,
) -> None:
    """A scan of the ref started after the follow-up was queued drops it only
    when it succeeded and covered the commit: it checked out that commit, or
    it was unpinned and scanned the ref's head after the push. A failed scan,
    a pin of another commit, a fallback to the default branch or a scan with
    no recorded commit (an upload) leaves it, and the follow-up then scans
    the commit."""
    project_id, active_id = await _project_with_active_scan(db_session, active_sha=SHA_A)
    _queue(project_id, _metadata(SHA_B))
    await _finish(db_session, active_id)
    db_session.add(
        Scan(
            project_id=project_id,
            kind="source",
            status=status,
            progress_percent=100,
            scan_metadata={"ref": "refs/heads/main"},
            ref="main",
            **columns,
        )
    )
    await db_session.commit()

    if dropped:
        assert _process(project_id) == {"outcome": "superseded"}
        assert await _rows(db_session, project_id) == []
        assert len(await _scans(db_session, project_id)) == 2
        return
    assert _process(project_id) == {"outcome": "enqueued", "scan_id": ANY}
    assert await _rows(db_session, project_id) == []
    scans = await _scans(db_session, project_id)
    assert len(scans) == 3
    assert scans[-1].requested_sha == SHA_B


async def test_an_active_scan_of_the_same_commit_covers_it(db_session: AsyncSession) -> None:
    project_id, _ = await _project_with_active_scan(db_session, active_sha=SHA_B)
    db_session.add(
        ScanFollowup(project_id=project_id, ref="main", commit_sha=SHA_B, scan_metadata={})
    )
    await db_session.commit()
    assert _process(project_id) == {"outcome": "covered"}
    assert await _rows(db_session, project_id) == []
    assert len(await _scans(db_session, project_id)) == 1


async def test_the_last_attempt_drops_the_row(
    db_session: AsyncSession, dispatched: list[dict[str, Any]]
) -> None:
    from tasks.webhook_capacity_retry import _MAX_RETRY_ATTEMPTS

    project_id, _ = await _project_with_active_scan(db_session, active_sha=SHA_A)
    _queue(project_id, _metadata(SHA_B))
    assert _process(project_id, attempt=_MAX_RETRY_ATTEMPTS - 1)["outcome"] == "waiting"
    assert _process(project_id, attempt=_MAX_RETRY_ATTEMPTS) == {
        "outcome": "exhausted",
        "reason": "active_scan",
    }
    assert await _rows(db_session, project_id) == []


async def test_an_archived_project_drops_the_follow_up(
    db_session: AsyncSession, dispatched: list[dict[str, Any]]
) -> None:
    project_id, scan_id = await _project_with_active_scan(db_session, active_sha=SHA_A)
    _queue(project_id, _metadata(SHA_B))
    await _finish(db_session, scan_id)
    project = await db_session.get(Project, project_id)
    assert project is not None
    project.archived_at = datetime.now(UTC)
    await db_session.commit()

    assert _process(project_id) == {"outcome": "project_archived"}
    assert await _rows(db_session, project_id) == []
    assert len(await _scans(db_session, project_id)) == 1

    # Restoring does not bring the follow-up back.
    project.archived_at = None
    await db_session.commit()
    assert _process(project_id) == {"outcome": "nothing_pending"}


async def test_the_capacity_retry_queues_the_follow_up_too(
    db_session: AsyncSession, dispatched: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A capacity-skipped delivery whose retry then meets a scan of another
    commit on the ref ends as ``skipped_active_scan`` and leaves the follow-up,
    as the direct webhook path does."""
    from tasks.webhook_capacity_retry import _process_capacity_retry

    project_id, _ = await _project_with_active_scan(db_session, active_sha=SHA_A, status="queued")
    project = await db_session.get(Project, project_id)
    assert project is not None
    delivery = WebhookDelivery(
        provider="github",
        delivery_id=f"delivery-{unique_suffix()}",
        event_type="push",
        payload_hash="0" * 64,
        project_id=project_id,
        outcome="skipped_team_at_capacity",
    )
    db_session.add(delivery)
    await db_session.commit()
    monkeypatch.setenv("SCAN_CONCURRENCY_CAP_PER_TEAM", "5")
    with sync_session_scope() as session:
        result = _process_capacity_retry(
            session,
            delivery_id=delivery.id,
            project_id=project_id,
            metadata=_metadata(SHA_B),
            attempt=0,
        )
    assert result["outcome"] == "skipped_active_scan"
    assert await _rows(db_session, project_id) == [("main", SHA_B)]
    assert [c["kwargs"]["ref"] for c in dispatched] == ["main"]
