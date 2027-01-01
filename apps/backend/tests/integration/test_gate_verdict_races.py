# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-10, review of PR #864: a retention sweep and a verdict write racing
for the same evidence, in two sessions, in both orders.

* Verdict first: the writer holds the scan or run ``FOR KEY SHARE``,
  uncommitted; the sweep skips it (``SKIP LOCKED``) and it survives.
* Sweep first: the sweep has locked the row; the writer waits on it (seen in
  ``pg_stat_activity``) until the sweep commits, then finds it gone: a
  ``success`` is refused, a ``failure`` is stored with NULL evidence and the
  id kept in its checks.
* A sweep never waits on a verdict row another transaction holds: the scan it
  names is left for a later run.

Each wait is observed, not slept on, so the order is fixed.
"""

from __future__ import annotations

import asyncio
import hashlib
import sys
import threading
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.db import sync_session_scope
from models import AuditLog, GateVerdict, Project, Scan, SecurityCheckRun
from services import (
    gate_checks,
    gate_verdict_refs,
    gate_verdict_retention,
    security_check_retention,
)
from services import gate_verdict_posting as posting
from services import gate_verdict_service as service
from services.gate_verdict_service import (
    AskedEntry,
    EvidenceMissing,
    asked_entries,
    asked_more,
    record_verdict,
)
from services.source_match_preview import end_bundles_of_deleted_ref
from tasks import scan_retention
from tasks.security_check_retention import security_check_retention_task
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_scan, make_team
from tests._security_check_ingest import get_run, ingest_run, seed_upload
from tests.integration.test_gate_verdict_endpoint import engine_of, no_publisher
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

SHA = hashlib.sha1(b"4-10 races").hexdigest()
OTHER_REF = "refs/heads/other"
NAME_PREFIX = "bomlens-portal/"
DOCUMENT = (fx.FIXTURES / fx.SEMGREP).read_bytes()
WAIT_SECONDS = 10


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


@pytest.fixture
async def project(db_factory: async_sessionmaker[Any]) -> Project:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        return await make_project(session, team=team, git_url=None)


def ago(days: float) -> datetime:
    return datetime.now(tz=UTC) - timedelta(days=days)


async def write(
    session: Any,
    project: Project,
    *,
    target_state: str,
    scan_id: uuid.UUID | None = None,
    run_ids: tuple[uuid.UUID, ...] = (),
    other_scan_id: uuid.UUID | None = None,
) -> GateVerdict:
    """``other_scan_id`` is the scan of another ref the commit was asked for."""
    checks = [
        {
            "check_type": "sca" if scan_id else "sast",
            "state": "pass" if target_state == "success" else "violation",
            "scan_id": str(scan_id) if scan_id else None,
            "run_ids": [str(r) for r in run_ids],
        }
    ]
    return await record_verdict(
        session,
        project_id=project.id,
        commit_sha=SHA,
        status_name=f"{NAME_PREFIX}{project.slug}",
        checks=checks,
        overall="pass" if target_state == "success" else "fail",
        target_state=target_state,
        asked=(
            ()
            if other_scan_id is None
            else [AskedEntry(None, scan_id), AskedEntry(OTHER_REF, other_scan_id)]
        ),
    )


async def wait_for_row_lock_waiter(factory: async_sessionmaker[Any]) -> None:
    """Until another session of this database waits on a lock."""
    query = text(
        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
        "AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()"
    )
    async with factory() as session:
        for _ in range(WAIT_SECONDS * 20):
            waiting = await session.scalar(query)
            await session.rollback()
            if waiting:
                return
            await asyncio.sleep(0.05)
    raise AssertionError("the verdict writer never waited on the sweep's lock")


class Pause:
    """Wraps a sweep step: after the real call, the first time ``when``
    holds for its result, signal ``locked`` and wait for ``go``."""

    def __init__(self, real: Callable[..., Any], when: Callable[[Any], bool]) -> None:
        self.real, self.when = real, when
        self.locked, self.go = threading.Event(), threading.Event()

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        result = self.real(*args, **kwargs)
        if not self.locked.is_set() and self.when(result):
            self.locked.set()
            assert self.go.wait(WAIT_SECONDS), "the test never released the sweep"
        return result


def scan_exists(scan_id: uuid.UUID) -> bool:
    with sync_session_scope() as session:
        return session.get(Scan, scan_id) is not None


def run_exists(run_id: uuid.UUID) -> bool:
    with sync_session_scope() as session:
        return session.get(SecurityCheckRun, run_id) is not None


def sweep_superseded() -> int:
    with sync_session_scope() as session:
        now = session.execute(select(func.now())).scalar_one()
        return scan_retention._reclaim_superseded(session, now=now, grace_days=7)


def sweep_aged() -> int:
    with sync_session_scope() as session:
        now = session.execute(select(func.now())).scalar_one()
        return scan_retention._reclaim_aged(session, now=now, keep_last=0, max_age_days=180)


async def superseded_scan(factory: async_sessionmaker[Any], project: Project) -> uuid.UUID:
    async with factory() as session:
        scan = await make_scan(session, project=project, status="succeeded", superseded_at=ago(30))
        await make_scan(session, project=project, status="succeeded")  # the current scan
        return scan.id


async def aged_scan(factory: async_sessionmaker[Any], project: Project) -> uuid.UUID:
    async with factory() as session:
        scan = await make_scan(session, project=project, status="failed", created_at=ago(400))
        return scan.id


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("make", "sweep"),
    [(superseded_scan, sweep_superseded), (aged_scan, sweep_aged)],
    ids=["superseded", "aged"],
)
async def test_verdict_first_the_scan_sweep_skips_the_evidence(
    db_factory: async_sessionmaker[Any], project: Project, make: Any, sweep: Any
) -> None:
    pinned = await make(db_factory, project)
    other = await make(db_factory, project)
    plain = await make(db_factory, project)
    async with db_factory() as writer:
        await write(
            writer, project, target_state="success", scan_id=pinned, other_scan_id=other
        )
        # Uncommitted: the sweep cannot see the verdict, only its lock.
        await asyncio.wait_for(asyncio.to_thread(sweep), WAIT_SECONDS)
        # Not that of the other ref either.
        assert scan_exists(pinned) and scan_exists(other)
        assert not scan_exists(plain)
        await writer.commit()
    await asyncio.to_thread(sweep)
    assert scan_exists(pinned) and scan_exists(other)
    async with db_factory() as session:
        stored = await session.scalar(
            select(GateVerdict.evidence_scan_id).where(GateVerdict.project_id == project.id)
        )
    assert stored == pinned


@pytest.mark.parametrize("of_another_ref", [False, True])
@pytest.mark.parametrize("target_state", ["success", "failure"])
async def test_sweep_first_the_verdict_finds_the_scan_gone(
    db_factory: async_sessionmaker[Any],
    project: Project,
    monkeypatch: pytest.MonkeyPatch,
    target_state: str,
    of_another_ref: bool,
) -> None:
    scan_id = await superseded_scan(db_factory, project)
    async with db_factory() as session:
        kept = (await make_scan(session, project=project, status="succeeded")).id
    named = {"scan_id": kept, "other_scan_id": scan_id} if of_another_ref else {"scan_id": scan_id}
    pause = Pause(gate_verdict_retention.lock_removable_scans, lambda ids: scan_id in ids)
    monkeypatch.setattr(scan_retention, "lock_removable_scans", pause)

    sweeping = asyncio.create_task(asyncio.to_thread(sweep_superseded))
    assert await asyncio.to_thread(pause.locked.wait, WAIT_SECONDS)
    async with db_factory() as writer:
        writing = asyncio.create_task(
            write(writer, project, target_state=target_state, **named)
        )
        await wait_for_row_lock_waiter(db_factory)
        assert not writing.done()
        pause.go.set()
        assert await asyncio.wait_for(sweeping, WAIT_SECONDS) >= 1
        if target_state == "success":
            with pytest.raises(EvidenceMissing) as caught:
                await asyncio.wait_for(writing, WAIT_SECONDS)
            assert caught.value.missing_scan
            await writer.rollback()
        else:
            verdict = await asyncio.wait_for(writing, WAIT_SECONDS)
            await writer.commit()
            assert verdict.evidence_scan_id == (kept if of_another_ref else None)
            assert verdict.checks[0]["scan_id"] == str(named["scan_id"])

    assert not scan_exists(scan_id)


async def test_the_scan_sweep_never_waits_on_a_held_verdict_row(
    db_factory: async_sessionmaker[Any], project: Project, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A head past the window names the scan, so the scan is not pinned; a
    # writer holds the head row (as it does while replacing it). The delete
    # would SET NULL that row: the sweep leaves the scan instead of waiting.
    scan_id = await superseded_scan(db_factory, project)
    monkeypatch.setenv("GATE_VERDICT_REPOST_WINDOW_DAYS", "1")
    async with db_factory() as session:
        verdict = await write(session, project, target_state="failure", scan_id=scan_id)
        verdict.created_at = ago(5)
        await session.commit()
    async with db_factory() as writer:
        head = await service.lock_head(writer, project.id, SHA, verdict.status_name)
        assert head is not None
        await asyncio.wait_for(asyncio.to_thread(sweep_superseded), WAIT_SECONDS)
        assert scan_exists(scan_id)
        await writer.rollback()
    # Once the row is free the next run reclaims it.
    await asyncio.wait_for(asyncio.to_thread(sweep_superseded), WAIT_SECONDS)
    assert not scan_exists(scan_id)


# ---------------------------------------------------------------------------
# Security check runs
# ---------------------------------------------------------------------------


def upload(project_id: uuid.UUID, *, days: float) -> uuid.UUID:
    run_id = seed_upload(
        project_id,
        DOCUMENT,
        check_type="sast",
        reasons=("not_designated_key",),
        received_at=ago(days),
    )
    ingest_run(run_id)
    assert get_run(run_id).processing_status == "completed"
    return run_id


def sweep_runs() -> dict[str, Any]:
    result: dict[str, Any] = security_check_retention_task.apply().get()
    return result


async def test_verdict_first_the_run_sweep_skips_the_evidence(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    pinned, plain = upload(project.id, days=40), upload(project.id, days=41)
    upload(project.id, days=1)
    upload(project.id, days=2)
    async with db_factory() as writer:
        await write(writer, project, target_state="success", run_ids=(pinned,))
        await asyncio.wait_for(asyncio.to_thread(sweep_runs), WAIT_SECONDS * 3)
        await writer.commit()

    assert run_exists(pinned)
    assert get_run(pinned).document_path is not None
    assert not run_exists(plain)


@pytest.mark.parametrize("target_state", ["success", "failure"])
async def test_sweep_first_the_verdict_finds_the_run_gone(
    db_factory: async_sessionmaker[Any],
    project: Project,
    monkeypatch: pytest.MonkeyPatch,
    target_state: str,
) -> None:
    # Content is kept a year, so the row step is the first to lock the run.
    monkeypatch.setenv("SECURITY_CHECK_RESULT_RETENTION_DAYS", "365")
    run_id = upload(project.id, days=40)
    upload(project.id, days=1)
    upload(project.id, days=2)
    pause = Pause(security_check_retention._require_storage, lambda _result: True)
    monkeypatch.setattr(security_check_retention, "_require_storage", pause)

    sweeping = asyncio.create_task(asyncio.to_thread(sweep_runs))
    assert await asyncio.to_thread(pause.locked.wait, WAIT_SECONDS * 3)
    async with db_factory() as writer:
        writing = asyncio.create_task(
            write(writer, project, target_state=target_state, run_ids=(run_id,))
        )
        await wait_for_row_lock_waiter(db_factory)
        assert not writing.done()
        pause.go.set()
        await asyncio.wait_for(sweeping, WAIT_SECONDS * 3)
        if target_state == "success":
            with pytest.raises(EvidenceMissing) as caught:
                await asyncio.wait_for(writing, WAIT_SECONDS)
            assert caught.value.missing_run_ids == (run_id,)
            await writer.rollback()
        else:
            verdict = await asyncio.wait_for(writing, WAIT_SECONDS)
            await writer.commit()
            assert verdict.evidence_run_ids == []
            assert verdict.checks[0]["run_ids"] == [str(run_id)]

    assert not run_exists(run_id)


async def test_verdict_first_the_content_step_skips_the_evidence(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    # Young enough to keep its row, old enough (and not among the two newest)
    # to lose its content.
    pinned, plain = upload(project.id, days=19), upload(project.id, days=18)
    upload(project.id, days=1)
    upload(project.id, days=2)
    async with db_factory() as writer:
        await write(writer, project, target_state="success", run_ids=(pinned,))
        await asyncio.wait_for(asyncio.to_thread(sweep_runs), WAIT_SECONDS * 3)
        await writer.commit()

    assert get_run(pinned).document_path is not None
    assert get_run(plain).document_path is None


@pytest.mark.parametrize("step", ["content", "row"])
def test_a_verdict_committed_after_the_pins_were_read_still_pins(
    project: Project, monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    # The sweep reads the pinned runs once, before it locks a batch; a verdict
    # committed in between is seen by the lock and the statement that removes.
    if step == "row":
        monkeypatch.setenv("SECURITY_CHECK_RESULT_RETENTION_DAYS", "365")
        run_id = upload(project.id, days=40)
    else:
        run_id = upload(project.id, days=19)
    upload(project.id, days=1)
    upload(project.id, days=2)
    real = gate_verdict_retention.pinned_run_ids
    committed: list[uuid.UUID] = []

    # The sweep is global and reads the pins in both steps: commit on the read
    # of this project by the step under test only.
    reader = "delete_old_runs" if step == "row" else "protected_run_ids"

    def read_then_commit(session: Any, project_id: uuid.UUID, now: datetime) -> set[uuid.UUID]:
        pins: set[uuid.UUID] = real(session, project_id, now)
        caller = sys._getframe(1).f_code.co_name
        if not committed and project_id == project.id and caller == reader:
            with sync_session_scope() as other:
                row = GateVerdict(
                    project_id=project.id,
                    commit_sha=SHA,
                    status_name=f"{NAME_PREFIX}{project.slug}",
                    is_head=True,
                    checks=[],
                    overall="fail",
                    target_state="failure",
                    evidence_run_ids=[run_id],
                )
                other.add(row)
                other.commit()
                committed.append(row.id)
        return pins

    monkeypatch.setattr(security_check_retention, "pinned_run_ids", read_then_commit)

    sweep_runs()

    assert committed
    assert run_exists(run_id)
    assert get_run(run_id).document_path is not None


async def test_sweep_first_the_content_step_refuses_a_success_on_the_run(
    db_factory: async_sessionmaker[Any], project: Project, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The content step locks the run, removes its results and marks it; the
    # writer waits on the row, reads it again after the commit and refuses.
    run_id = upload(project.id, days=19)
    upload(project.id, days=1)
    upload(project.id, days=2)
    pause = Pause(security_check_retention._require_storage, lambda _result: True)
    monkeypatch.setattr(security_check_retention, "_require_storage", pause)

    sweeping = asyncio.create_task(asyncio.to_thread(sweep_runs))
    assert await asyncio.to_thread(pause.locked.wait, WAIT_SECONDS * 3)
    async with db_factory() as writer:
        writing = asyncio.create_task(
            write(writer, project, target_state="success", run_ids=(run_id,))
        )
        await wait_for_row_lock_waiter(db_factory)
        pause.go.set()
        await asyncio.wait_for(sweeping, WAIT_SECONDS * 3)
        with pytest.raises(EvidenceMissing) as caught:
            await asyncio.wait_for(writing, WAIT_SECONDS)
        assert caught.value.pruned_run_ids == (run_id,)
        await writer.rollback()

    assert run_exists(run_id)
    assert get_run(run_id).document_path is None


# ---------------------------------------------------------------------------
# The refs of a commit
# ---------------------------------------------------------------------------

MAIN = "refs/heads/main"


async def ref_scan(
    factory: async_sessionmaker[Any], project: Project, ref: str, status: str
) -> uuid.UUID:
    async with factory() as session:
        scan = await make_scan(
            session, project=project, status=status, ref=ref.removeprefix("refs/heads/")
        )
        scan.scan_metadata = {"ref": ref}
        scan.scanned_sha = SHA
        await session.commit()
        return scan.id


async def asked_for(
    factory: async_sessionmaker[Any], project: Project, ref: str | None, **values: Any
) -> GateVerdict:
    submitted = await posting.submit_verdict(
        engine_of(factory),
        project_id=project.id,
        commit_sha=SHA,
        ref=ref,
        resolver=no_publisher,
        **values,
    )
    return submitted.verdict


def after_the_snapshot(
    monkeypatch: pytest.MonkeyPatch, then: Callable[[], Awaitable[None]]
) -> None:
    """Run ``then`` once, when a verdict was judged and is not written yet."""
    real = gate_checks.evaluate_refs_in_snapshot

    async def judged(*args: Any, **kwargs: Any) -> Any:
        found = await real(*args, **kwargs)
        monkeypatch.setattr(posting, "evaluate_refs_in_snapshot", real)
        await then()
        return found

    monkeypatch.setattr(posting, "evaluate_refs_in_snapshot", judged)


@pytest.mark.parametrize("status", ["queued", "running"])
@pytest.mark.parametrize("by", ["request", "clear"])
async def test_a_scan_that_succeeds_while_a_verdict_is_written(
    db_factory: async_sessionmaker[Any],
    project: Project,
    monkeypatch: pytest.MonkeyPatch,
    by: str,
    status: str,
) -> None:
    await ref_scan(db_factory, project, MAIN, "succeeded")
    scan_id = await ref_scan(db_factory, project, OTHER_REF, status)
    if status == "queued":
        async with db_factory() as session:
            await session.execute(
                update(Scan).where(Scan.id == scan_id).values(scanned_sha=None)
            )
            await session.commit()
    await asked_for(db_factory, project, MAIN)
    verdict = await asked_for(db_factory, project, OTHER_REF)

    async def succeed() -> None:
        async with db_factory() as session:
            await session.execute(
                update(Scan)
                .where(Scan.id == scan_id)
                .values(status="succeeded", scanned_sha=SHA)
            )
            await session.commit()

    def listed(verdict: GateVerdict) -> list[tuple[str | None, bool]]:
        return [(one.ref, one.kept) for one in asked_entries(verdict)]

    after_the_snapshot(monkeypatch, succeed)
    if by == "request":
        verdict = await asked_for(db_factory, project, MAIN)
        assert listed(verdict) == [(MAIN, True), (OTHER_REF, False)]
        # Whoever asks next.
        verdict = await asked_for(db_factory, project, MAIN)
        assert listed(verdict) == [(MAIN, True), (OTHER_REF, True)]
    else:
        # Nothing is left of the list, and the pipeline of that scan asks after it.
        verdict = await asked_for(db_factory, project, None, clear_refs_of=verdict.id)
        assert listed(verdict) == [(None, False)]
        verdict = await asked_for(db_factory, project, OTHER_REF)
        assert listed(verdict) == [(OTHER_REF, True)]


@pytest.mark.parametrize(
    "change",
    [{"status": "failed"}, {"scanned_sha": "d" * 40}, {"ref": "another"}],
    ids=["failed", "another commit", "another ref"],
)
async def test_a_ref_is_not_waited_for_without_a_scan_on_its_way(
    db_factory: async_sessionmaker[Any], project: Project, change: dict[str, Any]
) -> None:
    await ref_scan(db_factory, project, MAIN, "succeeded")
    scan_id = await ref_scan(db_factory, project, OTHER_REF, "running")
    for ref in (OTHER_REF, MAIN):
        verdict = await asked_for(db_factory, project, ref)
    assert [one.ref for one in asked_entries(verdict)] == [OTHER_REF, MAIN]
    async with db_factory() as session:
        await session.execute(update(Scan).where(Scan.id == scan_id).values(**change))
        await session.commit()
    verdict = await asked_for(db_factory, project, MAIN)
    assert [one.ref for one in asked_entries(verdict)] == [MAIN]


@pytest.mark.parametrize(
    ("change", "asked", "stays"),
    [
        ({}, MAIN, True),
        # What is set on the project is not what this scan is of.
        ({}, OTHER_REF, False),
        ({"status": "queued"}, MAIN, True),
        ({"status": "failed"}, MAIN, False),
        ({"scanned_sha": None}, MAIN, True),
        ({"scanned_sha": "d" * 40}, MAIN, False),
        ({"scanned_sha": None, "requested_sha": "d" * 40}, MAIN, False),
        ({"scan_metadata": {"source_type": "zip"}}, MAIN, False),
        ({"kind": "container"}, MAIN, False),
        ({"fetched_branch": "release"}, MAIN, False),
        ({"fetched_branch": "release"}, "refs/heads/release", True),
        ({"fetched_branch": "release", "default_branch": "main"}, MAIN, False),
        ({"fetched_branch": "release", "default_branch": "main"}, "refs/heads/release", True),
        ({}, "refs/tags/main", False),
    ],
)
async def test_a_scan_on_its_way_that_names_no_ref_is_of_the_default_branch(
    db_factory: async_sessionmaker[Any],
    project: Project,
    change: dict[str, Any],
    asked: str,
    stays: bool,
) -> None:
    other = "refs/heads/asks"
    await ref_scan(db_factory, project, other, "succeeded")
    async with db_factory() as session:
        scan = await make_scan(session, project=project, status="running", ref=None)
        scan.scanned_sha = SHA
        for name, value in change.items():
            if name == "default_branch":
                await session.execute(
                    update(Project).where(Project.id == project.id).values(default_branch=value)
                )
            else:
                setattr(scan, name, value)
        await session.commit()
    for ref in (asked, other):
        verdict = await asked_for(db_factory, project, ref)
    verdict = await asked_for(db_factory, project, other)
    listed = [one.ref for one in asked_entries(verdict)]
    assert listed == ([asked, other] if stays else [other])


@pytest.mark.parametrize("named", [True, False])
@pytest.mark.parametrize("started", ["after", "before"])
async def test_a_deleted_ref_with_a_scan_on_its_way(
    db_factory: async_sessionmaker[Any], project: Project, started: str, named: bool
) -> None:
    """One that started after the deletion is of a ref made again under the name."""
    other = "refs/heads/asks"
    await ref_scan(db_factory, project, other, "succeeded")
    await ref_scan(db_factory, project, MAIN, "succeeded")
    for ref in (MAIN, other):
        await asked_for(db_factory, project, ref)

    async def scan() -> None:
        scan_id = await ref_scan(db_factory, project, MAIN, "running")
        if not named:
            async with db_factory() as session:
                await session.execute(
                    update(Scan).where(Scan.id == scan_id).values(ref=None, scan_metadata={})
                )
                await session.commit()

    if started == "before":
        await scan()
    async with db_factory() as session:
        row = await session.get(Project, project.id)
        at = await session.scalar(select(func.now()))
        await end_bundles_of_deleted_ref(session, row, MAIN, at=at)
        await session.commit()
    if started == "after":
        await scan()
    verdict = await asked_for(db_factory, project, other)
    listed = [one.ref for one in asked_entries(verdict)]
    assert listed == ([MAIN, other] if started == "after" else [other])


@pytest.mark.parametrize("by", ["request", "re-evaluation"])
async def test_a_ref_that_had_no_room_is_scanned_later(
    db_factory: async_sessionmaker[Any],
    project: Project,
    monkeypatch: pytest.MonkeyPatch,
    by: str,
) -> None:
    """It is one more than are kept from then on."""
    monkeypatch.setattr(gate_verdict_refs, "MAX_ASKED_REFS", 1)
    await ref_scan(db_factory, project, MAIN, "succeeded")
    scan_id = await ref_scan(db_factory, project, OTHER_REF, "running")
    for ref in (MAIN, OTHER_REF, MAIN):
        verdict = await asked_for(db_factory, project, ref)
    assert (verdict.target_state, asked_more(verdict)) == ("success", False)
    [main, nameless] = asked_entries(verdict)
    assert (main.ref, nameless.ref) == (MAIN, None)
    assert [name.ref for name in nameless.waiting] == [OTHER_REF]
    async with db_factory() as session:
        await session.execute(
            update(Scan).where(Scan.id == scan_id).values(status="succeeded")
        )
        await session.commit()
    if by == "request":
        verdict = await asked_for(db_factory, project, MAIN)
    else:
        again = await posting.reevaluate_head(
            engine_of(db_factory),
            project_id=project.id,
            commit_sha=SHA,
            status_name=verdict.status_name,
            resolver=no_publisher,
            cause="test",
        )
        async with db_factory() as session:
            verdict = await session.get(GateVerdict, again.verdict_id)
    assert (verdict.target_state, asked_more(verdict)) == ("failure", True)


async def test_a_ref_deleted_while_its_verdict_is_written(
    db_factory: async_sessionmaker[Any], project: Project, monkeypatch: pytest.MonkeyPatch
) -> None:
    await ref_scan(db_factory, project, MAIN, "succeeded")
    await ref_scan(db_factory, project, OTHER_REF, "succeeded")
    await asked_for(db_factory, project, MAIN)

    async def deletion() -> None:
        async with db_factory() as session:
            row = await session.get(Project, project.id)
            at = await session.scalar(select(func.now()))
            await end_bundles_of_deleted_ref(session, row, OTHER_REF, at=at)
            await session.commit()

    after_the_snapshot(monkeypatch, deletion)
    verdict = await asked_for(db_factory, project, OTHER_REF)
    assert [one.ref for one in asked_entries(verdict)] == [MAIN, OTHER_REF]
    verdict = await asked_for(db_factory, project, MAIN)
    assert [one.ref for one in asked_entries(verdict)] == [MAIN]


async def test_a_deletion_told_after_another_ref_asked(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    """It counts from when it was, not from the newest verdict."""
    await ref_scan(db_factory, project, MAIN, "succeeded")
    await ref_scan(db_factory, project, OTHER_REF, "succeeded")
    await asked_for(db_factory, project, OTHER_REF)
    async with db_factory() as session:
        at = await session.scalar(select(func.now()))
    await asked_for(db_factory, project, MAIN)
    async with db_factory() as session:
        row = await session.get(Project, project.id)
        await end_bundles_of_deleted_ref(session, row, OTHER_REF, at=at)
        await session.commit()
    verdict = await asked_for(db_factory, project, MAIN)
    assert [one.ref for one in asked_entries(verdict)] == [MAIN]


async def test_a_deleted_ref_stays_when_the_evidence_of_another_is_gone(
    db_factory: async_sessionmaker[Any], project: Project, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What the audit log says was left out is not in the verdict, and the other way
    round."""
    await ref_scan(db_factory, project, OTHER_REF, "succeeded")
    scan_id = await ref_scan(db_factory, project, MAIN, "succeeded")
    for ref in (MAIN, OTHER_REF):
        verdict = await asked_for(db_factory, project, ref)
    assert verdict.target_state == "success"
    async with db_factory() as session:
        row = await session.get(Project, project.id)
        await end_bundles_of_deleted_ref(session, row, OTHER_REF, at=ago(-1))
        await session.commit()

    async def remove() -> None:
        async with db_factory() as session:
            await session.execute(delete(Scan).where(Scan.id == scan_id))
            await session.commit()

    after_the_snapshot(monkeypatch, remove)
    again = await posting.reevaluate_head(
        engine_of(db_factory),
        project_id=project.id,
        commit_sha=SHA,
        status_name=verdict.status_name,
        resolver=no_publisher,
        cause="test",
    )
    assert (again.outcome, again.reason) == ("changed", "evidence_gone")

    async def told(verdict_id: uuid.UUID | None) -> tuple[list[str | None], Any]:
        async with db_factory() as session:
            head = await session.get(GateVerdict, verdict_id)
            diff = await session.scalar(
                select(AuditLog.diff).where(
                    AuditLog.target_id == str(verdict_id), AuditLog.action == "create"
                )
            )
        return [one.ref for one in asked_entries(head)], (diff or {}).get("deleted_refs")

    assert await told(again.verdict_id) == ([MAIN, OTHER_REF], None)
    # The next one leaves it out and says so.
    await ref_scan(db_factory, project, MAIN, "succeeded")
    verdict = await asked_for(db_factory, project, MAIN)
    assert await told(verdict.id) == ([MAIN], [OTHER_REF])
