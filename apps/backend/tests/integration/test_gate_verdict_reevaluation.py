# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-13: re-evaluation and repost of stored gate verdicts
(``services.gate_verdict_reevaluation``, ``gate_verdict_posting.
reevaluate_head``) against real Postgres.

What this pins:

* lifecycle (hardening rule 5): a commit failing on a critical finding posts
  ``failed``; approving an exception sends the trigger after the commit and
  the re-evaluation posts ``success``; the exception passing its last day
  is picked up by the safety net before any sweep, and the expiry sweep
  sends the trigger, and the status goes back to ``failed``;
* a result that is the same posts nothing and writes no row, and stamps
  ``evaluated_at`` so the safety net moves on to the next head;
* skipped heads: outside the repost window, archived, a scan that appeared
  after a verdict evaluated without one, a pinned scan that is gone;
* the head lock: a re-evaluation waits for a write of the same key;
* reposts: a failed post is tried again once its wait has passed, a post
  that may still land waits out the settle window, a posted head is left;
* trigger chunks continue from the last head started.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import sqlalchemy as sa
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker
from sqlalchemy.orm import Session
from structlog.testing import capture_logs

from core.db import sync_session_scope
from integrations.vcs import VcsError
from models import (
    AuditLog,
    FindingException,
    GateVerdict,
    Project,
    Scan,
    SecurityCheckPolicy,
    SecurityCheckRun,
)
from services import gate_verdict_posting as posting
from services import gate_verdict_reevaluation as reevaluation
from services import gate_verdict_service
from services.gate_verdict_posting import (
    VerdictBusy,
    reevaluate_head,
    repost_head,
    submit_verdict,
)
from services.gate_verdict_reevaluation import (
    HeadKey,
    Seams,
    reevaluate_projects,
    run_repost_sweep,
    stale_heads,
)
from services.gate_verdict_retention import scan_pinned_by_verdict
from tests._db_required import migrate_to_head
from tests._security_check_ingest import ingest_run, seed_upload
from tests.integration._sca_verdict_world import MINIMIST, World, keys_of
from tests.integration.test_gate_verdict_endpoint import (
    EMPTY_SARIF,
    Host,
    critical_scan,
    engine_of,
    policy,
    resolver_for,
    scan_of,
)

pytestmark = pytest.mark.integration

SHA = hashlib.sha1(b"4-13 commit").hexdigest()
OTHER_SHA = hashlib.sha1(b"4-13 other commit").hexdigest()
PIPELINE = 77


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _env(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    monkeypatch.setenv("GATE_VERDICT_REPOST_WINDOW_DAYS", "30")
    for name in (
        "GATE_CHECKS_ENABLED",
        "GATE_EPSS_THRESHOLD",
        "GATE_KEV_ENABLED",
        "GATE_REACHABLE_CRITICAL_ONLY",
        "GATE_EOL_ENABLED",
        "GATE_INCOMPLETE_SCAN_ENABLED",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """The trigger tasks a commit sends, recorded instead of queued."""
    from services import gate_verdict_triggers

    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(gate_verdict_triggers, "_send", calls.append)
    return calls


@pytest.fixture
def host() -> Host:
    return Host()


def seams(host: Host) -> Seams:
    return Seams(resolver=resolver_for(), adapter_factory=host.factory)


async def write(engine: AsyncEngine, world: World, host: Host, **values: Any) -> GateVerdict:
    submitted = await submit_verdict(
        engine,
        project_id=world.project.id,
        commit_sha=values.pop("commit_sha", SHA),
        pipeline_id=PIPELINE,
        resolver=resolver_for(),
        adapter_factory=host.factory,
        **values,
    )
    return submitted.verdict


def heads(project_id: uuid.UUID) -> list[GateVerdict]:
    with sync_session_scope() as s:
        return list(
            s.execute(
                select(GateVerdict)
                .where(GateVerdict.project_id == project_id)
                .order_by(GateVerdict.created_at, GateVerdict.id)
            ).scalars()
        )


def head_of(project_id: uuid.UUID, sha: str = SHA) -> GateVerdict:
    [row] = [v for v in heads(project_id) if v.is_head and v.commit_sha == sha]
    return row


def audit_count(verdict_id: uuid.UUID) -> int:
    with sync_session_scope() as s:
        return int(
            s.scalar(
                select(sa.func.count())
                .select_from(AuditLog)
                .where(
                    AuditLog.target_table == "gate_verdicts", AuditLog.target_id == str(verdict_id)
                )
            )
            or 0
        )


def only_mine(world: World) -> None:
    """Close every other test's open heads (the beat run is global)."""
    world.s.execute(
        sa.update(GateVerdict)
        .where(GateVerdict.project_id != world.project.id, GateVerdict.is_head.is_(True))
        .values(created_at=datetime.now(tz=UTC) - timedelta(days=400))
    )
    world.s.commit()


def critical_scan_and_finding(world: World) -> tuple[uuid.UUID, uuid.UUID]:
    """A succeeded scan of :data:`SHA` with the captured report, and the
    identity of its critical (CVE-2021-44906)."""
    scan_id = scan_of(world, SHA)
    identities = world.link(world.persist(scan_id))
    world.cut_over()
    rows = world.rows(scan_id)
    critical = next(k for k in keys_of(rows, MINIMIST) if k[0] == world.cve("CVE-2021-44906"))
    return scan_id, identities[critical]


def requested_exception(world: World, finding_id: uuid.UUID) -> uuid.UUID:
    now = datetime.now(tz=UTC)
    row = FindingException(
        project_id=world.project.id,
        check_type="sca",
        scope_kind="finding",
        security_finding_id=finding_id,
        justification="Accepted while the handler is rewritten",
        decision_kind="accept",
        requested_by_user_id=world.member.id,
        status="requested",
        expires_on=now.date() + timedelta(days=10),
        requested_at=now,
    )
    world.s.add(row)
    world.s.commit()
    return row.id


def approve(world: World, exception_id: uuid.UUID, finding_id: uuid.UUID) -> None:
    """The ORM write an approval makes, and what its apply step records."""
    row = world.s.get(FindingException, exception_id)
    assert row is not None
    row.status = "approved"
    row.approver_user_id = world.stranger.id
    row.approved_at = datetime.now(tz=UTC)
    world.s.commit()
    world.set_finding(finding_id, active_exception_id=exception_id)


# ---------------------------------------------------------------------------
# Lifecycle (rule 5)
# ---------------------------------------------------------------------------


async def test_an_approved_exception_passes_the_commit_and_its_expiry_fails_it_again(
    world: World,
    db_factory: async_sessionmaker[Any],
    host: Host,
    sent: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine = engine_of(db_factory)
    scan_id, finding_id = critical_scan_and_finding(world)
    first = await write(engine, world, host, scan_id=scan_id)
    assert first.target_state == "failure"
    assert first.exception_ids == []
    assert [p["state"] for p in host.posts] == ["failed"]

    exception_id = requested_exception(world, finding_id)
    assert sent == [], "a request nobody decided releases nothing"
    approve(world, exception_id, finding_id)
    assert sent == [{"project_ids": [str(world.project.id)], "cause": "finding_exceptions_write"}]

    summary = await reevaluate_projects(engine, [world.project.id], seams=seams(host))
    assert (summary.changed, summary.failed) == (1, 0)
    passed = head_of(world.project.id)
    assert passed.id != first.id
    assert (passed.target_state, passed.overall, passed.delivery_state) == (
        "success",
        "pass",
        "posted",
    )
    assert (passed.created_by_user_id, passed.created_by_api_key_id) == (None, None)
    assert (passed.delivery_pipeline_id, passed.evidence_scan_id) == (PIPELINE, scan_id)
    assert passed.exception_ids == [exception_id]
    assert [p["state"] for p in host.posts] == ["failed", "success"]
    assert host.posts[-1]["pipeline_id"] == PIPELINE

    # The last day passes: nothing has written yet, the safety net sees it.
    yesterday = datetime.now(tz=UTC).date() - timedelta(days=1)
    world.s.execute(
        sa.update(FindingException)
        .where(FindingException.id == exception_id)
        .values(expires_on=yesterday, requested_at=datetime.now(tz=UTC) - timedelta(days=3))
    )
    world.s.commit()
    only_mine(world)
    swept = await run_repost_sweep(engine, seams=seams(host))
    assert swept.changed == 1
    failed_again = head_of(world.project.id)
    assert (failed_again.target_state, failed_again.overall) == ("failure", "fail")
    assert failed_again.exception_ids == []
    assert [p["state"] for p in host.posts] == ["failed", "success", "failed"]

    # The daily expiry sweep then ends the exception and sends the trigger;
    # the result is the same as posted, so nothing more reaches the host.
    import tasks.notify
    from tasks.security_finding_exception_expiry import security_finding_exception_expiry_task

    monkeypatch.setattr(tasks.notify.send_notification_task, "delay", lambda *a, **k: None)
    sent.clear()
    security_finding_exception_expiry_task.run()
    # The sweep is global: other tests' expired exceptions send their own.
    mine = [c for c in sent if str(world.project.id) in (c["project_ids"] or [])]
    assert mine == [{"project_ids": [str(world.project.id)], "cause": "exception_expired"}]
    again = await reevaluate_projects(engine, [world.project.id], seams=seams(host))
    assert (again.unchanged, again.changed) == (1, 0)
    assert len(host.posts) == 3
    with sync_session_scope() as s:
        status = s.scalar(
            select(FindingException.status).where(FindingException.id == exception_id)
        )
    assert status == "expired"


async def test_a_verdict_from_the_ci_records_the_exception_that_released_a_result(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    """The 4-11 write path records it too, and a re-evaluation of that
    verdict finds the same and changes nothing."""
    engine = engine_of(db_factory)
    scan_id, finding_id = critical_scan_and_finding(world)
    exception_id = requested_exception(world, finding_id)
    approve(world, exception_id, finding_id)

    verdict = await write(engine, world, host, scan_id=scan_id)
    assert (verdict.target_state, verdict.exception_ids) == ("success", [exception_id])
    result = await reevaluate_head(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        status_name=verdict.status_name,
        resolver=resolver_for(),
        adapter_factory=host.factory,
    )
    assert result.outcome == "unchanged"


async def test_an_exception_on_a_finding_that_did_not_block_is_still_recorded(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    """The status stays, the exceptions recorded change: a new verdict is
    stored, so none keeps naming an exception that no longer releases
    anything, or misses one that does. The text counts the release
    (unit 4-22a)."""
    engine = engine_of(db_factory)
    scan_id = scan_of(world, SHA)
    identities = world.link(world.persist(scan_id))
    world.cut_over()
    rows = world.rows(scan_id)
    critical = world.cve("CVE-2021-44906")
    other = next(identities[k] for k in keys_of(rows, MINIMIST) if k[0] != critical)
    first = await write(engine, world, host, scan_id=scan_id)
    assert first.target_state == "failure"

    exception_id = requested_exception(world, other)
    approve(world, exception_id, other)
    result = await reevaluate_head(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        status_name=first.status_name,
        resolver=resolver_for(),
        adapter_factory=host.factory,
    )

    assert result.outcome == "changed"
    head = head_of(world.project.id)
    assert (head.target_state, head.overall) == (first.target_state, first.overall)
    assert "sca 1 at or above critical. " in (first.delivery_description or "")
    assert "sca 1 at or above critical, 1 released by exception. " in (
        head.delivery_description or ""
    )
    assert head.exception_ids == [exception_id]


async def test_the_same_result_posts_nothing_and_stamps_evaluated_at(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    engine = engine_of(db_factory)
    scan_id = critical_scan(world, SHA)
    verdict = await write(engine, world, host, scan_id=scan_id)
    assert head_of(world.project.id).evaluated_at is None
    audits = audit_count(verdict.id)

    result = await reevaluate_head(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        status_name=verdict.status_name,
        resolver=resolver_for(),
        adapter_factory=host.factory,
    )

    assert (result.outcome, result.verdict_id) == ("unchanged", verdict.id)
    assert len(host.posts) == 1
    rows = heads(world.project.id)
    assert [r.id for r in rows] == [verdict.id]
    assert rows[0].evaluated_at is not None
    # A check ran, nothing was decided: no audit row for the stamp.
    assert audit_count(verdict.id) == audits


async def test_the_safety_net_takes_the_oldest_result_first(
    world: World, db_factory: async_sessionmaker[Any], host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = engine_of(db_factory)
    critical_scan(world, SHA)
    critical_scan(world, OTHER_SHA)
    older = await write(engine, world, host)
    newer = await write(engine, world, host, commit_sha=OTHER_SHA)
    now = datetime.now(tz=UTC)
    async with db_factory() as session:
        keys = await stale_heads(session, now=now)
    mine = [k for k in keys if k.project_id == world.project.id]
    assert [k.commit_sha for k in mine] == [SHA, OTHER_SHA]

    # A re-evaluation of the older one moves it behind the newer one.
    await reevaluate_head(
        engine, project_id=world.project.id, commit_sha=SHA, status_name=older.status_name
    )
    async with db_factory() as session:
        keys = await stale_heads(session, now=now)
    mine = [k for k in keys if k.project_id == world.project.id]
    assert [k.commit_sha for k in mine] == [OTHER_SHA, SHA]
    assert newer.commit_sha == OTHER_SHA


async def test_a_changed_description_alone_is_a_changed_result(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    """Still failing, but on more findings: the status text changes, so it
    is posted again."""
    engine = engine_of(db_factory)
    scan_id = critical_scan(world, SHA)
    first = await write(engine, world, host, scan_id=scan_id)
    policy(world, "sca", block_severity="high")

    result = await reevaluate_head(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        status_name=first.status_name,
        resolver=resolver_for(),
        adapter_factory=host.factory,
    )

    assert result.outcome == "changed"
    head = head_of(world.project.id)
    assert (head.target_state, head.overall) == ("failure", "fail")
    assert head.delivery_description != first.delivery_description
    assert [p["state"] for p in host.posts] == ["failed", "failed"]
    assert host.posts[-1]["description"] == head.delivery_description


async def test_the_re_evaluation_keeps_to_the_scan_the_verdict_was_judged_on(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    """A newer, clean scan of the same commit is the CI's next verdict to
    use, not a re-evaluation's."""
    engine = engine_of(db_factory)
    scan_id = critical_scan(world, SHA)
    first = await write(engine, world, host, scan_id=scan_id)
    newer = scan_of(world, SHA)
    assert newer != scan_id

    result = await reevaluate_head(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        status_name=first.status_name,
        resolver=resolver_for(),
        adapter_factory=host.factory,
    )

    assert result.outcome == "unchanged"
    assert len(host.posts) == 1


# ---------------------------------------------------------------------------
# Skipped heads
# ---------------------------------------------------------------------------


async def test_a_head_outside_the_window_or_archived_is_left(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    engine = engine_of(db_factory)
    critical_scan(world, SHA)
    verdict = await write(engine, world, host)
    key = {"project_id": world.project.id, "commit_sha": SHA, "status_name": verdict.status_name}
    world.s.execute(
        sa.update(GateVerdict)
        .where(GateVerdict.id == verdict.id)
        .values(created_at=datetime.now(tz=UTC) - timedelta(days=31))
    )
    world.s.commit()
    assert (await reevaluate_head(engine, **key)).reason == "closed"
    async with db_factory() as session:
        assert HeadKey(**key) not in await stale_heads(session, now=datetime.now(tz=UTC))

    world.s.execute(
        sa.update(GateVerdict).where(GateVerdict.id == verdict.id).values(created_at=sa.func.now())
    )
    world.project.archived_at = datetime.now(tz=UTC)
    world.s.commit()
    assert (await reevaluate_head(engine, **key)).reason == "archived"
    async with db_factory() as session:
        assert HeadKey(**key) not in await stale_heads(session, now=datetime.now(tz=UTC))
    assert len(host.posts) == 1


async def test_a_scan_that_appeared_after_a_verdict_without_one_is_left_to_the_ci(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    engine = engine_of(db_factory)
    verdict = await write(engine, world, host)
    assert verdict.target_state == "failure"  # no run (D4-4)
    scan_of(world, SHA)

    result = await reevaluate_head(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        status_name=verdict.status_name,
        resolver=resolver_for(),
        adapter_factory=host.factory,
    )

    assert result.reason == "scan_appeared"
    assert [v.id for v in heads(world.project.id)] == [verdict.id]
    assert len(host.posts) == 1
    # Stamped, so the safety net moves on instead of choosing it forever.
    assert head_of(world.project.id).evaluated_at is not None


async def test_a_safety_net_batch_of_skipped_heads_moves_on(
    world: World, db_factory: async_sessionmaker[Any], host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Codex 2: the oldest heads all skipped (scan_appeared) must not be
    chosen again on the next run."""
    engine = engine_of(db_factory)
    await write(engine, world, host)
    await write(engine, world, host, commit_sha=OTHER_SHA)
    scan_of(world, SHA)
    scan_of(world, OTHER_SHA)
    only_mine(world)
    monkeypatch.setattr(reevaluation, "SAFETY_NET_BATCH", 1)

    first = await run_repost_sweep(engine, seams=seams(host))
    second = await run_repost_sweep(engine, seams=seams(host))

    assert (first.skipped, second.skipped) == (1, 1)
    assert first.last is not None and second.last is not None
    assert first.last != second.last


async def test_a_commit_without_evidence_waits_once_its_policy_no_longer_blocks(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    """Lifecycle: failed for the missing scan, pending once SCA only
    observes (never a pass on nothing), passed by an upload."""
    engine = engine_of(db_factory)
    failed = await write(engine, world, host)
    assert (failed.target_state, failed.overall) == ("failure", "fail")
    policy(world, "sca", enforcement_mode="observe")

    summary = await reevaluate_projects(engine, [world.project.id], seams=seams(host))
    assert (summary.changed, summary.failed) == (1, 0)
    waiting = head_of(world.project.id)
    assert (waiting.target_state, waiting.overall) == ("pending", "pending")
    assert (waiting.delivery_description or "").startswith("Waiting: no finished scan or upload")

    # The same again: judged, nothing written or posted.
    summary = await reevaluate_projects(engine, [world.project.id], seams=seams(host))
    assert (summary.unchanged, summary.changed) == (1, 0)
    assert head_of(world.project.id).id == waiting.id
    assert head_of(world.project.id).evaluated_at is not None
    assert [p["state"] for p in host.posts] == ["failed", "pending"]

    run_id = seed_upload(world.project.id, EMPTY_SARIF, check_type="sast", commit_sha=SHA)
    assert ingest_run(run_id)["status"] == "completed"
    await reevaluate_projects(engine, [world.project.id], seams=seams(host))
    passed = head_of(world.project.id)
    assert (passed.target_state, passed.evidence_run_ids) == ("success", [run_id])
    assert [p["state"] for p in host.posts] == ["failed", "pending", "success"]


async def test_heads_that_keep_failing_do_not_hold_the_safety_net(
    world: World, db_factory: async_sessionmaker[Any], host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The batch takes the heads judged longest ago: one whose judgement
    raises goes behind the others instead of coming first every run."""
    engine = engine_of(db_factory)
    critical_scan(world, SHA)
    critical_scan(world, OTHER_SHA)
    broken = await write(engine, world, host)
    await write(engine, world, host, commit_sha=OTHER_SHA)
    only_mine(world)
    monkeypatch.setattr(reevaluation, "SAFETY_NET_BATCH", 1)
    real = reevaluate_head

    async def fails_for_one(*args: Any, **values: Any) -> Any:
        if values["commit_sha"] == SHA:
            raise RuntimeError("cannot be judged")
        return await real(*args, **values)

    monkeypatch.setattr(reevaluation, "reevaluate_head", fails_for_one)
    with capture_logs() as logs:
        first = await run_repost_sweep(engine, seams=seams(host))
    [logged] = [e for e in logs if e["event"] == "gate_verdict.reevaluation_failed"]
    assert (logged["project_id"], logged["commit_sha"]) == (str(world.project.id), SHA)
    second = await run_repost_sweep(engine, seams=seams(host))
    assert (first.failed, second.failed, second.unchanged) == (1, 0, 1)
    head = head_of(world.project.id)
    assert (head.id, head.target_state) == (broken.id, broken.target_state)
    assert head.reevaluation_note is None


async def test_a_failed_judgement_moves_only_the_head_it_was_of(
    world: World, db_factory: async_sessionmaker[Any], host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The superseded verdict of the commit is history, and the note of the
    last judgement stays: this one decided nothing."""
    engine = engine_of(db_factory)
    critical_scan(world, SHA)
    old = await write(engine, world, host)
    head = await write(engine, world, host)
    before = datetime.now(tz=UTC) - timedelta(days=1)
    world.s.execute(
        sa.update(GateVerdict)
        .where(GateVerdict.id == head.id)
        .values(evaluated_at=before, reevaluation_note="scan_appeared")
    )
    world.s.commit()
    only_mine(world)

    async def fails(*_: Any, **__: Any) -> Any:
        raise RuntimeError("cannot be judged")

    monkeypatch.setattr(reevaluation, "reevaluate_head", fails)
    assert (await run_repost_sweep(engine, seams=seams(host))).failed == 1
    rows = {row.id: row for row in heads(world.project.id)}
    assert rows[old.id].evaluated_at is None
    moved = rows[head.id].evaluated_at
    assert moved is not None and moved > before
    assert rows[head.id].reevaluation_note == "scan_appeared"


async def test_a_head_written_during_the_run_is_not_moved(
    world: World, db_factory: async_sessionmaker[Any], host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The failure was the previous head's, not the one CI wrote meanwhile."""
    engine = engine_of(db_factory)
    critical_scan(world, SHA)
    await write(engine, world, host)
    only_mine(world)
    written: list[uuid.UUID] = []

    async def fails_after_a_write(*_: Any, **__: Any) -> Any:
        written.append((await write(engine, world, host)).id)
        raise RuntimeError("cannot be judged")

    monkeypatch.setattr(reevaluation, "reevaluate_head", fails_after_a_write)
    assert (await run_repost_sweep(engine, seams=seams(host))).failed == 1
    head = head_of(world.project.id)
    assert [head.id] == written
    assert head.evaluated_at is None


async def test_a_pass_on_uploads_alone_waits_once_their_runs_are_deleted(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    engine = engine_of(db_factory)
    policy(world, "sca", enforcement_mode="observe")
    run_id = seed_upload(world.project.id, EMPTY_SARIF, check_type="sast", commit_sha=SHA)
    assert ingest_run(run_id)["status"] == "completed"
    assert (await write(engine, world, host)).target_state == "success"
    # Later commits' runs replace it as the current one, so it can be deleted.
    for _ in range(2):
        later = seed_upload(world.project.id, EMPTY_SARIF, check_type="sast", commit_sha=OTHER_SHA)
        assert ingest_run(later)["status"] == "completed"
    world.s.execute(sa.delete(SecurityCheckRun).where(SecurityCheckRun.id == run_id))
    world.s.commit()

    await reevaluate_projects(engine, [world.project.id], seams=seams(host))
    head = head_of(world.project.id)
    assert (head.target_state, head.overall) == ("pending", "pending")
    assert [p["state"] for p in host.posts] == ["success", "pending"]


async def test_a_passing_head_whose_scan_is_gone_posts_failure_once(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    """security-reviewer 6: it can no longer be checked, so it no longer
    passes on the host."""
    engine = engine_of(db_factory)
    scan_id, finding_id = critical_scan_and_finding(world)
    exception_id = requested_exception(world, finding_id)
    approve(world, exception_id, finding_id)
    verdict = await write(engine, world, host, scan_id=scan_id)
    assert verdict.target_state == "success"
    world.s.execute(sa.update(Scan).where(Scan.id == scan_id).values(status="failed"))
    world.s.commit()

    async def again() -> Any:
        return await reevaluate_head(
            engine,
            project_id=world.project.id,
            commit_sha=SHA,
            status_name=verdict.status_name,
            resolver=resolver_for(),
            adapter_factory=host.factory,
        )

    result = await again()
    assert (result.outcome, result.reason) == ("changed", "evidence_gone")
    head = head_of(world.project.id)
    assert (head.target_state, head.overall) == ("failure", "fail")
    assert head.delivery_description == posting.EVIDENCE_REMOVED_DESCRIPTION
    assert head.delivery_pipeline_id == PIPELINE
    assert [p["state"] for p in host.posts] == ["success", "failed"]
    assert host.posts[-1]["description"] == posting.EVIDENCE_REMOVED_DESCRIPTION

    repeated = await again()
    assert (repeated.outcome, repeated.reason) == ("skipped", "evidence_gone")
    assert len(host.posts) == 2
    assert head_of(world.project.id).evaluated_at is not None


async def test_a_re_evaluation_waits_for_the_head_lock(
    world: World, db_factory: async_sessionmaker[Any], host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = engine_of(db_factory)
    critical_scan(world, SHA)
    verdict = await write(engine, world, host)
    monkeypatch.setattr(gate_verdict_service, "HEAD_LOCK_TIMEOUT_SECONDS", 1)
    async with engine.connect() as connection:
        from sqlalchemy.ext.asyncio import AsyncSession

        holder = AsyncSession(bind=connection)
        await gate_verdict_service.hold_head_lock(
            holder, world.project.id, SHA, verdict.status_name
        )
        await holder.commit()
        with pytest.raises(VerdictBusy):
            await reevaluate_head(
                engine, project_id=world.project.id, commit_sha=SHA, status_name=verdict.status_name
            )
        await gate_verdict_service.release_session_locks(holder)
        await holder.close()


# ---------------------------------------------------------------------------
# Reposts
# ---------------------------------------------------------------------------


async def test_a_failed_post_is_tried_again_once_its_wait_has_passed(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    engine = engine_of(db_factory)
    critical_scan(world, SHA)
    host.error = VcsError("refused")
    verdict = await write(engine, world, host)
    assert head_of(world.project.id).delivery_state == "failed"
    host.error = None
    only_mine(world)

    early = await run_repost_sweep(engine, seams=seams(host))
    assert early.reposted == 0 and host.posts == []

    world.s.execute(
        sa.update(GateVerdict)
        .where(GateVerdict.id == verdict.id)
        .values(delivery_attempted_at=datetime.now(tz=UTC) - timedelta(minutes=6))
    )
    world.s.commit()
    swept = await run_repost_sweep(engine, seams=seams(host))
    assert swept.reposted == 1
    assert [p["state"] for p in host.posts] == ["failed"]
    assert head_of(world.project.id).delivery_state == "posted"
    # Posted: the next run leaves it.
    again = await run_repost_sweep(engine, seams=seams(host))
    assert (again.reposted, again.skipped) == (0, 0)
    assert len(host.posts) == 1


async def test_a_post_that_may_still_land_waits_out_the_settle_window(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    engine = engine_of(db_factory)
    critical_scan(world, SHA)
    error = VcsError("timed out")
    error.__cause__ = httpx.ReadTimeout("read")
    host.error = error
    verdict = await write(engine, world, host)
    stored = head_of(world.project.id)
    assert (stored.delivery_state, stored.delivery_maybe_sent_at is not None) == ("unknown", True)
    host.error = None
    only_mine(world)

    # Its wait passed, the settle window not: repost_head leaves it.
    world.s.execute(
        sa.update(GateVerdict)
        .where(GateVerdict.id == verdict.id)
        .values(delivery_attempted_at=datetime.now(tz=UTC) - timedelta(minutes=6))
    )
    world.s.commit()
    held = await run_repost_sweep(engine, seams=seams(host))
    assert (held.reposted, host.posts) == (0, [])

    world.s.execute(
        sa.update(GateVerdict)
        .where(GateVerdict.id == verdict.id)
        .values(delivery_maybe_sent_at=datetime.now(tz=UTC) - timedelta(minutes=6))
    )
    world.s.commit()
    swept = await run_repost_sweep(engine, seams=seams(host))
    assert swept.reposted == 1
    assert head_of(world.project.id).delivery_state == "posted"


class WorkerDied(BaseException):
    """A process that stops mid-post: nothing after the request runs."""


async def test_a_worker_dying_between_send_and_record_leaves_the_mark(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    """Codex 3: the request may have landed, so the next verdict accepted
    within the settle window stays unknown instead of posted."""
    engine = engine_of(db_factory)
    critical_scan(world, SHA)
    host.error = WorkerDied()  # type: ignore[assignment]
    with pytest.raises(WorkerDied):
        await write(engine, world, host)
    stored = head_of(world.project.id)
    assert stored.delivery_state == "unknown"
    assert stored.delivery_maybe_sent_at is not None
    assert stored.delivery_maybe_sent_at == stored.delivery_attempted_at

    host.error = None
    later = await write(engine, world, host)
    assert (later.delivery_state, later.delivery_reason) == ("unknown", "earlier_post_unsettled")


async def test_an_answered_post_puts_the_mark_back(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    """The mark set before sending goes back to what it was once the host
    answers: an answered request cannot land late."""
    engine = engine_of(db_factory)
    critical_scan(world, SHA)
    verdict = await write(engine, world, host)
    stored = head_of(world.project.id)
    assert (stored.delivery_state, stored.delivery_maybe_sent_at) == ("posted", None)
    host.error = VcsError("refused")
    await write(engine, world, host)
    assert head_of(world.project.id).delivery_maybe_sent_at is None
    assert verdict.id != head_of(world.project.id).id


async def test_the_safety_net_runs_when_reposts_use_up_their_time(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    """Codex 2: reposts out of time leave the rest for the next run, and the
    safety net still starts."""
    engine = engine_of(db_factory)
    critical_scan(world, SHA)
    critical_scan(world, OTHER_SHA)
    host.error = VcsError("refused")
    await write(engine, world, host)
    await write(engine, world, host, commit_sha=OTHER_SHA)
    host.error = None
    only_mine(world)
    world.s.execute(
        sa.update(GateVerdict)
        .where(GateVerdict.project_id == world.project.id)
        .values(delivery_attempted_at=datetime.now(tz=UTC) - timedelta(minutes=6))
    )
    world.s.commit()

    swept = await run_repost_sweep(engine, seams=seams(host), repost_seconds=0)

    assert swept.reposted == 1
    assert len(swept.remaining) == 1
    assert swept.unchanged >= 1  # the safety net ran


async def test_background_work_takes_a_write_slot_and_yields_when_none_is_free(
    world: World, db_factory: async_sessionmaker[Any], host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    """security-reviewer 5: reposts and re-evaluations count against
    GATE_VERDICT_MAX_CONCURRENT_PER_PROJECT."""
    engine = engine_of(db_factory)
    critical_scan(world, SHA)
    host.error = VcsError("refused")
    verdict = await write(engine, world, host)
    host.error = None
    monkeypatch.setenv("GATE_VERDICT_MAX_CONCURRENT_PER_PROJECT", "1")
    async with engine.connect() as connection:
        from sqlalchemy.ext.asyncio import AsyncSession

        holder = AsyncSession(bind=connection)
        assert await gate_verdict_service.try_hold_slot(holder, world.project.id, 1) == 0
        await holder.commit()
        with pytest.raises(VerdictBusy):
            await reevaluate_head(
                engine, project_id=world.project.id, commit_sha=SHA, status_name=verdict.status_name
            )
        with pytest.raises(VerdictBusy):
            await repost_head(
                engine, project_id=world.project.id, commit_sha=SHA, status_name=verdict.status_name
            )
        only_mine(world)
        world.s.execute(
            sa.update(GateVerdict)
            .where(GateVerdict.id == verdict.id)
            .values(delivery_attempted_at=datetime.now(tz=UTC) - timedelta(minutes=6))
        )
        world.s.commit()
        swept = await run_repost_sweep(engine, seams=seams(host))
        assert swept.busy >= 1 and swept.reposted == 0
        await gate_verdict_service.release_session_locks(holder)
        await holder.close()
    assert host.posts == []


@pytest.fixture
def audit_listeners(request: pytest.FixtureRequest) -> Iterator[bool]:
    """Run with the audit listeners on ``Session`` installed (the API) or
    not (a Celery worker), and leave them as they were."""
    from core import audit

    pairs = (("before_flush", audit._before_flush), ("after_flush", audit._after_flush))
    before = {name: sa.event.contains(Session, name, fn) for name, fn in pairs}
    wanted = bool(request.param)
    for name, fn in pairs:
        if wanted and not before[name]:
            sa.event.listen(Session, name, fn)
        if not wanted and before[name]:
            sa.event.remove(Session, name, fn)
    try:
        yield wanted
    finally:
        for name, fn in pairs:
            now = sa.event.contains(Session, name, fn)
            if before[name] and not now:
                sa.event.listen(Session, name, fn)
            if not before[name] and now:
                sa.event.remove(Session, name, fn)


@pytest.mark.parametrize("audit_listeners", [True, False], ids=["api", "worker"], indirect=True)
async def test_a_re_evaluation_audit_row_names_the_cause(
    world: World, db_factory: async_sessionmaker[Any], host: Host, audit_listeners: bool
) -> None:
    """security-reviewer 7: the verdict nobody requested says why, whether
    the process has the audit listener (the API) or not (a Celery worker,
    where the service writes the row itself). One create row either way."""
    engine = engine_of(db_factory)
    scan_id, finding_id = critical_scan_and_finding(world)
    await write(engine, world, host, scan_id=scan_id)
    exception_id = requested_exception(world, finding_id)
    approve(world, exception_id, finding_id)

    summary = await reevaluate_projects(
        engine, [world.project.id], seams=seams(host), cause="finding_exceptions_write"
    )

    assert summary.changed == 1
    head = head_of(world.project.id)
    with sync_session_scope() as s:
        row = s.scalars(
            select(AuditLog).where(
                AuditLog.target_table == "gate_verdicts",
                AuditLog.target_id == str(head.id),
                AuditLog.action == "create",
            )
        ).one()
        assert row.actor_user_id is None
        assert row.request_id == posting.REEVALUATION_REQUEST_ID
        assert row.diff is not None
        assert row.diff["reevaluation_cause"] == "finding_exceptions_write"
        assert row.diff["previous_verdict_id"]
        assert row.team_id == world.project.group_id


# ---------------------------------------------------------------------------
# Rematch selection (Codex 1)
# ---------------------------------------------------------------------------


def _due_rematches(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    from services import rematch_queue
    from tasks import vulnerability_rematch

    queued: list[str] = []
    monkeypatch.setattr(rematch_queue, "_has_stored_sbom", lambda *_: True)
    # Each call is a tick of its own, long after the one before.
    with sync_session_scope() as s:
        s.execute(sa.update(Scan).values(rematch_attempted_at=None))
        s.commit()
    monkeypatch.setattr(vulnerability_rematch, "vuln_rematch_batch_size", lambda: 100_000)
    monkeypatch.setattr(vulnerability_rematch.rematch_scan_findings, "delay", queued.append)
    vulnerability_rematch.enqueue_due_rematches.run()
    return queued


async def test_a_scan_a_head_verdict_stands_on_is_rematched_after_the_branch_moved(
    world: World, db_factory: async_sessionmaker[Any], host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The branch's tip is a newer commit, so the scan is not the ref's live
    result; inside the repost window the verdict keeps it matched, past the
    window (or with verdicts off) it drops out."""
    engine = engine_of(db_factory)
    scan_id = critical_scan(world, SHA)
    world.s.execute(sa.update(Scan).where(Scan.id == scan_id).values(ref_tip_sha=OTHER_SHA))
    world.s.commit()
    verdict = await write(engine, world, host, scan_id=scan_id)

    assert str(scan_id) in _due_rematches(monkeypatch)

    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "false")
    assert str(scan_id) not in _due_rematches(monkeypatch)
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")

    world.s.execute(
        sa.update(GateVerdict)
        .where(GateVerdict.id == verdict.id)
        .values(created_at=datetime.now(tz=UTC) - timedelta(days=31))
    )
    world.s.commit()
    assert str(scan_id) not in _due_rematches(monkeypatch)


async def test_the_retry_wait_grows_with_the_attempts(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    engine = engine_of(db_factory)
    critical_scan(world, SHA)
    host.error = VcsError("refused")
    verdict = await write(engine, world, host)
    world.s.execute(
        sa.update(GateVerdict)
        .where(GateVerdict.id == verdict.id)
        .values(
            delivery_attempts=3,
            delivery_attempted_at=datetime.now(tz=UTC) - timedelta(minutes=12),
        )
    )
    world.s.commit()
    async with db_factory() as session:
        due = await reevaluation.heads_to_repost(session, now=datetime.now(tz=UTC))
    assert all(k.project_id != world.project.id for k in due)  # 3 attempts: 20 minutes
    world.s.execute(
        sa.update(GateVerdict)
        .where(GateVerdict.id == verdict.id)
        .values(delivery_attempted_at=datetime.now(tz=UTC) - timedelta(minutes=21))
    )
    world.s.commit()
    async with db_factory() as session:
        due = await reevaluation.heads_to_repost(session, now=datetime.now(tz=UTC))
    assert any(k.project_id == world.project.id for k in due)
    # A head never attempted is due at once, whatever its attempts say.
    world.s.execute(
        sa.update(GateVerdict)
        .where(GateVerdict.id == verdict.id)
        .values(delivery_attempted_at=None)
    )
    world.s.commit()
    async with db_factory() as session:
        due = await reevaluation.heads_to_repost(session, now=datetime.now(tz=UTC))
    assert any(k.project_id == world.project.id for k in due)


# ---------------------------------------------------------------------------
# Trigger chunks
# ---------------------------------------------------------------------------


async def test_a_chunk_out_of_time_leaves_the_rest_and_the_cursor(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    engine = engine_of(db_factory)
    critical_scan(world, SHA)
    critical_scan(world, OTHER_SHA)
    await write(engine, world, host)
    await write(engine, world, host, commit_sha=OTHER_SHA)
    first, second = sorted([SHA, OTHER_SHA])

    chunk = await reevaluate_projects(engine, [world.project.id], seams=seams(host), run_seconds=0)
    assert chunk.unchanged == 1
    assert chunk.last is not None and chunk.last.commit_sha == first
    assert [k.commit_sha for k in chunk.remaining] == [second]

    rest = await reevaluate_projects(
        engine, [world.project.id], after=chunk.last, seams=seams(host), run_seconds=0
    )
    assert rest.unchanged == 1 and rest.remaining == []
    assert rest.last is not None and rest.last.commit_sha == second


async def test_nothing_runs_while_the_setting_is_off(
    world: World,
    db_factory: async_sessionmaker[Any],
    host: Host,
    monkeypatch: pytest.MonkeyPatch,
    sent: list[dict[str, Any]],
) -> None:
    engine = engine_of(db_factory)
    critical_scan(world, SHA)
    await write(engine, world, host)
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "false")
    assert (await reevaluate_projects(engine, None, seams=seams(host))).as_dict()["unchanged"] == 0
    assert (await run_repost_sweep(engine, seams=seams(host))).as_dict()["unchanged"] == 0
    world.project.name = world.project.name + " renamed"
    world.s.add(world.project)
    world.s.commit()
    from tasks.gate_verdict_repost import gate_verdict_reevaluate_task, gate_verdict_repost_task

    assert gate_verdict_repost_task.run() == {"enabled": False, "skipped_reason": "disabled"}
    assert gate_verdict_reevaluate_task.run(project_ids=[str(world.project.id)]) == {
        "enabled": False,
        "skipped_reason": "disabled",
    }
    assert sent == []
    assert isinstance(world.s.get(Project, world.project.id), Project)


# ---------------------------------------------------------------------------
# The text of reposted and re-evaluated statuses (unit 4-19)
# ---------------------------------------------------------------------------


async def evaluate_again(
    engine: AsyncEngine, world: World, host: Host, verdict: GateVerdict, kind: str = "gitlab"
) -> Any:
    return await reevaluate_head(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        status_name=verdict.status_name,
        resolver=resolver_for(kind),
        adapter_factory=host.factory,
    )


async def test_a_change_of_language_alone_writes_nothing_and_a_change_is_in_the_new_one(
    world: World, db_factory: async_sessionmaker[Any], host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PORTAL_PUBLIC_URL", "https://portal.example.com")
    monkeypatch.setenv("HOST_TEXT_LANGUAGE", "ko")
    engine = engine_of(db_factory)
    scan_id = critical_scan(world, SHA)
    first = await write(engine, world, host, scan_id=scan_id)
    assert str(first.delivery_description).startswith("차단: ")

    monkeypatch.setenv("HOST_TEXT_LANGUAGE", "en")
    same = await evaluate_again(engine, world, host, first)
    assert same.outcome == "unchanged" and len(host.posts) == 1

    policy(world, "sca", block_severity="high")
    changed = await evaluate_again(engine, world, host, first)
    assert changed.outcome == "changed"
    head = head_of(world.project.id)
    assert str(head.delivery_description).startswith("Blocked: ")
    assert host.posts[-1]["description"] == head.delivery_description
    assert host.posts[-1]["target_url"].endswith(f"/gate-verdicts/{head.id}")

    monkeypatch.setenv("HOST_TEXT_LANGUAGE", "ko")
    policy_row = world.s.execute(
        select(SecurityCheckPolicy).where(
            SecurityCheckPolicy.organization_id == world.group.organization_id
        )
    ).scalar_one()
    policy_row.block_severity = "critical"
    world.s.commit()
    assert (await evaluate_again(engine, world, host, first)).outcome == "changed"
    assert host.posts[-1]["description"].startswith("차단: ")


async def test_a_repost_sends_the_korean_text_and_the_link_again(
    world: World, db_factory: async_sessionmaker[Any], host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PORTAL_PUBLIC_URL", "https://portal.example.com")
    monkeypatch.setenv("HOST_TEXT_LANGUAGE", "ko")
    engine = engine_of(db_factory)
    critical_scan(world, SHA)
    host.error = VcsError("refused")
    verdict = await write(engine, world, host)
    host.error = None
    monkeypatch.setenv("HOST_TEXT_LANGUAGE", "en")

    delivery = await repost_head(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        status_name=verdict.status_name,
        resolver=resolver_for(),
        adapter_factory=host.factory,
    )

    assert delivery is not None and delivery.state == "posted"
    [post] = host.posts
    assert post["description"] == verdict.delivery_description
    assert post["description"].startswith("차단: ")
    assert post["target_url"] == f"https://portal.example.com/projects/{world.project.id}" + (
        f"/gate-verdicts/{verdict.id}"
    )


async def test_a_re_evaluation_keeps_to_the_github_length(
    world: World, db_factory: async_sessionmaker[Any], host: Host
) -> None:
    """The head was written for GitLab (255); the connection is now GitHub."""
    engine = engine_of(db_factory)
    scan_id = critical_scan(world, SHA)
    first = await write(engine, world, host, scan_id=scan_id)
    assert len(str(first.delivery_description)) > 140

    assert (await evaluate_again(engine, world, host, first, kind="github")).outcome == "changed"
    assert len(host.posts[-1]["description"]) <= 140
    # The same result for the same host writes nothing more.
    again = await evaluate_again(engine, world, host, first, kind="github")
    assert again.outcome == "unchanged" and len(host.posts) == 2


async def test_the_evidence_removed_status_is_korean_and_posted_once(
    world: World, db_factory: async_sessionmaker[Any], host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOST_TEXT_LANGUAGE", "ko")
    engine = engine_of(db_factory)
    scan_id, finding_id = critical_scan_and_finding(world)
    exception_id = requested_exception(world, finding_id)
    approve(world, exception_id, finding_id)
    verdict = await write(engine, world, host, scan_id=scan_id)
    assert verdict.target_state == "success"
    world.s.execute(sa.update(Scan).where(Scan.id == scan_id).values(status="failed"))
    world.s.commit()

    result = await evaluate_again(engine, world, host, verdict)
    assert (result.outcome, result.reason) == ("changed", "evidence_gone")
    assert host.posts[-1]["description"].startswith("차단: 이 판정의 근거")
    monkeypatch.setenv("HOST_TEXT_LANGUAGE", "en")
    repeated = await evaluate_again(engine, world, host, verdict)
    assert (repeated.outcome, repeated.reason) == ("skipped", "evidence_gone")
    assert len(host.posts) == 2


# ---------------------------------------------------------------------------
# Unit 4-22a: the flow check's re-evaluation after an approval
# ---------------------------------------------------------------------------


async def _no_connection(*_: Any, **__: Any) -> None:
    return None


async def _unconnected_write(engine: AsyncEngine, world: World, scan_id: uuid.UUID) -> GateVerdict:
    submitted = await submit_verdict(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        scan_id=scan_id,
        resolver=_no_connection,
    )
    return submitted.verdict


async def _unconnected_reevaluation(
    engine: AsyncEngine, world: World, status_name: str
) -> posting.Reevaluation:
    return await reevaluate_head(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        status_name=status_name,
        resolver=_no_connection,
        cause="finding_exceptions_write",
    )


async def test_an_approval_without_a_connection_writes_the_released_result(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """The flow check's setting: no code host connection, so the shortest
    limit (140). The approval still writes a new head that records the
    exception, and the text names why the first one blocked."""
    engine = engine_of(db_factory)
    scan_id, finding_id = critical_scan_and_finding(world)
    first = await _unconnected_write(engine, world, scan_id)
    assert first.target_state == "failure"
    assert "sca 1 at or above critical" in (first.delivery_description or "")
    approve(world, requested_exception(world, finding_id), finding_id)

    result = await _unconnected_reevaluation(engine, world, first.status_name)

    assert result.outcome == "changed"
    head = head_of(world.project.id)
    assert head.id == result.verdict_id
    assert len(head.exception_ids) == 1
    assert head.reevaluation_note is None


async def test_a_scan_that_no_longer_records_the_commit_is_said_on_the_head(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """The flow check saw a re-evaluation after an approval stamp only
    ``evaluated_at``: the scan the head was judged on no longer recorded the
    commit (set outside the portal, which clears ``scanned_sha`` only on a
    scan that has not ended), the gate read ``baseline_sha_mismatch``, and
    the shortened text of both results was the same. The head now says why
    it was not judged again."""
    engine = engine_of(db_factory)
    scan_id, finding_id = critical_scan_and_finding(world)
    first = await _unconnected_write(engine, world, scan_id)
    approve(world, requested_exception(world, finding_id), finding_id)
    world.s.execute(
        sa.update(Scan).where(Scan.id == scan_id).values(scanned_sha=None, sha_source=None)
    )
    world.s.commit()

    result = await _unconnected_reevaluation(engine, world, first.status_name)

    assert (result.outcome, result.reason) == ("skipped", "scan_commit_changed")
    head = head_of(world.project.id)
    assert head.id == first.id
    assert head.reevaluation_note == "scan_commit_changed"
    assert head.evaluated_at is not None

    # The scan records the commit again: the next re-evaluation judges it
    # and the new head carries no note.
    world.s.execute(
        sa.update(Scan).where(Scan.id == scan_id).values(scanned_sha=SHA, sha_source="ref_head")
    )
    world.s.commit()
    again = await _unconnected_reevaluation(engine, world, first.status_name)
    assert again.outcome == "changed"
    assert head_of(world.project.id).reevaluation_note is None


def lose_the_commit(world: World, scan_id: uuid.UUID) -> None:
    world.s.execute(
        sa.update(Scan).where(Scan.id == scan_id).values(scanned_sha=None, sha_source=None)
    )
    world.s.commit()


@pytest.mark.parametrize("change", ["revoke", "tighten", "nothing"])
async def test_a_passing_head_whose_scan_lost_the_commit_fails(
    world: World, db_factory: async_sessionmaker[Any], host: Host, change: str
) -> None:
    """PR #883 review: a pass that cannot be checked again must not stay
    green, whatever changed: an exception revoked, a policy made stricter,
    or nothing but the safety net's turn."""
    engine = engine_of(db_factory)
    scan_id, finding_id = critical_scan_and_finding(world)
    exception_id = requested_exception(world, finding_id)
    approve(world, exception_id, finding_id)
    first = await write(engine, world, host, scan_id=scan_id)
    assert first.target_state == "success"
    lose_the_commit(world, scan_id)
    if change == "revoke":
        row = world.s.get(FindingException, exception_id)
        assert row is not None
        row.status = "revoked"
        row.closed_at = datetime.now(tz=UTC)
        row.revoke_reason = "The handler ships after all"
        world.s.commit()
        world.set_finding(finding_id, active_exception_id=None)
    elif change == "tighten":
        policy(world, "sca", block_severity="low")

    result = await evaluate_again(engine, world, host, first)

    assert result.outcome == "changed"
    head = head_of(world.project.id)
    assert (head.target_state, head.overall, head.reevaluation_note) == ("failure", "fail", None)
    assert "scan does not record this commit" in str(head.delivery_description)
    assert [p["state"] for p in host.posts] == ["success", "failed"]

    # It fails now, so the next look leaves it and says why.
    again = await evaluate_again(engine, world, host, first)
    assert (again.outcome, again.reason) == ("skipped", "scan_commit_changed")
    assert head_of(world.project.id).reevaluation_note == "scan_commit_changed"
    assert len(host.posts) == 2


@pytest.mark.parametrize("change", ["approve", "tighten"])
async def test_a_failing_head_whose_scan_lost_the_commit_stays_failing(
    world: World, db_factory: async_sessionmaker[Any], host: Host, change: str
) -> None:
    engine = engine_of(db_factory)
    scan_id, finding_id = critical_scan_and_finding(world)
    first = await write(engine, world, host, scan_id=scan_id)
    assert first.target_state == "failure"
    lose_the_commit(world, scan_id)
    if change == "approve":
        approve(world, requested_exception(world, finding_id), finding_id)
    else:
        policy(world, "sca", block_severity="low")

    result = await evaluate_again(engine, world, host, first)

    assert (result.outcome, result.reason) == ("skipped", "scan_commit_changed")
    head = head_of(world.project.id)
    assert (head.id, head.target_state) == (first.id, "failure")
    assert head.reevaluation_note == "scan_commit_changed"
    assert len(host.posts) == 1


def _short_sca_text(monkeypatch: pytest.MonkeyPatch) -> None:
    """Descriptions too short to hold any reason, as with many gates."""
    monkeypatch.setattr(posting, "description_limit", lambda _kind: len("Blocked: sca"))


async def test_more_findings_behind_the_same_text_are_stored_and_not_posted(
    world: World, db_factory: async_sessionmaker[Any], host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR #883 review: the text says only "Blocked: sca", so a second
    finding read "unchanged" and the page kept the old count. The new head
    has the new counts and the delivery of the post the host still shows."""
    _short_sca_text(monkeypatch)
    engine = engine_of(db_factory)
    scan_id = critical_scan(world, SHA)
    first = await write(engine, world, host, scan_id=scan_id)
    assert first.delivery_description == "Blocked: sca"
    assert (await evaluate_again(engine, world, host, first)).outcome == "unchanged"
    before = next(c for c in first.checks if c["check_type"] == "sca")
    policy(world, "sca", block_severity="low")

    result = await evaluate_again(engine, world, host, first)

    assert (result.outcome, result.reason) == ("changed", "details_only")
    head = head_of(world.project.id)
    assert head.id == result.verdict_id != first.id
    after = next(c for c in head.checks if c["check_type"] == "sca")
    assert after["blocking_count"] > before["blocking_count"]
    assert after["policy"]["block_severity"] == "low"
    assert len(host.posts) == 1, "the host already shows this text"
    posted = next(v for v in heads(world.project.id) if v.id == first.id)
    for name in gate_verdict_service._CARRIED_DELIVERY:
        assert getattr(head, name) == getattr(posted, name), name
    assert (head.delivery_state, head.delivery_pipeline_id) == ("posted", PIPELINE)
    assert head.delivery_description == "Blocked: sca"
    assert (await evaluate_again(engine, world, host, first)).outcome == "unchanged"


async def test_a_failed_post_carried_to_the_new_head_is_still_sent(
    world: World, db_factory: async_sessionmaker[Any], host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    _short_sca_text(monkeypatch)
    engine = engine_of(db_factory)
    scan_id = critical_scan(world, SHA)
    host.error = VcsError("refused")
    first = await write(engine, world, host, scan_id=scan_id)
    host.error = None
    assert first.delivery_state == "failed"
    policy(world, "sca", block_severity="low")

    assert (await evaluate_again(engine, world, host, first)).reason == "details_only"
    head = head_of(world.project.id)
    assert (head.id != first.id, head.delivery_state) == (True, "failed")
    delivery = await repost_head(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        status_name=first.status_name,
        resolver=resolver_for(),
        adapter_factory=host.factory,
    )
    assert delivery is not None and delivery.state == "posted"
    assert head_of(world.project.id).delivery_state == "posted"


@pytest.mark.parametrize(
    "field",
    ["state", "verdict", "counts", "excepted_counts", "blocking_count", "reason_codes"],
)
def test_each_count_and_reason_makes_a_different_result(field: str) -> None:
    record = {"check_type": "sca", field: "a", "run_ids": ["1"], "policy": {}}
    assert posting._details_of([record]) != posting._details_of([{**record, field: "b"}])
    assert posting._details_of([record]) == posting._details_of([{**record, "run_ids": ["2"]}])


def _block_at(world: World, severity: str) -> None:
    """Move the SCA gate's threshold, on the policy row the test has."""
    changed = world.s.execute(
        sa.update(SecurityCheckPolicy)
        .where(
            SecurityCheckPolicy.organization_id == world.group.organization_id,
            SecurityCheckPolicy.check_type == "sca",
        )
        .values(block_severity=severity)
    )
    world.s.commit()
    if not changed.rowcount:  # type: ignore[attr-defined]
        policy(world, "sca", block_severity=severity)


def _days_pass(world: World, days: int) -> None:
    """The project's verdicts as they would read ``days`` later."""
    back = timedelta(days=days)
    world.s.execute(
        sa.update(GateVerdict)
        .where(GateVerdict.project_id == world.project.id)
        .values(
            created_at=GateVerdict.created_at - back,
            window_started_at=GateVerdict.window_started_at - back,
        )
    )
    world.s.commit()


async def _listed(db_factory: async_sessionmaker[Any], verdict: GateVerdict) -> set[str]:
    """The selections that take the head up."""
    from services.commit_status_guard import heads_to_check

    key = HeadKey(verdict.project_id, verdict.commit_sha, verdict.status_name)
    now = datetime.now(tz=UTC)
    async with db_factory() as session:
        found = {
            "safety net": await stale_heads(session, now=now, limit=100_000),
            "forgery check": await heads_to_check(session, now=now, limit=100_000),
        }
    return {name for name, keys in found.items() if key in keys}


async def test_counts_that_keep_changing_do_not_keep_the_commit_open(
    world: World, db_factory: async_sessionmaker[Any], host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR #883 verification: every change of counts alone wrote a head with a
    new ``created_at``, so the window never ended. It now ends 30 days after
    the last other change: the head closes, its scan is no longer pinned and
    leaves the rematch."""
    _short_sca_text(monkeypatch)
    engine = engine_of(db_factory)
    scan_id = critical_scan(world, SHA)
    world.s.execute(sa.update(Scan).where(Scan.id == scan_id).values(ref_tip_sha=OTHER_SHA))
    world.s.commit()
    first = await write(engine, world, host, scan_id=scan_id)
    everywhere = {"safety net", "forgery check"}

    for severity in ("low", "critical", "low"):
        _days_pass(world, 9)
        _block_at(world, severity)
        assert (await evaluate_again(engine, world, host, first)).reason == "details_only"
        # 9, 18 and 27 days after the first verdict: still open.
        assert await _listed(db_factory, first) == everywhere
        assert str(scan_id) in _due_rematches(monkeypatch)
    head = head_of(world.project.id)
    start = next(v for v in heads(world.project.id) if v.id == first.id).created_at
    assert head.window_started_at == start < head.created_at

    _days_pass(world, 4)

    _block_at(world, "critical")
    assert (await evaluate_again(engine, world, host, first)).reason == "closed"
    assert await _listed(db_factory, first) == set()
    assert str(scan_id) not in _due_rematches(monkeypatch)
    now = datetime.now(tz=UTC)
    pinned = world.s.scalar(sa.select(scan_pinned_by_verdict(now)).where(Scan.id == scan_id))
    assert pinned is False
    assert head_of(world.project.id).id == head.id
    assert len(host.posts) == 1


@pytest.mark.parametrize("change", ["state", "exceptions"])
async def test_a_real_change_after_counts_starts_the_window_again(
    world: World,
    db_factory: async_sessionmaker[Any],
    host: Host,
    monkeypatch: pytest.MonkeyPatch,
    change: str,
) -> None:
    """The status changes to success, or an exception is recorded while the
    shortened text stays the same (nothing is posted then)."""
    _short_sca_text(monkeypatch)
    engine = engine_of(db_factory)
    scan_id, finding_id = critical_scan_and_finding(world)
    first = await write(engine, world, host, scan_id=scan_id)
    _days_pass(world, 20)
    _block_at(world, "low")
    assert (await evaluate_again(engine, world, host, first)).reason == "details_only"
    assert head_of(world.project.id).window_started_at is not None
    _days_pass(world, 9)
    approve(world, requested_exception(world, finding_id), finding_id)
    if change == "state":
        _block_at(world, "critical")

    result = await evaluate_again(engine, world, host, first)

    head = head_of(world.project.id)
    assert result.outcome == "changed" and head.id == result.verdict_id
    assert head.target_state == ("success" if change == "state" else "failure")
    assert len(head.exception_ids) == 1
    assert len(host.posts) == (2 if change == "state" else 1)
    assert head.window_started_at is None and head.window_start == head.created_at
    # 31 days after the first verdict, 2 after the real change: open.
    _days_pass(world, 2)
    assert (await evaluate_again(engine, world, host, first)).outcome == "unchanged"
    assert "safety net" in await _listed(db_factory, first)
