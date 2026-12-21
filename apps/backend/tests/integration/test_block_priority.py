# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A priority threshold on the check policies, on real Postgres (unit 4-23).

What is pinned here:

* Evaluation: with ``BLOCK_PRIORITY_ENABLED`` on and a ``block_priority``
  resolved, a finding counts when its stored tier is at or above it, besides
  ``block_severity``; a finding blocked by both counts once; an exception
  releases it; a truncated run is missing evidence once anything was cut.
  SCA and an upload gate both.
* Fail closed: while a finding below ``block_severity`` has no priority the
  gate waits (``priority_pending``), or follows ``missing_run_mode`` with
  stored priorities off (``priority_unavailable``); the wait ends with the
  recompute, which the safety net asks for again.
* Switch off (golden): the same rows and policy give the answer they gave
  before the column existed, whatever the column holds.
* The verdict: a recompute that moves a tier asks for a re-evaluation, the
  new head names the findings its priority counts, and the list behind the
  counts holds them. With the switch off no statement reads the tier and the
  record and the posted text are unchanged. Moved priorities post nothing
  while the status and ``overall`` stay, and one status per commit when they
  change.
* Writes: the API refuses the field while off (422, even as null) and keeps
  the stored value through a write; while on it writes it, a tighter value
  applies at once, and clearing it or moving it towards ``urgent`` is a
  loosening that waits for approval. The answers carry it only while on. A
  delete while off keeps a row that holds a value; while on it removes it,
  as a loosening.

The pure rules are in ``tests/unit/test_block_priority_config.py``; the
migration in ``tests/integration/test_block_priority_migration.py``.
"""

from __future__ import annotations

import dataclasses
import hashlib
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from functools import partial
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import and_, event, func, select, update
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from core.security import create_access_token
from models import (
    FindingException,
    GateVerdict,
    Organization,
    SecurityCheckPolicy,
    SecurityFinding,
    User,
)
from services import finding_priority_store as store
from services import gate_verdict_triggers, priority_debt
from services.gate_checks import CheckResult, evaluate_checks, top_violations
from services.gate_verdict_posting import submit_verdict
from services.gate_verdict_reevaluation import Seams, reevaluate_projects, run_repost_sweep
from tests._check_policies import PolicyWorld, put_row, seed_policy_world, set_mode
from tests.integration._sca_verdict_world import MINIMIST, World, keys_of
from tests.integration.test_finding_priority_store import _cve, _kev
from tests.integration.test_gate_checks import (  # fixtures: _env, _migrate_once
    SEMGREP,
    SHA,
    _env,  # noqa: F401
    _migrate_once,  # noqa: F401
    _sca_world,
    _truncated_grype,
    checks,
    counted_sast,
    exception,
    listed,
    policy,
    record_exception,
    upload,
)
from tests.integration.test_gate_verdict_endpoint import Host, engine_of, resolver_for, scan_of
from tests.integration.test_gate_verdict_reevaluation import SHA as VERDICT_SHA
from tests.integration.test_gate_verdict_reevaluation import (
    _no_connection,
    _unconnected_reevaluation,
    approve,
    critical_scan_and_finding,
    head_of,
    heads,
    only_mine,
    requested_exception,
)

pytestmark = pytest.mark.integration

SWITCH = "BLOCK_PRIORITY_ENABLED"
STORAGE = "PRIORITY_STORAGE_ENABLED"


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
def switch(monkeypatch: pytest.MonkeyPatch) -> Any:
    # Stored priorities are on unless a test turns them off: a threshold
    # cannot be judged without them.
    monkeypatch.setenv(STORAGE, "true")

    def set_(on: bool) -> None:
        monkeypatch.setenv(SWITCH, "true" if on else "false")

    set_(False)
    return set_


def stored_tier(world: World, finding_id: uuid.UUID, tier: str | None) -> None:
    """What the priority store leaves on a finding (all five columns or none)."""
    if tier is None:
        world.set_finding(
            finding_id,
            priority_tier=None,
            priority_key=None,
            priority_reasons=None,
            priority_model=None,
            priority_computed_at=None,
        )
        return
    world.set_finding(
        finding_id,
        priority_tier=tier,
        priority_key=1,
        priority_reasons=[],
        priority_model="p1",
        priority_computed_at=world.s.execute(select(func.now())).scalar(),
    )
    settled(world.s, finding_id)


def settled(session: Session, finding_id: uuid.UUID) -> None:
    """The finding's pair owes no computation: its tiers may be judged."""
    project_id, check_type = session.execute(
        select(SecurityFinding.project_id, SecurityFinding.check_type).where(
            SecurityFinding.id == finding_id
        )
    ).one()
    debt = priority_debt.read(session, project_id, check_type)
    priority_debt.settle(session, project_id, check_type, debt)
    session.commit()


def recomputed(project_id: uuid.UUID) -> None:
    """The store's own recompute of the SCA pair, committed."""
    with sync_session_scope() as session:
        store.recompute_pair(session, project_id, "sca")
        session.commit()


@contextmanager
def nothing_computed(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Findings saved in here have no priority yet. A save computes them itself
    when it can; one whose link was deferred, or whose pair was busy or
    failed, leaves them to the recompute task, which is this state."""
    with monkeypatch.context() as patched:
        patched.setenv(STORAGE, "false")
        yield


async def submitted(db_factory: Any, project_id: uuid.UUID, scan_id: uuid.UUID) -> GateVerdict:
    """A CI write with no code host connection."""
    result = await submit_verdict(
        engine_of(db_factory),
        project_id=project_id,
        commit_sha=VERDICT_SHA,
        scan_id=scan_id,
        resolver=_no_connection,
    )
    return result.verdict


def outcome(check: CheckResult) -> tuple[Any, ...]:
    """Everything a gate answer says, without the policy object."""
    return (
        check.state,
        check.verdict,
        check.counts,
        check.excepted_counts,
        check.blocking_count,
        check.priority_blocking_count,
        check.priority_unjudged_count,
        check.reason,
        check.blocked_by,
        check.evidence_truncated,
    )


def _without_threshold(check: CheckResult) -> Any:
    sources = {k: v for k, v in check.policy.sources.items() if k != "block_priority"}
    return dataclasses.replace(check.policy, block_priority=None, sources=sources)


# ---------------------------------------------------------------------------
# Upload gate
# ---------------------------------------------------------------------------


async def test_an_upload_finding_blocks_by_priority_below_the_severity(
    world, db_factory, switch
) -> None:
    upload(world, SEMGREP)
    highs = counted_sast(world)
    assert len(highs) == 3
    stored_tier(world, highs[0].id, "urgent")
    stored_tier(world, highs[1].id, "medium")
    policy(world, "sast", block_priority="high", enforcement_mode="block")

    switch(False)
    off = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (off.state, off.blocking_count, off.priority_blocking_count) == ("pass", 0, 0)
    # The policy still resolves it (writes are judged on it), it only does not count.
    assert off.policy.block_priority == "high"

    switch(True)
    on = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (on.state, on.verdict) == ("violation", "fail")
    assert (on.blocking_count, on.priority_blocking_count) == (1, 1)
    # Counts stay by severity.
    assert on.counts == off.counts and on.counts.high == 3


def judged(check: CheckResult) -> tuple[Any, ...]:
    return (check.state, check.verdict, check.reason, check.priority_unjudged_count)


async def test_a_finding_without_a_priority_keeps_the_gate_waiting(
    world, db_factory, switch
) -> None:
    upload(world, SEMGREP)
    highs = counted_sast(world)
    for finding in highs:
        stored_tier(world, finding.id, None)
    policy(world, "sast", block_priority="urgent", enforcement_mode="block")
    switch(True)

    async def sast() -> CheckResult:
        return (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")

    assert judged(await sast()) == ("processing", "pending", "priority_pending", 3)
    # One is enough; a stored one below the threshold is judged.
    stored_tier(world, highs[0].id, "high")
    stored_tier(world, highs[1].id, "high")
    assert judged(await sast()) == ("processing", "pending", "priority_pending", 1)
    # A violation found wins, and still says what is missing.
    stored_tier(world, highs[0].id, "urgent")
    assert judged(await sast()) == ("violation", "fail", None, 1)
    stored_tier(world, highs[0].id, "high")
    # A released finding needs no priority.
    fid = highs[2].id
    released = exception(
        world, days=10, check_type="sast", scope_kind="finding", security_finding_id=fid
    )
    record_exception(world, fid, released)
    assert judged(await sast()) == ("pass", "pass", None, 0)


async def test_findings_the_severity_decides_need_no_priority(world, db_factory, switch) -> None:
    upload(world, SEMGREP)
    for finding in counted_sast(world):
        stored_tier(world, finding.id, None)
    policy(world, "sast", block_severity="low", block_priority="urgent", enforcement_mode="block")
    switch(True)
    result = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert judged(result) == ("violation", "fail", None, 0)


@pytest.mark.parametrize(("mode", "verdict"), [("failed", "fail"), ("pending", "pending")])
async def test_with_stored_priorities_off_the_threshold_is_missing_evidence(
    world, db_factory, switch, monkeypatch, mode, verdict
) -> None:
    """Nothing will compute them, so the gate follows its policy for missing
    evidence, whatever old tiers say below the threshold."""
    upload(world, SEMGREP)
    highs = counted_sast(world)
    stored_tier(world, highs[0].id, "low")
    for finding in highs[1:]:
        stored_tier(world, finding.id, None)
    policy(world, "sast", block_priority="high", enforcement_mode="block", missing_run_mode=mode)
    switch(True)
    monkeypatch.setenv(STORAGE, "false")
    result = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert judged(result) == ("no_run", verdict, "priority_unavailable", 3)
    # An old tier at the threshold still blocks.
    stored_tier(world, highs[0].id, "urgent")
    result = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (result.state, result.priority_blocking_count) == ("violation", 1)


async def test_both_thresholds_block_and_a_finding_counts_once(world, db_factory, switch) -> None:
    upload(world, SEMGREP)
    highs = counted_sast(world)
    stored_tier(world, highs[0].id, "urgent")
    policy(world, "sast", block_severity="high", block_priority="urgent", enforcement_mode="block")
    switch(True)
    result = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    # Three highs by severity; the urgent one is one of them, not a fourth.
    assert (result.state, result.blocking_count, result.priority_blocking_count) == (
        "violation",
        3,
        0,
    )


async def test_an_exception_releases_a_finding_the_priority_would_block(
    world, db_factory, switch
) -> None:
    upload(world, SEMGREP)
    highs = counted_sast(world)
    stored_tier(world, highs[0].id, "urgent")
    for finding in highs[1:]:
        stored_tier(world, finding.id, "low")
    fid = highs[0].id
    record_exception(
        world,
        fid,
        exception(world, days=10, check_type="sast", scope_kind="finding", security_finding_id=fid),
    )
    policy(world, "sast", block_priority="high", enforcement_mode="block")
    switch(True)
    result = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (result.state, result.blocking_count, result.excepted_counts.high) == ("pass", 0, 1)


async def test_a_truncated_run_is_missing_evidence_once_a_threshold_is_set(
    world, db_factory, monkeypatch, switch
) -> None:
    """The cap kept every critical (marked false positive), so by severity the
    gate passes; with a priority threshold any cut result could count."""
    _truncated_grype(world, monkeypatch, cap=4)
    policy(world, "container", block_priority="urgent")
    switch(False)
    off = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("container")
    assert (off.state, off.reason) == ("pass", None)
    switch(True)
    on = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("container")
    assert (on.state, on.reason, on.verdict) == ("no_run", "evidence_truncated", "fail")


# ---------------------------------------------------------------------------
# SCA
# ---------------------------------------------------------------------------


async def test_an_sca_finding_blocks_by_its_identity_priority(world, db_factory, switch) -> None:
    scan_id, identities = _sca_world(world)
    rows = world.rows(scan_id)
    critical_key = next(k for k in keys_of(rows, MINIMIST) if k[0] == world.cve("CVE-2021-44906"))
    others = [fid for key, fid in identities.items() if key != critical_key]
    assert others
    for fid in identities.values():
        stored_tier(world, fid, "low")
    stored_tier(world, others[0], "urgent")
    switch(True)
    baseline = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sca")
    assert (baseline.blocking_count, baseline.priority_blocking_count) == (1, 0)

    policy(world, "sca", block_priority="urgent")
    result = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sca")
    assert result.state == "violation"
    assert (result.blocking_count, result.priority_blocking_count) == (2, 1)
    assert result.counts == baseline.counts
    # The legacy gate is untouched (D4-10).
    assert result.gate_result is not None and baseline.gate_result is not None
    assert result.gate_result.critical_cve_count == baseline.gate_result.critical_cve_count


async def test_an_sca_finding_without_an_identity_or_a_priority_waits(
    world, db_factory, switch, monkeypatch
) -> None:
    """The link of a scan's findings can be deferred; until it ran there is no
    row to read a priority from, which is no reason to pass."""
    scan_id, critical = critical_scan_and_finding(world)
    approve(world, requested_exception(world, critical), critical)
    recomputed(world.project.id)
    policy(world, "sca", block_priority="urgent")
    switch(True)

    async def sca() -> CheckResult:
        async with db_factory() as session:
            return (await evaluate_checks(session, world.project.id, scan_id=scan_id)).check("sca")

    assert judged(await sca()) == ("pass", "pass", None, 0)
    rows = world.rows(scan_id)
    linked = next(vid for key, vid in rows.items() if key[0] != world.cve("CVE-2021-44906"))
    world.set_snapshot(linked, security_finding_id=None)
    assert judged(await sca()) == ("processing", "pending", "priority_pending", 1)
    monkeypatch.setenv(STORAGE, "false")
    assert (await sca()).reason == "priority_unavailable"


async def test_switch_off_answers_as_before_whatever_the_column_holds(
    world, db_factory, switch
) -> None:
    """Golden for the release rule: with the switch off, setting the column
    changes no answer of any gate."""
    scan_id, identities = _sca_world(world)
    for fid in identities.values():
        stored_tier(world, fid, "urgent")
    upload(world, SEMGREP)
    for finding in counted_sast(world):
        stored_tier(world, finding.id, "urgent")
    switch(False)
    before = await checks(db_factory, world.project.id, commit_sha=SHA)
    for check_type in ("sca", "sast", "secret_detection", "iac", "container", "dast"):
        policy(world, check_type, block_priority="low")
    after = await checks(db_factory, world.project.id, commit_sha=SHA)
    assert [outcome(c) for c in after.checks] == [outcome(c) for c in before.checks]
    # The policy differs in the threshold and where it came from, no more.
    assert {c.policy.block_priority for c in before.checks} == {None}
    assert {c.policy.block_priority for c in after.checks} == {"low"}
    assert [_without_threshold(c) for c in after.checks] == [
        _without_threshold(c) for c in before.checks
    ]
    assert all(c.priority_blocking_count == 0 for c in after.checks)


# ---------------------------------------------------------------------------
# The findings listed behind the counts
# ---------------------------------------------------------------------------


async def test_the_list_names_the_findings_the_priority_counts(
    world, db_factory, switch, monkeypatch
) -> None:
    upload(world, SEMGREP)
    highs = counted_sast(world)
    stored_tier(world, highs[0].id, "urgent")
    with nothing_computed(monkeypatch):
        scan_id, identities = _sca_world(world)
    critical_key = next(
        k for k in keys_of(world.rows(scan_id), MINIMIST) if k[0] == world.cve("CVE-2021-44906")
    )
    other = next(fid for key, fid in identities.items() if key != critical_key)
    # The critical has a priority as well: it is listed by its severity.
    stored_tier(world, identities[critical_key], "urgent")
    stored_tier(world, other, "high")
    policy(world, "sast", block_priority="urgent", enforcement_mode="block")
    policy(world, "sca", block_priority="high")

    switch(False)
    evaluation, found, remaining = await listed(db_factory, world.project.id)
    assert [(v.check_type, v.severity, v.priority) for v in found] == [("sca", "critical", None)]
    assert remaining == 0

    switch(True)
    evaluation, found, remaining = await listed(db_factory, world.project.id)
    assert remaining == 0
    assert len(found) == sum(c.blocking_count for c in evaluation.checks) == 3
    assert {(v.check_type, v.priority) for v in found} == {
        ("sca", None),
        ("sca", "high"),
        ("sast", "urgent"),
    }


# ---------------------------------------------------------------------------
# The stored verdict and its re-evaluation (units 4-11, 4-13, 4-22a)
# ---------------------------------------------------------------------------


@pytest.fixture
def verdicts_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")


def _sca_record(verdict: GateVerdict) -> dict[str, Any]:
    return next(c for c in verdict.checks if c["check_type"] == "sca")


async def test_a_moved_tier_asks_for_and_changes_the_verdict(
    world, db_factory, switch, verdicts_on, monkeypatch
) -> None:
    """The real recompute: a KEV entry lifts a finding below the block
    severity, the commit asks for a re-evaluation, and the new head blocks
    by priority and says so."""
    switch(True)
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(gate_verdict_triggers, "_send", calls.append)
    scan_id, critical = critical_scan_and_finding(world)
    project_id = world.project.id
    approve(world, requested_exception(world, critical), critical)
    recomputed(project_id)
    policy(world, "sca", block_priority="urgent")
    first = await submitted(db_factory, project_id, scan_id)
    assert (first.target_state, _sca_record(first)["priority_blocking_count"]) == ("success", 0)

    calls.clear()
    recomputed(project_id)
    assert calls == [], "a recompute that changes nothing asks for nothing"
    # A key moves within its tier (EPSS does this daily): written, not sent.
    world.set_finding(critical, priority_key=1)
    recomputed(project_id)
    world.s.expire_all()
    assert world.s.get_one(SecurityFinding, critical).priority_key != 1
    assert calls == [], "a recompute that moves no tier asks for nothing"

    lifted = next(
        f
        for f in world.s.execute(
            select(SecurityFinding).where(
                SecurityFinding.project_id == project_id, SecurityFinding.id != critical
            )
        ).scalars()
        if f.priority_tier == "high"
    )
    # The world's advisory ids carry a suffix the KEV list does not accept.
    listed_cve = _cve()
    world.set_finding(lifted.id, vulnerability_ref=listed_cve)
    _kev(listed_cve)
    recomputed(project_id)
    assert calls == [{"project_ids": [str(project_id)], "cause": "priority_recomputed"}]

    result = await _unconnected_reevaluation(engine_of(db_factory), world, first.status_name)
    assert result.outcome == "changed"
    head = head_of(project_id)
    assert (head.target_state, head.overall) == ("failure", "fail")
    assert "1 at priority urgent or above" in (head.delivery_description or "")
    assert _sca_record(head)["priority_blocking_count"] == 1
    assert _sca_record(head)["policy"]["block_priority"] == "urgent"


def _listed_in_kev(world: World, critical: uuid.UUID) -> uuid.UUID:
    """A finding other than the critical one, now naming a CVE of the KEV list."""
    finding_id = (
        world.s.execute(
            select(SecurityFinding.id)
            .where(SecurityFinding.project_id == world.project.id, SecurityFinding.id != critical)
            .order_by(SecurityFinding.id)
        )
        .scalars()
        .first()
    )
    assert finding_id is not None
    cve = _cve()
    world.set_finding(finding_id, vulnerability_ref=cve)
    _kev(cve)
    return finding_id


async def test_a_first_scan_with_a_kev_finding_waits_and_then_blocks(
    world, db_factory, switch, verdicts_on, monkeypatch
) -> None:
    """The commit's status before the recompute task ran is ``pending``, never
    ``success``; the recompute ends the wait by itself."""
    switch(True)
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(gate_verdict_triggers, "_send", calls.append)
    with nothing_computed(monkeypatch):
        scan_id, critical = critical_scan_and_finding(world)
    approve(world, requested_exception(world, critical), critical)
    _listed_in_kev(world, critical)
    policy(world, "sca", block_priority="urgent")
    first = await submitted(db_factory, world.project.id, scan_id)
    record = _sca_record(first)
    assert (first.target_state, first.overall, record["state"]) == (
        "pending",
        "pending",
        "processing",
    )
    assert record["reason_codes"] == ["priority_pending"]
    assert record["priority_unjudged_count"] > 0
    assert "waiting for a priority" in (first.delivery_description or "")

    calls.clear()
    recomputed(world.project.id)
    assert calls == [{"project_ids": [str(world.project.id)], "cause": "priority_recomputed"}]
    await _unconnected_reevaluation(engine_of(db_factory), world, first.status_name)
    head = head_of(world.project.id)
    assert (head.target_state, head.overall) == ("failure", "fail")
    assert _sca_record(head)["priority_unjudged_count"] == 0


async def test_the_safety_net_asks_again_for_a_priority_that_never_came(
    world, db_factory, switch, verdicts_on, monkeypatch
) -> None:
    import tasks.finding_priority as recompute_task

    switch(True)
    with nothing_computed(monkeypatch):
        scan_id, critical = critical_scan_and_finding(world)
    approve(world, requested_exception(world, critical), critical)
    policy(world, "sca", block_priority="urgent")
    first = await submitted(db_factory, world.project.id, scan_id)
    assert first.target_state == "pending"
    asked: list[dict[str, Any]] = []
    monkeypatch.setattr(recompute_task, "enqueue_recompute", lambda **kw: asked.append(kw))
    only_mine(world)
    seams = Seams(resolver=_no_connection)
    engine = engine_of(db_factory)
    await run_repost_sweep(engine, seams=seams)
    assert asked == [
        {
            "project_ids": [str(world.project.id)],
            "check_types": ["sca"],
            "naming_a_vulnerability": False,
            "cause": "gate_priority_pending",
        }
    ]
    assert head_of(world.project.id).id == first.id, "still pending: nothing new is stored"

    recomputed(world.project.id)
    asked.clear()
    await run_repost_sweep(engine, seams=seams)
    assert head_of(world.project.id).target_state == "success"
    assert asked == []


async def test_moved_tiers_post_only_when_the_status_or_the_reason_changes(
    world, db_factory, switch, verdicts_on
) -> None:
    """Four commits judged on the same findings. A tier that moves under a
    status that stays posts once per commit when it adds a kind of reason, and
    nothing when only the count moves, whatever the cause named; one that
    changes the status posts once per commit."""
    switch(True)
    engine = engine_of(db_factory)
    host = Host()
    shas = [hashlib.sha1(f"head {n}".encode()).hexdigest() for n in range(4)]
    identities: dict[Any, uuid.UUID] = {}
    for sha in shas:
        identities = world.link(world.persist(scan_of(world, sha)))
    world.cut_over()
    critical = next(f for key, f in identities.items() if key[0] == world.cve("CVE-2021-44906"))
    others = [f for f in identities.values() if f != critical]
    assert len(others) >= 3
    for finding_id in identities.values():
        stored_tier(world, finding_id, "low")
    policy(world, "sca", block_priority="urgent")
    project_id = world.project.id
    for sha in shas:
        await submit_verdict(
            engine,
            project_id=project_id,
            commit_sha=sha,
            pipeline_id=77,
            resolver=resolver_for(),
            adapter_factory=host.factory,
        )
    seams = Seams(resolver=resolver_for(), adapter_factory=host.factory)

    async def posts_after(cause: str) -> list[str]:
        host.posts.clear()
        await reevaluate_projects(engine, [project_id], seams=seams, cause=cause)
        return [p["state"] for p in host.posts]

    first = {v.commit_sha: v for v in heads(project_id)}
    assert {v.target_state for v in first.values()} == {"failure"} and len(first) == 4

    # Blocked by the critical finding before and after, and now by a priority
    # too, which the posted text does not say.
    stored_tier(world, others[0], "urgent")
    assert await posts_after("priority_recomputed") == ["failed"] * 4
    first = {v.commit_sha: v for v in heads(project_id)}
    for head in first.values():
        assert "1 at priority urgent or above" in (head.delivery_description or "")
    # One more by priority: only the count moves.
    stored_tier(world, others[2], "urgent")
    assert await posts_after("priority_recomputed") == []
    now = {v.commit_sha: v for v in heads(project_id)}
    for sha in shas:
        # A new head for the page, which takes over the post and its window.
        assert now[sha].id != first[sha].id
        assert now[sha].delivery_state == first[sha].delivery_state == "posted"
        assert now[sha].delivery_posted_at == first[sha].delivery_posted_at
        assert now[sha].window_start == first[sha].created_at
        assert _sca_record(now[sha])["priority_blocking_count"] == 2
        assert _sca_record(now[sha])["blocking_count"] == 3
        assert now[sha].delivery_description == first[sha].delivery_description, "as posted"
    # Nothing left to do for a merged trigger or the safety net either.
    assert await posts_after("finding_exceptions_write,priority_recomputed") == []
    again = {v.commit_sha: v for v in heads(project_id)}
    assert {k: v.id for k, v in again.items()} == {k: v.id for k, v in now.items()}
    assert all(v.evaluated_at is not None for v in again.values())

    # An exception is another change: the status stays, its text is posted.
    first_exception = requested_exception(world, critical)
    approve(world, first_exception, critical)
    assert await posts_after("finding_exceptions_write") == ["failed"] * 4
    # Now only the priority blocks; when it drops the commits pass.
    stored_tier(world, others[0], "low")
    stored_tier(world, others[2], "low")
    assert await posts_after("priority_recomputed") == ["success"] * 4
    stored_tier(world, others[1], "medium")
    assert await posts_after("priority_recomputed") == []
    # Another exception for the same finding changes no count and no text, so
    # nothing is posted, but the verdict names the exceptions it rests on: a
    # new one is written.
    world.s.execute(
        update(FindingException)
        .where(FindingException.id == first_exception)
        .values(status="revoked", revoke_reason="Replaced", closed_at=func.now())
    )
    world.s.commit()
    replaced = requested_exception(world, critical)
    approve(world, replaced, critical)
    assert await posts_after("finding_exceptions_write") == []
    latest = {v.commit_sha: v for v in heads(project_id)}
    assert {tuple(v.exception_ids) for v in latest.values()} == {(replaced,)}


@pytest.mark.parametrize("missing", ["switch", "verdicts", "threshold"])
async def test_a_moved_tier_asks_for_nothing_it_cannot_change(
    world, switch, verdicts_on, monkeypatch, missing
) -> None:
    switch(missing != "switch")
    if missing == "verdicts":
        monkeypatch.setenv("GATE_VERDICTS_ENABLED", "false")
    _scan_id, critical = critical_scan_and_finding(world)
    # A threshold on another gate is not one of this gate. The other rows of
    # the table (a shared test database) would answer for it, so none is left.
    world.s.execute(
        update(SecurityCheckPolicy)
        .where(SecurityCheckPolicy.check_type == "sca")
        .values(block_priority=None)
    )
    world.s.commit()
    policy(world, "sast" if missing == "threshold" else "sca", block_priority="urgent")
    stored_tier(world, critical, "low")
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(gate_verdict_triggers, "_send", calls.append)
    recomputed(world.project.id)
    world.s.expire_all()
    assert world.s.get_one(SecurityFinding, critical).priority_tier != "low", "the tier moved"
    assert calls == []


async def test_switch_off_stores_and_posts_what_it_did_before(
    world, db_factory, switch, verdicts_on
) -> None:
    """With the switch off, the threshold set and every finding urgent: no
    statement reads the tier, and the record and the text are the ones of a
    gate without the column."""
    scan_id, critical = critical_scan_and_finding(world)
    others = world.s.execute(
        select(SecurityFinding.id).where(SecurityFinding.project_id == world.project.id)
    ).scalars()
    for finding_id in list(others):
        stored_tier(world, finding_id, "urgent")
    switch(False)
    before = await submitted(db_factory, world.project.id, scan_id)
    policy(world, "sca", block_priority="low")
    policy(world, "sast", block_priority="low")

    engine = engine_of(db_factory)
    statements: list[str] = []

    def note(_c: Any, _cur: Any, statement: str, *_: Any) -> None:
        statements.append(statement)

    event.listen(engine.sync_engine, "before_cursor_execute", note)
    try:
        after = await submitted(db_factory, world.project.id, scan_id)
        async with db_factory() as session:
            evaluation = await evaluate_checks(session, world.project.id, scan_id=scan_id)
            found, _ = await top_violations(session, world.project.id, evaluation.checks, limit=5)
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", note)

    counting = [s for s in statements if "vulnerability_findings" in s]
    assert counting and not [s for s in statements if "priority_tier" in s]
    assert after.checks == before.checks
    assert "priority_blocking_count" not in _sca_record(after)
    assert "block_priority" not in _sca_record(after)["policy"]
    assert after.delivery_description == before.delivery_description
    assert (after.delivery_description or "").startswith("Blocked: sca 1 at or above critical")
    assert "priority" not in (after.delivery_description or "")
    assert [v.priority for v in found] == [None]


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------


@pytest.fixture
def app():
    from main import app as fastapi_app

    return fastapi_app


@pytest.fixture
async def client(app, monkeypatch) -> AsyncIterator[AsyncClient]:
    monkeypatch.setenv("CHECK_POLICIES_WRITE_ENABLED", "true")
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "true")
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _factory(client: AsyncClient) -> Any:
    app = client._transport.app  # type: ignore[attr-defined]
    factory = getattr(app.state, "session_factory", None)
    if factory is None:
        from core.db import _ensure_state

        factory = _ensure_state(app)
    return factory


def _bearer(user: User) -> dict[str, str]:
    role = "super_admin" if user.is_superuser else None
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=role)}"}


async def _world(client: AsyncClient, mode: str = "loosening_only") -> PolicyWorld:
    async with _factory(client)() as session:
        world = await seed_policy_world(session)
        await set_mode(session, world.org.id, mode)
        return world


#: What :func:`_row` answers when the scope has no row, which a row with no
#: threshold is not.
NO_ROW = "no row"


async def _row(
    client: AsyncClient, group_id: uuid.UUID | None, organization_id: uuid.UUID | None = None
) -> Any:
    """The row's four policy columns, or :data:`NO_ROW`. For the organization
    row pass its id and no group."""
    P = SecurityCheckPolicy
    scope = (
        P.group_id == group_id
        if group_id is not None
        else and_(P.group_id.is_(None), P.organization_id == organization_id)
    )
    async with _factory(client)() as session:
        row = (
            await session.execute(
                select(
                    P.block_severity, P.enforcement_mode, P.missing_run_mode, P.block_priority
                ).where(scope, P.check_type == "sast")
            )
        ).one_or_none()
        return dict(row._mapping) if row is not None else NO_ROW


def only(**values: str) -> dict[str, str | None]:
    """A row that decides ``values`` and nothing else."""
    empty = dict.fromkeys(
        ("block_severity", "enforcement_mode", "missing_run_mode", "block_priority")
    )
    return {**empty, **values}


async def _stored(client: AsyncClient, group_id: uuid.UUID) -> str | None:
    row = await _row(client, group_id)
    assert row != NO_ROW
    value: str | None = row["block_priority"]
    return value


def _path(group: Any) -> str:
    return f"/v1/check-policies/groups/{group.id}/gates/sast"


async def test_the_write_refuses_the_field_while_off(client, switch) -> None:
    pw = await _world(client)
    switch(False)
    for value in ("high", None):
        response = await client.put(
            _path(pw.child),
            json={"block_priority": value},
            headers=_bearer(pw.child_admin),
        )
        assert response.status_code == 422, response.text
    assert await _row(client, pw.child.id) == NO_ROW


async def test_a_write_while_off_keeps_the_stored_value(client, switch) -> None:
    pw = await _world(client)
    async with _factory(client)() as session:
        await put_row(session, pw.org.id, pw.child.id, "sast", block_priority="high")
    switch(False)
    response = await client.put(
        _path(pw.child), json={"enforcement_mode": "block"}, headers=_bearer(pw.child_admin)
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["outcome"], body["classification"]) == ("applied", "other")
    assert "block_priority" not in body["policy"]
    assert await _stored(client, pw.child.id) == "high"
    # The read answers leave it out as well.
    view = await client.get(
        f"/v1/check-policies/groups/{pw.child.id}", headers=_bearer(pw.child_admin)
    )
    assert view.status_code == 200
    text = view.text
    assert "block_priority" not in text


async def test_while_on_a_tighter_value_applies_at_once(client, switch) -> None:
    pw = await _world(client)
    switch(True)
    first = await client.put(
        _path(pw.child), json={"block_priority": "high"}, headers=_bearer(pw.child_admin)
    )
    assert first.status_code == 200, first.text
    assert (first.json()["classification"], first.json()["policy"]["block_priority"]) == (
        "other",
        "high",
    )
    tighter = await client.put(
        _path(pw.child), json={"block_priority": "low"}, headers=_bearer(pw.child_admin)
    )
    assert tighter.status_code == 200 and tighter.json()["classification"] == "other"
    assert await _stored(client, pw.child.id) == "low"
    effective = await client.get(
        f"/v1/check-policies/projects/{pw.p_grand.id}", headers=_bearer(pw.child_admin)
    )
    sast = next(p for p in effective.json()["policies"] if p["check_type"] == "sast")
    assert sast["block_priority"] == "low"
    assert sast["sources"]["block_priority"]["origin"] == "group"


@pytest.mark.parametrize("body", [{"block_priority": "urgent"}, {}], ids=["raise", "clear"])
async def test_while_on_raising_or_clearing_the_tier_waits(client, switch, body) -> None:
    pw = await _world(client)
    async with _factory(client)() as session:
        await put_row(session, pw.org.id, pw.child.id, "sast", block_priority="low")
    switch(True)
    loosened = await client.put(_path(pw.child), json=body, headers=_bearer(pw.child_admin))
    assert loosened.status_code == 202, loosened.text
    payload = loosened.json()
    assert payload["outcome"] == "requested" and payload["classification"] == "loosening"
    assert {item["field"] for item in payload["loosened"]} == {"block_priority"}
    assert await _stored(client, pw.child.id) == "low"


async def test_an_approved_clear_applies(client, switch) -> None:
    pw = await _world(client)
    async with _factory(client)() as session:
        await put_row(session, pw.org.id, pw.child.id, "sast", block_priority="high")
    switch(True)
    requested = await client.put(_path(pw.child), json={}, headers=_bearer(pw.child_admin))
    assert requested.status_code == 202, requested.text
    decided = await client.post(
        f"/v1/change-requests/{requested.json()['change_request_id']}/decision",
        json={"approve": True},
        headers=_bearer(pw.child_admin2),
    )
    assert decided.status_code == 200, decided.text
    # The row stays, with the threshold cleared.
    assert await _row(client, pw.child.id) == only()


# ---------------------------------------------------------------------------
# Deleting a row
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["off", "loosening_only"])
@pytest.mark.parametrize("scope", ["group", "organization"])
async def test_a_delete_while_off_keeps_the_value_it_cannot_show(
    client, switch, mode, scope
) -> None:
    """What the screen sends when the last visible field goes back to inherit,
    and any API client: the visible fields are cleared, the row and its
    threshold stay, and the answer returns the row. No approval is asked for,
    since nothing got weaker."""
    pw = await _world(client, mode)
    group_id = pw.child.id if scope == "group" else None
    async with _factory(client)() as session:
        await put_row(
            session,
            pw.org.id,
            group_id,
            "sast",
            block_priority="high",
            # What the gate resolves to anyway, so clearing it loosens nothing.
            **({"missing_run_mode": "pending"} if scope == "group" else {}),
        )
    path = _path(pw.child) if scope == "group" else _org_path(pw)
    caller = pw.child_admin if scope == "group" else pw.super_admin
    if scope == "group":
        async with _factory(client)() as session:
            await put_row(session, pw.org.id, None, "sast", missing_run_mode="failed")
    switch(False)
    response = await client.delete(path, headers=_bearer(caller))
    if mode == "loosening_only" and scope == "group":
        # The group's own visible value goes: a loosening behind the floor.
        assert response.status_code == 202, response.text
        assert {i["field"] for i in response.json()["loosened"]} == {"missing_run_mode"}
        request = f"/v1/change-requests/{response.json()['change_request_id']}/decision"
        decided = await client.post(
            request, json={"approve": True}, headers=_bearer(pw.child_admin2)
        )
        assert decided.status_code == 200, decided.text
    else:
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["outcome"] == "applied"
        assert body["policy"] is not None and "block_priority" not in body["policy"]
    assert await _row(client, group_id, pw.org.id) == only(block_priority="high")


@pytest.mark.parametrize("mode", ["off", "loosening_only", "all"])
async def test_a_repeated_delete_while_off_writes_nothing(client, switch, mode) -> None:
    """The row already is what the delete leaves: no new revision (which would
    refuse the approvals waiting on the old one), no request, no write."""
    pw = await _world(client, mode)
    async with _factory(client)() as session:
        await put_row(session, pw.org.id, pw.child.id, "sast", block_priority="high")

    async def stored() -> tuple[Any, ...]:
        async with _factory(client)() as session:
            row = (
                await session.execute(
                    select(SecurityCheckPolicy.id, SecurityCheckPolicy.updated_at).where(
                        SecurityCheckPolicy.group_id == pw.child.id
                    )
                )
            ).one()
            revision = await session.scalar(
                select(Organization.policy_revision).where(Organization.id == pw.org.id)
            )
            return (*row, revision)

    switch(False)
    before = await stored()
    for _ in range(2):
        response = await client.delete(_path(pw.child), headers=_bearer(pw.child_admin))
        assert response.status_code == 200, response.text
        body = response.json()
        assert (body["outcome"], body["policy_revision"]) == ("applied", before[-1])
        assert body["policy"] is not None
    assert await stored() == before
    # A delete that does clear something is a write, once.
    async with _factory(client)() as session:
        await set_mode(session, pw.org.id, "off")
        await session.execute(
            update(SecurityCheckPolicy)
            .where(SecurityCheckPolicy.group_id == pw.child.id)
            .values(enforcement_mode="observe")
        )
        await session.commit()
    start = (await stored())[-1]
    for _ in range(2):
        response = await client.delete(_path(pw.child), headers=_bearer(pw.child_admin))
        assert response.json()["policy_revision"] == start + 1, response.text


async def test_a_delete_while_off_removes_a_row_without_a_threshold(client, switch) -> None:
    pw = await _world(client, "off")
    async with _factory(client)() as session:
        await put_row(session, pw.org.id, pw.child.id, "sast", enforcement_mode="warn")
    switch(False)
    response = await client.delete(_path(pw.child), headers=_bearer(pw.child_admin))
    assert response.status_code == 200, response.text
    assert response.json()["policy"] is None
    assert await _row(client, pw.child.id) == NO_ROW
    again = await client.delete(_path(pw.child), headers=_bearer(pw.child_admin))
    assert (again.status_code, again.json()["reason"]) == (404, "not_set")


async def test_a_delete_while_on_is_a_loosening_that_removes_the_row(client, switch) -> None:
    pw = await _world(client)
    async with _factory(client)() as session:
        await put_row(session, pw.org.id, pw.child.id, "sast", block_priority="high")
    switch(True)
    response = await client.delete(_path(pw.child), headers=_bearer(pw.child_admin))
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["classification"] == "loosening"
    assert {i["field"] for i in body["loosened"]} == {"block_priority"}
    assert await _stored(client, pw.child.id) == "high"
    decided = await client.post(
        f"/v1/change-requests/{body['change_request_id']}/decision",
        json={"approve": True},
        headers=_bearer(pw.child_admin2),
    )
    assert decided.status_code == 200, decided.text
    assert await _row(client, pw.child.id) == NO_ROW


async def test_a_request_made_while_off_carries_the_value_and_keeps_it(client, switch) -> None:
    """The payload names a threshold the requester could not see; without it
    the approval would clear the value."""
    pw = await _world(client)
    async with _factory(client)() as session:
        await put_row(
            session,
            pw.org.id,
            pw.child.id,
            "sast",
            enforcement_mode="block",
            block_priority="high",
        )
    switch(False)
    response = await client.put(
        _path(pw.child), json={"enforcement_mode": "warn"}, headers=_bearer(pw.child_admin)
    )
    assert response.status_code == 202, response.text
    request = f"/v1/change-requests/{response.json()['change_request_id']}"
    view = await client.get(request, headers=_bearer(pw.child_admin2))
    assert view.json()["payload"]["values"]["block_priority"] == "high"
    decided = await client.post(
        f"{request}/decision", json={"approve": True}, headers=_bearer(pw.child_admin2)
    )
    assert decided.status_code == 200, decided.text
    assert await _row(client, pw.child.id) == only(enforcement_mode="warn", block_priority="high")


# ---------------------------------------------------------------------------
# The organization's floor and group moves
# ---------------------------------------------------------------------------


def _org_path(pw: PolicyWorld) -> str:
    return f"/v1/check-policies/organizations/{pw.org.id}/gates/sast"


async def _effective(client: AsyncClient, pw: PolicyWorld) -> dict[str, Any]:
    answer = await client.get(
        f"/v1/check-policies/projects/{pw.p_grand.id}", headers=_bearer(pw.child_admin)
    )
    assert answer.status_code == 200, answer.text
    return next(p for p in answer.json()["policies"] if p["check_type"] == "sast")


async def test_an_organization_floor_is_written_and_wins_over_a_looser_group(
    client, switch
) -> None:
    pw = await _world(client)
    switch(True)
    refused = await client.put(
        _org_path(pw), json={"block_priority": "high"}, headers=_bearer(pw.root_admin)
    )
    assert refused.status_code == 403
    floor = await client.put(
        _org_path(pw), json={"block_priority": "high"}, headers=_bearer(pw.super_admin)
    )
    assert (floor.status_code, floor.json()["classification"]) == (200, "other"), floor.text
    assert await _row(client, None, pw.org.id) == only(block_priority="high")
    group = await client.put(
        _path(pw.child), json={"block_priority": "urgent"}, headers=_bearer(pw.child_admin)
    )
    assert group.status_code == 200, group.text
    effective = await _effective(client, pw)
    assert effective["block_priority"] == "high"
    assert effective["sources"]["block_priority"]["origin"] == "organization"

    # Lowering or removing the floor waits for another super admin.
    for send in (
        partial(client.put, _org_path(pw), json={"block_priority": "urgent"}),
        partial(client.delete, _org_path(pw)),
    ):
        response = await send(headers=_bearer(pw.super_admin))
        assert response.status_code == 202, response.text
        loosened = response.json()["loosened"]
        assert {i["field"] for i in loosened} == {"block_priority"}
        assert None in {i["group_id"] for i in loosened}, "the floor itself"
        refused = await client.post(
            f"/v1/change-requests/{response.json()['change_request_id']}/decision",
            json={"approve": False, "note": "Keep the floor"},
            headers=_bearer(pw.super_admin2),
        )
        assert refused.status_code == 200, refused.text
    assert await _row(client, None, pw.org.id) == only(block_priority="high")


@pytest.mark.parametrize("on", [True, False])
async def test_a_group_move_counts_a_threshold_it_loses(client, switch, on) -> None:
    """``grand`` moves out from under ``child``, whose row sets the threshold.
    Counted with the switch off too: the value is stored and is in force once
    the switch is on again."""
    pw = await _world(client, "off")
    async with _factory(client)() as session:
        await put_row(session, pw.org.id, pw.child.id, "sast", block_priority="high")
    switch(on)
    url = f"/v1/admin/teams/{pw.grand.id}/reparent"

    async def loosened(parent: uuid.UUID) -> list[str]:
        answer = await client.get(
            f"{url}-preview",
            params={"new_parent_id": str(parent)},
            headers=_bearer(pw.super_admin),
        )
        assert answer.status_code == 200, answer.text
        ids: list[str] = answer.json()["loosened_project_ids"]
        return ids

    assert await loosened(pw.sibling.id) == [str(pw.p_grand.id)]
    # A stricter threshold there makes the same move a tightening.
    async with _factory(client)() as session:
        await put_row(session, pw.org.id, pw.sibling.id, "sast", block_priority="low")
    assert await loosened(pw.sibling.id) == []
    moved = await client.post(
        url, json={"new_parent_id": str(pw.sibling.id)}, headers=_bearer(pw.super_admin)
    )
    assert moved.status_code == 200, moved.text
    switch(True)
    answer = await client.get(
        f"/v1/check-policies/projects/{pw.p_grand.id}", headers=_bearer(pw.super_admin)
    )
    sast = next(p for p in answer.json()["policies"] if p["check_type"] == "sast")
    assert sast["block_priority"] == "low"
