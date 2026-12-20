# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A priority threshold on the check policies, on real Postgres (unit 4-23).

What is pinned here:

* Evaluation: with ``BLOCK_PRIORITY_ENABLED`` on and a ``block_priority``
  resolved, a finding counts when its stored tier is at or above it, besides
  ``block_severity``; a finding blocked by both counts once; a finding with
  no stored priority counts by severity only; an exception releases it; a
  truncated run is missing evidence once anything was cut. SCA and an upload
  gate both.
* Switch off (golden): the same rows and policy give the answer they gave
  before the column existed, whatever the column holds.
* The verdict: a recompute that moves a tier asks for a re-evaluation, the
  new head names the findings its priority counts, and the list behind the
  counts holds them. With the switch off no statement reads the tier and the
  record and the posted text are unchanged.
* Writes: the API refuses the field while off (422, even as null) and keeps
  the stored value through a write; while on it writes it, a tighter value
  applies at once, and clearing it or moving it towards ``urgent`` is a
  loosening that waits for approval. The answers carry it only while on.

The pure rules are in ``tests/unit/test_block_priority_config.py``; the
migration in ``tests/integration/test_block_priority_migration.py``.
"""

from __future__ import annotations

import dataclasses
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event, func, select, update
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from core.security import create_access_token
from models import GateVerdict, SecurityCheckPolicy, SecurityFinding, User
from services import finding_priority_store as store
from services import gate_verdict_triggers
from services.gate_checks import CheckResult, evaluate_checks, top_violations
from services.gate_verdict_posting import submit_verdict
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
from tests.integration.test_gate_verdict_endpoint import engine_of
from tests.integration.test_gate_verdict_reevaluation import SHA as VERDICT_SHA
from tests.integration.test_gate_verdict_reevaluation import (
    _no_connection,
    _unconnected_reevaluation,
    approve,
    critical_scan_and_finding,
    head_of,
    requested_exception,
)

pytestmark = pytest.mark.integration

SWITCH = "BLOCK_PRIORITY_ENABLED"


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
def switch(monkeypatch: pytest.MonkeyPatch) -> Any:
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


def recomputed(project_id: uuid.UUID) -> None:
    """The store's own recompute of the SCA pair, committed."""
    with sync_session_scope() as session:
        store.recompute_pair(session, project_id, "sca")
        session.commit()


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
        check.reason,
        check.blocked_by,
        check.evidence_truncated,
    )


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


async def test_without_a_stored_priority_the_gate_counts_by_severity(
    world, db_factory, switch
) -> None:
    upload(world, SEMGREP)
    policy(world, "sast", block_priority="low", enforcement_mode="block")
    switch(True)
    result = (await checks(db_factory, world.project.id, commit_sha=SHA)).check("sast")
    assert (result.state, result.blocking_count, result.priority_blocking_count) == ("pass", 0, 0)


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
    assert [dataclasses.replace(c.policy, block_priority=None) for c in after.checks] != []
    assert all(c.priority_blocking_count == 0 for c in after.checks)


# ---------------------------------------------------------------------------
# The findings listed behind the counts
# ---------------------------------------------------------------------------


async def test_the_list_names_the_findings_the_priority_counts(world, db_factory, switch) -> None:
    upload(world, SEMGREP)
    highs = counted_sast(world)
    stored_tier(world, highs[0].id, "urgent")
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
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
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


@pytest.mark.parametrize("missing", ["switch", "verdicts", "threshold"])
async def test_a_moved_tier_asks_for_nothing_it_cannot_change(
    world, switch, verdicts_on, monkeypatch, missing
) -> None:
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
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


async def _stored(client: AsyncClient, group_id: uuid.UUID) -> str | None:
    async with _factory(client)() as session:
        value: str | None = (
            await session.execute(
                select(SecurityCheckPolicy.block_priority).where(
                    SecurityCheckPolicy.group_id == group_id,
                    SecurityCheckPolicy.check_type == "sast",
                )
            )
        ).scalar_one_or_none()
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
    assert await _stored(client, pw.child.id) is None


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
    assert await _stored(client, pw.child.id) is None
