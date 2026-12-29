# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-24: ``gate`` reflects active exceptions behind
``GATE_FIELD_REFLECTS_EXCEPTIONS`` (D4-10, the 0.32.0 switch).

Off, ``GET gate-result`` answers the 4-09 golden file byte for byte (held by
``test_gate_result_checks.py``). On, the same requests differ from that file
only in ``gate``, ``reason`` and the critical counts, and each critical
count drops by exactly the criticals an exception released.
"""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Session

from api.v1.policy_gate import router as gate_router
from core.security import CurrentUser
from models import (
    ComponentVersion,
    FindingException,
    Project,
    Scan,
    ScanComponent,
    SecurityFinding,
    VulnerabilityFinding,
)
from models.auth import Group
from services import gate_checks, stated_gate
from services.gate_checks import evaluate_checks, reflect_exceptions
from services.group_service import reparent
from services.policy_gate import GateResult, evaluate_gate
from services.scan_resolution import latest_succeeded_scan_id
from tests._db_required import migrate_to_head
from tests._security_check_upload import build_app
from tests.integration._sca_verdict_world import AXIOS, MINIMIST, World, keys_of
from tests.integration.test_gate_checks import (
    _sca_world,
    exception,
    record_exception,
    scan_with_sha,
)
from tests.integration.test_gate_result_checks import (
    GOLDEN,
    OTHER_SHA,
    SHA,
    T0,
    _golden_requests,
    _normalised,
    scene,
)

pytestmark = pytest.mark.integration

SWITCH = "GATE_FIELD_REFLECTS_EXCEPTIONS"
#: The fields the switch may change; any other difference is a failure.
CHANGED = {"gate", "reason", "critical_cve_count", "reachable_critical_cve_count"}
RELEASED_NOTE = "1 critical CVE released by an exception"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _env(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "false")
    for name in (
        SWITCH,
        "GATE_EPSS_THRESHOLD",
        "GATE_EPSS_ON_MISSING_DATA",
        "GATE_KEV_ENABLED",
        "GATE_KEV_ON_MISSING_DATA",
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
async def client() -> AsyncIterator[AsyncClient]:
    app = build_app()
    app.include_router(gate_router)
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    try:
        async with AsyncClient(transport=transport, base_url="http://testserver") as http:
            yield http
    finally:
        engine = getattr(app.state, "engine", None)
        if engine is not None:
            await engine.dispose()


# ---------------------------------------------------------------------------
# The route: golden difference
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("checks", ["false", "true"])
async def test_the_golden_difference_is_the_excepted_count(
    world, db_factory, client, monkeypatch, checks: str
) -> None:
    """Every 4-09 golden request with the switch on. The current scan's one
    critical is released by a finding exception, and the older scan's
    critical is the same finding, so every answer that counted it drops it.
    Nothing else in any answer moves (with ``GATE_CHECKS_ENABLED`` on too,
    the legacy part of each answer)."""
    monkeypatch.setenv(SWITCH, "true")
    monkeypatch.setenv("GATE_CHECKS_ENABLED", checks)
    s = await scene(world, db_factory)
    golden = json.loads(GOLDEN.read_text())
    moved: dict[str, int] = {}
    answered: set[str] = set()
    for name, headers, params in _golden_requests(s):
        response = await client.get(s.url, headers=headers, params=params)
        before = golden[name]
        if checks == "false":
            assert response.status_code == before["status"], name
        if response.status_code != 200 or before["status"] != 200:
            # Refusals are the checks switch's own (4-09) or, off, unchanged.
            if checks == "false":
                assert _normalised(s, response.text) == before["body"], name
            continue
        answered.add(name)
        after = json.loads(_normalised(s, response.text))
        old = json.loads(before["body"])
        for field in ("checks", "overall", "excepted_count"):
            after.pop(field, None)
        after["evaluated_at"] = old["evaluated_at"]
        # The one field the switch adds: what left the count.
        released = after.pop("released_by_exception")
        assert released == old["critical_cve_count"] - after["critical_cve_count"], name
        differing = {k for k in old if old[k] != after.get(k)} | (after.keys() - old.keys())
        assert differing <= CHANGED, (name, differing)
        delta = old["critical_cve_count"] - after["critical_cve_count"]
        if delta:
            moved[name] = delta
            assert (old["gate"], after["gate"]) == ("fail", "pass"), name
            assert after["reason"] == RELEASED_NOTE, name
            assert after["reachable_critical_cve_count"] == old["reachable_critical_cve_count"]
        else:
            assert after == old, name
    # Each answer that counted the excepted critical drops exactly it; the
    # ref without a scan counted nothing and is unchanged.
    assert set(moved.values()) == {1}
    counted = {
        n for n, v in golden.items() if v["status"] == 200 and '"critical_cve_count":1' in v["body"]
    }
    assert set(moved) == counted & answered
    assert "member" in moved and "member-ref-elsewhere" in answered - set(moved)


async def test_the_switch_on_and_checks_agree_on_the_default_policy(
    world, db_factory, client, monkeypatch
) -> None:
    monkeypatch.setenv(SWITCH, "true")
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "true")
    s = await scene(world, db_factory)
    body = (await client.get(s.url, headers=s.member())).json()
    sca = next(c for c in body["checks"] if c["check_type"] == "sca")
    assert (body["gate"], sca["verdict"], body["overall"]) == ("pass", "pass", "pass")
    assert body["critical_cve_count"] == sca["counts"]["critical"] == 0
    assert body["excepted_count"] == 1


@pytest.mark.parametrize("setting", ["false", "no", "maybe"])
async def test_any_other_value_leaves_the_gate_as_it_was(
    world, db_factory, client, monkeypatch, setting: str
) -> None:
    monkeypatch.setenv(SWITCH, setting)
    s = await scene(world, db_factory)
    body = (await client.get(s.url, headers=s.member())).json()
    assert (body["gate"], body["critical_cve_count"]) == ("fail", 1)
    assert body["reason"] == "1 critical CVE detected"


async def test_without_an_exception_nothing_moves(world, db_factory, client, monkeypatch) -> None:
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory, excepted=False)
    golden = json.loads(json.loads(GOLDEN.read_text())["member"]["body"])
    body = json.loads(_normalised(s, (await client.get(s.url, headers=s.member())).text))
    body["evaluated_at"] = golden["evaluated_at"]
    assert body.pop("released_by_exception") == 0
    assert body == golden


# ---------------------------------------------------------------------------
# The service
# ---------------------------------------------------------------------------


async def legacy(factory: async_sessionmaker[Any], project_id: uuid.UUID, **kw: Any) -> GateResult:
    async with factory() as session:
        return await evaluate_gate(session, project_id, **kw)


async def reflected(factory: async_sessionmaker[Any], result: GateResult) -> GateResult:
    async with factory() as session:
        return await reflect_exceptions(session, result.project_id, result)


def _critical(world: World, scan_id: uuid.UUID) -> Any:
    rows = world.rows(scan_id)
    return next(k for k in keys_of(rows, MINIMIST) if k[0] == world.cve("CVE-2021-44906"))


async def test_nothing_released_returns_the_result_itself(world, db_factory) -> None:
    scan_id, _ = _sca_world(world)
    before = await legacy(db_factory, world.project.id)
    assert before.scan_id == scan_id and before.critical_cve_count == 1
    assert await reflected(db_factory, before) is before


async def test_a_finding_exception_releases_and_matches_the_sca_check(world, db_factory) -> None:
    scan_id, identities = _sca_world(world)
    finding = exception(
        world, days=10, check_type="sca", scope_kind="finding",
        security_finding_id=identities[_critical(world, scan_id)],
    )  # fmt: skip
    record_exception(world, identities[_critical(world, scan_id)], finding)
    before = await legacy(db_factory, world.project.id)
    after = await reflected(db_factory, before)
    assert (before.gate, before.critical_cve_count) == ("fail", 1)
    assert (after.gate, after.critical_cve_count, after.reason) == ("pass", 0, RELEASED_NOTE)
    async with db_factory() as session:
        sca = (await evaluate_checks(session, world.project.id, scan_id=scan_id)).check("sca")
    assert after.critical_cve_count == sca.counts.critical
    assert before.critical_cve_count - after.critical_cve_count == sca.excepted_counts.critical


async def test_a_revoked_or_lapsed_exception_releases_nothing(world, db_factory) -> None:
    scan_id, identities = _sca_world(world)
    target = identities[_critical(world, scan_id)]
    for values in ({"status": "revoked", "days": 10}, {"days": -1}):
        row = exception(
            world, check_type="sca", scope_kind="finding", security_finding_id=target, **values
        )
        record_exception(world, target, row)
        before = await legacy(db_factory, world.project.id)
        assert await reflected(db_factory, before) is before


async def test_a_path_exception_releases_only_on_the_current_scan(world, db_factory) -> None:
    old, identities = _sca_world(world)
    target = identities[_critical(world, old)]
    path = exception(world, days=10, check_type="sca", scope_kind="path_pattern", path_pattern="**")
    record_exception(world, target, path)
    world.set_finding(target, sla_started_at=datetime.now(tz=UTC))
    current = await reflected(db_factory, await legacy(db_factory, world.project.id))
    assert (current.gate, current.critical_cve_count) == ("pass", 0)

    world.scan(ref="main", created_at=datetime.now(tz=UTC) + timedelta(hours=1))
    named = await legacy(db_factory, world.project.id, scan_id=old)
    assert named.scan_id == old
    assert await reflected(db_factory, named) is named


def _set_malicious(world: World, scan_id: uuid.UUID, state: str | None) -> None:
    """The catalog rows are shared by every test on this database: a flag
    set here must be cleared again, and a test that needs none clears it."""
    world.s.execute(
        sa.update(ComponentVersion)
        .where(
            ComponentVersion.id.in_(
                sa.select(ScanComponent.component_version_id)
                .where(ScanComponent.scan_id == scan_id)
                .order_by(ScanComponent.component_version_id)
                .limit(1 if state else None)
            )
        )
        .values(
            malicious_state=state,
            malicious_evaluated_at=datetime.now(tz=UTC) if state else None,
            **({} if state else {"malicious_id": None, "malicious_source": None}),
        )
    )
    world.s.commit()


@pytest.mark.parametrize("switch", ["true", ""])
@pytest.mark.parametrize("checks", ["false", "true"])
@pytest.mark.parametrize("pinned", [False, True])
async def test_a_scan_finishing_mid_request_cannot_release_the_older_scan(
    world, db_factory, client, monkeypatch, checks: str, pinned: bool, switch: str
) -> None:
    """PR #886 review: a new scan records a path exception on the finding right
    after the request read which scan is current. The older scan's critical
    is still the same row, so the counts agree, and it was released."""
    # Empty: the organization's own value, on for a new one.
    monkeypatch.setenv(SWITCH, switch)
    monkeypatch.setenv("GATE_CHECKS_ENABLED", checks)
    s = await scene(world, db_factory, excepted=False)
    target = world.link(world.rows(s.current))[_critical(world, s.current)]
    path = exception(world, days=10, check_type="sca", scope_kind="path_pattern", path_pattern="**")
    fired: list[uuid.UUID | None] = []

    async def then_a_new_scan(*args: Any, **kwargs: Any) -> uuid.UUID | None:
        current = await latest_succeeded_scan_id(*args, **kwargs)
        if not fired:
            fired.append(current)
            world.persist(world.scan(ref="main", created_at=T0 + timedelta(hours=2)))
            world.set_finding(target, sla_started_at=datetime.now(tz=UTC))
            record_exception(world, target, path)
        return current

    monkeypatch.setattr(gate_checks, "latest_succeeded_scan_id", then_a_new_scan)
    params = {"scan_id": str(s.current)} if pinned else {}
    response = await client.get(s.url, headers=s.api_key(), params=params)

    assert fired == [s.current]
    body = response.json()
    assert (body["scan_id"], body["gate"], body["critical_cve_count"]) == (
        str(s.current), "fail", 1,
    )  # fmt: skip


async def test_another_blocker_keeps_the_gate_failed(world, db_factory) -> None:
    scan_id, identities = _sca_world(world)
    target = identities[_critical(world, scan_id)]
    record_exception(
        world,
        target,
        exception(
            world, days=10, check_type="sca", scope_kind="finding", security_finding_id=target
        ),
    )
    _set_malicious(world, scan_id, "flagged")
    try:
        before = await legacy(db_factory, world.project.id)
        after = await reflected(db_factory, before)
    finally:
        _set_malicious(world, scan_id, None)
    assert before.malicious_component_count == 1
    assert (after.gate, after.critical_cve_count) == ("fail", 0)
    assert after.reason is not None
    assert after.reason.startswith("1 known-malicious package detected")
    assert after.reason.endswith(f"; {RELEASED_NOTE}")
    assert "critical CVE detected" not in after.reason


async def test_a_released_reachable_critical_leaves_the_reachable_count(world, db_factory) -> None:
    scan_id, identities = _sca_world(world)
    key = _critical(world, scan_id)
    world.set_snapshot(world.rows(scan_id)[key], reachable=True)
    target = identities[key]
    record_exception(
        world,
        target,
        exception(
            world, days=10, check_type="sca", scope_kind="finding", security_finding_id=target
        ),
    )
    before = await legacy(db_factory, world.project.id)
    assert before.reachable_critical_cve_count == 1
    after = await reflected(db_factory, before)
    assert (after.critical_cve_count, after.reachable_critical_cve_count) == (0, 0)


async def test_the_relaxed_wording_is_rewritten_too(world, db_factory, monkeypatch) -> None:
    """With the reachable-only relaxation in effect the clause reads
    "reachable critical", and that clause is the one rewritten."""
    monkeypatch.setenv("GATE_REACHABLE_CRITICAL_ONLY", "true")
    scan_id, identities = _sca_world(world)
    _set_malicious(world, scan_id, None)
    rows = world.rows(scan_id)
    criticals = [k for k in rows if k[0] == world.cve("CVE-2021-44906")]
    for k in criticals:
        world.set_snapshot(rows[k], reachable=True)
    target = identities[_critical(world, scan_id)]
    record_exception(
        world,
        target,
        exception(
            world, days=10, check_type="sca", scope_kind="finding", security_finding_id=target
        ),
    )
    before = await legacy(db_factory, world.project.id)
    assert before.reachable_relaxation_applied
    assert before.reason == "1 reachable critical CVE detected"
    after = await reflected(db_factory, before)
    assert (after.gate, after.reason) == ("pass", RELEASED_NOTE)


def _except(world: World, finding_id: uuid.UUID) -> None:
    record_exception(
        world,
        finding_id,
        exception(
            world, days=10, check_type="sca", scope_kind="finding", security_finding_id=finding_id
        ),
    )


def _promoted(world: World, scan_id: uuid.UUID) -> Any:
    """An axios advisory of this world made critical: a second critical."""
    key = sorted(k for k in world.rows(scan_id) if k[1] == AXIOS)[0]
    world.set_vulnerability(key[0], severity="critical")
    return key


async def test_a_critical_left_keeps_its_clause(world, db_factory) -> None:
    scan_id, identities = _sca_world(world)
    _promoted(world, scan_id)
    _except(world, identities[_critical(world, scan_id)])
    before = await legacy(db_factory, world.project.id)
    assert (before.critical_cve_count, before.reason) == (2, "2 critical CVEs detected")
    after = await reflected(db_factory, before)
    assert (after.gate, after.critical_cve_count) == ("fail", 1)
    assert after.reason == f"1 critical CVE detected; {RELEASED_NOTE}"


async def test_an_excepted_finding_below_critical_is_not_counted(world, db_factory) -> None:
    scan_id, identities = _sca_world(world)
    high = sorted(k for k in world.rows(scan_id) if k[1] == AXIOS)[0]
    _except(world, identities[high])
    _except(world, identities[_critical(world, scan_id)])
    after = await reflected(db_factory, await legacy(db_factory, world.project.id))
    assert (after.gate, after.critical_cve_count, after.reason) == ("pass", 0, RELEASED_NOTE)


async def test_an_unreachable_critical_the_relaxation_left_out_is_not_released_twice(
    world, db_factory, monkeypatch
) -> None:
    """With the reachable-only relaxation, a proven unreachable critical was
    never counted; its exception releases nothing more."""
    monkeypatch.setenv("GATE_REACHABLE_CRITICAL_ONLY", "true")
    scan_id, identities = _sca_world(world)
    _set_malicious(world, scan_id, None)
    promoted = _promoted(world, scan_id)
    rows = world.rows(scan_id)
    world.set_snapshot(rows[_critical(world, scan_id)], reachable=True)
    world.set_snapshot(rows[promoted], reachable=False)
    _except(world, identities[promoted])
    before = await legacy(db_factory, world.project.id)
    assert before.reachable_relaxation_applied and before.critical_cve_count == 1
    assert await reflected(db_factory, before) is before


async def test_the_relaxation_and_an_exception_leave_nothing_to_block(
    world, db_factory, monkeypatch
) -> None:
    """The unreachable critical is outside both counts, so the excepted one
    is the only one left to subtract."""
    monkeypatch.setenv("GATE_REACHABLE_CRITICAL_ONLY", "true")
    scan_id, identities = _sca_world(world)
    _set_malicious(world, scan_id, None)
    promoted, critical = _promoted(world, scan_id), _critical(world, scan_id)
    rows = world.rows(scan_id)
    world.set_snapshot(rows[critical], reachable=True)
    world.set_snapshot(rows[promoted], reachable=False)
    _except(world, identities[critical])
    before = await legacy(db_factory, world.project.id)
    assert (before.gate, before.critical_cve_count) == ("fail", 1)
    after = await reflected(db_factory, before)
    assert (after.gate, after.critical_cve_count) == ("pass", 0)


async def test_a_reachable_critical_left_stays_in_the_reachable_count(world, db_factory) -> None:
    scan_id, identities = _sca_world(world)
    promoted, critical = _promoted(world, scan_id), _critical(world, scan_id)
    world.set_snapshot(world.rows(scan_id)[critical], reachable=True)
    _except(world, identities[promoted])
    after = await reflected(db_factory, await legacy(db_factory, world.project.id))
    assert (after.gate, after.critical_cve_count) == ("fail", 1)
    assert after.reachable_critical_cve_count == 1


# ---------------------------------------------------------------------------
# Where gate and checks[] still differ, on the default policy
# ---------------------------------------------------------------------------


async def test_the_default_policy_differs_only_where_the_sca_check_has_no_scan(
    world, db_factory, client, monkeypatch
) -> None:
    """The cases of "Exceptions in gate" in the reference page. On one scan
    the two agree; they part only when the SCA check has no scan to read."""
    monkeypatch.setenv(SWITCH, "true")
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "true")
    s = await scene(world, db_factory)
    # A ref whose only scan pins an older commit: the gate falls back to it.
    behind = scan_with_sha(world, "d" * 40, created_at=T0, requested_sha="d" * 40)
    world.s.execute(sa.update(Scan).where(Scan.id == behind).values(ref="behind"))
    world.s.commit()

    async def ask(**params: str) -> tuple[str, str, str]:
        body = (await client.get(s.url, headers=s.member(), params=params)).json()
        sca = next(c for c in body["checks"] if c["check_type"] == "sca")
        assert body["overall"] == sca["verdict"]
        return body["gate"], sca["verdict"], sca["state"]

    agree = ("pass", "pass", "pass")
    assert await ask() == agree
    assert await ask(ref="main") == agree
    assert await ask(scan_id=str(s.current)) == agree
    assert await ask(commit_sha=SHA) == agree

    no_run = ("pass", "fail", "no_run")
    assert await ask(ref="feature/none") == no_run
    assert await ask(commit_sha="f" * 40) == no_run
    assert await ask(ref="behind") == no_run
    mismatch = await ask(scan_id=str(s.current), commit_sha=OTHER_SHA)
    assert mismatch == ("pass", "fail", "baseline_sha_mismatch")


@pytest.mark.parametrize("leaves", ["move", "cascade_off"])
async def test_a_group_exception_releases_only_below_its_group(
    world, db_factory, client, monkeypatch, leaves: str
) -> None:
    """The exception of a group above the project releases while the project
    is below that group, from the first answer after it is not."""
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "true")
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "true")
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory, excepted=False)
    parent = Group(
        organization_id=world.group.organization_id,
        name=f"Parent {world.suffix}",
        slug=f"parent-{world.suffix.lower()}",
    )
    world.s.add(parent)
    world.s.commit()
    admin = CurrentUser(
        id=world.member.id, email=world.member.email, role="super_admin", is_superuser=True
    )

    async def move(to: uuid.UUID | None) -> None:
        async with db_factory() as session:
            await reparent(session, actor=admin, group_id=world.group.id, new_parent_id=to)

    async def answer() -> tuple[str, int, str, int]:
        body = (await client.get(s.url, headers=s.member())).json()
        sca = next(c for c in body["checks"] if c["check_type"] == "sca")
        return body["gate"], body["critical_cve_count"], sca["verdict"], sca["excepted_count"]

    await move(parent.id)
    target = world.s.execute(
        sa.select(VulnerabilityFinding.security_finding_id).where(
            VulnerabilityFinding.id == world.rows(s.current)[_critical(world, s.current)]
        )
    ).scalar_one()
    rule = world.s.execute(
        sa.select(SecurityFinding.rule_id).where(SecurityFinding.id == target)
    ).scalar_one()
    now = datetime.now(tz=UTC)
    row = FindingException(
        group_id=parent.id, check_type="sca", scope_kind="group_rule", rule_id=rule,
        justification="Accepted for the group", decision_kind="accept", status="approved",
        requested_by_user_id=world.member.id, approver_user_id=world.stranger.id,
        requested_at=now, approved_at=now, expires_on=now.date() + timedelta(days=10),
    )  # fmt: skip
    world.s.add(row)
    world.s.commit()
    record_exception(world, target, row.id)
    assert await answer() == ("pass", 0, "pass", 1)

    if leaves == "move":
        await move(None)
    else:
        monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    assert await answer() == ("fail", 1, "fail", 0)


@pytest.mark.parametrize("listed", [False, True])
async def test_the_verdict_keeps_what_the_gate_answered_before_exceptions(
    world, db_factory, monkeypatch, listed: bool
) -> None:
    """The checks judge that answer: one with the exceptions already left out
    would lose the findings they count as excepted."""
    monkeypatch.setenv(SWITCH, "true")
    scan_id, identities = _sca_world(world)
    _except(world, identities[_critical(world, scan_id)])
    async with db_factory() as session:
        verdict = await stated_gate.stated_verdict(session, world.project.id, listed=listed)
    assert (verdict.result.gate, verdict.result.critical_cve_count) == ("pass", 0)
    assert verdict.evaluated is not None
    assert (verdict.evaluated.gate, verdict.evaluated.critical_cve_count) == ("fail", 1)


async def test_a_count_stopped_at_its_first_statement_leaves_the_session_usable(
    world, db_factory, monkeypatch
) -> None:
    monkeypatch.setattr(stated_gate, "PREVIEW_DEADLINE_SECONDS", 0.3)
    async with db_factory() as session:
        execute, asked = session.execute, []

        async def slow_at_first(*args: Any, **kwargs: Any) -> Any:
            asked.append(args)
            if len(asked) == 1:
                return await execute(sa.text("select pg_sleep(5)"))
            return await execute(*args, **kwargs)

        monkeypatch.setattr(session, "execute", slow_at_first)
        organization = world.group.organization_id
        assert await stated_gate.projects_exceptions_would_pass(session, organization) is None
        assert len(asked) == 1
        assert (await session.execute(sa.text("select 1"))).scalar_one() == 1


async def test_the_projects_that_would_pass_are_counted_and_a_slow_count_is_none(
    world, db_factory, monkeypatch
) -> None:
    monkeypatch.setenv(SWITCH, "")
    organization = world.group.organization_id
    scan_id, identities = _sca_world(world)

    async def count() -> int | None:
        async with db_factory() as session:
            found = await stated_gate.projects_exceptions_would_pass(session, organization)
            timeout = (await session.execute(sa.text("show statement_timeout"))).scalar_one()
        assert timeout == "0"
        return found

    assert await count() == 0
    _except(world, identities[_critical(world, scan_id)])
    assert await count() == 1
    _set_malicious(world, scan_id, "flagged")
    try:
        assert await count() == 0
    finally:
        _set_malicious(world, scan_id, None)

    for archived_at, expected in ((datetime.now(tz=UTC), 0), (None, 1)):
        world.s.execute(
            sa.update(Project).where(Project.id == world.project.id).values(archived_at=archived_at)
        )
        world.s.commit()
        assert await count() == expected
    # A project whose gate passes already is not one that would start to.
    world.set_finding(
        identities[_critical(world, scan_id)],
        verdict_status="not_affected",
        analysis_state="not_affected",
        analyst_user_id=world.member.id,
        analyzed_at=datetime.now(tz=UTC),
    )
    assert await count() == 0

    monkeypatch.setattr(stated_gate, "PREVIEW_PROJECT_LIMIT", 0)
    assert await count() is None
    monkeypatch.setattr(stated_gate, "PREVIEW_PROJECT_LIMIT", 10)

    async def slow(session: Any, project_ids: Any) -> Any:
        # Each statement is within the limit, and all of them are not.
        for _ in range(50):
            await session.execute(sa.text("select pg_sleep(0.1)"))

    monkeypatch.setattr(stated_gate, "PREVIEW_DEADLINE_SECONDS", 0.3)
    monkeypatch.setattr(stated_gate, "current_scans", slow)
    started = time.monotonic()
    assert await count() is None
    assert time.monotonic() - started < 3
