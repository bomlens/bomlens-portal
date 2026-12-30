# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit Q1-13c: every place that states the build gate states the same verdict
about approved exceptions, where the organization's ``gate_reflects_exceptions``
or ``GATE_FIELD_REFLECTS_EXCEPTIONS`` is on.

Beside the three surfaces of Q1-13a (``gate-result``, its SARIF document, the
PR comment) these are the project header, the release list, the release
comparison, the dashboard's blocked list and the project list's
``gate=blocked`` filter. Each is asked through its route.

Off, the five are held to ``fixtures/gate/verdict_surfaces_switch_off.json``,
recorded by running this module's recorder on the code before the unit.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy.orm import Session

from api.v1.dashboard import router as dashboard_router
from api.v1.policy_gate import router as gate_router
from api.v1.projects import router as projects_router
from models import FindingException, GatePolicy, Scan
from services.scan_resolution import latest_succeeded_scan_id
from tests._db_required import migrate_to_head
from tests._security_check_upload import build_app, issue_key
from tests.integration._sca_verdict_world import (
    AXIOS,
    CRITICAL,
    MINIMIST,
    StatementCounter,
    World,
    keys_of,
)
from tests.integration.test_exceptions_in_comment_and_sarif import (
    STATES,
    SWITCH,
    TURNS,
    _block_too,
    _env,
    _put,
    critical_of,
    grant,
    turn,
)
from tests.integration.test_gate_checks import exception, record_exception
from tests.integration.test_gate_result_checks import (
    NOT_SELECTABLE,
    SHA,
    T0,
    Scene,
    _normalised,
    scan_with_sha,
    scene,
)

pytestmark = pytest.mark.integration

GOLDEN = (
    Path(__file__).resolve().parents[1] / "fixtures" / "gate" / "verdict_surfaces_switch_off.json"
)

#: The scene dates its scans from the day the test runs.
_CLOCK = re.compile(r'"\d{4}-\d\d-\d\dT[^"]+"')

#: Imported for its effect on every test here: a clean gate environment.
__all__ = ["_env"]


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    app = build_app()
    for router in (gate_router, projects_router, dashboard_router):
        app.include_router(router)
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    try:
        async with AsyncClient(transport=transport, base_url="http://testserver") as http:
            yield http
    finally:
        engine = getattr(app.state, "engine", None)
        if engine is not None:
            await engine.dispose()


async def _json(client: AsyncClient, s: Scene, path: str, **params: str) -> Any:
    response = await client.get(path, headers=s.member(), params=params)
    assert response.status_code == 200, response.text
    return response.json()


async def surfaces(
    client: AsyncClient, s: Scene, scan_id: uuid.UUID, *, current: bool = True
) -> dict[str, tuple[str | None, int | None]]:
    """The verdict and the released count each surface states for ``scan_id``;
    the ones that only speak of the current scan are asked when it is that."""
    base = f"/v1/projects/{s.project_id}"
    said: dict[str, tuple[str | None, int | None]] = {}
    gate = await _json(client, s, s.url, scan_id=str(scan_id))
    said["gate-result"] = (gate["gate"], gate.get("released_by_exception"))
    releases = (await _json(client, s, f"{base}/releases"))["items"]
    (row,) = [r for r in releases if r["scan_id"] == str(scan_id)]
    said["release"] = (row["gate_status"], row.get("gate_released_by_exception"))
    other = s.older if scan_id != s.older else s.current
    for side, ids in (("base", (scan_id, other)), ("target", (other, scan_id))):
        diff = await _json(client, s, f"{base}/diff", base=str(ids[0]), target=str(ids[1]))
        shown = diff["summary"]["gate"]
        said[f"diff-{side}"] = (shown[side], shown.get(f"{side}_released_by_exception"))
    if current:
        band = (await _json(client, s, f"{base}/governance"))["gate"]
        said["header"] = (band["status"], band.get("released_by_exception"))
        queue = await _json(client, s, "/v1/dashboard/action-queue")
        listed = [p["project_id"] for p in queue["gate_blocked"]]
        assert queue["gate_blocked_count"] == len(listed)
        blocked = await _json(client, s, "/v1/projects", gate="blocked")
        assert [p["id"] for p in blocked["items"]] == listed
        said["blocked-list"] = ("fail" if str(s.project_id) in listed else "pass", None)
    return said


def _path_exception(s: Scene, rows: Any, key: Any) -> None:
    world = s.world
    row = exception(world, days=10, check_type="sca", scope_kind="path_pattern", path_pattern="**")
    target = world.link(rows)[key]
    world.set_finding(target, sla_started_at=datetime.now(tz=UTC))
    record_exception(world, target, row)


# ---------------------------------------------------------------------------
# Off: the recorded output
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("setting", ["organization-off", "false", "maybe"])
async def test_off_the_answers_are_the_recorded_ones(
    world, db_factory, client, monkeypatch, setting: str
) -> None:
    assert turn(world, monkeypatch, setting) is False
    s = await scene(world, db_factory)
    base = f"/v1/projects/{s.project_id}"
    seen: dict[str, Any] = {}
    for name, path, params in (
        ("governance", f"{base}/governance", {}),
        ("releases", f"{base}/releases", {}),
        ("diff", f"{base}/diff", {"base": str(s.older), "target": str(s.current)}),
        ("action-queue", "/v1/dashboard/action-queue", {}),
        ("blocked", "/v1/projects", {"gate": "blocked", "size": "5"}),
    ):
        response = await client.get(path, headers=s.member(), params=params)
        assert response.status_code == 200, response.text
        text = _CLOCK.sub('"<time>"', _normalised(s, response.text))
        if name == "blocked":
            # The rows carry clocks and ids of this run; the rule is which rows.
            text = json.dumps([p["id"] for p in json.loads(text)["items"]])
        seen[name] = text
    if os.getenv("RECORD_VERDICT_SURFACES_GOLDEN") == "1":
        GOLDEN.write_text(json.dumps(seen, indent=2) + "\n", encoding="utf-8")
        return
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    # The scene's only critical has an exception, and the recording blocks.
    assert '"status":"fail"' in golden["governance"]
    assert '"gate_status":"fail"' in golden["releases"]
    assert "released" not in "".join(golden.values())
    assert seen == golden


# ---------------------------------------------------------------------------
# On: one verdict
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("switch", TURNS)
@pytest.mark.parametrize("state", STATES)
async def test_every_surface_states_one_verdict(
    world, db_factory, client, monkeypatch, state: str, switch: str
) -> None:
    reads = turn(world, monkeypatch, switch)
    s = await scene(world, db_factory, excepted=False)
    _put(s, state)
    releases, older = STATES[state]
    said = await surfaces(client, s, s.older if older else s.current, current=not older)
    released = releases and reads
    count = (1 if released else 0) if reads else None
    expected = ("pass" if released else "fail", count)
    assert {k: v for k, v in said.items() if k != "blocked-list"} == {
        k: expected for k in said if k != "blocked-list"
    }
    if not older:
        assert said["blocked-list"][0] == expected[0]


@pytest.mark.parametrize("blocker", ["license", "epss", "kev"])
async def test_another_blocker_fails_every_surface(
    world, db_factory, client, monkeypatch, blocker: str
) -> None:
    """EPSS and KEV block on the excepted finding itself, which then is not
    counted as released."""
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory)
    _block_too(world, s.current, blocker, monkeypatch)
    said = await surfaces(client, s, s.current)
    assert {v[0] for v in said.values()} == {"fail"}
    counts = {v[1] for k, v in said.items() if k != "blocked-list"}
    assert counts == {1 if blocker == "license" else 0}
    queue = await _json(client, s, "/v1/dashboard/action-queue")
    (row,) = queue["gate_blocked"]
    gate = await _json(client, s, s.url)
    assert row["critical_cve_count"] == gate["critical_cve_count"]
    assert gate["critical_cve_count"] == (0 if blocker == "license" else 1)


async def test_one_critical_left_is_the_one_every_surface_counts(
    world, db_factory, client, monkeypatch
) -> None:
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory)
    world.set_vulnerability(keys_of(world.rows(s.current), AXIOS)[0][0], severity="critical")
    said = await surfaces(client, s, s.current)
    assert {k: v for k, v in said.items() if k != "blocked-list"} == {
        k: ("fail", 1) for k in said if k != "blocked-list"
    }
    (row,) = (await _json(client, s, "/v1/dashboard/action-queue"))["gate_blocked"]
    assert row["critical_cve_count"] == 1


async def test_in_one_list_a_path_exception_releases_only_the_current_scan(
    world, db_factory, client, monkeypatch
) -> None:
    """Both scans are rows of one release list and sides of one comparison."""
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory, excepted=False)
    rows = world.rows(s.current)
    key = next(k for k in keys_of(rows, MINIMIST) if k[0] == world.cve(CRITICAL))
    _path_exception(s, rows, key)
    current = await surfaces(client, s, s.current)
    older = await surfaces(client, s, s.older, current=False)
    assert {v[0] for v in current.values()} == {"pass"}
    assert set(older.values()) == {("fail", 0)}


async def _listed(client: AsyncClient, s: Scene) -> dict[str, Any] | None:
    """The project's row in the blocked list, held to the project list's
    filter and, when it is there, to the gate result."""
    queue = await _json(client, s, "/v1/dashboard/action-queue")
    filtered = await _json(client, s, "/v1/projects", gate="blocked")
    gate = await _json(client, s, s.url)
    ours = [row for row in queue["gate_blocked"] if row["project_id"] == str(s.project_id)]
    assert [p["id"] for p in filtered["items"]] == [r["project_id"] for r in queue["gate_blocked"]]
    assert (gate["gate"] == "fail") == bool(ours)
    if not ours:
        return None
    (row,) = ours
    counts = ("critical_cve_count", "forbidden_license_count", "epss_gate_count", "reason")
    assert {k: row[k] for k in (*counts, "scan_id")} == {k: gate[k] for k in (*counts, "scan_id")}
    return dict(row)


async def test_the_blocked_list_judges_the_scan_the_gate_calls_current(
    world, db_factory, client, monkeypatch
) -> None:
    """A newer scan of another branch is not the one judged, so a path
    exception releases the finding on the main line's scan."""
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory, excepted=False)
    before = await _listed(client, s)
    assert before is not None and before["scan_id"] == str(s.current)
    world.s.execute(sa.update(Scan).where(Scan.id == s.current).values(ref="feature/x"))
    world.s.commit()
    after = await _listed(client, s)
    assert after is not None and after["scan_id"] == str(s.older)
    rows = world.rows(s.current)
    key = next(k for k in keys_of(rows, MINIMIST) if k[0] == world.cve(CRITICAL))
    _path_exception(s, rows, key)
    assert await _listed(client, s) is None


def _group_policy(world: World, **values: Any) -> None:
    world.s.add(
        GatePolicy(organization_id=world.group.organization_id, group_id=world.group.id, **values)
    )
    world.s.commit()


@pytest.mark.parametrize(
    ("environment", "policy", "releases"),
    [
        (None, 0.5, False),
        # The group's threshold replaces the deployment's, either way.
        ("0.95", 0.5, False),
        ("0.5", 0.95, True),
        ("0.5", None, False),
    ],
)
async def test_an_exception_beside_the_policys_epss_threshold(
    world, db_factory, client, monkeypatch, environment: str | None, policy: float | None,
    releases: bool,
) -> None:  # fmt: skip
    """The excepted critical is also at or above the threshold in force: no
    exception releases that rule, so every surface still counts it."""
    monkeypatch.setenv(SWITCH, "true")
    if environment is not None:
        monkeypatch.setenv("GATE_EPSS_THRESHOLD", environment)
    s = await scene(world, db_factory)
    world.set_vulnerability(world.cve(CRITICAL), epss_score=0.9)
    if policy is not None:
        _group_policy(world, epss_threshold=policy)
    said = await surfaces(client, s, s.current)
    assert {v[0] for v in said.values()} == {"pass" if releases else "fail"}
    row = await _listed(client, s)
    if releases:
        assert row is None
    else:
        assert row is not None
        assert (row["critical_cve_count"], row["blocked_by"]) == (1, ["critical", "epss"])


async def test_the_dashboard_says_how_many_projects_an_exception_released(
    world, db_factory, client, monkeypatch
) -> None:
    s = await scene(world, db_factory)
    path = "/v1/dashboard/action-queue"
    off = await _json(client, s, path)
    assert off["gate_blocked_count"] == 1 and "gate_released_count" not in off
    monkeypatch.setenv(SWITCH, "true")
    on = await _json(client, s, path)
    assert (on["gate_blocked_count"], on["gate_released_count"]) == (0, 1)
    # Something else blocks: listed for that, and not among the released.
    _block_too(world, s.current, "license", monkeypatch)
    also = await _json(client, s, path)
    assert (also["gate_blocked_count"], also["gate_released_count"]) == (1, 0)
    assert also["gate_blocked_by"] == {
        "critical": 0, "forbidden_license": 1, "epss": 0, "kev": 0, "eol": 0,
        "incomplete_scan": 0, "malicious": 0, "source_match_unverified": 0,
    }  # fmt: skip


@pytest.mark.parametrize("switch", ["false", "true", "mixed"])
async def test_the_portfolio_verdicts_are_the_single_ones(
    sync_session, db_factory, monkeypatch, switch: str
) -> None:
    """Projects under different policies, asked together and one by one.
    ``mixed``: each organization decides, and every other one says no."""
    from services.stated_gate import (
        stated_current_verdicts,
        stated_verdict,
        verdict_snapshot,
    )

    monkeypatch.setenv(SWITCH, "" if switch == "mixed" else switch)
    scenes: list[Scene] = []
    for policy in (
        {},
        {"epss_threshold": 0.5},
        {"epss_threshold": 0.95},
        {"reachable_critical_only": True},
        {"epss_threshold": 0.5, "reachable_critical_only": True},
    ):
        one = World(sync_session)
        if switch == "mixed":
            turn(one, monkeypatch, f"organization-{'off' if len(scenes) % 2 else 'on'}")
        s = await scene(one, db_factory, excepted=policy != {"epss_threshold": 0.95})
        one.set_vulnerability(one.cve(CRITICAL), epss_score=0.9)
        if policy.get("reachable_critical_only"):
            # A second critical, unreachable: not counted, so the excepted one
            # is the only one. With the EPSS threshold it is the excepted one
            # that is unreachable.
            rows = one.rows(s.current)
            critical = next(v for k, v in rows.items() if k[0] == one.cve(CRITICAL))
            other = keys_of(rows, AXIOS)[0]
            one.set_vulnerability(other[0], severity="critical")
            one.set_snapshot(critical, reachable="epss_threshold" not in policy)
            one.set_snapshot(rows[other], reachable="epss_threshold" in policy)
        if policy:
            _group_policy(one, **policy)
        scenes.append(s)
    path_only = scenes[2]
    rows = path_only.world.rows(path_only.current)
    key = next(k for k in keys_of(rows, MINIMIST) if k[0] == path_only.world.cve(CRITICAL))
    _path_exception(path_only, rows, key)
    ids = [s.project_id for s in scenes]
    async with db_factory() as session:
        async with verdict_snapshot(session):
            together = await stated_current_verdicts(session, [*ids, scenes[0].sibling])
        async with verdict_snapshot(session):
            alone = {project_id: await stated_verdict(session, project_id) for project_id in ids}

    def timeless(verdict: Any) -> Any:
        return dataclasses.replace(
            verdict, result=dataclasses.replace(verdict.result, evaluated_at=None)
        )

    # The sibling was never scanned.
    assert {p: timeless(v) for p, v in together.items()} == {
        p: timeless(v) for p, v in alone.items()
    }
    reads = [switch == "true" or (switch == "mixed" and n % 2 == 0) for n in range(5)]
    assert [together[p].released_by_exception for p in ids] == [
        count if on else None for on, count in zip(reads, (1, 0, 1, 1, 0), strict=True)
    ]
    assert [together[p].result.gate for p in ids] == [
        gate if on else "fail"
        for on, gate in zip(reads, ("pass", "fail", "pass", "pass", "fail"), strict=True)
    ]


async def test_the_verdict_of_a_release_follows_its_exception(
    world, db_factory, client, monkeypatch
) -> None:
    """Nothing is stored: a release goes back to blocked when the exception
    that released it is revoked."""
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory, excepted=False)
    granted = grant(world, critical_of(s))
    assert (await surfaces(client, s, s.older, current=False))["release"] == ("pass", 1)
    world.s.execute(
        sa.update(FindingException)
        .where(FindingException.id == granted)
        .values(
            status="revoked", closed_at=datetime.now(tz=UTC), revoke_reason="Ended"
        )
    )
    world.s.commit()
    assert (await surfaces(client, s, s.older, current=False))["release"] == ("fail", 0)


@pytest.mark.parametrize("switch", ["true", "organization-on"])
@pytest.mark.parametrize("surface", ["header", "release", "diff", "queue", "projects"])
async def test_a_scan_finishing_mid_request_cannot_release_the_older_scan(
    world, db_factory, client, monkeypatch, surface: str, switch: str
) -> None:
    """As for the SARIF document and the comment: a new scan records a path
    exception right after the request read which scan is current."""
    from services import gate_checks, release_snapshot_service, stated_gate

    assert turn(world, monkeypatch, switch)
    s = await scene(world, db_factory, excepted=False)
    target = critical_of(s)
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

    async def then_a_new_scan_of(session: Any, project_ids: Any) -> dict[uuid.UUID, uuid.UUID]:
        await then_a_new_scan(session, s.project_id)
        return {s.project_id: s.current}

    if surface in ("queue", "projects"):
        monkeypatch.setattr(stated_gate, "current_scans", then_a_new_scan_of)
    else:
        module = release_snapshot_service if surface == "release" else gate_checks
        monkeypatch.setattr(module, "latest_succeeded_scan_id", then_a_new_scan)
    base = f"/v1/projects/{s.project_id}"
    if surface == "header":
        gate = (await _json(client, s, f"{base}/governance"))["gate"]
        said = (gate["scan_id"], gate["status"], gate["released_by_exception"])
    elif surface == "release":
        rows = (await _json(client, s, f"{base}/releases"))["items"]
        (row,) = [r for r in rows if r["scan_id"] == str(s.current)]
        said = (row["scan_id"], row["gate_status"], row["gate_released_by_exception"])
    elif surface == "queue":
        queue = await _json(client, s, "/v1/dashboard/action-queue")
        (row,) = queue["gate_blocked"]
        said = (row["scan_id"], "fail", queue["gate_released_count"])
    elif surface == "projects":
        listed = await _json(client, s, "/v1/projects", gate="blocked")
        assert [p["id"] for p in listed["items"]] == [str(s.project_id)]
        said = (str(s.current), "fail", 0)
    else:
        # The base is judged first, with the scan that was current before.
        ids = {"base": str(s.current), "target": str(s.older)}
        gate = (await _json(client, s, f"{base}/diff", **ids))["summary"]["gate"]
        said = (ids["base"], gate["base"], gate["base_released_by_exception"])
    assert said == (str(s.current), "fail", 0)
    assert fired == [s.current]


async def test_the_batched_current_scans_are_the_single_ones(world, db_factory) -> None:
    from services.scan_resolution import current_scans

    s = await scene(world, db_factory)
    projects = [s.project_id, s.sibling]
    for ref in ("main", "feature/x", None):
        world.s.execute(sa.update(Scan).where(Scan.id == s.current).values(ref=ref))
        world.s.commit()
        async with db_factory() as session:
            single = {p: await latest_succeeded_scan_id(session, p) for p in projects}
            batched = await current_scans(session, projects)
            assert batched == {p: scan for p, scan in single.items() if scan is not None}
            assert batched == {s.project_id: s.current if ref == "main" else s.older}
            assert await current_scans(session, []) == {}


async def test_a_page_of_releases_adds_one_statement_per_row_with_a_critical(
    world, db_factory, monkeypatch
) -> None:
    from services.release_snapshot_service import list_release_snapshots

    s = await scene(world, db_factory)
    # A release without findings: exceptions have nothing to say about it.
    scan_with_sha(world, "b" * 40, created_at=T0 - timedelta(hours=1))
    counts = []
    for switch in ("false", "true"):
        monkeypatch.setenv(SWITCH, switch)
        async with db_factory() as session:
            with StatementCounter().watching(session.bind.sync_engine) as counter:
                rows, total = await list_release_snapshots(
                    session, project_id=s.project_id, actor=world.actor
                )
            assert total == len(rows) == 3
        counts.append(counter.count)
    # The two scans with a critical, and the current scan once for the page.
    # The REPEATABLE READ start is a statement of its own on some drivers.
    assert 3 <= counts[1] - counts[0] <= 4


# ---------------------------------------------------------------------------
# view=snapshot
# ---------------------------------------------------------------------------


@pytest.fixture
def checks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "true")


@pytest.mark.parametrize("switch", ["false", "true"])
async def test_a_person_may_look_at_an_older_scan(
    world, db_factory, client, checks, monkeypatch, switch: str
) -> None:
    monkeypatch.setenv(SWITCH, switch)
    s = await scene(world, db_factory)
    for pin in ({"scan_id": str(s.older)}, {"release": "1.0"}):
        plain = await client.get(s.url, headers=s.member(), params=pin)
        assert (plain.status_code, plain.json()["type"]) == (422, NOT_SELECTABLE)
        body = await _json(client, s, s.url, view="snapshot", **pin)
        assert (body["view"], body["current"], body["scan_id"]) == (
            "snapshot", False, str(s.older),
        )  # fmt: skip
        assert body["gate"] == ("pass" if switch == "true" else "fail")
        assert body["checks"]
    shown = await _json(client, s, s.url, view="snapshot", scan_id=str(s.current))
    assert (shown["view"], shown["current"]) == ("snapshot", True)
    # Asked without it, the answer has neither field.
    assert not {"view", "current"} & set(await _json(client, s, s.url))


@pytest.mark.parametrize("scope", ["org", "team", "project"])
async def test_a_key_is_not_judged_on_an_older_scan(
    world, db_factory, client, checks, scope: str
) -> None:
    """Whatever its scope: only a project key names a project in its
    principal, so the refusal cannot hang on that."""
    s = await scene(world, db_factory)
    _, raw = await issue_key(
        db_factory,
        issuer=world.member,
        scope=scope,
        team_id=world.group.id,
        project_id=s.project_id,
    )
    key = {"authorization": f"Bearer {raw}"}
    pin = {"scan_id": str(s.older), "view": "snapshot"}
    response = await client.get(s.url, headers=key, params=pin)
    assert (response.status_code, response.json()["type"]) == (422, NOT_SELECTABLE)
    current = await client.get(s.url, headers=key, params={"view": "snapshot"})
    assert current.status_code == 200
    assert not {"view", "current"} & set(current.json())


@pytest.mark.parametrize("view", ["snapshot", "nonsense"])
async def test_a_refusal_comes_before_the_view(
    world, db_factory, client, checks, view: str
) -> None:
    s = await scene(world, db_factory)
    params = {"scan_id": str(s.older), "view": view, "commit_sha": "zz"}
    for headers in (s.stranger(), s.other_key()):
        response = await client.get(s.url, headers=headers, params=params)
        assert (response.status_code, response.json()["title"]) == (404, "Project Not Found")
    anonymous = await client.get(s.url, params=params)
    assert anonymous.status_code == 401


async def test_view_keeps_the_other_refusals(world, db_factory, client, checks) -> None:
    s = await scene(world, db_factory)
    for params, code in (
        ({"view": "nonsense"}, 422),
        ({"view": "snapshot", "commit_sha": "zz"}, 422),
        ({"view": "snapshot", "scan_id": str(uuid.uuid4())}, 404),
        ({"view": "snapshot", "release": "9.9"}, 404),
    ):
        response = await client.get(s.url, headers=s.member(), params=params)
        assert response.status_code == code, params


async def test_view_changes_nothing_while_the_checks_are_off(world, db_factory, client) -> None:
    s = await scene(world, db_factory)
    for view in ("snapshot", "nonsense"):
        for params in ({}, {"scan_id": str(s.older)}, {"commit_sha": SHA}):
            plain = await client.get(s.url, headers=s.member(), params=params)
            seen = await client.get(s.url, headers=s.member(), params={**params, "view": view})
            assert seen.status_code == plain.status_code
            assert _normalised(s, seen.text) == _normalised(s, plain.text)


# ---------------------------------------------------------------------------
# The document says which scan it is about
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("checks_on", ["false", "true"])
async def test_the_document_names_its_scan(
    world, db_factory, client, monkeypatch, checks_on: str
) -> None:
    """An older scan is still answered with 200 and says it is not current."""
    monkeypatch.setenv(SWITCH, "true")
    monkeypatch.setenv("GATE_CHECKS_ENABLED", checks_on)
    s = await scene(world, db_factory)
    for scan_id, current in ((s.current, True), (s.older, False)):
        for headers in (s.member(), s.api_key()):
            response = await client.get(
                f"{s.url}/sarif", headers=headers, params={"scan_id": str(scan_id)}
            )
            assert response.status_code == 200
            shown = response.json()["runs"][0]["properties"]
            assert (shown["scanId"], shown["currentResult"]) == (str(scan_id), current)


async def test_the_document_of_a_branch_result_is_current_for_that_branch(
    world, db_factory, client, monkeypatch
) -> None:
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory)
    world.s.execute(sa.update(Scan).where(Scan.id == s.current).values(ref="feature/x"))
    world.s.commit()
    for params, current in (({"ref": "feature/x"}, True), ({"scan_id": str(s.current)}, False)):
        response = await client.get(f"{s.url}/sarif", headers=s.member(), params=params)
        shown = response.json()["runs"][0]["properties"]
        assert (shown["scanId"], shown["currentResult"]) == (str(s.current), current)


async def test_a_project_without_a_scan_names_none(
    world, db_factory, client, monkeypatch
) -> None:
    monkeypatch.setenv(SWITCH, "true")
    s = await scene(world, db_factory)
    response = await client.get(
        f"/v1/projects/{s.sibling}/gate-result/sarif", headers=s.member()
    )
    shown = response.json()["runs"][0]["properties"]
    assert "scanId" not in shown and shown["currentResult"] is False
