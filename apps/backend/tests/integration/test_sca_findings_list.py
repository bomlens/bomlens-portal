# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-11: the SCA findings of a cut-over pair in the findings list.

Once a pair is cut over to the finding layer with the portal's own scan as
its source, the portal's identity rows are the SCA findings of
``GET /v1/projects/{id}/findings``, and a finding's detail lists the portal
scans that saw it (its linked snapshot rows). Everything else keeps today's
answer: before the cutover, or with the uploads as the source, the portal's
rows stay observations and the list does not show them.

The snapshot rows come from captured Trivy output persisted through the real
persist path (``_sca_verdict_world``, hardening rule 3): 34 findings on three
npm packages, linked to their identity rows. Reads go through the real routes
of the application with a bearer token, so authorization and the problem
answers are the product's (rule 6). Writes (the source switch, the exception
recomputation, the hold release, the retirement) run through their service
entry points and are read back on a connection of their own, so a write that
was not committed fails.

The last part checks the unit rule of D2b-22 that unit 2b-11 applies to the
hold release, the retirement sweep and the source switch: each path counts
only its own verdict units.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from core.security import create_access_token
from models import (
    FindingException,
    Membership,
    ProjectSecurityCheckSetting,
    SecurityCheckJudgmentState,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
    User,
    VulnerabilityFinding,
)
from services.security_check_baseline_source import PORTAL_TOOL_FAMILY
from tests._db_required import migrate_to_head
from tests._security_check_ingest import seed_upload
from tests.integration._sca_verdict_world import (
    AXIOS,
    LODASH,
    State,
    World,
    after_cutover,
    before_cutover,
)

pytestmark = pytest.mark.integration

F = SecurityFinding


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _states_on(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _auth(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id))}"}


def _url(project_id: uuid.UUID, finding_id: uuid.UUID | None = None) -> str:
    base = f"/v1/projects/{project_id}/findings"
    return base if finding_id is None else f"{base}/{finding_id}"


async def _get(client: AsyncClient, url: str, who: User, params: Any = None) -> Response:
    return await client.get(url, params=params, headers=_auth(who))


def _judged(world: World) -> None:
    """The pair's judging started (R1), as a cutover requires."""
    world.s.execute(
        sa.update(SecurityCheckJudgmentState)
        .where(SecurityCheckJudgmentState.project_id == world.project.id)
        .values(initial_calc_completed_at=sa.func.now())
    )
    world.s.commit()


def _pin(world: World, source: str) -> None:
    world.s.add(
        ProjectSecurityCheckSetting(
            project_id=world.project.id,
            check_type="sca",
            baseline_source=source,
            baseline_source_origin="pinned",
            baseline_source_reason="Pinned by the test",
            baseline_source_changed_at=datetime.now(tz=UTC),
        )
    )
    world.s.commit()


def _portal_rows(world: World) -> set[uuid.UUID]:
    """Every identity row of the world's project the portal's scans made."""
    world.s.expire_all()
    return set(
        world.s.execute(
            select(F.id).where(F.project_id == world.project.id, F.observed_by.contains(["portal"]))
        ).scalars()
    )


def _portal_world(world: World) -> State:
    """A cut-over pair whose source in effect is the portal's own scan (the
    automatic rule: the project has a succeeded source scan)."""
    state = after_cutover(world)
    _judged(world)
    return state


async def _sca_items(client: AsyncClient, world: World, **params: Any) -> list[dict[str, Any]]:
    response = await _get(
        client, _url(world.project.id), world.member, {"check_type": "sca", "limit": 100, **params}
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["next_cursor"] is None
    return list(body["items"])


# ---------------------------------------------------------------------------
# The list
# ---------------------------------------------------------------------------


async def test_the_list_shows_the_portal_rows_of_a_cut_over_self_scan_pair(
    world: World, client: AsyncClient
) -> None:
    state = _portal_world(world)
    items = await _sca_items(client, world)
    assert {uuid.UUID(i["id"]) for i in items} == _portal_rows(world)
    # One identity row per snapshot row: the persist path made them all, and
    # the world linked every one but lodash 1.
    assert len(items) == 34
    assert set(state.identities.values()) < _portal_rows(world)
    # The portal's findings, with the lifecycle the portal's scan judges.
    assert {(i["secondary_source"], tuple(i["observed_by"])) for i in items} == {
        (False, ("portal",))
    }
    by_id = {i["id"]: i for i in items}
    lodash0 = by_id[str(state.identities[state.lodash[0]])]
    assert (lodash0["status"], lodash0["package_purl"]) == ("not_affected", LODASH)
    axios = [by_id[str(state.identities[k])] for k in state.axios]
    assert {i["status"] for i in axios} == {"fixed"}
    # Nothing folded: the portal's rows are not the secondary source.
    response = await _get(client, _url(world.project.id), world.member)
    [sca] = [g for g in response.json()["baseline_sources"] if g["check_type"] == "sca"]
    assert (sca["baseline_source"], sca["secondary_total"]) == ("self_scan", 0)


@pytest.mark.parametrize("state_of", ["before_cutover", "pinned_sarif_upload"])
async def test_the_portal_rows_stay_observations_elsewhere(
    world: World, client: AsyncClient, state_of: str
) -> None:
    """Before the cutover, or with the uploads as the source, the portal's
    rows are observations (D2b-10): not listed, not even as secondary."""
    if state_of == "before_cutover":
        before_cutover(world)
    else:
        _portal_world(world)
        _pin(world, "sarif_upload")
    assert await _sca_items(client, world) == []
    assert await _sca_items(client, world, include_secondary="true") == []


async def test_an_upload_row_of_a_portal_judged_pair_is_folded_away(
    world: World, client: AsyncClient
) -> None:
    """On a pair the portal judges, a row an upload alone reported is the
    secondary source's: folded, counted, and flagged when asked for."""
    _portal_world(world)
    upload = _upload_row(world)
    items = await _sca_items(client, world)
    assert str(upload) not in {i["id"] for i in items}
    assert len(items) == len(_portal_rows(world))
    response = await _get(client, _url(world.project.id), world.member)
    [sca] = [g for g in response.json()["baseline_sources"] if g["check_type"] == "sca"]
    assert sca["secondary_total"] == 1
    shown = await _sca_items(client, world, include_secondary="true")
    flags = {i["id"]: i["secondary_source"] for i in shown}
    assert flags.pop(str(upload)) is True
    assert set(flags.values()) == {False}


def _upload_row(world: World) -> uuid.UUID:
    """A row only an upload has seen, in the world's project."""
    now = datetime.now(tz=UTC)
    table = F.__table__
    finding_id: uuid.UUID = world.s.execute(
        sa.insert(table)
        .values(
            project_id=world.project.id,
            check_type="sca",
            fingerprint=uuid.uuid4().hex * 2,
            fingerprint_version=2,
            tool_family="grype",
            rule_id="CVE-2026-40001",
            package_purl="pkg:npm/left-pad@1.0.0",
            vulnerability_ref="CVE-2026-40001",
            fingerprint_basis="package",
            severity="high",
            first_seen_at=now,
            last_seen_at=now,
            first_seen_baseline_at=now,
            last_seen_baseline_at=now,
            status="new",
            observed_by=["sarif"],
        )
        .returning(table.c.id)
    ).scalar_one()
    world.s.commit()
    return finding_id


async def test_a_portal_row_a_baseline_scan_saw_is_not_pull_request_only(
    world: World, client: AsyncClient
) -> None:
    """The portal's baseline scan starts the SLA clock, not the upload's
    ``first_seen_baseline_at``; only a row no baseline scan saw is PR only."""
    state = _portal_world(world)
    seen, pr_only = state.identities[state.lodash[2]], state.identities[state.lodash[3]]
    world.set_finding(seen, sla_started_at=datetime.now(tz=UTC) - timedelta(days=1))
    by_id = {i["id"]: i for i in await _sca_items(client, world)}
    assert (by_id[str(seen)]["pr_only"], by_id[str(pr_only)]["pr_only"]) == (False, True)
    only = await _sca_items(client, world, pr_only="true")
    assert str(seen) not in {i["id"] for i in only}
    assert str(pr_only) in {i["id"] for i in only}
    not_only = await _sca_items(client, world, pr_only="false")
    assert {i["id"] for i in not_only} == {str(seen)}


async def test_keyset_pages_follow_the_order_without_gaps_or_repeats(
    world: World, client: AsyncClient
) -> None:
    """Small pages over the portal rows, in both sorts, with a new finding
    arriving between two pages: every row once, the cursor still valid."""
    state = _portal_world(world)
    expected = {str(f) for f in _portal_rows(world)}
    assert set(map(str, state.identities.values())) < expected
    for sort in ("severity", "last_seen"):
        seen: list[str] = []
        cursor: str | None = None
        arrived = False
        while True:
            params: dict[str, Any] = {"check_type": "sca", "limit": 4, "sort": sort}
            if cursor is not None:
                params["cursor"] = cursor
            response = await _get(client, _url(world.project.id), world.member, params)
            assert response.status_code == 200, response.text
            body = response.json()
            seen.extend(i["id"] for i in body["items"])
            cursor = body["next_cursor"]
            if not arrived:
                arrived = True
                # A newer scan's finding: it sorts ahead of every cursor.
                world.link(world.persist(world.scan(ref="main")))
            if cursor is None:
                break
        assert len(seen) == len(set(seen)), sort
        assert expected <= set(seen), sort


# ---------------------------------------------------------------------------
# The detail
# ---------------------------------------------------------------------------


async def test_the_detail_lists_each_portal_scan_that_saw_the_finding(
    world: World, client: AsyncClient
) -> None:
    state = _portal_world(world)
    first = state.scan_id
    second = world.scan(ref="release/1.0")
    world.link(world.persist(second, drop={LODASH}))
    axios = state.identities[state.axios[5]]
    lodash = state.identities[state.lodash[5]]

    response = await _get(client, _url(world.project.id, axios), world.member)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["observation_total"] == 2
    assert [o["scan_id"] for o in body["observations"]] == [str(second), str(first)]
    assert [o["ref"] for o in body["observations"]] == ["release/1.0", "main"]
    assert {(o["package"], o["scan_kind"], o["scan_status"]) for o in body["observations"]} == {
        (AXIOS, "source", "succeeded")
    }
    assert body["secondary_source"] is False
    assert body["gate_baseline_source"] == "self_scan"

    lodash_body = (await _get(client, _url(world.project.id, lodash), world.member)).json()
    assert lodash_body["observation_total"] == 1
    assert [o["scan_id"] for o in lodash_body["observations"]] == [str(first)]


async def test_an_upload_row_has_no_observations(world: World, client: AsyncClient) -> None:
    _portal_world(world)
    upload = _upload_row(world)
    body = (await _get(client, _url(world.project.id, upload), world.member)).json()
    assert (body["observations"], body["observation_total"]) == ([], 0)
    assert body["secondary_source"] is True


async def test_a_detail_never_shows_another_projects_scan(
    world: World, client: AsyncClient, sync_session: Session
) -> None:
    """A link to a scan of another project (only possible with the link
    trigger off) is not shown: the observations are scoped by the scan's
    project too."""
    state = _portal_world(world)
    other = World(sync_session)
    theirs = other.scan(ref="main")
    rows = other.persist(theirs)
    fid = state.identities[state.axios[6]]
    vid = rows[next(k for k in rows if k[1] == AXIOS)]
    world.s.execute(sa.text("SET session_replication_role = replica"))
    world.s.execute(
        sa.update(VulnerabilityFinding)
        .where(VulnerabilityFinding.id == vid)
        .values(security_finding_id=fid)
    )
    world.s.commit()
    world.s.execute(sa.text("SET session_replication_role = DEFAULT"))
    try:
        body = (await _get(client, _url(world.project.id, fid), world.member)).json()
        assert body["observation_total"] == 1
        assert [o["scan_id"] for o in body["observations"]] == [str(state.scan_id)]
    finally:
        world.s.execute(sa.text("SET session_replication_role = replica"))
        world.s.execute(
            sa.update(VulnerabilityFinding)
            .where(VulnerabilityFinding.id == vid)
            .values(security_finding_id=None)
        )
        world.s.commit()
        world.s.execute(sa.text("SET session_replication_role = DEFAULT"))


# ---------------------------------------------------------------------------
# Who may read, and how many statements
# ---------------------------------------------------------------------------


async def test_a_stranger_and_another_project_get_the_404_of_a_missing_one(
    world: World, client: AsyncClient, sync_session: Session
) -> None:
    state = _portal_world(world)
    fid = state.identities[state.axios[0]]
    missing = await _get(client, _url(world.project.id, uuid.uuid4()), world.member)
    assert missing.status_code == 404
    # Another project the caller can read: the same answer as a missing id.
    other = World(sync_session)
    other.s.add(Membership(user_id=world.member.id, team_id=other.group.id, role="developer"))
    other.s.commit()
    elsewhere = await _get(client, _url(other.project.id, fid), world.member)
    assert (elsewhere.status_code, elsewhere.json()["type"], elsewhere.json()["title"]) == (
        404,
        missing.json()["type"],
        missing.json()["title"],
    )
    # Someone outside the group: the project itself is not there for them.
    for url in (_url(world.project.id), _url(world.project.id, fid)):
        response = await _get(client, url, world.stranger)
        assert response.status_code == 404, url
        assert response.headers["content-type"].startswith("application/problem+json")


async def _statements(client: AsyncClient, url: str, who: User, params: Any = None) -> int:
    from main import app

    await _get(client, url, who, params)  # the engine exists after a first request
    engine = app.state.engine
    seen: list[str] = []

    def record(conn: Any, cursor: Any, statement: str, *_rest: Any) -> None:
        seen.append(statement)

    event.listen(engine.sync_engine, "before_cursor_execute", record)
    try:
        response = await _get(client, url, who, params)
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", record)
    assert response.status_code == 200, response.text
    return len(seen)


async def test_the_list_and_detail_run_a_fixed_number_of_statements(
    world: World, client: AsyncClient
) -> None:
    state = _portal_world(world)
    world.link(world.persist(world.scan(ref="main"), drop={LODASH}))
    url = _url(world.project.id)
    small = await _statements(client, url, world.member, {"limit": 1})
    large = await _statements(client, url, world.member, {"limit": 100})
    folded = await _statements(client, url, world.member, {"include_secondary": "true"})
    by_source = await _statements(client, url, world.member, {"source": ["portal", "sarif"]})
    assert small == large == folded == by_source
    one = await _statements(
        client, _url(world.project.id, state.identities[state.lodash[0]]), world.member
    )
    two = await _statements(
        client, _url(world.project.id, state.identities[state.axios[0]]), world.member
    )
    assert one == two


# ---------------------------------------------------------------------------
# Unit 2b-16: what the DevSecOps view's SCA rows read
# ---------------------------------------------------------------------------


async def test_a_cut_over_row_carries_its_lifecycle_and_the_persons_verdict(
    world: World, client: AsyncClient
) -> None:
    """On a cut-over pair, ``status`` is the lifecycle and ``verdict_status``
    the person's verdict a status change starts from: here they differ, as
    after an automatic resolution of a finding a person called exploitable.
    Nobody's verdict reads ``new`` (D2b-23)."""
    state = _portal_world(world)
    axios = state.identities[state.axios[0]]
    world.set_finding(axios, verdict_status="exploitable")
    untouched = state.identities[state.axios[1]]
    world.set_finding(untouched, verdict_status=None)
    by_id = {i["id"]: i for i in await _sca_items(client, world)}
    mine = by_id[str(axios)]
    assert (mine["verdict_cut_over"], mine["status"], mine["verdict_status"]) == (
        True,
        "fixed",
        "exploitable",
    )
    assert (by_id[str(untouched)]["status"], by_id[str(untouched)]["verdict_status"]) == (
        "fixed",
        "new",
    )
    assert {i["verdict_cut_over"] for i in by_id.values()} == {True}


async def test_a_shared_row_the_uploads_judge_still_shows_the_persons_verdict(
    world: World, client: AsyncClient
) -> None:
    """With the uploads pinned as the source of a cut-over pair, a row both
    sources saw is listed with the upload's lifecycle, and the person's
    verdict is still the one a change starts from (D2b-10)."""
    state = _portal_world(world)
    _pin(world, "sarif_upload")
    shared = state.identities[state.axios[1]]
    world.set_finding(shared, observed_by=["portal", "sarif"], verdict_status="exploitable")
    [item] = await _sca_items(client, world)
    assert item["id"] == str(shared)
    assert (item["verdict_cut_over"], item["verdict_status"], item["status"]) == (
        True,
        "exploitable",
        "fixed",
    )


async def test_a_row_of_a_pair_not_cut_over_has_one_status(
    world: World, client: AsyncClient
) -> None:
    """Before the cutover ``status`` is the verdict; what the identity row
    holds in ``verdict_status`` is not the truth yet and is not shown."""
    state = before_cutover(world)
    _pin(world, "sarif_upload")
    shared = state.identities[state.axios[1]]
    world.set_finding(shared, observed_by=["portal", "sarif"])
    [item] = await _sca_items(client, world)
    assert item["id"] == str(shared)
    assert (item["verdict_cut_over"], item["verdict_status"], item["status"]) == (
        False,
        None,
        "fixed",
    )


async def test_the_source_filter_keeps_the_rows_a_source_reported(
    world: World, client: AsyncClient
) -> None:
    _portal_world(world)
    upload = _upload_row(world)
    portal = {str(f) for f in _portal_rows(world)}

    async def ids(source: list[str]) -> set[str]:
        items = await _sca_items(client, world, include_secondary="true", source=source)
        return {i["id"] for i in items}

    assert await ids(["portal"]) == portal
    assert await ids(["sarif"]) == {str(upload)}
    assert await ids(["sarif", "portal"]) == portal | {str(upload)}
    response = await _get(client, _url(world.project.id), world.member, {"source": "ci"})
    assert response.status_code == 422


async def test_a_deadline_a_person_committed_to_is_labelled_as_such(
    world: World, client: AsyncClient
) -> None:
    state = _portal_world(world)
    day = datetime.now(tz=UTC).date() + timedelta(days=9)
    manual, policy, none = (state.identities[state.lodash[k]] for k in (2, 3, 4))
    world.set_finding(manual, due_on=day, committed_due_on=day)
    world.set_finding(policy, due_on=day, committed_due_on=day + timedelta(days=4))
    world.set_finding(none, due_on=None, committed_due_on=day)
    by_id = {i["id"]: i for i in await _sca_items(client, world)}
    assert [by_id[str(f)]["due_source"] for f in (manual, policy, none)] == [
        "manual",
        "sla",
        None,
    ]


async def test_an_observation_names_the_installed_version(
    world: World, client: AsyncClient
) -> None:
    state = _portal_world(world)
    axios = state.identities[state.axios[5]]
    body = (await _get(client, _url(world.project.id, axios), world.member)).json()
    assert {(o["package"], o["installed_version"]) for o in body["observations"]} == {
        (AXIOS, "0.21.0")
    }


# ---------------------------------------------------------------------------
# Source switch: self_scan, then sarif_upload, then self_scan again
# ---------------------------------------------------------------------------


def _exception(world: World, rule_id: str, *, pauses_sla: bool = False) -> uuid.UUID:
    now = datetime.now(tz=UTC)
    approver = User(
        email=f"approver-{uuid.uuid4().hex[:8]}@example.com", hashed_password="x", full_name="A"
    )
    world.s.add(approver)
    world.s.flush()
    row = FindingException(
        project_id=world.project.id,
        scope_kind="project_rule",
        check_type="sca",
        rule_id=rule_id,
        justification="Accepted for the test, with a reason",
        decision_kind="accept",
        requested_by_user_id=world.member.id,
        approver_user_id=approver.id,
        approved_at=now,
        status="approved",
        expires_on=now.date() + timedelta(days=30),
        requested_at=now,
        pauses_sla=pauses_sla,
    )
    world.s.add(row)
    world.s.commit()
    return row.id


def _recorded(project_id: uuid.UUID) -> dict[uuid.UUID, uuid.UUID]:
    with sync_session_scope() as session:
        rows = session.execute(
            select(F.id, F.active_exception_id).where(
                F.project_id == project_id, F.active_exception_id.is_not(None)
            )
        ).all()
    return {finding_id: exception_id for finding_id, exception_id in rows}


async def test_switching_the_source_away_and_back_hides_and_shows_the_portal_rows(
    world: World, client: AsyncClient, db_factory: async_sessionmaker[Any]
) -> None:
    from schemas.security_check_read import BaselineSourceUpdate
    from services.security_check_baseline_source import set_source

    state = _portal_world(world)
    lodash0 = state.identities[state.lodash[0]]
    exception_id = _exception(world, state.lodash[0][0])
    statuses = {
        f: s
        for f, s in world.s.execute(
            select(F.id, F.status).where(F.project_id == world.project.id)
        ).all()
    }

    async def switch(source: str) -> None:
        async with db_factory() as s:
            project = await s.get(type(world.project), world.project.id)
            assert project is not None
            await set_source(
                s,
                world.actor,
                project,
                "sca",
                BaselineSourceUpdate(baseline_source=source, reason="Switched by the test"),  # type: ignore[arg-type]
            )

    # The source in effect is the portal's scan (the automatic rule). The
    # approval of the exception recorded it on the portal row.
    from services.finding_exception_apply import recompute_pair

    with sync_session_scope() as session:
        recompute_pair(session, world.project.id, "sca", today=datetime.now(tz=UTC).date())
        session.commit()
    assert _recorded(world.project.id) == {lodash0: exception_id}
    assert len(await _sca_items(client, world)) == len(_portal_rows(world))

    await switch("sarif_upload")
    assert await _sca_items(client, world, include_secondary="true") == []
    hidden = await _get(client, _url(world.project.id, lodash0), world.member)
    assert hidden.status_code == 404
    assert _recorded(world.project.id) == {}

    await switch("self_scan")
    items = await _sca_items(client, world)
    assert {uuid.UUID(i["id"]) for i in items} == _portal_rows(world)
    # The portal's lifecycle comes back as it was; nothing was judged meanwhile.
    assert {uuid.UUID(i["id"]): i["status"] for i in items} == {
        f: statuses[f] for f in _portal_rows(world)
    }
    assert _recorded(world.project.id) == {lodash0: exception_id}


# ---------------------------------------------------------------------------
# Exceptions and their SLA pause on portal rows (2b-09b hand-off)
# ---------------------------------------------------------------------------


def test_an_exception_records_and_pauses_the_sla_of_a_portal_row(world: World) -> None:
    from services.finding_exception_apply import recompute_pair

    state = _portal_world(world)
    lodash2 = state.identities[state.lodash[2]]
    started = datetime.now(tz=UTC) - timedelta(days=3)
    world.set_finding(lodash2, sla_started_at=started, first_detected_at=started)
    exception_id = _exception(world, state.lodash[2][0], pauses_sla=True)
    today = datetime.now(tz=UTC).date()
    with sync_session_scope() as session:
        recompute_pair(session, world.project.id, "sca", today=today)
        session.commit()
    with sync_session_scope() as session:
        row = session.execute(select(F).where(F.id == lodash2)).scalar_one()
    assert row.active_exception_id == exception_id
    assert (row.due_on, row.sla_paused_on) == (None, today)


# ---------------------------------------------------------------------------
# Each path counts its own units (D2b-22)
# ---------------------------------------------------------------------------


def _unit(project_id: uuid.UUID, family: str | None, run_id: uuid.UUID) -> uuid.UUID:
    with sync_session_scope() as session:
        unit = SecurityCheckUnit(
            project_id=project_id,
            check_type="sca",
            current_run_id=run_id,
            tool_family=family,
            scan_target="source:" if family else "",
            last_baseline_received_at=datetime.now(tz=UTC) - timedelta(days=1),
        )
        session.add(unit)
        session.commit()
        return unit.id


def _target(
    project_id: uuid.UUID,
    unit_id: uuid.UUID,
    finding_id: uuid.UUID,
    state: str,
    hold_id: uuid.UUID | None = None,
    evidence_run_id: uuid.UUID | None = None,
) -> None:
    with sync_session_scope() as session:
        session.add(
            SecurityFindingTarget(
                finding_id=finding_id,
                unit_id=unit_id,
                project_id=project_id,
                check_type="sca",
                state=state,
                hold_reason="drop" if state == "held" else None,
                hold_id=hold_id,
                evidence_run_id=evidence_run_id,
            )
        )
        session.commit()


def _run(project_id: uuid.UUID) -> uuid.UUID:
    return seed_upload(
        project_id,
        b"{}",
        check_type="sca",
        write_file=False,
        processing_status="completed",
        baseline_eligible=True,
    )


def _shared(world: World, fid: uuid.UUID, status: str = "new") -> None:
    world.set_finding(fid, observed_by=["portal", "sarif"], status=status)


def test_releasing_a_portal_hold_ignores_what_an_upload_unit_shows(world: World) -> None:
    """A portal unit's hold on a pair the portal judges resolves a shared row
    even while an upload's unit (secondary here) still shows it."""
    from services.security_finding_holds import release_hold
    from services.security_finding_ingest import AuditBatch

    state = _portal_world(world)
    fid = state.identities[state.lodash[4]]
    _shared(world, fid)
    run_id = _run(world.project.id)
    portal_unit = _unit(world.project.id, PORTAL_TOOL_FAMILY, run_id)
    upload_unit = _unit(world.project.id, None, run_id)
    with sync_session_scope() as session:
        hold = SecurityFindingHold(
            project_id=world.project.id,
            check_type="sca",
            unit_id=portal_unit,
            run_id=run_id,
            reason="drop",
            finding_count=1,
        )
        session.add(hold)
        session.commit()
        hold_id = hold.id
    _target(world.project.id, portal_unit, fid, "held", hold_id=hold_id)
    _target(world.project.id, upload_unit, fid, "present")
    with sync_session_scope() as session:
        audit = AuditBatch(world.group.id)
        result = release_hold(
            session,
            hold_id,
            actor_id=world.member.id,
            justification="Released by the test",
            audit=audit,
        )
        audit.flush(session)
        session.commit()
    assert (result.released, result.resolved) == (1, 1)
    with sync_session_scope() as session:
        assert session.execute(select(F.status).where(F.id == fid)).scalar_one() == "fixed"


def test_retiring_a_portal_unit_ignores_what_an_upload_unit_shows(world: World) -> None:
    """A retiring portal unit holds a shared row an upload's unit still shows:
    the upload's unit does not judge it, so it keeps nothing shown."""
    from services.security_check_unit_retirement import AUTO, locked_units, retire_units
    from services.security_finding_ingest import AuditBatch

    state = _portal_world(world)
    fid = state.identities[state.lodash[5]]
    _shared(world, fid)
    run_id = _run(world.project.id)
    portal_unit = _unit(world.project.id, PORTAL_TOOL_FAMILY, run_id)
    upload_unit = _unit(world.project.id, None, run_id)
    _target(world.project.id, portal_unit, fid, "present", evidence_run_id=run_id)
    _target(world.project.id, upload_unit, fid, "present", evidence_run_id=run_id)
    with sync_session_scope() as session:
        units = locked_units(session, world.project.id, "sca")
        audit = AuditBatch(world.group.id)
        result = retire_units(
            session,
            world.project.id,
            "sca",
            units,
            {portal_unit},
            kind=AUTO,
            now=datetime.now(tz=UTC),
            audit=audit,
        )
        audit.flush(session)
        session.commit()
    assert result.findings_held == 1
    with sync_session_scope() as session:
        states: dict[uuid.UUID, str] = dict(
            session.execute(
                select(SecurityFindingTarget.unit_id, SecurityFindingTarget.state).where(
                    SecurityFindingTarget.finding_id == fid
                )
            ).all()
        )
    assert states == {portal_unit: "held", upload_unit: "present"}


def test_retiring_an_upload_unit_ignores_what_a_portal_unit_shows(world: World) -> None:
    """The other way round: the upload's units judge their own retirement."""
    from services.security_check_unit_retirement import AUTO, locked_units, retire_units
    from services.security_finding_ingest import AuditBatch

    state = before_cutover(world)
    _judged(world)
    _pin(world, "sarif_upload")
    fid = state.identities[state.lodash[5]]
    _shared(world, fid)
    run_id = _run(world.project.id)
    portal_unit = _unit(world.project.id, PORTAL_TOOL_FAMILY, run_id)
    upload_unit = _unit(world.project.id, None, run_id)
    _target(world.project.id, portal_unit, fid, "present", evidence_run_id=run_id)
    _target(world.project.id, upload_unit, fid, "present", evidence_run_id=run_id)
    with sync_session_scope() as session:
        units = locked_units(session, world.project.id, "sca")
        audit = AuditBatch(world.group.id)
        result = retire_units(
            session,
            world.project.id,
            "sca",
            units,
            {upload_unit},
            kind=AUTO,
            now=datetime.now(tz=UTC),
            audit=audit,
        )
        audit.flush(session)
        session.commit()
    assert result.findings_held == 1


def test_switching_to_the_uploads_judges_on_their_units_only(world: World) -> None:
    """A shared row the portal kept open, that every upload unit shows absent,
    resolves when the uploads become the source: a portal unit's ``present``
    keeps nothing open for them."""
    from services.security_check_baseline_source import rederive_findings
    from services.security_finding_ingest import AuditBatch

    state = _portal_world(world)
    fid = state.identities[state.lodash[6]]
    _shared(world, fid)
    run_id = _run(world.project.id)
    portal_unit = _unit(world.project.id, PORTAL_TOOL_FAMILY, run_id)
    upload_unit = _unit(world.project.id, None, run_id)
    _target(world.project.id, portal_unit, fid, "present", evidence_run_id=run_id)
    _target(world.project.id, upload_unit, fid, "absent", evidence_run_id=run_id)
    with sync_session_scope() as session:
        audit = AuditBatch(world.group.id)
        counts = rederive_findings(
            session,
            world.project.id,
            "sca",
            new_source="sarif_upload",
            switched_at=datetime.now(tz=UTC),
            audit=audit,
        )
        audit.flush(session)
        session.commit()
    assert counts.changed >= 1
    with sync_session_scope() as session:
        assert session.execute(select(F.status).where(F.id == fid)).scalar_one() == "fixed"


@pytest.mark.parametrize("family", [None, PORTAL_TOOL_FAMILY], ids=["upload_unit", "portal_unit"])
async def test_a_shared_row_is_alerted_through_the_judging_units_hold_only(
    world: World, db_factory: async_sessionmaker[Any], family: str | None
) -> None:
    """A row both paths saw, on a pair the portal judges, is not the
    secondary source's. Held by an upload's unit (secondary here: nobody can
    release that hold) it is not reported to the team admins; held by a
    portal unit it is."""
    from services.security_check_alerts import _hold_alerts

    state = _portal_world(world)
    admin = User(email=f"admin-{uuid.uuid4().hex[:8]}@example.com", hashed_password="x")
    world.s.add(admin)
    world.s.flush()
    world.s.add(Membership(user_id=admin.id, team_id=world.group.id, role="group_admin"))
    world.s.commit()
    fid = state.identities[state.lodash[6]]
    _shared(world, fid)
    run_id = _run(world.project.id)
    unit_id = _unit(world.project.id, family, run_id)
    with sync_session_scope() as session:
        hold = SecurityFindingHold(
            project_id=world.project.id,
            check_type="sca",
            unit_id=unit_id,
            run_id=run_id,
            reason="drop",
            finding_count=1,
        )
        session.add(hold)
        session.commit()
        hold_id = hold.id
    _target(world.project.id, unit_id, fid, "held", hold_id=hold_id)
    async with db_factory() as s:
        alerts = await _hold_alerts(s, datetime.now(tz=UTC))
    counted = [a.params["finding_count"] for a in alerts if a.project_id == world.project.id]
    assert counted == ([1] if family else [])


# ---------------------------------------------------------------------------
# Settings rows for several gates of one project
# ---------------------------------------------------------------------------


def _settings(world: World, rows: dict[str, str | None]) -> None:
    """One settings row per gate: a source for the package gates, none for a
    gate with one source (it still has a row, for its other settings)."""
    now = datetime.now(tz=UTC)
    for gate, source in rows.items():
        world.s.add(
            ProjectSecurityCheckSetting(
                project_id=world.project.id,
                check_type=gate,
                not_applicable=False,
                baseline_source=source,
                baseline_source_origin="pinned" if source else None,
                baseline_source_reason="Pinned by the test" if source else None,
                baseline_source_changed_at=now if source else None,
            )
        )
    world.s.commit()


async def test_every_read_answers_with_settings_rows_for_several_gates(
    world: World, client: AsyncClient
) -> None:
    """Regression (PR #811 static demo capture): a project with settings rows
    for ``sca``, ``container`` and a SARIF-only gate. Every scalar subquery of
    the row rule must stay on its own gate, or the reads answer 500."""
    state = _portal_world(world)
    _settings(world, {"sca": "self_scan", "container": "sarif_upload", "sast": None})
    upload = _upload_row(world)
    portal = _portal_rows(world)
    url = _url(world.project.id)
    seen = state.identities[state.lodash[2]]
    world.set_finding(seen, sla_started_at=datetime.now(tz=UTC) - timedelta(days=1))

    for params in (
        {"limit": 100},
        {"limit": 100, "sort": "severity", "pr_only": "false"},
        {"limit": 100, "sort": "severity", "pr_only": "true"},
        {"limit": 100, "sort": "severity", "include_secondary": "true"},
    ):
        response = await _get(client, url, world.member, params)
        assert response.status_code == 200, (params, response.text)
    body = (await _get(client, url, world.member, {"limit": 100})).json()
    assert {uuid.UUID(i["id"]) for i in body["items"]} == portal
    assert {
        g["check_type"]: (g["baseline_source"], g["secondary_total"])
        for g in body["baseline_sources"]
    } == {"sca": ("self_scan", 1), "container": ("sarif_upload", 0)}
    only = (await _get(client, url, world.member, {"limit": 100, "pr_only": "false"})).json()
    assert {i["id"] for i in only["items"]} == {str(seen)}
    shown = (
        await _get(client, url, world.member, {"limit": 100, "include_secondary": "true"})
    ).json()
    flags = {uuid.UUID(i["id"]): i["secondary_source"] for i in shown["items"]}
    assert flags.pop(upload) is True and set(flags) == portal and set(flags.values()) == {False}
    for finding_id in (seen, upload):
        detail = await _get(client, _url(world.project.id, finding_id), world.member)
        assert detail.status_code == 200, detail.text
        assert detail.json()["secondary_source"] is (finding_id == upload)


async def test_a_gate_without_its_own_history_is_not_judged_by_another_gates(
    world: World, client: AsyncClient
) -> None:
    """Container has no settings row and no scan of its kind, so the automatic
    rule gives ``sarif_upload`` for it while ``sca`` has a source scan. Its
    upload's finding is not secondary, counted on its own gate only."""
    _portal_world(world)
    _settings(world, {"sca": "self_scan", "sast": None})
    upload = _upload_row(world)
    world.set_finding(upload, check_type="container")
    body = (await _get(client, _url(world.project.id), world.member, {"limit": 100})).json()
    assert {
        g["check_type"]: (g["baseline_source"], g["secondary_total"])
        for g in body["baseline_sources"]
    } == {"sca": ("self_scan", 0), "container": ("sarif_upload", 0)}
    assert str(upload) in {i["id"] for i in body["items"]}


async def test_the_per_gate_count_reads_each_gate_once(world: World, client: AsyncClient) -> None:
    """Structural guard behind the two tests above: in the statement over the
    gate list, every subquery of the rule correlates on the gate of the row
    instead of pulling the gate list in again. A subquery that pulls it in
    reads every gate's history, which ``secondary_total`` hides for a gate
    whose source is the uploads (it is 0 there whatever the count says)."""
    from main import app

    _portal_world(world)
    _settings(world, {"sca": "self_scan", "container": "sarif_upload"})
    await _get(client, _url(world.project.id), world.member)  # the engine exists now
    seen: list[str] = []

    def record(conn: Any, cursor: Any, statement: str, *_rest: Any) -> None:
        seen.append(statement)

    event.listen(app.state.engine.sync_engine, "before_cursor_execute", record)
    try:
        response = await _get(client, _url(world.project.id), world.member)
    finally:
        event.remove(app.state.engine.sync_engine, "before_cursor_execute", record)
    assert response.status_code == 200, response.text
    [statement] = [s for s in seen if s.startswith("SELECT gates.check_type")]
    assert statement.count("AS gates (check_type)") == 1, statement
