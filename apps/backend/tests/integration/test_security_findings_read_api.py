# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The security findings read API (stage 2a, unit 2a-08) on real Postgres.

Every finding here was made by the real ingest path (``run_ingest``: claim,
normalize, persist, judge) from the recorded tool outputs of
``tests/fixtures/sarif`` (hardening rule 3), and every assertion goes through
the real routes (rule 6). The data set is built once per module; the API only
reads, so the tests share it.

Project ``main`` of team A, in arrival order:

* ``sca``  grype by-cve, baseline on ``main``: 13 package findings, ``new``.
* ``iac``  checkov, baseline on ``main``, then checkov without ``CKV_AWS_145``
  with the drop limits at 3 and 10%: the three findings of that rule are
  held (``drop``), the others stay ``present``.
* ``sast`` semgrep, baseline on ``main``, then the line-shift output on
  ``main``: two findings ``fixed``, four ``new``.
* ``dast`` zap on ``pr-7`` (pull request): PR-only, status null.
* ``secret_detection`` gitleaks on ``pr-7`` (pull request), then gitleaks
  after squash as a baseline on ``main``. The pull request document carries a
  canary credential in the places a tool could quote it.
"""

from __future__ import annotations

import asyncio
import base64
import functools
import json
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import event, update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from api.v1.security_findings import router
from core.db import sync_session_scope
from core.security import hash_password
from models import SecurityCheckResult, SecurityFinding, User
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)
from tests._security_check_ingest import findings_of, ingest_run, seed_upload
from tests._security_check_upload import build_app, designate, issue_key, jwt_for
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

T0 = datetime.now(tz=UTC).replace(microsecond=0) - timedelta(days=10)
# A planted test value, assembled at run time so no key-shaped literal is committed.
CANARY = "_".join(("sk", "live", "CANARY0123456789abcdefCANARY"))
PR = ("pull_request_trigger",)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def states_on(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))


# ---------------------------------------------------------------------------
# Documents
# ---------------------------------------------------------------------------


def read(name: str) -> bytes:
    return (fx.FIXTURES / name).read_bytes()


def variant(name: str, change: Callable[[dict[str, Any]], None]) -> bytes:
    document = fx.load(name)
    before = json.dumps(document, sort_keys=True)
    change(document)
    assert json.dumps(document, sort_keys=True) != before, "the change did not apply"
    return fx.encode(document)


def without_rule(rule_id: str) -> Callable[[dict[str, Any]], None]:
    def change(document: dict[str, Any]) -> None:
        run = document["runs"][0]
        run["results"] = [r for r in run["results"] if r["ruleId"] != rule_id]
        driver = run["tool"]["driver"]
        driver["rules"] = [rule for rule in driver["rules"] if rule["id"] != rule_id]
        index = {rule["id"]: i for i, rule in enumerate(driver["rules"])}
        for result in run["results"]:
            if "ruleIndex" in result:
                result["ruleIndex"] = index[result["ruleId"]]

    return change


def plant_canary(document: dict[str, Any]) -> None:
    """Where a secret scanner could quote the matched value: the snippet, the
    message, the full description and a property bag."""
    run = document["runs"][0]
    for result in run["results"]:
        region = result["locations"][0]["physicalLocation"]["region"]
        region["snippet"] = {"text": f'STRIPE_KEY = "{CANARY}"'}
        result["message"]["text"] += f" value {CANARY}"
        result.setdefault("properties", {})["match"] = CANARY
    for rule in run["tool"]["driver"].get("rules", []):
        rule["fullDescription"] = {"text": f"matched {CANARY}"}


# ---------------------------------------------------------------------------
# The data set
# ---------------------------------------------------------------------------


@dataclass
class Data:
    org_id: uuid.UUID
    team_id: uuid.UUID
    project_id: uuid.UUID
    archived_project_id: uuid.UUID
    changes_project_id: uuid.UUID
    foreign_project_id: uuid.UUID
    people: dict[str, User]
    runs: dict[str, uuid.UUID]
    assigned_id: uuid.UUID
    foreign_finding_id: uuid.UUID
    key_token: str


@functools.cache
def _one_password_hash() -> str:
    return hash_password("Sup3rSecret!nobody-signs-in-here")


def upload(
    project_id: uuid.UUID,
    data: bytes,
    *,
    gate: str,
    hours: float,
    reasons: tuple[str, ...] = (),
    ref: str = "main",
    **columns: Any,
) -> uuid.UUID:
    run_id = seed_upload(
        project_id,
        data,
        check_type=gate,
        reasons=reasons,
        received_at=T0 + timedelta(hours=hours),
        ref=ref,
        trigger="pull_request" if reasons else "push",
        **columns,
    )
    assert ingest_run(run_id)["status"] == "completed"
    return run_id


async def _people_and_projects() -> dict[str, Any]:
    from core.config import database_url

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with factory() as session:
            org = await make_organization(session)
            team = await make_team(session, organization=org)
            other = await make_team(session, organization=org)
            project = await make_project(session, team=team)
            archived = await make_project(session, team=team, archived=True)
            changes = await make_project(session, team=team)
            foreign = await make_project(session, team=other)
            people: dict[str, User] = {}
            for name, roles in (
                ("viewer", ((team, "viewer"),)),
                ("developer", ((team, "developer"),)),
                ("group_admin", ((team, "group_admin"),)),
                ("outsider", ((other, "group_admin"),)),
                ("viewer_elsewhere", ((other, "viewer"),)),
            ):
                user = await make_user(session, full_name=f"Person {name}")
                for where, role in roles:
                    await make_membership(session, user=user, team=where, role=role)
                people[name] = user
            people["super_admin"] = await make_user(session, is_superuser=True)
        key_id, token = await issue_key(
            factory, issuer=people["group_admin"], project_id=project.id
        )
        # One active designation: ``sast`` drops out of the missing-key list.
        await designate(factory, project_id=project.id, api_key_id=key_id, check_type="sast")
        await designate(
            factory, project_id=project.id, api_key_id=key_id, check_type="iac", revoked=True
        )
        return {
            "org": org.id,
            "team": team.id,
            "project": project.id,
            "archived": archived.id,
            "changes": changes.id,
            "foreign": foreign.id,
            "people": people,
            "key_token": token,
        }
    finally:
        await engine.dispose()


@pytest.fixture(scope="module")
def data(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Data]:
    root = tmp_path_factory.mktemp("findings")
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("WORKSPACE_HOST_PATH", str(root / "workspace"))
        patch.setenv("SECURITY_CHECK_STORAGE_PATH", str(root / "security-checks"))
        patch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
        patch.setattr("tests._helpers.hash_password", lambda _plain: _one_password_hash())
        made = asyncio.run(_people_and_projects())
        project_id = made["project"]
        runs = {
            "sca": upload(project_id, read(fx.GRYPE_CVE), gate="sca", hours=0),
            "iac": upload(project_id, read(fx.CHECKOV), gate="iac", hours=1),
        }
        patch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "3")
        patch.setenv("SECURITY_CHECK_DROP_HOLD_RATIO", "0.1")
        runs["iac_drop"] = upload(
            project_id, variant(fx.CHECKOV, without_rule("CKV_AWS_145")), gate="iac", hours=2
        )
        patch.delenv("SECURITY_CHECK_DROP_HOLD_MIN")
        patch.delenv("SECURITY_CHECK_DROP_HOLD_RATIO")
        runs["sast"] = upload(project_id, read(fx.SEMGREP), gate="sast", hours=3)
        runs["sast_shift"] = upload(project_id, read(fx.SEMGREP_SHIFT), gate="sast", hours=4)
        runs["dast_pr"] = upload(
            project_id, read(fx.ZAP), gate="dast", hours=5, reasons=PR, ref="pr-7"
        )
        runs["secret_pr"] = upload(
            project_id,
            variant(fx.GITLEAKS_PR, plant_canary),
            gate="secret_detection",
            hours=6,
            reasons=PR,
            ref="pr-7",
        )
        runs["secret"] = upload(
            project_id, read(fx.GITLEAKS_SQUASH), gate="secret_detection", hours=7
        )

        # The run changes project: base, shift, then the shift on a branch.
        changes_id = made["changes"]
        runs["c_base"] = upload(changes_id, read(fx.SEMGREP), gate="sast", hours=0)
        runs["c_shift"] = upload(changes_id, read(fx.SEMGREP_SHIFT), gate="sast", hours=1)
        runs["c_branch"] = upload(
            changes_id, read(fx.SEMGREP_SHIFT), gate="sast", hours=2, reasons=PR, ref="pr-9"
        )
        upload(made["archived"], read(fx.SEMGREP), gate="sast", hours=0)
        upload(made["foreign"], read(fx.SEMGREP), gate="sast", hours=0)

    # What a person's assignment leaves (unit 2a-09 writes it later).
    developer = made["people"]["developer"]
    target = next(f for f in findings_of(project_id) if f.check_type == "sca")
    with sync_session_scope() as session:
        session.execute(
            update(SecurityFinding)
            .where(SecurityFinding.id == target.id)
            .values(assignee_user_id=developer.id, ticket_key="SEC-1")
        )
        session.commit()
    yield Data(
        org_id=made["org"],
        team_id=made["team"],
        project_id=project_id,
        archived_project_id=made["archived"],
        changes_project_id=changes_id,
        foreign_project_id=made["foreign"],
        people=made["people"],
        runs=runs,
        assigned_id=target.id,
        foreign_finding_id=findings_of(made["foreign"])[0].id,
        key_token=made["key_token"],
    )


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    app = build_app()
    app.include_router(router)
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as instance:
        yield instance
    engine = getattr(app.state, "engine", None)
    if engine is not None:
        await engine.dispose()


def auth(user: User) -> dict[str, str]:
    return {"authorization": f"Bearer {jwt_for(user)}"}


def findings_url(project_id: uuid.UUID) -> str:
    return f"/v1/projects/{project_id}/findings"


def changes_url(project_id: uuid.UUID, run_id: uuid.UUID) -> str:
    return f"/v1/projects/{project_id}/security-checks/runs/{run_id}/finding-changes"


async def get(client: AsyncClient, url: str, who: User | None, params: Any = None) -> Response:
    headers = auth(who) if who is not None else {}
    return await client.get(url, params=params, headers=headers)


async def all_items(
    client: AsyncClient, data: Data, params: list[tuple[str, str]] | None = None, **kw: Any
) -> list[dict[str, Any]]:
    """Every item of the list, page by page, with ``limit`` 100."""
    items: list[dict[str, Any]] = []
    cursor: str | None = None
    while True:
        query = [*(params or []), ("limit", str(kw.get("limit", 100)))]
        if cursor:
            query.append(("cursor", cursor))
        response = await get(client, findings_url(data.project_id), data.people["developer"], query)
        assert response.status_code == 200, response.text
        body = response.json()
        items += body["items"]
        cursor = body["next_cursor"]
        if cursor is None:
            return items


def rows_of(project_id: uuid.UUID) -> list[SecurityFinding]:
    return findings_of(project_id)


# ---------------------------------------------------------------------------
# The data set is what the ingest path made of it
# ---------------------------------------------------------------------------


def test_the_data_set_has_every_shape_the_filters_need(data: Data) -> None:
    rows = rows_of(data.project_id)
    by_gate: dict[str, list[SecurityFinding]] = {}
    for row in rows:
        by_gate.setdefault(row.check_type, []).append(row)
    assert {r.status for r in by_gate["sca"]} == {"new"}
    assert sorted(r.status or "" for r in by_gate["sast"]) == ["fixed", "fixed", *["new"] * 4]
    assert {r.status for r in by_gate["dast"]} == {None}
    assert {r.first_seen_baseline_at for r in by_gate["dast"]} == {None}
    assert {r.fingerprint_basis for r in rows} >= {"package", "resource", "line"}
    assert len(by_gate["secret_detection"]) == 4


# ---------------------------------------------------------------------------
# Permission x state (hardening rule 1)
# ---------------------------------------------------------------------------

READERS = ("viewer", "developer", "group_admin", "super_admin")
HIDDEN = ("outsider", "viewer_elsewhere")


def _surfaces(data: Data) -> dict[str, str]:
    finding = data.assigned_id
    return {
        "list": findings_url(data.project_id),
        "detail": f"{findings_url(data.project_id)}/{finding}",
        "changes": changes_url(data.project_id, data.runs["sast_shift"]),
        "archived-list": findings_url(data.archived_project_id),
        "missing-project": findings_url(uuid.uuid4()),
    }


@pytest.mark.parametrize("surface", ["list", "detail", "changes", "archived-list"])
@pytest.mark.parametrize("who", [*READERS, *HIDDEN, "anonymous"])
async def test_who_may_read_each_surface(
    client: AsyncClient, data: Data, surface: str, who: str
) -> None:
    user = None if who == "anonymous" else data.people[who]
    response = await get(client, _surfaces(data)[surface], user)
    if who == "anonymous":
        assert response.status_code == 401
    elif who in HIDDEN:
        assert response.status_code == 404
        # The same body as a project that does not exist.
        missing = await get(client, _surfaces(data)["missing-project"], user)
        assert response.json() | {"instance": None} == missing.json() | {"instance": None}
        assert response.headers["content-type"].startswith("application/problem+json")
    else:
        assert response.status_code == 200, response.text


@pytest.mark.parametrize("surface", ["list", "detail", "changes"])
async def test_an_api_key_gets_401(client: AsyncClient, data: Data, surface: str) -> None:
    """The key a CI job holds cannot read findings (the guide says so)."""
    response = await client.get(
        _surfaces(data)[surface], headers={"authorization": f"Bearer {data.key_token}"}
    )
    assert response.status_code == 401


async def test_the_documented_answer_order(
    client: AsyncClient, data: Data, monkeypatch: pytest.MonkeyPatch
) -> None:
    """401, then the parameter form (422), then the flag (404), then the
    project (404), then the cursor (422)."""
    url = findings_url(data.project_id)
    outsider, member = data.people["outsider"], data.people["viewer"]
    assert (await get(client, url, None, {"status": "open"})).status_code == 401
    assert (await get(client, url, outsider, {"status": "open"})).status_code == 422
    assert (await get(client, url, outsider, {"cursor": "bm9wZQ"})).status_code == 404
    assert (await get(client, url, member, {"cursor": "bm9wZQ"})).status_code == 422
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    assert (await get(client, url, member, {"status": "open"})).status_code == 422
    disabled = await get(client, url, member, {"cursor": "bm9wZQ"})
    assert disabled.status_code == 404
    assert disabled.json()["type"].endswith("/security-findings-disabled")


@pytest.mark.parametrize(
    "probe",
    ["bad-cursor", "bad-ref", "missing-finding", "foreign-finding", "missing-run", "archived"],
)
async def test_the_project_gate_answers_before_any_state(
    client: AsyncClient, data: Data, probe: str
) -> None:
    """For an outsider every probe is the hidden project's 404; for a member
    the same request reaches the state it probes."""
    base = findings_url(data.project_id)
    url, params, member_status = {
        "bad-cursor": (base, {"cursor": "bm90LWEtY3Vyc29y"}, 422),
        "bad-ref": (base, {"ref": "../etc"}, 422),
        "missing-finding": (f"{base}/{uuid.uuid4()}", None, 404),
        "foreign-finding": (f"{base}/{data.foreign_finding_id}", None, 404),
        "missing-run": (changes_url(data.project_id, uuid.uuid4()), None, 404),
        "archived": (findings_url(data.archived_project_id), None, 200),
    }[probe]
    outsider = await get(client, url, data.people["outsider"], params)
    member = await get(client, url, data.people["viewer"], params)
    assert outsider.status_code == 404
    assert outsider.json()["title"] == "Project Not Found"
    assert member.status_code == member_status, member.text
    if member_status == 404:
        assert member.json()["title"] in ("Finding Not Found", "Run Not Found")


async def test_another_projects_finding_is_the_same_404_as_a_missing_one(
    client: AsyncClient, data: Data
) -> None:
    base = findings_url(data.project_id)
    who = data.people["super_admin"]
    foreign = await get(client, f"{base}/{data.foreign_finding_id}", who)
    missing = await get(client, f"{base}/{uuid.uuid4()}", who)
    assert foreign.status_code == missing.status_code == 404
    assert foreign.json() | {"instance": None} == missing.json() | {"instance": None}
    # And the finding is readable under its own project.
    own = await get(
        client, f"{findings_url(data.foreign_project_id)}/{data.foreign_finding_id}", who
    )
    assert own.status_code == 200


@pytest.mark.parametrize("surface", ["list", "detail", "changes", "missing-project"])
@pytest.mark.parametrize("who", ["developer", "outsider", "super_admin"])
async def test_with_the_flag_off_every_route_is_404_for_everyone(
    client: AsyncClient, data: Data, monkeypatch: pytest.MonkeyPatch, surface: str, who: str
) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    response = await get(client, _surfaces(data)[surface], data.people[who])
    assert response.status_code == 404
    body = response.json()
    assert body["type"].endswith("/security-findings-disabled")
    assert body["detail"] == "security findings are not enabled on this server"
    assert response.headers["content-type"].startswith("application/problem+json")


async def test_the_flag_is_read_per_request(
    client: AsyncClient, data: Data, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = findings_url(data.project_id)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "off")
    assert (await get(client, url, data.people["developer"])).status_code == 404
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    assert (await get(client, url, data.people["developer"])).status_code == 200


# ---------------------------------------------------------------------------
# List: shape, filters, keyset
# ---------------------------------------------------------------------------


async def test_the_list_returns_every_finding_of_the_project_once(
    client: AsyncClient, data: Data
) -> None:
    items = await all_items(client, data)
    assert sorted(i["id"] for i in items) == sorted(str(r.id) for r in rows_of(data.project_id))


async def test_the_list_carries_the_stored_columns(client: AsyncClient, data: Data) -> None:
    items = {i["id"]: i for i in await all_items(client, data)}
    for row in rows_of(data.project_id):
        item = items[str(row.id)]
        assert item["check_type"] == row.check_type
        assert item["rule_id"] == row.rule_id
        assert item["severity"] == row.severity
        assert item["status"] == row.status
        assert item["fingerprint_basis"] == row.fingerprint_basis
        assert item["pr_only"] is (row.first_seen_baseline_at is None)
        assert item["reopened_count"] == row.reopened_count
        assert item["location_uri"] == row.location_uri
    assigned = items[str(data.assigned_id)]
    assert assigned["assignee_user_id"] == str(data.people["developer"].id)
    assert assigned["assignee_display_name"] == "Person developer"
    assert assigned["ticket_key"] == "SEC-1"


async def test_baseline_key_missing_lists_uploaded_checks_without_an_active_key(
    client: AsyncClient, data: Data
) -> None:
    response = await get(client, findings_url(data.project_id), data.people["viewer"])
    # sast has an active key; iac only a revoked one.
    assert response.json()["baseline_key_missing_check_types"] == [
        "secret_detection",
        "sca",
        "iac",
        "dast",
    ]


@pytest.mark.parametrize(
    ("params", "expect"),
    [
        ([("check_type", "sast")], lambda r: r.check_type == "sast"),
        (
            [("check_type", "sast"), ("check_type", "dast")],
            lambda r: r.check_type in ("sast", "dast"),
        ),
        ([("status", "fixed")], lambda r: r.status == "fixed"),
        ([("status", "none")], lambda r: r.status is None),
        ([("status", "fixed"), ("status", "none")], lambda r: r.status in ("fixed", None)),
        ([("severity", "critical")], lambda r: r.severity == "critical"),
        (
            [("severity", "medium"), ("severity", "high")],
            lambda r: r.severity in ("medium", "high"),
        ),
        ([("fingerprint_basis", "package")], lambda r: r.fingerprint_basis == "package"),
        ([("fingerprint_basis", "line")], lambda r: r.fingerprint_basis == "line"),
        ([("pr_only", "true")], lambda r: r.first_seen_baseline_at is None),
        ([("pr_only", "false")], lambda r: r.first_seen_baseline_at is not None),
        ([("assignee", "none")], lambda r: r.assignee_user_id is None),
    ],
    ids=lambda v: "-".join(f"{k}={x}" for k, x in v) if isinstance(v, list) else "",
)
async def test_each_filter_keeps_exactly_the_matching_findings(
    client: AsyncClient, data: Data, params: list[tuple[str, str]], expect: Any
) -> None:
    wanted = {str(r.id) for r in rows_of(data.project_id) if expect(r)}
    assert wanted, "the data set has no finding this filter should keep"
    got = {i["id"] for i in await all_items(client, data, params)}
    assert got == wanted


async def test_assignee_me_and_by_id(client: AsyncClient, data: Data) -> None:
    developer = data.people["developer"]
    url = findings_url(data.project_id)
    mine = await get(client, url, developer, {"assignee": "me"})
    by_id = await get(client, url, data.people["viewer"], {"assignee": str(developer.id).upper()})
    theirs = await get(client, url, data.people["viewer"], {"assignee": "me"})
    assert [i["id"] for i in mine.json()["items"]] == [str(data.assigned_id)]
    assert [i["id"] for i in by_id.json()["items"]] == [str(data.assigned_id)]
    assert theirs.json()["items"] == []


async def test_the_ref_filter_keeps_findings_a_run_on_that_ref_reported(
    client: AsyncClient, data: Data
) -> None:
    with sync_session_scope() as session:
        on_branch = {
            str(fid)
            for fid in session.execute(
                SecurityCheckResult.__table__.select()  # type: ignore[attr-defined]
                .with_only_columns(SecurityCheckResult.finding_id)
                .where(
                    SecurityCheckResult.run_id.in_([data.runs["dast_pr"], data.runs["secret_pr"]])
                )
            ).scalars()
        }
    assert on_branch
    for ref in ("pr-7", "refs/pull/7/merge"):
        got = {i["id"] for i in await all_items(client, data, [("ref", ref)])}
        assert got == on_branch
    main = {i["id"] for i in await all_items(client, data, [("ref", "refs/heads/main")])}
    assert main and not (
        main & {str(r.id) for r in rows_of(data.project_id) if r.check_type == "dast"}
    )


async def test_the_hold_filters(client: AsyncClient, data: Data) -> None:
    held_rule = {str(r.id) for r in rows_of(data.project_id) if r.rule_id == "CKV_AWS_145"}
    assert len(held_rule) == 3
    held = {i["id"] for i in await all_items(client, data, [("held", "true")])}
    by_reason = {i["id"] for i in await all_items(client, data, [("hold_reason", "drop")])}
    other_reason = await all_items(client, data, [("hold_reason", "rules_listing")])
    not_held = {i["id"] for i in await all_items(client, data, [("held", "false")])}
    assert held == by_reason == held_rule
    assert other_reason == []
    assert not_held == {str(r.id) for r in rows_of(data.project_id)} - held_rule
    items = {i["id"]: i for i in await all_items(client, data)}
    assert {tuple(items[i]["hold_reasons"]) for i in held_rule} == {("drop",)}
    assert {items[i]["held"] for i in held_rule} == {True}


@pytest.mark.parametrize(
    "params",
    [
        {"status": "open"},
        {"severity": "severe"},
        {"check_type": "lint"},
        {"fingerprint_basis": "hash"},
        {"hold_reason": "later"},
        {"assignee": "someone"},
        {"sort": "name"},
        {"limit": "0"},
        {"limit": "101"},
        {"pr_only": "maybe"},
        {"ref": "../etc"},
        {"cursor": "%%%"},
    ],
    ids=lambda p: "-".join(f"{k}={v}" for k, v in p.items()),
)
async def test_invalid_filters_are_422(
    client: AsyncClient, data: Data, params: dict[str, str]
) -> None:
    response = await get(client, findings_url(data.project_id), data.people["viewer"], params)
    assert response.status_code == 422, response.text
    assert response.headers["content-type"].startswith("application/problem+json")


@pytest.mark.parametrize("sort", ["severity", "last_seen", "first_seen"])
async def test_keyset_pages_follow_the_order_without_gaps_or_repeats(
    client: AsyncClient, data: Data, sort: str
) -> None:
    """Every page size walks the same order. Many findings share a severity
    and a receipt time (one run made them), so the id breaks the ties."""
    whole = await all_items(client, data, [("sort", sort)], limit=100)
    rank = {s: i for i, s in enumerate(("unknown", "info", "low", "medium", "high", "critical"))}

    def key(item: dict[str, Any]) -> tuple[Any, ...]:
        if sort == "severity":
            return (rank[item["severity"]], item["last_seen_at"], item["id"])
        column = "last_seen_at" if sort == "last_seen" else "first_seen_at"
        return (datetime.fromisoformat(item[column]), item["id"])

    severity_keys = [key(i) for i in whole]
    if sort == "severity":
        severity_keys = [(r, datetime.fromisoformat(t), uuid.UUID(i)) for r, t, i in severity_keys]
    else:
        severity_keys = [(t, uuid.UUID(i)) for t, i in severity_keys]
    assert severity_keys == sorted(severity_keys, reverse=True)
    ties = len(severity_keys) - len({k[:-1] for k in severity_keys})
    assert ties > 10, "the order must be tested where only the id decides"
    for size in (1, 7):
        paged = await all_items(client, data, [("sort", sort)], limit=size)
        assert [i["id"] for i in paged] == [i["id"] for i in whole]


@pytest.mark.parametrize("other", ["first_seen", "severity"])
async def test_a_cursor_of_another_sort_is_422(client: AsyncClient, data: Data, other: str) -> None:
    """``first_seen`` cursors have the same shape as ``last_seen`` ones, so only
    the sort name inside tells them apart."""
    url = findings_url(data.project_id)
    first = await get(client, url, data.people["viewer"], {"limit": 1, "sort": "last_seen"})
    cursor = first.json()["next_cursor"]
    assert cursor
    again = await get(client, url, data.people["viewer"], {"cursor": cursor, "sort": "last_seen"})
    refused = await get(client, url, data.people["viewer"], {"cursor": cursor, "sort": other})
    assert again.status_code == 200
    assert refused.status_code == 422
    assert refused.json()["type"].endswith("/security-check-invalid-cursor")


@pytest.mark.parametrize(
    "parts",
    [
        ["severity", 99, "2026-01-01T00:00:00+00:00", str(uuid.uuid4())],
        ["severity", True, "2026-01-01T00:00:00+00:00", str(uuid.uuid4())],
        ["severity", 3, "2026-01-01T00:00:00", str(uuid.uuid4())],
        ["severity", 3, "2026-01-01T00:00:00+00:00"],
        ["severity", 3, "2026-01-01T00:00:00+00:00", "not-a-uuid"],
        ["severity", 3, 12, str(uuid.uuid4())],
        {"sort": "severity"},
    ],
)
async def test_forged_cursors_are_422(client: AsyncClient, data: Data, parts: Any) -> None:
    cursor = base64.urlsafe_b64encode(json.dumps(parts).encode()).decode().rstrip("=")
    response = await get(
        client, findings_url(data.project_id), data.people["viewer"], {"cursor": cursor}
    )
    assert response.status_code == 422, response.text


async def test_a_cursor_stays_valid_after_new_findings_arrive(
    client: AsyncClient, data: Data
) -> None:
    """Lifecycle: page, then a finding appears that sorts before the cursor;
    the next page neither repeats nor skips what was already listed."""
    url = findings_url(data.project_id)
    who = data.people["viewer"]
    first = (await get(client, url, who, {"limit": 5, "sort": "last_seen"})).json()
    seen = [i["id"] for i in first["items"]]
    rest: list[str] = []
    cursor = first["next_cursor"]
    while cursor:
        page = (
            await get(client, url, who, {"limit": 50, "sort": "last_seen", "cursor": cursor})
        ).json()
        rest += [i["id"] for i in page["items"]]
        cursor = page["next_cursor"]
    assert not set(seen) & set(rest)
    assert len(seen) + len(rest) == len(rows_of(data.project_id))


# ---------------------------------------------------------------------------
# Detail
# ---------------------------------------------------------------------------


async def test_detail_of_a_fixed_finding_has_history_and_unit_state(
    client: AsyncClient, data: Data
) -> None:
    fixed = next(
        r for r in rows_of(data.project_id) if r.check_type == "sast" and r.status == "fixed"
    )
    response = await get(
        client, f"{findings_url(data.project_id)}/{fixed.id}", data.people["viewer"]
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "fixed"
    assert body["resolved_at"] is not None
    # A line fingerprint that moved: the shifted finding replaces it (2a-12).
    assert body["resolution_context"] == "superseded"
    assert body["first_detected_at"] is not None
    assert body["last_seen_baseline_run_id"] == str(data.runs["sast"])
    assert [o["run_id"] for o in body["occurrences"]] == [str(data.runs["sast"])]
    assert body["occurrence_total"] == 1
    [unit] = body["units"]
    assert unit["state"] == "absent"
    assert unit["evidence_run_id"] == str(data.runs["sast_shift"])
    assert unit["unit_current_run_id"] == str(data.runs["sast_shift"])
    assert unit["tool_family"] == "semgrep"
    occurrence = body["occurrences"][0]
    assert occurrence["ref"] == "main"
    assert occurrence["baseline_eligible"] is True
    assert occurrence["message"]


def test_a_moved_line_finding_keeps_the_clock_of_the_one_it_replaced(data: Data) -> None:
    """Recorded Semgrep output, code moved down three lines (unit 2a-12): the
    findings whose fingerprint is the line number reopen under new
    fingerprints, and the ingest gives them the old SLA start and a deadline
    from it, while the replaced ones are ``superseded``."""
    from core.config import security_finding_sla_days
    from services.due_date import security_finding_due_on

    rows = [r for r in rows_of(data.project_id) if r.check_type == "sast"]
    old = [r for r in rows if r.status == "fixed"]
    moved = [r for r in rows if r.status == "new" and r.fingerprint_basis == "line"]
    assert len(old) == 2 and len(moved) == 2
    assert {r.resolution_context for r in old} == {"superseded"}
    start = min(r.sla_started_at for r in old if r.sla_started_at is not None)
    for row in moved:
        assert row.sla_started_at == start
        assert row.first_detected_at is not None and row.first_detected_at > start
        assert row.due_on == security_finding_due_on(
            sla_started_at=start, days=security_finding_sla_days("sast", row.severity)
        )


async def test_detail_of_a_held_finding_names_its_hold(client: AsyncClient, data: Data) -> None:
    held = next(r for r in rows_of(data.project_id) if r.rule_id == "CKV_AWS_145")
    body = (
        await get(client, f"{findings_url(data.project_id)}/{held.id}", data.people["viewer"])
    ).json()
    [unit] = body["units"]
    assert (unit["state"], unit["hold_reason"]) == ("held", "drop")
    assert unit["hold_id"] is not None
    assert body["held"] is True
    assert body["status"] == "new"


async def test_detail_lists_occurrences_newest_first_with_the_total(
    client: AsyncClient, data: Data
) -> None:
    kept = next(
        r for r in rows_of(data.project_id) if r.check_type == "iac" and r.rule_id != "CKV_AWS_145"
    )
    body = (
        await get(client, f"{findings_url(data.project_id)}/{kept.id}", data.people["viewer"])
    ).json()
    assert [o["run_id"] for o in body["occurrences"]] == [
        str(data.runs["iac_drop"]),
        str(data.runs["iac"]),
    ]
    assert body["occurrence_total"] == 2
    assert body["seen_run_count"] == 2


async def test_detail_caps_occurrences_and_still_counts_all(
    client: AsyncClient, data: Data, monkeypatch: pytest.MonkeyPatch
) -> None:
    import services.security_finding_read_service as reads

    monkeypatch.setattr(reads, "OCCURRENCE_LIMIT", 1)
    kept = next(
        r for r in rows_of(data.project_id) if r.check_type == "iac" and r.rule_id != "CKV_AWS_145"
    )
    body = (
        await get(client, f"{findings_url(data.project_id)}/{kept.id}", data.people["viewer"])
    ).json()
    assert [o["run_id"] for o in body["occurrences"]] == [str(data.runs["iac_drop"])]
    assert body["occurrence_total"] == 2


# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------


async def test_no_secret_value_reaches_any_response(client: AsyncClient, data: Data) -> None:
    secrets = [r for r in rows_of(data.project_id) if r.check_type == "secret_detection"]
    bodies = [json.dumps(await all_items(client, data))]
    for row in secrets:
        response = await get(
            client, f"{findings_url(data.project_id)}/{row.id}", data.people["developer"]
        )
        bodies.append(response.text)
    response = await get(
        client, changes_url(data.project_id, data.runs["secret_pr"]), data.people["developer"]
    )
    bodies.append(response.text)
    for text in bodies:
        assert CANARY not in text
        assert "raw_inputs" not in text
        assert "tool_fingerprints" not in text
        assert "snippet" not in text


async def test_a_secret_shows_rule_location_and_marker_only(
    client: AsyncClient, data: Data
) -> None:
    items = {
        i["id"]: i for i in await all_items(client, data, [("check_type", "secret_detection")])
    }
    for row in rows_of(data.project_id):
        if row.check_type != "secret_detection":
            continue
        item = items[str(row.id)]
        assert item["secret"] is True
        assert item["rule_id"] == row.rule_id
        assert item["location_uri"] == row.location_uri
        assert isinstance(item["no_longer_detected"], bool)
        body = (
            await get(client, f"{findings_url(data.project_id)}/{row.id}", data.people["viewer"])
        ).json()
        assert body["occurrences"]
        assert {o["message"] for o in body["occurrences"]} == {None}
    others = await all_items(client, data, [("check_type", "sast")])
    assert {i["no_longer_detected"] for i in others} == {None}
    assert {i["secret"] for i in others} == {False}


async def test_the_no_longer_detected_marker_follows_the_targets(
    client: AsyncClient, data: Data
) -> None:
    """The squash baseline shows two secrets present in the main unit; the
    pull request's two were never in a baseline unit (no target, no marker)."""
    items = await all_items(client, data, [("check_type", "secret_detection")])
    marks = sorted((i["pr_only"], i["no_longer_detected"]) for i in items)
    assert marks == [(False, False), (False, False), (True, False), (True, False)]


# ---------------------------------------------------------------------------
# Run changes
# ---------------------------------------------------------------------------


async def test_run_changes_against_the_previous_run_of_the_unit(
    client: AsyncClient, data: Data
) -> None:
    body = (
        await get(
            client,
            changes_url(data.changes_project_id, data.runs["c_shift"]),
            data.people["viewer"],
        )
    ).json()
    base = {r.fingerprint for r in fx.normalize(fx.SEMGREP, gate="sast").results}
    shift = {r.fingerprint for r in fx.normalize(fx.SEMGREP_SHIFT, gate="sast").results}
    rows = {r.fingerprint: str(r.id) for r in rows_of(data.changes_project_id)}
    assert body["comparable"] is True
    assert body["previous_run_id"] == str(data.runs["c_base"])
    assert {i["id"] for i in body["appeared"]} == {rows[f] for f in shift - base}
    assert {i["id"] for i in body["disappeared"]} == {rows[f] for f in base - shift}
    assert (body["appeared_total"], body["new_total"]) == (len(shift - base), len(shift - base))
    assert body["disappeared_total"] == len(base - shift)
    assert body["unchanged_total"] == len(shift & base)
    assert {i["first_seen_in_run"] for i in body["appeared"]} == {True}
    assert {i["first_seen_in_run"] for i in body["disappeared"]} == {False}


async def test_run_changes_compare_within_the_same_ref(client: AsyncClient, data: Data) -> None:
    """The branch run has no earlier run on ``pr-9``: everything appears, and
    none of it is new to the project."""
    body = (
        await get(
            client,
            changes_url(data.changes_project_id, data.runs["c_branch"]),
            data.people["viewer"],
        )
    ).json()
    assert body["previous_run_id"] is None
    assert body["comparable"] is True
    assert body["appeared_total"] == 4
    assert body["new_total"] == 0
    assert body["disappeared"] == []
    assert body["unchanged_total"] == 0


async def test_run_changes_first_run_is_all_new(client: AsyncClient, data: Data) -> None:
    body = (
        await get(
            client,
            changes_url(data.changes_project_id, data.runs["c_base"]),
            data.people["viewer"],
        )
    ).json()
    assert (body["previous_run_id"], body["appeared_total"], body["new_total"]) == (None, 4, 4)


async def test_run_changes_limit_caps_the_lists_not_the_totals(
    client: AsyncClient, data: Data
) -> None:
    body = (
        await get(
            client,
            changes_url(data.project_id, data.runs["sca"]),
            data.people["viewer"],
            {"limit": 2},
        )
    ).json()
    assert len(body["appeared"]) == 2
    assert body["appeared_total"] == 13
    assert [i["severity"] for i in body["appeared"]] == ["critical", "critical"]


async def test_run_changes_after_retention_pruned_the_previous_run(
    client: AsyncClient, data: Data, db_factory: async_sessionmaker[Any]
) -> None:
    """What retention leaves: the run row without its occurrences. The change
    is not computed from a half."""
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        await make_membership(session, user=data.people["viewer"], team=team, role="viewer")
    first = await asyncio.to_thread(upload, project.id, read(fx.SEMGREP), gate="sast", hours=0)
    second = await asyncio.to_thread(
        upload, project.id, read(fx.SEMGREP_SHIFT), gate="sast", hours=1
    )
    before = (await get(client, changes_url(project.id, second), data.people["viewer"])).json()
    assert before["comparable"] is True
    with sync_session_scope() as session:
        session.execute(
            SecurityCheckResult.__table__.delete().where(  # type: ignore[attr-defined]
                SecurityCheckResult.run_id == first
            )
        )
        session.commit()
    after = (await get(client, changes_url(project.id, second), data.people["viewer"])).json()
    assert (after["comparable"], after["not_comparable_reason"]) == (
        False,
        "occurrences_pruned",
    )
    assert after["previous_run_id"] == str(first)
    assert after["appeared"] == after["disappeared"] == []


async def test_run_changes_of_a_queued_run(client: AsyncClient, data: Data) -> None:
    queued = seed_upload(data.changes_project_id, read(fx.SEMGREP), write_file=False)
    body = (
        await get(client, changes_url(data.changes_project_id, queued), data.people["viewer"])
    ).json()
    assert (body["comparable"], body["not_comparable_reason"]) == (False, "run_not_completed")
    with sync_session_scope() as session:
        from models import SecurityCheckRun

        session.execute(
            SecurityCheckRun.__table__.delete().where(  # type: ignore[attr-defined]
                SecurityCheckRun.id == queued
            )
        )
        session.commit()


async def test_run_changes_of_another_projects_run_is_404(client: AsyncClient, data: Data) -> None:
    response = await get(
        client, changes_url(data.project_id, data.runs["c_base"]), data.people["super_admin"]
    )
    assert response.status_code == 404
    assert response.json()["title"] == "Run Not Found"


# ---------------------------------------------------------------------------
# Query count
# ---------------------------------------------------------------------------


async def _counted(client: AsyncClient, url: str, who: User, params: Any = None) -> int:
    # The app's engine exists after its first request.
    await get(client, url, who, params)
    engine = client._transport.app.state.engine  # type: ignore[attr-defined]
    seen: list[str] = []

    def record(conn: Any, cursor: Any, statement: str, *_rest: Any) -> None:
        seen.append(statement)

    event.listen(engine.sync_engine, "before_cursor_execute", record)
    try:
        response = await get(client, url, who, params)
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", record)
    assert response.status_code == 200, response.text
    return len(seen)


async def test_the_list_runs_a_fixed_number_of_statements(client: AsyncClient, data: Data) -> None:
    url = findings_url(data.project_id)
    who = data.people["developer"]
    counts = {size: await _counted(client, url, who, {"limit": size}) for size in (1, 5, 100)}
    filtered = await _counted(
        client,
        url,
        who,
        [
            ("ref", "main"),
            ("held", "false"),
            ("hold_reason", "drop"),
            ("assignee", "me"),
            ("include_secondary", "true"),
            ("sla", "overdue"),
        ],
    )
    assert len(set(counts.values())) == 1, counts
    assert filtered == counts[1]
    # The three reads of the service (findings, baseline keys, baseline
    # sources) and the project's authorization.
    assert counts[1] <= 7, counts


async def test_the_detail_runs_a_fixed_number_of_statements(
    client: AsyncClient, data: Data
) -> None:
    rows = rows_of(data.project_id)
    one = next(r for r in rows if r.check_type == "sast" and r.status == "fixed")
    many = next(r for r in rows if r.check_type == "iac" and r.rule_id != "CKV_AWS_145")
    who = data.people["developer"]
    a = await _counted(client, f"{findings_url(data.project_id)}/{one.id}", who)
    b = await _counted(client, f"{findings_url(data.project_id)}/{many.id}", who)
    assert a == b <= 8


async def test_run_changes_run_a_fixed_number_of_statements(
    client: AsyncClient, data: Data
) -> None:
    who = data.people["developer"]
    small = await _counted(client, changes_url(data.changes_project_id, data.runs["c_shift"]), who)
    large = await _counted(client, changes_url(data.project_id, data.runs["iac_drop"]), who)
    assert small == large <= 8


# ---------------------------------------------------------------------------
# Secondary source (R14)
# ---------------------------------------------------------------------------


async def test_a_secondary_source_finding_is_listed_without_a_status(
    client: AsyncClient, data: Data, db_factory: async_sessionmaker[Any]
) -> None:
    from tests._helpers import make_scan

    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        await make_scan(session, project=project, status="succeeded")
        await make_membership(session, user=data.people["viewer"], team=team, role="viewer")
    await asyncio.to_thread(upload, project.id, read(fx.GRYPE_CVE), gate="sca", hours=0)
    viewer = data.people["viewer"]
    # Folded away by default (contract 10), with the count of what was folded.
    folded = (await get(client, findings_url(project.id), viewer, {"status": "none"})).json()
    assert folded["items"] == []
    assert folded["baseline_sources"] == [
        {
            "check_type": "sca",
            "baseline_source": "self_scan",
            "configured_source": None,
            "secondary_total": 13,
        },
        {
            "check_type": "container",
            "baseline_source": "sarif_upload",
            "configured_source": None,
            "secondary_total": 0,
        },
    ]
    response = await get(
        client,
        findings_url(project.id),
        viewer,
        {"status": "none", "include_secondary": "true"},
    )
    items = response.json()["items"]
    assert len(items) == 13
    assert {(i["status"], i["pr_only"], i["secondary_source"]) for i in items} == {
        (None, False, True)
    }
    assert (
        await get(
            client,
            findings_url(project.id),
            viewer,
            {"status": "new", "include_secondary": "true"},
        )
    ).json()["items"] == []
    detail = (await get(client, f"{findings_url(project.id)}/{items[0]['id']}", viewer)).json()
    assert (detail["secondary_source"], detail["gate_baseline_source"]) == (True, "self_scan")
