# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``GET /v1/projects/{id}/source-match``: what it says of a scan, and to whom."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from core.db import sync_session_scope
from core.security import create_access_token
from models import Organization, Project, Team
from schemas.source_match import MAX_LISTED
from services.source_match import AlsoDeclared, LeftOut
from services.source_match_projects import project_view, release_evidence
from services.source_match_view import project_source_match, reviewed_in_scan
from tests._db_required import migrate_to_head
from tests._helpers import make_membership, make_user, principal_for
from tests._source_match_settings import one_registration  # noqa: F401 - a fixture
from tests._source_match_world import LODASH, MatchWorld, remove_worlds, unverified, verified
from tests.integration.test_source_match_gate_api import register_service, switch

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("one_registration")]

HOST = "match.example.com"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[MatchWorld]:
    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    with sync_session_scope() as session:
        world = MatchWorld(session, tmp_path, "main")
        register_service(session)
        switch(world, on=True)
        yield world
        session.rollback()
    remove_worlds()


class Caller:
    def __init__(self, client: AsyncClient, project_id: uuid.UUID, tokens: dict[str, str]) -> None:
        self.http, self.project_id, self.tokens = client, project_id, tokens

    async def get(self, role: str, path: str = "/source-match", **params: Any) -> Any:
        return await self.http.get(
            f"/v1/projects/{self.project_id}{path}",
            headers={"Authorization": f"Bearer {self.tokens[role]}"} if role else {},
            params=params,
        )

    async def read(self, role: str = "viewer", scan_id: uuid.UUID | None = None) -> dict[str, Any]:
        params = {"scan_id": str(scan_id), "view": "snapshot"} if scan_id else {}
        response = await self.get(role, **params)
        assert response.status_code == 200, response.text
        body: dict[str, Any] = response.json()
        return body


@pytest.fixture
async def api(world: MatchWorld) -> AsyncIterator[Caller]:
    from core.db import _ensure_state
    from main import app

    async with _ensure_state(app)() as session:
        project = await session.get(Project, world.project_id)
        assert project is not None
        team = await session.get(Team, project.group_id)
        assert team is not None
        tokens = {}
        for role in ("viewer", "developer", "group_admin", "super_admin", "stranger"):
            user = await make_user(session, is_superuser=role == "super_admin")
            if role not in ("super_admin", "stranger"):
                await make_membership(session, user=user, team=team, role=role)
            tokens[role] = create_access_token(
                subject=str(user.id), role="super_admin" if role == "super_admin" else None
            )
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield Caller(client, world.project_id, tokens)


async def _release(world: MatchWorld, api: Caller) -> None:
    from core.db import _ensure_state
    from main import app

    async with _ensure_state(app)() as session:
        admin = principal_for(await make_user(session, is_superuser=True))
        project = await session.get(Project, world.project_id)
        assert project is not None
        organization = await session.get(Organization, await _organization_of(session, project))
        assert organization is not None
        organization.policy_change_approval = "off"
        await session.commit()
        done = await release_evidence(session, admin, world.project_id, justification="checked")
        assert done.change_request is None


async def _organization_of(session: Any, project: Project) -> uuid.UUID:
    team = await session.get(Team, project.group_id)
    found: uuid.UUID = team.organization_id
    return found


async def test_a_project_that_never_matched_has_nothing(world: MatchWorld, api: Caller) -> None:
    empty: dict[str, Any] = {
        "scan_id": None,
        "result": None,
        "release_pending": False,
        "evidence_count": 0,
        "evidence": [],
    }
    assert await api.read() == empty
    scan = world.scan(None)
    assert await api.read() == {**empty, "scan_id": str(scan)}
    assert "has_source_match" not in (await api.get("viewer", "")).json()


async def test_a_confirmed_match_says_what_it_did_not_count(world: MatchWorld, api: Caller) -> None:
    first = world.scan(verified(LODASH, "pkg:github/acme/gone@1.0"))
    scan = world.scan(
        replace(
            verified("pkg:github/acme/lib@1.0"),
            left_out=(LeftOut(name="lodash", licenses=("GPL-2.0-only",)),),
        ),
        hour=1,
    )
    body = await api.read()
    result = body["result"]
    assert (body["scan_id"], result["status"], result["reason"]) == (str(scan), "verified", None)
    assert result["review_count"] == 2
    assert result["library_count"] == len(result["libraries"]) == 1
    library = result["libraries"][0]
    assert (library["purl"], library["hidden_by"]) == (LODASH, "name_declared")
    assert library["licenses"] == ["GPL-2.0-only"]
    assert library["scan_id"] == str(first)
    assert result["evidence_state"] == "active"
    assert result["left_out_count"] == len(result["left_out"]) == 1
    assert result["left_out"][0]["name"] == "lodash"
    # The default branch is listed once, by its name.
    assert [(e["ref"], e["scan_id"]) for e in body["evidence"]] == [("main", str(scan))]
    assert body["evidence_count"] == 1
    # An earlier scan keeps its own answer.
    earlier = await api.read(scan_id=first)
    assert (earlier["scan_id"], earlier["result"]["library_count"]) == (str(first), 0)


async def test_the_licenses_a_declared_package_does_not_cover_are_said(
    world: MatchWorld, api: Caller
) -> None:
    also = AlsoDeclared(
        purl="pkg:github/lodash/lodash@4.17.21",
        name="lodash",
        licenses=("GPL-2.0-only",),
        declared_purl=LODASH,
    )
    world.scan(replace(verified(), also_declared=(also,)))
    result = (await api.read())["result"]
    assert result["differs_count"] == 1
    assert result["differs"][0] == {
        "purl": "pkg:github/lodash/lodash@4.17.21",
        "declared_purl": LODASH,
        "name": "lodash",
        "licenses": ["GPL-2.0-only"],
    }


async def test_an_unconfirmed_match_says_why_and_what_the_scan_is_judged_on(
    world: MatchWorld, api: Caller
) -> None:
    first = world.scan(verified(LODASH))
    scan = world.scan(unverified(), hour=1)
    body = await api.read()
    result = body["result"]
    assert (result["status"], result["reason"]) == ("unverified", "service_unavailable")
    assert result["included_count"] is None
    assert (result["evidence_state"], result["evidence_scan_id"]) == ("active", str(first))
    assert [item["purl"] for item in result["libraries"]] == [LODASH]
    assert result["libraries"][0]["hidden_by"] is None
    assert body["release_pending"] is False

    switch(world, on=False)
    body = await api.read(scan_id=scan)
    assert body["result"]["evidence_state"] == "release_pending"
    assert (body["release_pending"], body["evidence"][0]["state"]) == (True, "release_pending")


async def test_released_evidence_is_said_to_be_released(world: MatchWorld, api: Caller) -> None:
    world.scan(verified(LODASH))
    scan = world.scan(unverified(), hour=1)
    switch(world, on=False)
    await _release(world, api)
    # Also after matching is on again: the scan stays released.
    for on in (False, True):
        switch(world, on=on)
        body = await api.read(scan_id=scan)
        assert (body["result"]["evidence_state"], body["evidence"]) == ("released", [])
        assert body["result"]["library_count"] == 1


async def test_evidence_of_a_branch_nobody_named_is_listed(world: MatchWorld, api: Caller) -> None:
    world.rename_default_branch(None)
    world.scan(verified(LODASH), None)
    body = await api.read()
    assert [row["ref"] for row in body["evidence"]] == [None]
    assert body["evidence_count"] == 1


async def test_a_key_is_not_told_the_address(world: MatchWorld, api: Caller) -> None:
    from core.db import _ensure_state
    from main import app

    world.scan(verified(LODASH))
    async with _ensure_state(app)() as session:
        admin = principal_for(await make_user(session, is_superuser=True))
        for actor, host in ((admin, HOST), (replace(admin, via_api_key=True), None)):
            found = await project_source_match(session, actor, world.project_id)
            assert found.result is not None and found.result.host == host


async def test_evidence_without_a_library_is_not_waiting_to_be_released(
    world: MatchWorld, api: Caller
) -> None:
    world.scan(verified())
    world.scan(unverified(), hour=1)
    assert (await api.read())["result"]["evidence_state"] == "active"
    switch(world, on=False)
    body = await api.read()
    assert (body["result"]["evidence_state"], body["release_pending"]) == (None, False)


async def test_long_lists_are_cut_and_counted(world: MatchWorld, api: Caller) -> None:
    many = [f"pkg:github/acme/l{n:04}@1.0" for n in range(MAX_LISTED + 5)]
    world.scan(verified(*many))
    world.scan(unverified(), hour=1)
    result = (await api.read())["result"]
    assert (result["library_count"], len(result["libraries"])) == (MAX_LISTED + 5, MAX_LISTED)


@pytest.mark.parametrize("state", ["never matched", "matched", "waiting to be released"])
async def test_who_may_read_it(world: MatchWorld, api: Caller, state: str) -> None:
    if state != "never matched":
        world.scan(verified(LODASH))
        world.scan(unverified(), hour=1)
    if state == "waiting to be released":
        switch(world, on=False)
    for role in ("viewer", "developer", "group_admin", "super_admin"):
        response = await api.get(role)
        assert response.status_code == 200, (role, response.text)
        # The address is for the person who runs the installation.
        assert (HOST in response.text) == (role == "super_admin" and state != "never matched")
        shown = (await api.get(role, "")).json()
        assert shown.get("has_source_match") == (None if state == "never matched" else True)
        assert HOST not in str(shown)
    assert (await api.get("")).status_code == 401
    refused = await api.get("stranger")
    assert refused.status_code == 404
    hidden = await api.get("stranger", "")
    assert hidden.status_code in (403, 404) and "has_source_match" not in hidden.text
    # No word on whether the project or its match exists.
    unknown = Caller(api.http, uuid.uuid4(), api.tokens)
    other = await unknown.get("stranger")
    strip = ("instance", "request_id")
    said, same = ({k: v for k, v in r.json().items() if k not in strip} for r in (refused, other))
    for body in (said, same):
        body["detail"] = body["detail"].replace(str(api.project_id), "X")
        body["detail"] = body["detail"].replace(str(unknown.project_id), "X")
    assert (other.status_code, same) == (404, said)


async def test_a_scan_of_another_project_is_not_found(
    world: MatchWorld, api: Caller, tmp_path: Path
) -> None:
    other = MatchWorld(world.s, tmp_path, "main")
    scan = other.scan(verified(LODASH))
    response = await api.get("super_admin", scan_id=str(scan), view="snapshot")
    assert response.status_code == 404
    assert LODASH not in response.text


@pytest.mark.parametrize(
    ("role", "shown"), [("developer", False), ("group_admin", True), ("super_admin", True)]
)
async def test_the_address_is_for_who_can_turn_the_match_on(
    world: MatchWorld, api: Caller, role: str, shown: bool
) -> None:
    from core.db import _ensure_state
    from main import app

    async with _ensure_state(app)() as session:
        project = await session.get(Project, world.project_id)
        assert project is not None
        team = await session.get(Team, project.group_id)
        assert team is not None
        user = await make_user(session, is_superuser=role == "super_admin")
        roles = {} if role == "super_admin" else {team.id: role}
        if roles:
            await make_membership(session, user=user, team=team, role=role)
        actor = principal_for(user, team_ids=list(roles), team_roles=roles)
        view = await project_view(session, actor, world.project_id)
        assert view.host == (HOST if shown else None)
        # A key is not a person who agrees to anything.
        key = replace(actor, via_api_key=True)
        assert (await project_view(session, key, world.project_id)).host is None


def _reviewed(scan_id: uuid.UUID, mark: dict[str, Any]) -> None:
    from models import ComponentVersion, ScanComponent

    with sync_session_scope() as session:
        row = session.scalars(
            select(ScanComponent)
            .join(ComponentVersion, ComponentVersion.id == ScanComponent.component_version_id)
            .where(ScanComponent.scan_id == scan_id, ComponentVersion.purl_with_version == LODASH)
        ).one()
        row.raw_data = {**(row.raw_data or {}), **mark}
        session.commit()


def _licensed_by_the_match(scan_id: uuid.UUID, *, also: str | None = None) -> str:
    """Store a library with a licence as the match does; ``also`` is another source
    that says the same. Returns the licence."""
    from models import ComponentVersion, License, LicenseFinding

    spdx_id = f"LicenseRef-match-{uuid.uuid4().hex[:8]}"
    with sync_session_scope() as session:
        version = session.scalars(
            select(ComponentVersion).where(ComponentVersion.purl_with_version == LODASH)
        ).one()
        found = License(spdx_id=spdx_id, name=spdx_id, category="allowed")
        session.add(found)
        session.flush()
        for source in filter(None, ("scanoss", also)):
            session.add(
                LicenseFinding(
                    scan_id=scan_id,
                    component_version_id=version.id,
                    license_id=found.id,
                    kind="detected",
                    source_path=f"{source}.txt",
                    raw_data={"source": source},
                )
            )
        session.commit()
    return spdx_id


def test_only_the_library_that_was_reviewed_is(world: MatchWorld) -> None:
    from models import Component, ComponentVersion, ScanComponent

    name = f"other-{uuid.uuid4().hex[:8]}"
    other = f"pkg:github/acme/{name}@1.0"
    scan = world.scan(verified(LODASH, other))
    _reviewed(scan, {"reviewed": True})
    with sync_session_scope() as session:
        component = Component(purl=other.partition("@")[0], name=name, package_type="github")
        session.add(component)
        session.flush()
        version = ComponentVersion(
            component_id=component.id, version="1.0", purl_with_version=other
        )
        session.add(version)
        session.flush()
        session.add(
            ScanComponent(scan_id=scan, component_version_id=version.id, raw_data={})
        )
        session.commit()
        found = session.scalars(
            select(ComponentVersion.purl_with_version).where(
                ComponentVersion.purl_with_version.in_([LODASH, other]), reviewed_in_scan(scan)
            )
        ).all()
    assert found == [LODASH]


@pytest.mark.parametrize(
    ("matched", "also", "marked", "reviewed"),
    [
        (True, None, True, None),
        (True, None, True, {"reviewed": True}),
        # A package the project declares, which the match found too.
        (True, None, True, {"fingerprint_match": {"reviewed": True}}),
        (True, "scancode", False, {"reviewed": True}),
        (False, None, False, None),
    ],
)
async def test_a_licence_only_the_match_gives_is_marked(
    world: MatchWorld,
    api: Caller,
    matched: bool,
    also: str | None,
    marked: bool,
    reviewed: dict[str, Any] | None,
) -> None:
    scan = world.scan(verified(LODASH) if matched else None)
    spdx_id = _licensed_by_the_match(scan, also=also)
    if reviewed is not None:
        _reviewed(scan, reviewed)
    said = (marked and reviewed is not None) or None

    grid = (await api.get("viewer", "/compliance", limit=200)).json()
    row = next(item for item in grid["items"] if item["spdx_id"] == spdx_id)
    assert {c.get("source_match") for c in row["affected_components"]} == {marked or None}
    assert {c.get("source_match_reviewed") for c in row["affected_components"]} == {said}
    drawer = await api.http.get(
        f"/v1/license_findings/{row['license_finding_id']}",
        headers={"Authorization": f"Bearer {api.tokens['viewer']}"},
    )
    (component,) = drawer.json()["affected_components"]
    assert component.get("source_match") == (marked or None)
    assert ("source_match" in component) is marked
    assert component.get("source_match_reviewed") == said

    tag = f"[identified by source matching, {'reviewed' if said else 'not reviewed'}]"
    for form in ("text", "markdown", "html"):
        notice = await api.get("viewer", "/notice", format=form)
        assert notice.status_code == 200, notice.text
        text = notice.text.replace("\\", "")
        assert spdx_id in text
        # Once: its other licence comes from the package manager.
        assert text.count(f"lodash @ 4.17.21 {tag}") == text.count(tag) == int(marked), form
