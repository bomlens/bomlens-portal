# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The routes to decide about a source match, preview the decisions and confirm them:
what they answer, and to whom before anything about the state."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import select
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from core.ratelimit import limiter
from core.security import create_access_token
from main import app
from models import AuditLog, Project, Scan
from models.change_request import ChangeRequest
from models.source_match import (
    SourceMatchDeletedRef,
    SourceMatchItem,
    SourceMatchResult,
    SourceMatchReview,
)
from models.source_match_registration import (
    PROJECT_EXCLUDED,
    SourceMatchProject,
    SourceMatchRegistration,
)
from services import source_match_decisions
from services.api_key_service import issue_api_key
from tasks import source_match_apply, source_match_trivy
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_team,
    make_user,
    principal_for,
)
from tests._source_match_settings import one_registration  # noqa: F401
from tests._source_match_trivy import Trivy
from tests._source_match_world import MatchWorld, remove_worlds
from tests.integration.test_source_match_confirm import (
    GROUP,
    Case,
    _organization,
    _requests,
)
from tests.integration.test_source_match_decisions import _items, _register
from tests.integration.test_source_match_preview import (  # noqa: F401
    _bundle,
    _decide,
    _run,
    _set,
    recorded,
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.usefixtures("one_registration", "recorded"),
]


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _limits_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RATELIMIT_DISABLED", "1")


@pytest.fixture
def world(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sync_session: Session
) -> Iterator[MatchWorld]:
    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    yield MatchWorld(sync_session, tmp_path, default_branch="main")
    remove_worlds()


class Api:
    def __init__(self, http: AsyncClient, case: Case) -> None:
        self.http, self.case, self.key = http, case, ""

    @property
    def base(self) -> str:
        return f"/v1/projects/{self.case.world.project_id}/source-match"

    async def token(self, who: str) -> str:
        if who == "key":
            return self.key or await self._issue()
        person = await self.case.person(who)
        return create_access_token(
            subject=str(person.id), role="super_admin" if who == "super_admin" else None
        )

    async def _issue(self) -> str:
        async with self.case.db() as session:
            admin = principal_for(await make_user(session, is_superuser=True))
            team = await session.scalar(
                select(Project.team_id).where(Project.id == self.case.world.project_id)
            )
            _, self.key = await issue_api_key(
                session,
                admin,
                name="ci",
                scope="team",
                team_id=team,
                project_id=None,
                permission_breadth="read_write",
            )
            await session.commit()
        return self.key

    async def __call__(
        self, who: str, method: str, path: str, body: Any = None, tag: str | None = None
    ) -> Response:
        headers = {"Authorization": f"Bearer {await self.token(who)}"} if who else {}
        if tag is not None:
            headers["If-Match"] = f'"{tag}"'
        path = path if path.startswith("/v1/") else self.base + path
        return await self.http.request(method, path, headers=headers, json=body)


@pytest.fixture
async def api(db_factory: Any, world: MatchWorld) -> AsyncIterator[Api]:
    async with db_factory() as session:
        await _register(session)
    _organization(world, policy_change_approval="off")
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield Api(client, Case(db_factory, world))


def _said(response: Response) -> tuple[int, Any]:
    """The status, and what a problem says besides."""
    if response.status_code < 400:
        return response.status_code, None
    assert response.headers["content-type"].startswith("application/problem+json")
    body = response.json()
    return response.status_code, body.get("reason") or body.get("field") or body.get("current")


def _without_place(response: Response) -> dict[str, Any]:
    body: dict[str, Any] = response.json()
    body.pop("instance")
    return body


# ---------------------------------------------------------------------------
# From the list to decisions in force
# ---------------------------------------------------------------------------


async def test_from_the_list_to_decisions_in_force(api: Api) -> None:
    scan_id = await api.case.scan()
    listed = await api("developer", "GET", "/items")
    assert listed.status_code == 200, listed.text
    page = listed.json()
    assert page["scan_id"] == str(scan_id) and page["is_latest"] is True
    assert page["etag"] == "1.0" and listed.headers["etag"] == '"1.0"'
    assert (page["problem"], page["outcome"], page["next_cursor"]) == (None, "none", None)
    items = {item["name"]: item for item in page["items"]}
    stored = _items(api.case.review_id)
    assert items.keys() == stored.keys() and sum(page["counts"].values()) == len(items)
    assert [x["file_count"] for x in page["items"]] == sorted(
        (x.file_count for x in stored.values()), reverse=True
    )
    assert items["src/shared/x.c"]["kind"] == "contest"
    assert len(items["src/shared/x.c"]["candidates"]) >= 2
    assert all(item["decision"] is None for item in items.values())

    body = {
        "review_id": page["review_id"],
        "decisions": [
            {"item_number": items[name]["item_number"], "decision": "ours", "reason": "ours"}
            for name, _, _ in GROUP
        ],
    }
    saved = await api("developer", "POST", "/decisions", body, page["etag"])
    assert (saved.status_code, saved.json()) == (201, {"saved": 2, "etag": "1.2"})
    assert saved.headers["etag"] == '"1.2"'
    again = await api("developer", "POST", "/decisions", body, page["etag"])
    assert _said(again) == (412, "1.2")

    decided = (await api("developer", "GET", "/items?state=decided")).json()
    assert {x["name"] for x in decided["items"]} == {"alpha", "src/shared/x.c"}
    assert decided["counts"]["decided"] == 2
    assert [x["decision"]["decision"] for x in decided["items"]] == ["ours", "ours"]
    assert all(x["decision"]["on_this_scan"] for x in decided["items"])

    asked = await api(
        "developer", "POST", "/preview", {"review_id": page["review_id"]}, decided["etag"]
    )
    assert asked.status_code == 202 and asked.json()["state"] == "queued"
    bundle = f"/bundles/{asked.json()['id']}"
    waiting = (await api("developer", "GET", bundle)).json()
    assert (waiting["state"], waiting["needs_approval"], waiting["decisions_count"]) == (
        "queued",
        None,
        0,
    )
    early = await api("developer", "POST", f"{bundle}/confirm", {})
    assert _said(early) == (409, "preview_running")
    assert await _run(uuid.UUID(asked.json()["id"])) == "ready"

    seen = (await api("developer", "GET", bundle)).json()
    assert (seen["state"], seen["needs_approval"], seen["scan_id"]) == (
        "ready",
        False,
        str(scan_id),
    )
    assert "alpha" in {x["name"] for x in seen["removed"]}
    assert seen["allowed_count"] == len(seen["allowed"]) > 0
    assert (seen["newer_scan"], seen["newer_decisions"], seen["details_deleted"]) == (
        False,
        False,
        False,
    )
    done = await api("developer", "POST", f"{bundle}/confirm", {})
    assert (done.status_code, done.json()) == (
        200,
        {"state": "effective", "change_request_id": None},
    )
    assert (await api("developer", "GET", bundle)).json()["state"] == "effective"


async def test_with_a_second_person(api: Api) -> None:
    _organization(api.case.world, policy_change_approval="all")
    await api.case.scan()
    bundle_id = await api.case.preview(*GROUP)
    assert (await api("developer", "GET", f"/bundles/{bundle_id}")).json()["needs_approval"]
    asked = await api(
        "developer", "POST", f"/bundles/{bundle_id}/confirm", {"justification": "ours"}
    )
    assert asked.status_code == 202 and asked.json()["state"] == "pending_approval"
    request = f"/v1/change-requests/{asked.json()['change_request_id']}"
    approved = await api("group_admin", "POST", f"{request}/decision", {"approve": True})
    assert approved.status_code == 200, approved.text
    seen = (await api("developer", "GET", f"/bundles/{bundle_id}")).json()
    assert (seen["state"], seen["approved"]) == ("effective", True)


# ---------------------------------------------------------------------------
# Who, before what
# ---------------------------------------------------------------------------


def _expired(_api: Api, bundle_id: uuid.UUID) -> None:
    _set(bundle_id, expires_at=datetime.now(UTC) - timedelta(minutes=1))


def _in(state: str) -> Any:
    return lambda _api, bundle_id: _set(bundle_id, state=state)


def _archived(api: Api, _bundle_id: uuid.UUID) -> None:
    with sync_session_scope() as session:
        session.execute(
            sa.update(Project)
            .where(Project.id == api.case.world.project_id)
            .values(archived_at=datetime.now(UTC))
        )
        session.commit()


def _ref_deleted(api: Api, _bundle_id: uuid.UUID) -> None:
    """After the preview was asked for, as the host told it."""
    with sync_session_scope() as session:
        session.add(
            SourceMatchDeletedRef(
                project_id=api.case.world.project_id,
                ref="main",
                origin="branch",
                deleted_at=api.case.world.start + timedelta(minutes=30),
            )
        )
        session.commit()


STATES: dict[str, tuple[Any, tuple[int, str | None]]] = {
    "ready": (lambda _api, _id: None, (200, None)),
    "computing": (_in("computing"), (409, "preview_running")),
    "failed": (_in("failed"), (409, "preview_failed")),
    "superseded": (_in("superseded"), (409, "preview_superseded")),
    "expired": (_expired, (409, "preview_expired")),
    "effective": (
        lambda _api, bundle_id: _set(bundle_id, state="effective", approval_settings={}),
        (409, "preview_closed"),
    ),
    "another generation": (
        lambda _api, bundle_id: _set(bundle_id, generation=2),
        (409, "preview_changed"),
    ),
    "archived": (_archived, (409, "project_archived")),
    "ref deleted": (_ref_deleted, (409, "ref_deleted")),
}
WHO: dict[str, int | None] = {
    "": 401,
    "stranger": 404,
    "viewer": 403,
    # Only a signed-in person is let in at all.
    "key": 401,
    "developer": None,
    "super_admin": None,
}


@pytest.mark.parametrize("state", STATES)
async def test_a_confirmation_says_who_before_what(api: Api, state: str) -> None:
    await api.case.scan()
    bundle_id = await api.case.preview(*GROUP)
    change, expected = STATES[state]
    change(api, bundle_id)
    before = _bundle(bundle_id).state
    path = f"/bundles/{bundle_id}/confirm"
    refused = {who: code for who, code in WHO.items() if code is not None}
    for who, code in refused.items():
        for body in ({}, {"replace": True}):
            assert _said(await api(who, "POST", path, body)) == (code, None), who
    assert _bundle(bundle_id).state == before and _requests(api.case.world) == []
    assert _said(await api("developer", "POST", path, {})) == expected


async def test_reading_says_who_before_what(api: Api) -> None:
    await api.case.scan()
    bundle_id = await api.case.preview(*GROUP)
    item = next(iter(_items(api.case.review_id).values())).id
    paths = ("/items", f"/items/{item}/files", f"/bundles/{bundle_id}")
    for deleted in (False, True):
        if deleted:
            with sync_session_scope() as session:
                session.execute(
                    sa.update(SourceMatchReview)
                    .where(SourceMatchReview.id == api.case.review_id)
                    .values(files_deleted_at=sa.func.now())
                )
                session.commit()
        for path in paths:
            for who, code in (("", 401), ("stranger", 404), ("viewer", 403)):
                assert (await api(who, "GET", path)).status_code == code, (who, path)
            code = 409 if deleted and "/items" in path else 200
            assert (await api("developer", "GET", path)).status_code == code, path


def _switch(api: Api, off: str | None) -> None:
    """Off as ``off`` says, or on again. Nothing that was matched is touched."""
    project_id = api.case.world.project_id
    with sync_session_scope() as session:
        session.execute(
            sa.update(SourceMatchRegistration).values(
                enabled=off in (None, "the project"),
                deleted_at=datetime.now(UTC) if off == "unregistered" else None,
                api_key_encrypted=None,
            )
        )
        session.execute(
            sa.delete(SourceMatchProject).where(SourceMatchProject.project_id == project_id)
        )
        if off == "the project":
            generation = session.scalars(select(SourceMatchRegistration.generation)).one()
            session.add(
                SourceMatchProject(
                    project_id=project_id, generation=generation, state=PROJECT_EXCLUDED
                )
            )
        session.commit()


@pytest.mark.parametrize("off", ["unregistered", "disabled", "the project"])
async def test_what_was_matched_is_not_read_while_matching_is_off(api: Api, off: str) -> None:
    """It is kept, and the refusal is only for who could read it."""
    await api.case.scan()
    bundle_id = await api.case.preview(*GROUP)
    item = next(iter(_items(api.case.review_id).values())).id
    paths = (
        "/items",
        f"/items?scan={_scan_id_of(api.case.review_id)}",
        f"/items?item={item}",
        f"/items/{item}/files",
        f"/bundles/{bundle_id}",
    )
    _switch(api, off)
    for path in paths:
        for who, code in (("", 401), ("key", 401), ("stranger", 404), ("viewer", 403)):
            assert _said(await api(who, "GET", path)) == (code, None), (who, path)
        for who in ("developer", "super_admin"):
            assert _said(await api(who, "GET", path)) == (409, "matching_off"), (who, path)
    other = uuid.uuid4()
    for path in (f"/items?scan={other}", f"/items/{other}/files", f"/bundles/{other}"):
        assert (await api("developer", "GET", path)).status_code == 404, path
    _switch(api, None)
    for path in paths:
        assert (await api("developer", "GET", path)).status_code == 200, path


async def test_one_item_is_read_with_the_tag_it_is_of(api: Api) -> None:
    """After a refused change, wherever in the list the item is now."""
    await api.case.scan()
    found = _items(api.case.review_id)
    alpha = found["alpha"].id
    await api.case.preview(*GROUP)
    # A later review of another branch: the item names its own.
    await api.case.scan(ref="feature", hour=1)
    whole = await api("developer", "GET", f"/items?scan={_scan_id_of(found['alpha'].review_id)}")
    response = await api("developer", "GET", f"/items?item={alpha}")
    page = response.json()
    assert [x["id"] for x in page["items"]] == [str(alpha)]
    assert page["items"][0] in whole.json()["items"]
    assert page["items"][0]["decision"]["decision"] == "ours"
    assert (page["etag"], page["counts"], page["next_cursor"]) == (
        whole.json()["etag"],
        whole.json()["counts"],
        None,
    )
    assert response.headers["etag"] == f'"{page["etag"]}"'
    missing = await api("developer", "GET", f"/items?item={uuid.uuid4()}")
    assert missing.status_code == 404


async def test_a_preview_whose_time_is_over_reads_as_expired(api: Api) -> None:
    """Before the sweep has written it, as the confirmation judges it."""
    await api.case.scan()
    bundle_id = await api.case.preview(*GROUP)

    async def read() -> tuple[str, list[str]]:
        seen = (await api("developer", "GET", f"/bundles/{bundle_id}")).json()
        page = (await api("developer", "GET", "/items")).json()
        return seen["state"], [x["state"] for x in page["bundles"]]

    assert await read() == ("ready", ["ready"])
    _expired(api, bundle_id)
    assert _bundle(bundle_id).state == "ready"
    assert await read() == ("expired", ["expired"])
    # A newer one takes its place.
    assert await api.case.preview() != bundle_id
    assert await read() == ("superseded", ["ready"])


async def test_what_is_not_there_reads_as_what_is_not_yours(api: Api) -> None:
    await api.case.scan()
    bundle_id = await api.case.preview(*GROUP)
    item = next(iter(_items(api.case.review_id).values())).id
    review = {"review_id": str(api.case.review_id)}
    decisions = {**review, "decisions": [{"item_number": "x", "decision": "later"}]}
    nowhere = f"/v1/projects/{uuid.uuid4()}/source-match"
    other = str(uuid.uuid4())
    for method, path, wrong, body in (
        ("GET", "/items", f"/items?scan={other}", None),
        ("GET", f"/items/{item}/files", f"/items/{other}/files", None),
        ("GET", f"/bundles/{bundle_id}", f"/bundles/{other}", None),
        ("POST", f"/bundles/{bundle_id}/confirm", f"/bundles/{other}/confirm", {}),
        ("POST", "/preview", None, review),
        ("POST", "/decisions", None, decisions),
    ):
        answers = [
            await api("stranger", method, path, body, "1.0"),
            await api("developer", method, nowhere + path, body, "1.0"),
        ]
        if wrong is not None:
            answers.append(await api("developer", method, wrong, body, "1.0"))
        assert [x.status_code for x in answers] == [404] * len(answers), path
        bodies = [_without_place(x) for x in answers]
        assert all(x == bodies[0] for x in bodies), path


async def test_the_rows_of_another_project_are_not_reached(
    api: Api, db_factory: Any, tmp_path: Path, sync_session: Session
) -> None:
    """With a role in both: the address names the project."""
    await api.case.scan()
    bundle_id = await api.case.preview(*GROUP)
    item = next(iter(_items(api.case.review_id).values())).id
    scan_id = _scan_id_of(api.case.review_id)
    other = MatchWorld(sync_session, tmp_path / "other", default_branch="main")
    base = f"/v1/projects/{other.project_id}/source-match"
    for method, path in (
        ("GET", f"/items?scan={scan_id}"),
        ("GET", f"/items?item={item}"),
        ("GET", f"/items/{item}/files"),
        ("GET", f"/bundles/{bundle_id}"),
        ("POST", f"/bundles/{bundle_id}/confirm"),
    ):
        body: dict[str, Any] | None = {} if method == "POST" else None
        response = await api("super_admin", method, base + path, body)
        assert response.status_code == 404, path
    assert _bundle(bundle_id).state == "ready"


def _scan_id_of(review_id: uuid.UUID) -> uuid.UUID:
    with sync_session_scope() as session:
        found = session.scalars(
            select(SourceMatchReview.scan_id).where(SourceMatchReview.id == review_id)
        ).one()
        assert found is not None
        return found


@pytest.mark.parametrize("what", ["preview", "decisions"])
async def test_too_many_decisions_are_nobody_elses_business(
    api: Api, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    await api.case.scan()
    await api.case.preview(*GROUP)
    monkeypatch.setattr(source_match_decisions, "MAX_TOTAL_BYTES", 100)
    body: dict[str, Any] = {"review_id": str(api.case.review_id)}
    if what == "decisions":
        number = _items(api.case.review_id)["alpha"].item_number
        body["decisions"] = [{"item_number": number, "decision": "ours", "reason": "x"}]
    for who, said in (
        ("", (401, None)),
        ("stranger", (404, None)),
        ("viewer", (403, None)),
        ("key", (401, None)),
        ("developer", (409, "too_many_decisions")),
    ):
        response = await api(who, "POST", f"/{what}", body, api.case.tag)
        assert _said(response) == said, who


REQUESTS: dict[str, tuple[Any, tuple[int, str | None]]] = {
    "pending": (lambda _api, _id: None, (200, None)),
    "bundle ended": (_in("superseded"), (409, "apply_unavailable")),
    "another generation": (
        lambda _api, bundle_id: _set(bundle_id, generation=2),
        (409, "apply_unavailable"),
    ),
    "archived": (_archived, (409, "apply_unavailable")),
    "ref deleted": (_ref_deleted, (409, "apply_unavailable")),
}


@pytest.mark.parametrize("state", REQUESTS)
async def test_an_approval_says_who_before_what(api: Api, state: str) -> None:
    _organization(api.case.world, policy_change_approval="all")
    await api.case.scan()
    bundle_id = await api.case.preview(*GROUP)
    confirmed = await api.case.confirm(bundle_id, "group_admin")
    change, expected = REQUESTS[state]
    change(api, bundle_id)
    path = f"/v1/change-requests/{confirmed.change_request_id}/decision"
    for who, said in (
        ("", (401, None)),
        ("stranger", (404, "not_found")),
        ("viewer", (403, None)),
        ("developer", (403, "not_group_admin")),
        ("group_admin", (403, "self_decision")),
        ("group_admin other", expected),
    ):
        assert _said(await api(who, "POST", path, {"approve": True})) == said, who


async def test_an_administrator_of_another_group_is_a_stranger(api: Api) -> None:
    await api.case.scan()
    bundle_id = await api.case.preview(*GROUP)
    async with api.case.db() as session:
        user = await make_user(session)
        team = await make_team(session, organization=await make_organization(session))
        await make_membership(session, user=user, team=team, role="group_admin")
        api.case.people["group_admin elsewhere"] = principal_for(user, team_ids=[team.id])
    response = await api("group_admin elsewhere", "POST", f"/bundles/{bundle_id}/confirm", {})
    assert response.status_code == 404


# ---------------------------------------------------------------------------
# Decisions that say what a library is
# ---------------------------------------------------------------------------


async def _decided(api: Api, name: str, given: dict[str, Any]) -> tuple[Any, Any]:
    """Save one decision about the item and preview it: the item and the preview."""
    page = (await api("developer", "GET", "/items")).json()
    number = next(x["item_number"] for x in page["items"] if x["name"] == name)
    body = {
        "review_id": page["review_id"],
        "decisions": [{"item_number": number, "reason": "we wrote it", **given}],
    }
    saved = await api("developer", "POST", "/decisions", body, page["etag"])
    assert saved.status_code == 201, saved.text
    asked = await api(
        "developer", "POST", "/preview", {"review_id": page["review_id"]}, saved.json()["etag"]
    )
    assert asked.status_code == 202, asked.text
    assert await _run(uuid.UUID(asked.json()["id"])) == "ready"
    after = (await api("developer", "GET", "/items")).json()
    seen = await api("developer", "GET", f"/bundles/{asked.json()['id']}")
    return next(x for x in after["items"] if x["name"] == name), seen.json()


@pytest.fixture
def _no_cves(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(source_match_trivy, "run_trivy_sbom", Trivy({}))


@pytest.mark.usefixtures("_no_cves")
async def test_another_version_is_shown_with_the_one_before(api: Api) -> None:
    await api.case.scan("matched")
    item, seen = await _decided(api, "openssl", {"decision": "version", "version": "3.0.9"})
    assert (item["state"], item["decision"]["version"], item["decision"]["choice"]) == (
        "decided",
        "3.0.9",
        None,
    )
    assert (seen["removed_count"], seen["added_count"], seen["changed_count"]) == (0, 0, 1)
    [changed] = seen["changed"]
    assert (changed["name"], changed["version"], changed["previous_version"]) == (
        "openssl",
        "3.0.9",
        "1.1.1w",
    )
    [decision] = seen["decisions"]
    assert (decision["version"], decision["unlisted_version"]) == ("3.0.9", True)
    assert (decision["weaker_choice"], decision["already_declared"]) == (False, False)


@pytest.mark.usefixtures("_no_cves")
async def test_a_library_that_joins(api: Api) -> None:
    await api.case.scan("matched")
    _, seen = await _decided(api, "single", {"decision": "add"})
    assert [x["name"] for x in seen["added"]] == ["single"]
    assert (seen["removed"], seen["changed"]) == ([], [])


@pytest.mark.usefixtures("_no_cves")
async def test_a_library_that_joined_leaves_when_its_decision_is_taken_back(api: Api) -> None:
    await api.case.scan("matched")
    _, seen = await _decided(api, "single", {"decision": "add"})
    _set(uuid.UUID(seen["id"]), state="effective", approval_settings={})
    _, back = await _decided(api, "single", {"decision": "later"})
    assert [x["name"] for x in back["removed"]] == ["single"]
    assert (back["removed_count"], back["added"], back["changed"]) == (1, [], [])


@pytest.mark.usefixtures("_no_cves")
async def test_the_library_a_file_came_from(api: Api) -> None:
    await api.case.scan("contest-copies")
    [item] = (await api("developer", "GET", "/items")).json()["items"]
    claims = {x["library"]: (x["weaker"], x["unranked"]) for x in item["candidates"]}
    assert claims == {"alpha": (False, False), "beta": (True, False)}
    item, seen = await _decided(api, item["name"], {"decision": "origin", "choice": "beta"})
    assert item["decision"]["choice"] == "pkg:github/example/beta"
    assert [x["name"] for x in seen["removed"]] == ["alpha"]
    [decision] = seen["decisions"]
    assert (decision["choice"], decision["weaker_choice"]) == ("pkg:github/example/beta", True)


# ---------------------------------------------------------------------------
# What is sent
# ---------------------------------------------------------------------------


GOOD = {"item_number": "x", "decision": "ours", "reason": "r"}


@pytest.mark.parametrize("who", [name for name, refused in WHO.items() if refused])
@pytest.mark.parametrize(
    "entry",
    [
        {"decision": "add"},
        {"decision": "version", "version": "unknown"},
        {"decision": "origin", "reason": "r", "choice": "nobody"},
    ],
)
async def test_a_decision_says_who_before_what(
    api: Api, who: str, entry: dict[str, Any]
) -> None:
    """Each of them is refused to a developer, for what it says."""
    await api.case.scan("matched")
    [item, *_] = (await api("developer", "GET", "/items")).json()["items"]
    body = {
        "review_id": str(api.case.review_id),
        "decisions": [{"item_number": item["item_number"], **entry}],
    }
    assert (await api(who, "POST", "/decisions", body, "1.0")).status_code == WHO[who]
    assert (await api(who, "POST", "/decisions", body, "9.9")).status_code == WHO[who]
    assert (await api("developer", "POST", "/decisions", body, "1.0")).status_code == 422


@pytest.mark.parametrize(
    "entries",
    [
        [],
        [GOOD] * 201,
        [{**GOOD, "decision": "versions"}],
        [{**GOOD, "decision": "OURS"}],
        [{**GOOD, "item_number": ""}],
        [{**GOOD, "item_number": "x" * 1_001}],
        [{**GOOD, "item_number": "x\0"}],
        [{**GOOD, "reason": "a\0b"}],
        [{**GOOD, "reason": "x" * 4_001}],
        [{**GOOD, "version": "1\0"}],
        [{**GOOD, "version": "x" * 401}],
        [{**GOOD, "choice": "x" * 2_001}],
        [{**GOOD, "needs_sample": True}],
        [{"decision": "ours"}],
    ],
)
async def test_a_body_that_is_refused(api: Api, entries: list[dict[str, Any]]) -> None:
    await api.case.scan()
    body = {"review_id": str(api.case.review_id), "decisions": entries}
    response = await api("developer", "POST", "/decisions", body, "1.0")
    assert response.status_code == 422, response.text
    assert (await api("developer", "GET", "/items")).json()["etag"] == "1.0"


async def test_nothing_is_written_without_the_tag(api: Api) -> None:
    await api.case.scan()
    await api.case.preview(*GROUP)
    body = {"review_id": str(api.case.review_id)}
    number = _items(api.case.review_id)["alpha"].item_number
    decisions = [{"item_number": number, "decision": "ours", "reason": "r"}]
    for path, sent in (("/preview", body), ("/decisions", {**body, "decisions": decisions})):
        assert _said(await api("developer", "POST", path, sent)) == (412, "1.2")


@pytest.mark.parametrize(
    "cursor", ["x", "e30=", "WzEsMl0=", "Wy0xLCJhIl0=", "W3RydWUsImEiXQ==", "WzEsIlx1MDAwMCJd"]
)
async def test_a_cursor_that_is_none(api: Api, cursor: str) -> None:
    await api.case.scan()
    response = await api("developer", "GET", f"/items?cursor={cursor}")
    assert _said(response) == (422, "cursor")


# ---------------------------------------------------------------------------
# The lists
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("limit", [1, 2])
async def test_the_pages_have_every_item_once(api: Api, limit: int) -> None:
    await api.case.scan()
    whole = [x["id"] for x in (await api("developer", "GET", "/items")).json()["items"]]
    assert len(whole) > 2
    found: list[str] = []
    cursor = ""
    for _ in range(len(whole) + 1):
        page = (await api("developer", "GET", f"/items?limit={limit}{cursor}")).json()
        assert len(page["items"]) <= limit and sum(page["counts"].values()) == len(whole)
        found += [x["id"] for x in page["items"]]
        if page["next_cursor"] is None:
            break
        cursor = f"&cursor={page['next_cursor']}"
    assert found == whole


async def test_the_files_of_an_item_in_parts(api: Api) -> None:
    await api.case.scan()
    item = _items(api.case.review_id)["alpha"]
    files = [f"src/{n:03}.c" for n in range(7)]
    with sync_session_scope() as session:
        row = session.get(SourceMatchItem, item.id)
        assert row is not None
        row.files = [{**row.files[0], "path": path} for path in files]
        session.commit()
    path = f"/items/{item.id}/files"
    for offset, limit in ((0, 100), (0, 3), (3, 3), (6, 3), (7, 3)):
        page = (await api("developer", "GET", f"{path}?offset={offset}&limit={limit}")).json()
        assert page["total"] == 7
        assert [x["path"] for x in page["files"]] == files[offset : offset + limit]
        # What only the comparison needs stays here.
        assert all(x.keys() == {"path", "lines", "url", "library"} for x in page["files"])
    assert (await api("developer", "GET", f"{path}?limit=501")).status_code == 422


async def test_a_decision_of_an_earlier_scan(api: Api) -> None:
    """The item is as the new scan left it, and says what was decided before."""
    first = await api.case.scan()
    await api.case.preview(*GROUP)
    await api.case.scan(hour=1)
    with sync_session_scope() as session:
        row = session.scalars(
            select(SourceMatchItem).where(
                SourceMatchItem.review_id == api.case.review_id, SourceMatchItem.name == "alpha"
            )
        ).one()
        row.first_state = "recheck"
        session.commit()
    page = (await api("developer", "GET", "/items")).json()
    alpha = next(x for x in page["items"] if x["name"] == "alpha")
    assert alpha["state"] == "recheck" and page["counts"]["recheck"] == 1
    assert (alpha["decision"]["decision"], alpha["decision"]["on_this_scan"]) == ("ours", False)
    old = (await api("developer", "GET", f"/items?scan={first}")).json()
    assert old["is_latest"] is False
    assert next(x for x in old["items"] if x["name"] == "alpha")["state"] == "decided"
    # Taken back on this scan, it is there to be decided again.
    body = {
        "review_id": page["review_id"],
        "decisions": [{"item_number": alpha["item_number"], "decision": "later"}],
    }
    assert (await api("developer", "POST", "/decisions", body, page["etag"])).status_code == 201
    page = (await api("developer", "GET", "/items")).json()
    alpha = next(x for x in page["items"] if x["name"] == "alpha")
    assert (alpha["state"], alpha["decision"]) == (alpha["tier"], None)


async def test_a_list_read_while_somebody_decides(
    api: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its tag is not of a decision the list does not have."""
    await api.case.scan()
    await api.case.person("developer")
    real = AsyncSession.execute
    decided: list[str] = []

    async def execute(session: AsyncSession, statement: Any, *more: Any, **named: Any) -> Any:
        found = await real(session, statement, *more, **named)
        if not decided and "file_count DESC" in str(
            statement.compile(dialect=postgresql.dialect())
            if isinstance(statement, sa.Select)
            else ""
        ):
            decided.append("")
            case = api.case
            decided[0] = await _decide(
                case.db, case.world, case.review_id, ("alpha", "ours", None), tag="1.0"
            )
        return found

    monkeypatch.setattr(AsyncSession, "execute", execute)
    page = (await api("developer", "GET", "/items")).json()
    assert decided == ["1.1"] and all(x["decision"] is None for x in page["items"])
    asked = await api(
        "developer", "POST", "/preview", {"review_id": page["review_id"]}, page["etag"]
    )
    assert _said(asked) == (412, "1.1")


async def test_what_reading_a_preview_reads(api: Api) -> None:
    await api.case.scan()
    bundle_id = await api.case.preview(*GROUP)
    await api.case.person("developer")
    statements: list[str] = []

    def note(_conn: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
        statements.append(statement)

    sa.event.listen(sa.Engine, "before_cursor_execute", note)
    try:
        for state in ("queued", "computing"):
            _set(bundle_id, state=state)
            statements.clear()
            seen = (await api("developer", "GET", f"/bundles/{bundle_id}")).json()
            assert seen["needs_approval"] is None
            for name in (
                "decisions",
                "removed",
                "added",
                "changed",
                "allowed",
                "unchecked",
                "newly_blocking",
            ):
                assert (seen[name], seen[f"{name}_count"]) == ([], 0)
            assert statements and not any("document" in x or "premises" in x for x in statements)
        _set(bundle_id, state="ready")
        statements.clear()
        seen = (await api("developer", "GET", f"/bundles/{bundle_id}")).json()
    finally:
        sa.event.remove(sa.Engine, "before_cursor_execute", note)
    assert [(x["sequence"], x["name"], x["kind"]) for x in seen["decisions"]] == [
        (1, "alpha", "group"),
        (2, "src/shared/x.c", "contest"),
    ]
    assert seen["decisions_count"] == 2 and seen["removed"] and seen["allowed"]
    # Never as they are: they pin thousands of files.
    assert not any(
        re.search(r"(document|premises)( AS \w+)?(,|\s+FROM)", x) for x in statements
    ), statements


async def test_what_nobody_can_check_is_listed_apart(api: Api) -> None:
    await api.case.scan()
    bundle_id = await api.case.preview(*GROUP)
    await api.case.person("developer")
    other = {"rule": "critical_cve", "purl": "pkg:npm/a@1", "value": "CVE-1"}
    unchecked = {"rule": "unchecked", "purl": "pkg:github/o/r@1", "value": None}
    _set(bundle_id, allowed=[unchecked, other])
    seen = (await api("developer", "GET", f"/bundles/{bundle_id}")).json()
    for name, entry in (("allowed", other), ("unchecked", unchecked)):
        assert [x["rule"] for x in seen[name]] == [entry["rule"]]
        assert (seen[name][0]["purl"], seen[f"{name}_count"]) == (entry["purl"], 1)


async def test_the_limits_are_on(api: Api, monkeypatch: pytest.MonkeyPatch) -> None:
    """A request too many is refused before anything is looked up."""
    await api.case.scan()
    await api.case.person("developer")
    await api.case.person("developer other")
    monkeypatch.delenv("RATELIMIT_DISABLED")
    monkeypatch.setenv("API_READ_RATE_LIMIT", "2/minute")
    monkeypatch.setenv("SECURITY_FINDING_MUTATION_RATE_LIMIT", "2/minute")
    nobody = uuid.uuid4()
    body: dict[str, Any] = {"review_id": str(nobody)}
    for method, paths in (
        ("GET", ("/items", f"/items/{nobody}/files", f"/bundles/{nobody}")),
        ("POST", ("/preview", "/decisions", f"/bundles/{nobody}/confirm")),
    ):
        for path in paths:
            limiter.reset()
            sent = None if method == "GET" else {} if "confirm" in path else dict(body)
            if path == "/decisions":
                sent = {**body, "decisions": [{"item_number": "1", "decision": "later"}]}
            codes = [
                (await api("developer", method, path, sent)).status_code for _ in range(3)
            ]
            assert codes == [200 if path == "/items" else 404] * 2 + [429], path
            last = await api("developer", method, path, sent)
            assert int(last.headers["retry-after"]) > 0
            # By person.
            assert (await api("developer other", method, path, sent)).status_code != 429


async def test_a_preview_that_ended_long_ago(api: Api) -> None:
    await api.case.scan()
    bundle_id = await api.case.preview(*GROUP)
    names = ("before_libraries", "base_libraries", "after_libraries", "allowed")
    _set(
        bundle_id,
        state="expired",
        document=[],
        premises={"decisions": []},
        input_sha256={},
        newly_blocking=None,
        recheck=None,
        **dict.fromkeys(names),
    )
    seen = (await api("developer", "GET", f"/bundles/{bundle_id}")).json()
    assert (seen["state"], seen["details_deleted"], seen["decisions_count"]) == ("expired", True, 0)


async def test_a_reader_who_comes_back_finds_the_previews(api: Api) -> None:
    await api.case.scan()

    async def shown(query: str = "") -> list[tuple[str, str]]:
        page = (await api("developer", "GET", f"/items{query}")).json()
        # Within the minute, in the time of the database.
        assert all(datetime.fromisoformat(x["requested_at"]).tzinfo for x in page["bundles"])
        return [(x["id"], x["state"]) for x in page["bundles"]]

    assert await shown() == []
    first = str(await api.case.preview(*GROUP))
    assert await shown() == [(first, "ready")]
    await api.case.confirm(uuid.UUID(first))
    _organization(api.case.world, policy_change_approval="all")
    second = str(await api.case.preview(("src/shared/x.c", "later", None)))
    await api.case.confirm(uuid.UUID(second))
    third = str(await api.case.preview())
    assert await shown() == [
        (third, "ready"),
        (second, "pending_approval"),
        (first, "effective"),
    ]
    # One that ended is shown while there is none after it.
    _set(uuid.UUID(third), state="failed", failure_reason="engine_failed")
    assert (await shown())[0] == (third, "failed")
    _set(uuid.UUID(second), state="superseded")
    assert await shown() == [(third, "failed"), (first, "effective")]
    # Another branch has its own.
    other = await api.case.scan(ref="feature", hour=1)
    assert await shown(f"?scan={other}") == []


async def test_a_preview_names_the_other_refs_of_its_commit(api: Api) -> None:
    """A build that asks about the commit may be judged on a scan of any of them."""
    for hour, ref in enumerate(("same", "another", "failed", "image", "unnamed")):
        scan_id = await api.case.scan(ref=ref, hour=hour)
        with sync_session_scope() as session:
            scan = session.get(Scan, scan_id)
            assert scan is not None
            if ref == "another":
                scan.scanned_sha = "d" * 40
            if ref == "failed":
                scan.status = "failed"
            if ref == "image":
                scan.kind = "container"
            if ref == "unnamed":
                scan.ref = None
            if ref == "same":
                project = session.get(Project, scan.project_id)
                assert project is not None
                elsewhere = Project(team_id=project.team_id, name="other", slug=uuid.uuid4().hex)
                session.add(elsewhere)
                session.flush()
                session.add(
                    Scan(
                        project_id=elsewhere.id,
                        kind="source",
                        status="succeeded",
                        ref="elsewhere",
                        scanned_sha=scan.scanned_sha,
                    )
                )
            session.commit()
    await api.case.scan(hour=5)
    bundle_id = await api.case.preview(*GROUP)
    await api.case.scan(hour=6)
    seen = (await api("developer", "GET", f"/bundles/{bundle_id}")).json()
    assert seen["same_commit_refs"] == ["same"]


async def test_a_suggestion_says_what_was_decided(api: Api) -> None:
    await api.case.scan()
    await api.case.preview(*GROUP)
    numbers = {name: item.item_number for name, item in _items(api.case.review_id).items()}
    await _decide(
        api.case.db,
        api.case.world,
        api.case.review_id,
        ("src/shared/x.c", "later", None),
        tag=api.case.tag,
    )
    other = await api.case.scan(ref="feature", hour=1)
    with sync_session_scope() as session:
        result = session.get(SourceMatchResult, other)
        assert result is not None
        result.review_detail = {"proposals": [numbers["alpha"], numbers["src/shared/x.c"]]}
        session.commit()

    async def suggested() -> dict[str, Any]:
        page = (await api("developer", "GET", f"/items?scan={other}")).json()
        return {x["name"]: x["proposal"] for x in page["items"] if x["proposed"]}

    found = await suggested()
    # The second was taken back there since this scan.
    assert found == {
        "alpha": {
            "decision": "ours",
            "reason": "we wrote it",
            "declared_as": None,
            "version": None,
            "choice": None,
        },
        "src/shared/x.c": None,
    }


async def test_the_gate_says_the_same_until_the_next_scan(api: Api) -> None:
    """Deciding, a preview and its confirmation leave a finished scan as it is."""
    await api.case.scan()

    async def judged() -> dict[str, Any]:
        found = await api(
            "developer", "GET", f"/v1/projects/{api.case.world.project_id}/gate-result"
        )
        assert found.status_code == 200, found.text
        body: dict[str, Any] = found.json()
        body.pop("evaluated_at")
        return body

    before = await judged()
    bundle_id = await api.case.preview(*GROUP)
    assert await judged() == before
    await api.case.confirm(bundle_id)
    assert await judged() == before


@pytest.mark.parametrize("reason", ["<script>alert(1)</script>", '=HYPERLINK("http://x.test")'])
async def test_a_reason_is_text(api: Api, reason: str) -> None:
    await api.case.scan()
    page = (await api("developer", "GET", "/items")).json()
    number = next(x["item_number"] for x in page["items"] if x["name"] == "alpha")
    saved = await api(
        "developer",
        "POST",
        "/decisions",
        {
            "review_id": page["review_id"],
            "decisions": [{"item_number": number, "decision": "ours", "reason": reason}],
        },
        page["etag"],
    )
    assert saved.status_code == 201, saved.text
    listed = await api("developer", "GET", "/items?state=decided")
    assert listed.headers["content-type"] == "application/json"
    assert [x["decision"]["reason"] for x in listed.json()["items"]] == [reason]
    # The audit log, which is exported to spreadsheets, says who decided what, not why.
    with sync_session_scope() as session:
        kept = session.scalar(
            select(AuditLog.diff).where(
                AuditLog.action == "source_match.decided",
                AuditLog.target_id == str(api.case.world.project_id),
            )
        )
    assert kept is not None and reason not in json.dumps(kept, ensure_ascii=False)


async def test_an_installation_without_a_service_has_nothing(api: Api) -> None:
    """Nothing was matched, so there is nothing to read either."""
    with sync_session_scope() as session:
        session.execute(sa.delete(SourceMatchRegistration))
        session.execute(
            sa.delete(SourceMatchReview).where(
                SourceMatchReview.project_id == api.case.world.project_id
            )
        )
        session.commit()
    assert (await api("developer", "GET", "/items")).status_code == 404
    asked = await api("developer", "POST", "/preview", {"review_id": str(uuid.uuid4())})
    assert asked.status_code == 404


async def test_nothing_is_decided_once_the_service_is_gone(api: Api) -> None:
    await api.case.scan()
    bundle_id = await api.case.preview(*GROUP)
    with sync_session_scope() as session:
        session.execute(sa.update(SourceMatchRegistration).values(enabled=False))
        session.commit()
    review = {"review_id": str(api.case.review_id)}
    number = _items(api.case.review_id)["alpha"].item_number
    decisions = {**review, "decisions": [{"item_number": number, "decision": "later"}]}
    for path, body in (
        ("/decisions", decisions),
        ("/preview", review),
        (f"/bundles/{bundle_id}/confirm", {}),
    ):
        assert _said(await api("developer", "POST", path, body, api.case.tag)) == (
            409,
            "matching_off",
        ), path


async def test_an_open_request_can_be_replaced(api: Api) -> None:
    _organization(api.case.world, policy_change_approval="all")
    await api.case.scan()
    await api.case.confirm(await api.case.preview(*GROUP))
    path = f"/bundles/{await api.case.preview()}/confirm"
    assert _said(await api("developer", "POST", path, {})) == (409, "request_open")
    assert _said(await api("developer other", "POST", path, {"replace": True})) == (
        409,
        "request_open",
    )
    assert (await api("developer", "POST", path, {"replace": True})).status_code == 202
    with sync_session_scope() as session:
        states = session.scalars(
            select(ChangeRequest.state).where(
                ChangeRequest.target_id == api.case.world.project_id
            )
        ).all()
    assert sorted(states) == ["cancelled", "pending"]


# ---------------------------------------------------------------------------
# The decision in force
# ---------------------------------------------------------------------------


async def _alpha(api: Api) -> dict[str, Any]:
    page = (await api("developer", "GET", "/items")).json()
    return next(x for x in page["items"] if x["name"] == "alpha")


async def test_a_later_scan_says_the_confirmed_decision(api: Api) -> None:
    await api.case.scan()
    bundle_id = await api.case.preview(*GROUP)
    assert (await _alpha(api))["confirmed"] is None
    await api.case.confirm(bundle_id)
    # Confirmed after this scan, which therefore does not have it.
    said = (await _alpha(api))["confirmed"]
    assert (said["used"], said["unused_because"]) == (False, "confirmed_after")

    await api.case.scan(hour=1)
    alpha = await _alpha(api)
    assert (alpha["state"], alpha["decision"]["on_this_scan"]) == ("decided", False)
    said = alpha["confirmed"]
    assert (said["decision"], said["reason"]) == ("ours", alpha["decision"]["reason"])
    assert (said["branch"], said["from_default_branch"], said["used"]) == ("main", False, True)
    assert said["unused_because"] is None


async def test_a_scan_that_could_not_apply_it_says_the_confirmed_decision(
    api: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    await api.case.scan()
    await api.case.confirm(await api.case.preview(*GROUP))

    def broken(*_given: Any) -> Any:
        raise RuntimeError

    monkeypatch.setattr(source_match_apply, "_work_out", broken)
    await api.case.scan(hour=1)
    alpha = await _alpha(api)
    assert alpha["state"] != "decided"
    assert (alpha["confirmed"]["decision"], alpha["confirmed"]["used"]) == ("ours", False)
    assert alpha["confirmed"]["unused_because"] == "failed"

    # Another branch has none of its own: those of the default branch are meant.
    branch = await api.case.scan(ref="feature", hour=2)
    page = (await api("developer", "GET", f"/items?scan={branch}")).json()
    said = next(x for x in page["items"] if x["name"] == "alpha")["confirmed"]
    assert (said["branch"], said["from_default_branch"], said["used"]) == ("main", True, False)


async def test_a_scan_that_holds_the_decision_says_it_was_not_used(api: Api) -> None:
    await api.case.scan()
    await api.case.confirm(await api.case.preview(*GROUP))
    # An approval is needed by now, and nobody has given one.
    _organization(api.case.world, policy_change_approval="loosening_only")
    await api.case.scan(hour=1)
    assert (await api("developer", "GET", "/items")).json()["outcome"] == "held"
    alpha = await _alpha(api)
    assert (alpha["state"], alpha["confirmed"]["used"]) == ("recheck", False)
    assert alpha["confirmed"]["unused_because"] == "held"


@pytest.mark.parametrize(
    ("refused", "outcome"), [((1,), "applied"), ((0, 1), "none")], ids=["one", "all"]
)
async def test_a_decision_whose_evidence_changed_says_to_decide_again(
    api: Api, monkeypatch: pytest.MonkeyPatch, refused: tuple[int, ...], outcome: str
) -> None:
    await api.case.scan()
    await api.case.confirm(await api.case.preview(*GROUP))
    monkeypatch.setattr(source_match_apply, "to_check", lambda *_: dict.fromkeys(refused, "files"))
    await api.case.scan(hour=1)
    page = (await api("developer", "GET", "/items")).json()
    assert page["outcome"] == outcome
    said = {x["name"]: x for x in page["items"] if x["confirmed"]}
    again = [x for x in said.values() if x["state"] == "recheck"]
    assert len(again) == len(refused)
    assert {x["confirmed"]["unused_because"] for x in again} == {"recheck"}
    rest = [x for x in said.values() if x["state"] != "recheck"]
    assert len(said) == len(GROUP)
    assert all(x["confirmed"]["used"] and x["confirmed"]["unused_because"] is None for x in rest)


async def test_a_suggestion_is_not_said_twice(api: Api) -> None:
    """What the default branch's decision would let go is shown as a suggestion."""
    await api.case.scan()
    await api.case.confirm(await api.case.preview(*GROUP))
    branch = await api.case.scan(ref="feature", hour=1)
    page = (await api("developer", "GET", f"/items?scan={branch}")).json()
    alpha = next(x for x in page["items"] if x["name"] == "alpha")
    assert alpha["proposed"] is True and alpha["proposal"] is not None
    assert alpha["confirmed"] is None
