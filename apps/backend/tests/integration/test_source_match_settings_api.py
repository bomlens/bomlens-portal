# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The routes that register the match service, turn it on for a project and
release its evidence: who gets which answer, and in what order.

The rules themselves are tested on the services
(``test_source_match_registration.py``, ``test_source_match_projects.py``)."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient, Response

from core.db import sync_session_scope
from core.ratelimit import limiter
from core.security import create_access_token
from models import Organization, Project
from models.source_match import SourceMatchResult
from services import source_match_registration
from services.api_key_service import issue_api_key
from services.source_match_access import SourceMatchBusy
from tests._db_required import migrate_to_head
from tests._helpers import make_membership, make_scan, make_team
from tests._source_match_settings import (
    URL,
    People,
    add_evidence,
    one_registration,  # noqa: F401 - a fixture
)

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("one_registration")]

ADMIN = "/v1/admin/source-match"
KEY = "top-secret-key-0123456789"
REGISTRATION = {"url": URL, "api_key": KEY, "agreed": True}
ROLES = ("viewer", "developer", "group_admin", "super_admin")


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _limits_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RATELIMIT_DISABLED", "1")


class Api:
    """One project, and a signed-in person of every kind."""

    people: People
    tokens: dict[str, str]

    def __init__(self, http: AsyncClient) -> None:
        self.http = http

    @property
    def project_id(self) -> uuid.UUID:
        return self.people.project_id

    @property
    def settings(self) -> str:
        return f"/v1/projects/{self.project_id}/source-match/settings"

    @property
    def release(self) -> str:
        return f"/v1/projects/{self.project_id}/source-match/release"

    async def __call__(
        self, who: str, method: str, path: str, body: Any = None, tag: str | None = None
    ) -> Response:
        headers = {"Authorization": f"Bearer {self.tokens[who]}"} if who else {}
        if tag is not None:
            headers["If-Match"] = f'"{tag}"'
        return await self.http.request(method, path, headers=headers, json=body)

    async def register(self, tag: str = "none", **changes: Any) -> dict[str, Any]:
        response = await self("super_admin", "PUT", ADMIN, {**REGISTRATION, **changes}, tag)
        assert response.status_code == 200, response.text
        body: dict[str, Any] = response.json()
        return body

    async def turn_on(self) -> dict[str, Any]:
        tag = (await self("group_admin", "GET", self.settings)).json()["etag"]
        body = {"enabled": True, "default_branch": "main", "agreed": True}
        response = await self("group_admin", "PUT", self.settings, body, tag)
        assert response.status_code == 200, response.text
        found: dict[str, Any] = response.json()
        return found


@pytest.fixture
async def api() -> AsyncIterator[Api]:
    from core.db import _ensure_state
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        api = Api(client)
        async with _ensure_state(app)() as session:
            api.people = await People.make(session)
            api.tokens = {}
            for role in (*ROLES, None):
                user = await api.people.user(role)
                if role is None:
                    # An administrator, of a group that has nothing to do with it.
                    other = await make_team(session, organization=api.people.organization)
                    await make_membership(session, user=user, team=other, role="group_admin")
                api.tokens[role or "stranger"] = create_access_token(
                    subject=str(user.id), role="super_admin" if role == "super_admin" else None
                )
        yield api


def _problem(response: Response) -> tuple[int, Any]:
    body = response.json()
    assert response.headers["content-type"].startswith("application/problem+json")
    return response.status_code, body.get("reason") or body.get("field") or body.get("current")


# ---------------------------------------------------------------------------
# The registration
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("registered", [False, True])
@pytest.mark.parametrize("who", ["", "viewer", "developer", "group_admin", "stranger"])
async def test_nobody_but_a_super_admin_finds_the_admin_routes(
    api: Api, who: str, registered: bool
) -> None:
    if registered:
        await api.register()
    bodies = set()
    for method, path, body in (
        ("GET", ADMIN, None),
        ("PUT", ADMIN, REGISTRATION),
        ("PUT", ADMIN, {"url": 5}),
        ("DELETE", ADMIN, None),
        ("POST", f"{ADMIN}/test", None),
    ):
        response = await api(who, method, path, body)
        assert response.status_code == (404 if who else 401), (method, path)
        found = response.json()
        found.pop("instance")
        bodies.add(str(found))
    assert len(bodies) == 1


async def test_the_registration_from_first_to_last(api: Api) -> None:
    empty = await api("super_admin", "GET", ADMIN)
    assert empty.headers["etag"] == '"none"'
    assert empty.json() == {
        "etag": "none",
        "registration": None,
        "engine_supported": True,
        "uses_kubernetes_secret": False,
        "paused": False,
        "projects_without_branch": {"count": 0, "projects": []},
        "projects_matched_without_branch": {"count": 0, "projects": []},
        "last_match": None,
    }
    made = await api.register()
    assert made["registration"]["url"] == URL
    assert made["registration"]["host"] == "match.example.com"
    assert made["registration"]["has_api_key"] is True
    assert made["registration"]["apply_to"] == "selected"
    assert made["etag"] == "1.1"

    # Left out, the key stays; null removes it.
    body = {"url": URL, "enabled": False}
    changed = await api("super_admin", "PUT", ADMIN, body, made["etag"])
    assert changed.headers["etag"] == '"1.2"'
    assert changed.json()["registration"]["has_api_key"] is True
    changed = await api("super_admin", "PUT", ADMIN, {**body, "api_key": None}, "1.2")
    assert changed.json()["registration"]["has_api_key"] is False
    for response in (changed, await api("super_admin", "GET", ADMIN)):
        assert KEY not in response.text

    add_evidence(api.project_id, "lib")
    gone = await api("super_admin", "DELETE", ADMIN, tag="1.3")
    assert gone.status_code == 200
    assert gone.json()["projects_with_evidence"] >= 1
    assert (await api("super_admin", "GET", ADMIN)).json()["registration"] is None


async def test_a_weakened_tag_is_taken_and_another_one_is_stale(api: Api) -> None:
    await api.register()
    for tag, status in ((None, 412), ('"1.2"', 412), ('""', 412), ("*", 412), ('W/"1.1"', 200)):
        headers = {"Authorization": f"Bearer {api.tokens['super_admin']}"}
        if tag is not None:
            headers["If-Match"] = tag
        response = await api.http.put(ADMIN, headers=headers, json={"url": URL})
        assert response.status_code == status, tag
        if status == 412:
            assert _problem(response) == (412, "1.1")


async def test_a_stale_delete_deletes_nothing(api: Api) -> None:
    now = (await api.register())["etag"]
    assert _problem(await api("super_admin", "DELETE", ADMIN, tag="1.999")) == (412, now)
    assert _problem(await api("super_admin", "DELETE", ADMIN)) == (412, now)
    assert _problem(await api("super_admin", "DELETE", ADMIN, tag="not a tag")) == (412, now)
    assert (await api("super_admin", "GET", ADMIN)).json()["registration"]["has_api_key"]


async def test_the_connection_test_is_limited(api: Api, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(limiter, "enabled", True)
    answers = [await api("super_admin", "POST", f"{ADMIN}/test") for _ in range(7)]
    assert [answer.status_code for answer in answers] == [409] * 6 + [429]
    assert int(answers[-1].headers["retry-after"]) > 0


async def test_the_refusals_name_what_is_wrong(api: Api, monkeypatch: pytest.MonkeyPatch) -> None:
    async def refused(**changes: Any) -> tuple[int, Any]:
        body = {**REGISTRATION, **changes}
        return _problem(await api("super_admin", "PUT", ADMIN, body, "none"))

    assert await refused(url="https://bad.example.com") == (422, "url")
    assert await refused(agreed=False) == (422, "agreed")
    assert await refused(api_key="short") == (422, "api_key")
    assert await refused(secret_name="s") == (422, "secret_name")
    monkeypatch.setenv("SCAN_ENGINE", "inprocess")
    assert await refused() == (409, "engine_unsupported")


async def test_a_busy_change_says_when_to_try_again(
    api: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def busy(*_: Any, **__: Any) -> Any:
        raise SourceMatchBusy("another change is under way; try again")

    monkeypatch.setattr(source_match_registration, "_open_change", busy)
    response = await api("super_admin", "PUT", ADMIN, REGISTRATION, "none")
    assert response.status_code == 503
    assert response.headers["retry-after"] == "5"


async def test_what_the_page_needs_to_know(api: Api, monkeypatch: pytest.MonkeyPatch) -> None:
    await api.register(apply_to="all")
    with sync_session_scope() as session:
        project = session.get(Project, api.project_id)
        assert project is not None
        project.default_branch = None
        # First by name, whatever other tests left in the database.
        project.name = f"  !{uuid.uuid4()}"
        name = project.name
        session.commit()
    asked: list[int] = []

    def paused(generation: int) -> None:
        asked.append(generation)

    monkeypatch.setattr("api.v1.admin.source_match.read_paused", paused)
    found = (await api("super_admin", "GET", ADMIN)).json()
    left_out = found["projects_without_branch"]
    assert left_out["count"] >= 1
    assert {"id": str(api.project_id), "name": name} in left_out["projects"]
    assert (found["paused"], asked) == (None, [1])

    from core.db import _ensure_state
    from main import app

    async with _ensure_state(app)() as db:
        scanned = await db.get(Project, api.project_id)
        assert scanned is not None
        scans = [await make_scan(db, project=scanned, status="succeeded") for _ in range(2)]
        # The second one is of an earlier registration.
        for scan, generation in zip(scans, (1, 7), strict=True):
            db.add(
                SourceMatchResult(
                    scan_id=scan.id,
                    status="unverified",
                    reason="timed_out",
                    generation=generation,
                    host="match.example.com",
                )
            )
            await db.commit()
    last = (await api("super_admin", "GET", ADMIN)).json()["last_match"]
    assert last.pop("at")
    assert last == {
        "project_id": str(api.project_id),
        "project_name": name,
        "scan_id": str(scans[0].id),
        "status": "unverified",
        "reason": "timed_out",
    }


# ---------------------------------------------------------------------------
# A project
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("state", ["nothing registered", "ready", "archived", "on"])
@pytest.mark.parametrize(
    ("who", "reads", "changes"),
    [
        ("", 401, 401),
        ("stranger", 404, 404),
        ("viewer", 403, 403),
        ("developer", 200, 403),
        ("group_admin", 200, None),
        ("super_admin", 200, None),
    ],
)
async def test_who_may_is_answered_before_the_state(
    api: Api, who: str, reads: int, changes: int | None, state: str
) -> None:
    if state != "nothing registered":
        await api.register()
        add_evidence(api.project_id, "lib")
    if state == "on":
        await api.turn_on()
    if state == "archived":
        with sync_session_scope() as session:
            project = session.get(Project, api.project_id)
            assert project is not None
            project.archived_at = project.created_at
            session.commit()
    read = await api(who, "GET", api.settings)
    assert read.status_code == reads
    missing = f"/v1/projects/{uuid.uuid4()}/source-match"
    # A tag that is stale, no branch and no reason: every state refusal is due.
    for method, path, body in (
        ("PUT", api.settings, {"enabled": True}),
        ("POST", api.release, {"justification": ""}),
    ):
        response = await api(who, method, path, body, "9.9")
        if changes is None:
            assert response.status_code in (409, 412, 422), (state, path)
        else:
            assert response.status_code == changes, (state, path)
        if changes == 404:
            other = await api(who, method, f"{missing}/{path.rsplit('/', 1)[1]}", body, "9.9")
            assert other.status_code == 404
            here, there = response.json(), other.json()
            assert here.pop("instance") != there.pop("instance")
            assert here == there


async def test_a_project_is_turned_on_and_off(api: Api) -> None:
    before = (await api("group_admin", "GET", api.settings)).json()
    assert (before["etag"], before["registration_enabled"]) == ("none", False)
    body = {"enabled": True, "default_branch": "main", "agreed": True}
    refused = await api("group_admin", "PUT", api.settings, body, "none")
    assert _problem(refused) == (409, "not_registered")

    await api.register()
    read = await api("group_admin", "GET", api.settings)
    assert read.headers["etag"] == '"1.0"'
    assert read.json()["host"] == "match.example.com"
    assert read.json()["may_change"] is True
    seen = (await api("developer", "GET", api.settings)).json()
    assert (seen["host"], seen["may_change"]) == (None, False)
    for changes, field in (({"agreed": False}, "agreed"), ({"default_branch": ""}, None)):
        refused = await api("group_admin", "PUT", api.settings, {**body, **changes}, "1.0")
        assert _problem(refused) == (422, field or "default_branch")
    on = await api("group_admin", "PUT", api.settings, body, "1.0")
    assert on.headers["etag"] == '"1.1"'
    assert (on.json()["choice"], on.json()["active"]) == ("enabled", True)
    stale = await api("group_admin", "PUT", api.settings, {"enabled": False}, "1.0")
    assert _problem(stale) == (412, "1.1")
    off = await api("group_admin", "PUT", api.settings, {"enabled": False}, "1.1")
    assert (off.json()["choice"], off.json()["active"]) == ("excluded", False)


@pytest.mark.parametrize(("approval", "status"), [("off", 200), ("loosening_only", 202)])
async def test_a_release_is_done_or_asked_for(api: Api, approval: str, status: int) -> None:
    await api.register()
    with sync_session_scope() as session:
        organization = session.get(Organization, api.people.organization_id)
        assert organization is not None
        organization.policy_change_approval = approval
        session.commit()
    why = {"justification": "Checked by hand."}
    nothing = await api("group_admin", "POST", api.release, why)
    assert _problem(nothing) == (409, "no_evidence")
    add_evidence(api.project_id, "lib")
    await api.turn_on()
    assert _problem(await api("group_admin", "POST", api.release, why)) == (409, "matching_on")
    tag = (await api("group_admin", "GET", api.settings)).json()["etag"]
    await api("group_admin", "PUT", api.settings, {"enabled": False}, tag)
    empty = await api("group_admin", "POST", api.release, {"justification": " "})
    assert _problem(empty) == (422, "justification")

    done = await api("group_admin", "POST", api.release, why)
    assert done.status_code == status, done.text
    after = (await api("group_admin", "GET", api.settings)).json()
    if status == 200:
        assert done.json() == {"released": 1, "change_request_id": None}
        assert after["evidence"] == []
    else:
        asked = done.json()["change_request_id"]
        assert (done.json()["released"], after["release_request_id"]) == (0, asked)
        assert [e["component_count"] for e in after["evidence"]] == [1]
        again = await api("group_admin", "POST", api.release, why)
        assert _problem(again) == (409, "already_open")


async def test_an_api_key_is_not_taken_by_any_route(api: Api) -> None:
    """Whoever made it."""
    from core.db import _ensure_state
    from main import app

    await api.register()
    async with _ensure_state(app)() as session:
        # The fixture's session is closed: used again, its transaction would stay open.
        api.people.s = session
        _, api.tokens["key"] = await issue_api_key(
            session,
            await api.people.actor("super_admin"),
            name="ci",
            scope="team",
            team_id=api.people.team_id,
            project_id=None,
            permission_breadth="read_write",
        )
        await session.commit()
    gate = f"/v1/projects/{api.project_id}/gate-result"
    assert (await api("key", "GET", gate)).status_code == 200, "the key works"
    for method, path, body in (
        ("GET", ADMIN, None),
        ("PUT", ADMIN, REGISTRATION),
        ("DELETE", ADMIN, None),
        ("POST", f"{ADMIN}/test", None),
        ("GET", f"/v1/projects/{api.project_id}/source-match", None),
        ("GET", api.settings, None),
        ("PUT", api.settings, {"enabled": False}),
        ("POST", api.release, {"justification": "x"}),
    ):
        response = await api("key", method, path, body, "1.0")
        assert response.status_code == 401, (method, path, response.text)
    assert (await api("super_admin", "GET", ADMIN)).json()["etag"] == "1.1"
    assert (await api("group_admin", "GET", api.settings)).json()["etag"] == "1.0"
