# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``POST /v1/scans/{id}/post-pr-comment`` and ``PR_COMMENT_REPOSITORIES``.

The code host is a stand-in below the adapters, so what is asserted is what
would have been sent to it.
"""

from __future__ import annotations

import json
import types
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field

import httpx
import pytest
import pytest_asyncio
import structlog
from httpx import ASGITransport, AsyncClient
from sqlalchemy import update

from core.security import create_access_token
from models import Project
from models.auth import Group
from services.comment_repositories import ENV_VAR, warn_comment_repositories
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
)

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

REPO = {"github": "acme/app", "gitlab": "platform/team/app"}
GIT_URL = {
    "github": "https://github.com/acme/app.git",
    "gitlab": "https://gitlab.com/platform/team/app.git",
}


@dataclass
class _Forge:
    """Answers the note calls of both code hosts and keeps what was sent."""

    note_there: bool = False
    calls: list[str] = field(default_factory=list)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request.method)
        if request.method == "GET":
            from services.sca_comment import COMMENT_MARKER

            note = {"id": 5, "body": f"{COMMENT_MARKER}\nold", "html_url": "https://x.example/5"}
            # GitLab asks who the token is, to know its own notes.
            if request.url.path.endswith("/user"):
                return httpx.Response(200, json={"id": 1, "username": "bot"})
            note |= {"author": {"id": 1, "username": "bot"}, "user": {"login": "bot"}}
            return httpx.Response(200, json=[note] if self.note_there else [])
        return httpx.Response(200 if request.method != "POST" else 201, json={"id": 5})

    @property
    def writes(self) -> list[str]:
        return [method for method in self.calls if method != "GET"]


@dataclass
class _World:
    parent: uuid.UUID
    group: uuid.UUID
    other: uuid.UUID
    user_id: uuid.UUID
    outsider_id: uuid.UUID
    projects: dict[str, uuid.UUID]
    scans: dict[str, uuid.UUID]


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest_asyncio.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


def _sessions(client: AsyncClient):  # type: ignore[no-untyped-def]
    from core.db import _ensure_state

    return _ensure_state(client._transport.app)  # type: ignore[attr-defined]


@pytest_asyncio.fixture
async def world(client: AsyncClient) -> _World:
    async with _sessions(client)() as session:
        org = await make_organization(session)
        parent = await make_team(session, organization=org)
        group = await make_team(session, organization=org, parent=parent)
        other = await make_team(session, organization=org)
        user, outsider = await make_user(session), await make_user(session)
        for team in (group, other):
            await make_membership(session, user=user, team=team, role="developer")
        projects, scans = {}, {}
        for provider, git_url in GIT_URL.items():
            project = await make_project(session, team=group, git_url=git_url)
            scan = await make_scan(session, project=project, status="succeeded")
            projects[provider], scans[provider] = project.id, scan.id
        return _World(parent.id, group.id, other.id, user.id, outsider.id, projects, scans)


@pytest.fixture
def forge(monkeypatch: pytest.MonkeyPatch) -> _Forge:
    from services import sca_comment

    stand_in = _Forge()

    def _client(**_kwargs: object) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(stand_in))

    monkeypatch.setattr(sca_comment, "httpx", types.SimpleNamespace(AsyncClient=_client))
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setenv("GITLAB_TOKEN", "test-token")
    monkeypatch.delenv("GITLAB_API_BASE", raising=False)
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "true")
    return stand_in


async def _post(
    client: AsyncClient,
    world: _World,
    provider: str,
    *,
    user: uuid.UUID | None = None,
    **body: object,
) -> httpx.Response:
    token = create_access_token(subject=str(user or world.user_id), role=None)
    return await client.post(
        f"/v1/scans/{world.scans[provider]}/post-pr-comment",
        headers={"Authorization": f"Bearer {token}"},
        json={"provider": provider, "repo_full_name": REPO[provider], "pr_number": 7, **body},
    )


@pytest.mark.parametrize("provider", ["github", "gitlab"])
@pytest.mark.parametrize("note_there", [False, True], ids=["new", "edited"])
async def test_a_new_and_an_edited_comment_need_the_entry(
    client: AsyncClient,
    world: _World,
    forge: _Forge,
    monkeypatch: pytest.MonkeyPatch,
    provider: str,
    note_there: bool,
) -> None:
    forge.note_there = note_there
    entry = f"{provider}:{REPO[provider]}"
    for value in ("", f"{entry}={world.other}", f"{entry}={uuid.uuid4()}", f"{entry}=x"):
        monkeypatch.setenv(ENV_VAR, value)
        refused = await _post(client, world, provider)
        assert refused.status_code == 422, refused.text
        assert refused.headers["content-type"].startswith("application/problem+json")
        problem = refused.json()
        assert problem["title"] == "Repository Not Allowed"
        assert ENV_VAR in problem["detail"] and str(world.group) in problem["detail"]
        # The CI templates print the title and the reason, cut at 300 characters.
        assert len(f"{problem['title']}: {problem['detail']}") <= 300
    assert forge.calls == []

    for group in (world.group, world.parent, "*"):
        monkeypatch.setenv(ENV_VAR, f"{entry}={group}")
        posted = await _post(client, world, provider)
        assert posted.status_code == 200, posted.text
        assert posted.json()["status"] == ("updated" if note_there else "posted")
    edit = {"github": "PATCH", "gitlab": "PUT"}[provider]
    assert forge.writes == [edit if note_there else "POST"] * 3


async def test_who_may_post_is_answered_first_and_a_dry_run_needs_no_entry(
    client: AsyncClient, world: _World, forge: _Forge, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ENV_VAR, "")
    hidden = await _post(client, world, "github", user=world.outsider_id)
    assert hidden.status_code == 404, hidden.text
    assert ENV_VAR not in hidden.text
    rehearsal = await _post(client, world, "github", dry_run=True)
    assert rehearsal.status_code == 200, rehearsal.text
    assert forge.calls == []


async def test_the_entry_follows_the_group_the_project_is_in(
    client: AsyncClient, world: _World, forge: _Forge, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def statuses() -> list[int]:
        out = []
        for group in (world.group, world.parent, world.other):
            monkeypatch.setenv(ENV_VAR, f"github:acme={group}")
            out.append((await _post(client, world, "github")).status_code)
        return out

    assert await statuses() == [200, 200, 422]
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    assert await statuses() == [200, 422, 422]
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "true")

    async with _sessions(client)() as session:
        await session.execute(
            update(Project)
            .where(Project.id == world.projects["github"])
            .values(group_id=world.other)
        )
        await session.commit()
    assert await statuses() == [422, 422, 200]


async def test_a_group_that_moves_takes_the_entry_of_its_new_parent(
    client: AsyncClient, world: _World, forge: _Forge, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _sessions(client)() as session:
        group = await session.get_one(Group, world.group)
        group.parent_group_id = world.other
        await session.commit()
    for group_id, expected in ((world.parent, 422), (world.other, 200), (world.group, 200)):
        monkeypatch.setenv(ENV_VAR, f"github:acme={group_id}")
        assert (await _post(client, world, "github")).status_code == expected


@pytest.mark.parametrize(
    "repo", ["acme%2Fapp", "acme/app.git", "acme/app/", "acme-evil/app", "acme/app-two", "acme"]
)
async def test_another_spelling_of_the_repository_is_refused(
    client: AsyncClient,
    world: _World,
    forge: _Forge,
    monkeypatch: pytest.MonkeyPatch,
    repo: str,
) -> None:
    monkeypatch.setenv(ENV_VAR, "github:acme=*,github:acme-evil=*")
    refused = await _post(client, world, "github", repo_full_name=repo)
    assert refused.status_code == 422, refused.text
    assert forge.calls == []


async def test_letter_case_does_not_matter(
    client: AsyncClient, world: _World, forge: _Forge, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ENV_VAR, f"GitHub:ACME={str(world.group).upper()}")
    posted = await _post(client, world, "github", repo_full_name="Acme/App")
    assert posted.status_code == 200, posted.text


async def test_startup_names_the_entries_whose_group_is_not_there(
    client: AsyncClient, world: _World, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = uuid.uuid4()
    monkeypatch.setenv(
        ENV_VAR, f"github:a={world.group},github:b={missing},nonsense,github:c=*,github:d={missing}"
    )
    async with _sessions(client)() as session:
        warnings = await warn_comment_repositories(session)
    assert len(warnings) == 2
    assert "position 3 is ignored" in warnings[0]
    assert "position 2, 5" in warnings[1]
    assert str(missing) not in json.dumps(warnings)


async def test_the_application_logs_the_warnings_when_it_starts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import main

    missing = uuid.uuid4()
    monkeypatch.setenv(ENV_VAR, f"nonsense,github:acme={missing}")
    with structlog.testing.capture_logs() as logs:
        async with main.lifespan(main.app):
            pass
    details = [entry["detail"] for entry in logs if entry["event"] == "pr_comment_repositories"]
    assert any("position 1 is ignored" in detail for detail in details), details
    assert any("no group has the id" in detail for detail in details), details
    assert str(missing) not in json.dumps(details)
