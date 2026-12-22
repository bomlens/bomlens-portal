# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-14: pending statuses and forgery detection
(``services.commit_status_guard``, ``services.commit_status_hooks``,
``api.v1.webhooks.pending``) against real Postgres.

The code host is a fake GitLab (and GitHub) behind ``httpx.MockTransport``,
driven through the real adapters. It answers in the shapes recorded in 4-00
(``tests/fixtures/vcs/gitlab_api.json``) and keeps state the way 4-00 a
measured it: the newest status per name and pipeline is the one shown, a
same-state pending is refused with 400, and every status carries the
account that wrote it. The hook bodies are the 4-00 c recordings
(``tests/fixtures/vcs/pipeline_hooks.json``).

What this pins (rule 8: each defence on its own):

* a pipeline whose CI job never asks for a verdict keeps our pending, and
  the guard leaves our own pending alone;
* a success another account wrote under our name is overwritten (on a head
  verdict and on a pending), audited and told to the team admins;
* no pending over a verdict of ours, one pending per head, nothing for a
  project that does not post verdicts or is observe-only;
* the receivers: wrong token or signature and an unknown project or app get
  the same 401 without the body being parsed (GitLab: without it being
  read), a replayed delivery does nothing, an old event is ignored, a
  missing delivery id is refused, the rate limit and the switch;
* each switch works alone.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from core.crypto import encrypt_secret
from core.db import sync_session_scope
from integrations.vcs import GitHubAdapter, GitLabAdapter, VcsCredential
from models import (
    AuditLog,
    CommitStatusPending,
    GateVerdict,
    GateVerdictStatusName,
    GitHubAppCredential,
    GitHubAppInstallation,
    Membership,
    Notification,
    Project,
    WebhookDelivery,
)
from services import commit_status_guard as guard
from services import commit_status_hooks as hooks
from services import vcs_connection_service
from services.gate_verdict_posting import submit_verdict
from services.gate_verdict_reevaluation import HeadKey, Seams
from services.gate_verdict_service import reservation_key, status_name_of
from services.vcs_connection_service import PublisherTarget, ResolvedPublisher
from services.webhook_service import WebhookHeaderMissing, WebhookSignatureInvalid
from tests._db_required import migrate_to_head
from tests.integration._sca_verdict_world import World
from tests.integration.test_gate_verdict_endpoint import engine_of, policy

pytestmark = pytest.mark.integration

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "vcs"
GITLAB_API = json.loads((FIXTURES / "gitlab_api.json").read_text())
GITHUB_API = json.loads((FIXTURES / "github_api.json").read_text())
HOOKS = json.loads((FIXTURES / "pipeline_hooks.json").read_text())

TOKEN = "glpat-portal-token-value"
ATTACKER = "glpat-developer-token"
SECRET = "pipeline-hook-shared-secret"
APP_SECRET = "app-webhook-shared-secret"
REPO = "acme/app"
GIT_URL = "https://gitlab.example/acme/app.git"
MERGED = HOOKS["gitlab_pipeline_merged_results"]
SHA = MERGED["object_attributes"]["sha"]
PIPELINE = MERGED["object_attributes"]["id"]
PORTAL_USER = 42
DEVELOPER_USER = 99


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _env(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from core.config import COMMIT_STATUS_GUARD_TASK, GATE_VERDICT_REPOST_TASK
    from tasks.celery_app import celery_app

    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    monkeypatch.setenv("COMMIT_STATUS_PENDING_ENABLED", "true")
    monkeypatch.setenv("COMMIT_STATUS_FORGERY_CHECK_ENABLED", "true")
    monkeypatch.setitem(
        celery_app.conf.beat_schedule,
        "gate-verdict-repost",
        {"task": GATE_VERDICT_REPOST_TASK, "schedule": 60.0},
    )
    monkeypatch.setitem(
        celery_app.conf.beat_schedule,
        "commit-status-guard",
        {"task": COMMIT_STATUS_GUARD_TASK, "schedule": 60.0},
    )
    for name in ("GATE_CHECKS_ENABLED", "GATE_EPSS_THRESHOLD", "GATE_KEV_ENABLED"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    w = World(sync_session)
    w.s.execute(
        sa.update(Project)
        .where(Project.id == w.project.id)
        .values(
            git_url=GIT_URL,
            webhook_provider="gitlab",
            webhook_secret_encrypted=encrypt_secret(SECRET),
        )
    )
    w.s.commit()
    yield w
    sync_session.rollback()


def reserve(world: World) -> str:
    """The project posts verdicts: a live status name on its repository."""
    name = status_name_of(world.project.slug)
    world.s.add(
        GateVerdictStatusName(
            project_id=world.project.id,
            repository_key=reservation_key(GIT_URL, world.project.id),
            status_name=name,
        )
    )
    world.s.commit()
    return name


def admin_of(world: World) -> uuid.UUID:
    from models import User

    user = User(
        email=f"admin-{world.suffix.lower()}@example.com", hashed_password="x", full_name="Admin"
    )
    world.s.add(user)
    world.s.flush()
    world.s.add(Membership(user_id=user.id, team_id=world.group.id, role="group_admin"))
    world.s.commit()
    return user.id


# ---------------------------------------------------------------------------
# The fake hosts
# ---------------------------------------------------------------------------


@dataclass
class FakeGitLab:
    """Statuses as GitLab keeps them (4-00 a): shown is the newest per name
    and pipeline; a same-state pending or running by the same account is
    refused with 400 (another account's post is a status of its own)."""

    statuses: list[dict[str, Any]] = field(default_factory=list)
    posts: list[dict[str, Any]] = field(default_factory=list)
    lists: int = 0
    #: Pipelines of the project (id to commit), for the carry's check; a
    #: pipeline posted to is added there too.
    pipelines: dict[int, str] = field(default_factory=dict)
    pipeline_reads: int = 0
    users: dict[str, tuple[int, str]] = field(
        default_factory=lambda: {
            TOKEN: (PORTAL_USER, "portal-bot"),
            ATTACKER: (DEVELOPER_USER, "dev"),
        }
    )

    def shown(self, sha: str, name: str, pipeline_id: int | None) -> dict[str, Any] | None:
        found = [
            s
            for s in self.statuses
            if s["sha"] == sha
            and s["name"] == name
            and (pipeline_id is None or s["pipeline_id"] == pipeline_id)
        ]
        return found[-1] if found else None

    def add(self, token: str, sha: str, name: str, state: str, pipeline_id: int) -> dict[str, Any]:
        user_id, username = self.users[token]
        entry = {
            **GITLAB_API["post_status_201"],
            "id": 5712863 + len(self.statuses),
            "sha": sha,
            "status": state,
            "name": name,
            "pipeline_id": pipeline_id,
            "created_at": f"2026-12-20T00:{len(self.statuses) // 60:02d}:"
            f"{len(self.statuses) % 60:02d}.000Z",
            "author": {"id": user_id, "username": username, "state": "active"},
        }
        self.statuses.append(entry)
        return entry

    def cancel(self, pipeline_id: int) -> None:
        """The pipeline is cancelled (or auto-cancelled by a newer one):
        GitLab moves its waiting generic statuses to ``canceled`` and keeps
        their author, as recorded in 4-00 (``list_statuses_default``)."""
        recorded = GITLAB_API["list_statuses_default"][0]
        assert recorded["status"] == "canceled"
        for entry in self.statuses:
            if entry["pipeline_id"] == pipeline_id and entry["status"] in ("pending", "running"):
                entry["status"] = recorded["status"]
                entry["finished_at"] = recorded["finished_at"]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        token = request.headers["private-token"]
        path = request.url.raw_path.decode().split("?", 1)[0]
        if request.method == "POST" and "/statuses/" in path:
            sha = path.rsplit("/", 1)[1]
            body = json.loads(request.content)
            current = self.shown(sha, body["name"], body["pipeline_id"])
            if (
                current is not None
                and current["status"] == body["state"]
                and body["state"] in ("pending", "running")
                and current["author"]["id"] == self.users[token][0]
            ):
                return httpx.Response(400, json=GITLAB_API["same_state_400_pending"])
            self.posts.append({**body, "sha": sha, "token": token})
            self.pipelines.setdefault(body["pipeline_id"], sha)
            entry = self.add(token, sha, body["name"], body["state"], body["pipeline_id"])
            return httpx.Response(201, json=entry)
        if request.method == "GET" and "/pipelines/" in path:
            self.pipeline_reads += 1
            asked = int(path.rsplit("/", 1)[1])
            if asked not in self.pipelines:
                return httpx.Response(404, json={"message": "404 Not found"})
            return httpx.Response(
                200, json={"id": asked, "sha": self.pipelines[asked], "status": "running"}
            )
        if request.method == "GET" and path.endswith("/statuses"):
            self.lists += 1
            sha = path.split("/commits/", 1)[1].split("/", 1)[0]
            raw = request.url.params.get("pipeline_id")
            pipeline_id = int(raw) if raw else None
            newest: dict[tuple[str, int], dict[str, Any]] = {}
            for s in self.statuses:
                if s["sha"] == sha and (pipeline_id is None or s["pipeline_id"] == pipeline_id):
                    newest[(s["name"], s["pipeline_id"])] = s
            return httpx.Response(200, json=list(reversed(list(newest.values()))))
        return httpx.Response(404, json=GITLAB_API["pipeline_mismatch_404"])


@dataclass
class FakeGitHub:
    """Statuses as GitHub keeps them: every post is a row, listed newest
    first, the newest per context is the one shown; ``creator`` is the
    account."""

    statuses: list[dict[str, Any]] = field(default_factory=list)
    posts: list[dict[str, Any]] = field(default_factory=list)
    check_runs: list[dict[str, Any]] = field(default_factory=list)
    #: The app lacks the checks read permission: listing answers 403.
    check_runs_forbidden: bool = False
    users: dict[str, tuple[int, str]] = field(
        default_factory=lambda: {
            TOKEN: (7001, "portal-app[bot]"),
            ATTACKER: (DEVELOPER_USER, "dev"),
        }
    )

    def add(self, token: str, sha: str, context: str, state: str) -> dict[str, Any]:
        user_id, login = self.users[token]
        entry = {
            **GITHUB_API["post_status_201"],
            "id": len(self.statuses) + 1,
            "state": state,
            "context": context,
            "sha": sha,
            "created_at": f"2026-12-20T00:00:{len(self.statuses):02d}Z",
            "creator": {"login": login, "id": user_id, "type": "Bot" if token == TOKEN else "User"},
        }
        self.statuses.append(entry)
        return entry

    def __call__(self, request: httpx.Request) -> httpx.Response:
        token = request.headers["authorization"].removeprefix("Bearer ")
        path = request.url.path
        if request.method == "POST" and "/statuses/" in path:
            sha = path.rsplit("/", 1)[1]
            body = json.loads(request.content)
            self.posts.append({**body, "sha": sha})
            return httpx.Response(201, json=self.add(token, sha, body["context"], body["state"]))
        if request.method == "GET" and path.endswith("/statuses"):
            sha = path.split("/commits/", 1)[1].split("/", 1)[0]
            rows = [s for s in self.statuses if s["sha"] == sha]
            return httpx.Response(200, json=list(reversed(rows)))
        if request.method == "GET" and path.endswith("/check-runs") and self.check_runs_forbidden:
            return httpx.Response(403, json={"message": "Resource not accessible by integration"})
        if request.method == "GET" and path.endswith("/check-runs"):
            sha = path.split("/commits/", 1)[1].split("/", 1)[0]
            name = request.url.params.get("check_name")
            runs = [r for r in self.check_runs if r["head_sha"] == sha and r["name"] == name]
            return httpx.Response(200, json={"total_count": len(runs), "check_runs": runs})
        return httpx.Response(404, json={"message": "Not Found"})

    def add_check_run(self, sha: str, name: str, conclusion: str = "success") -> None:
        """A workflow job named like our status (the shape of GitHub's
        documented check run, reduced)."""
        self.check_runs.append(
            {
                "id": 4 + len(self.check_runs),
                "head_sha": sha,
                "name": name,
                "status": "completed",
                "conclusion": conclusion,
                "started_at": "2026-12-20T00:01:00Z",
                "html_url": "https://github.com/acme/app/runs/4",
                "app": {"id": 15368, "slug": "github-actions", "name": "GitHub Actions"},
            }
        )


def gitlab_target(token_user_id: str | None = str(PORTAL_USER)) -> Any:
    async def resolve(session: AsyncSession, project_id: uuid.UUID, **_: Any) -> PublisherTarget:
        return PublisherTarget.fixed(
            ResolvedPublisher(
                credential=VcsCredential(
                    host_kind="gitlab",
                    api_base_url="https://gitlab.example/api/v4",
                    token=TOKEN,
                    connection_id=uuid.UUID(int=4014),
                    token_user_id=token_user_id,
                ),
                repo_full_name=REPO,
                project_id=project_id,
            )
        )

    return resolve


def app_target(credential_id: uuid.UUID, repo: str = "Codertocat/Hello-World") -> Any:
    async def resolve(session: AsyncSession, project_id: uuid.UUID, **_: Any) -> PublisherTarget:
        return PublisherTarget.fixed(
            ResolvedPublisher(
                credential=VcsCredential(
                    host_kind="github",
                    api_base_url="https://api.github.com",
                    token=TOKEN,
                    source="app_installation",
                ),
                repo_full_name=repo,
                project_id=project_id,
                app_credential_id=credential_id,
            )
        )

    return resolve


@pytest.fixture
async def gitlab(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[tuple[FakeGitLab, Seams]]:
    host = FakeGitLab()
    resolver = gitlab_target()
    monkeypatch.setattr(vcs_connection_service, "resolve_status_target", resolver)
    async with httpx.AsyncClient(transport=httpx.MockTransport(host)) as http:
        yield (
            host,
            Seams(
                resolver=resolver,
                adapter_factory=lambda credential, **kw: GitLabAdapter(credential, **kw),
                http_client=http,
            ),
        )


def pendings(project_id: uuid.UUID) -> list[CommitStatusPending]:
    with sync_session_scope() as s:
        return list(
            s.execute(
                select(CommitStatusPending)
                .where(CommitStatusPending.project_id == project_id)
                .order_by(CommitStatusPending.created_at)
            ).scalars()
        )


def note_params(value: dict[str, Any] | None) -> dict[str, Any]:
    assert value is not None
    return value


def forgery_rows(target_id: uuid.UUID) -> list[AuditLog]:
    with sync_session_scope() as s:
        return list(
            s.execute(
                select(AuditLog).where(
                    AuditLog.action == guard.AUDIT_ACTION, AuditLog.target_id == str(target_id)
                )
            ).scalars()
        )


def notifications(user_id: uuid.UUID) -> list[Notification]:
    with sync_session_scope() as s:
        return list(
            s.execute(
                select(Notification).where(
                    Notification.user_id == user_id, Notification.kind == guard.NOTIFICATION_KIND
                )
            ).scalars()
        )


async def queue(
    db_factory: async_sessionmaker[Any], world: World, name: str, pipeline_id: int = PIPELINE
) -> uuid.UUID:
    async with db_factory() as session:
        pending_id = await guard.record_pending(
            session,
            project_id=world.project.id,
            commit_sha=SHA,
            status_name=name,
            pipeline_id=pipeline_id,
            source="gitlab_pipeline_hook",
        )
        await session.commit()
    assert pending_id is not None
    return pending_id


# ---------------------------------------------------------------------------
# Pending: the job removed
# ---------------------------------------------------------------------------


async def test_removing_the_job_leaves_pending(
    world: World, gitlab: tuple[FakeGitLab, Seams], db_factory: async_sessionmaker[Any]
) -> None:
    """The pipeline starts, our pending goes on; the CI job that would ask
    for a verdict was removed, so nothing replaces it, and the guard, which
    reads it every run, leaves our own pending alone."""
    host, seams = gitlab
    name = reserve(world)
    engine = engine_of(db_factory)
    pending_id = await queue(db_factory, world, name)

    result = await guard.post_pending(engine, pending_id, seams=seams)
    assert result.outcome == "posted"
    [post] = host.posts
    assert post["state"] == "pending" and post["pipeline_id"] == PIPELINE
    assert post["sha"] == SHA and post["name"] == name and "ref" not in post
    [row] = pendings(world.project.id)
    assert row.delivery_state == "posted" and row.poster_user_id == str(PORTAL_USER)

    for _ in range(2):
        assert await guard.check_pending(engine, pending_id, seams=seams) == "ours"
    shown = host.shown(SHA, name, PIPELINE)
    assert shown is not None and shown["status"] == "pending"
    assert shown["author"]["id"] == PORTAL_USER
    assert len(host.posts) == 1
    assert forgery_rows(pending_id) == []


async def test_no_pending_over_a_verdict_of_ours(
    world: World, gitlab: tuple[FakeGitLab, Seams], db_factory: async_sessionmaker[Any]
) -> None:
    """The verdict came first (the hook was late): the pending is skipped
    and the decided status stays."""
    host, seams = gitlab
    engine = engine_of(db_factory)
    submitted = await submit_verdict(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        pipeline_id=PIPELINE,
        resolver=seams.resolver,
        adapter_factory=seams.adapter_factory,
        http_client=seams.http_client,
    )
    decided = submitted.verdict.status_name
    pending_id = await queue(db_factory, world, decided)
    result = await guard.post_pending(engine, pending_id, seams=seams)
    assert (result.outcome, result.reason) == ("skipped", "verdict_exists")
    # No scan of the commit: the verdict is decided (failed, D4-4).
    assert [p["state"] for p in host.posts] == ["failed"]
    assert host.lists == 0


async def test_our_pending_already_shown_is_not_posted_again(
    world: World, gitlab: tuple[FakeGitLab, Seams], db_factory: async_sessionmaker[Any]
) -> None:
    """One pending per head: a second pipeline event finds the row; a row
    whose pending is already on the host posts nothing (our own post makes
    GitLab send the hook again, 4-00 c)."""
    host, seams = gitlab
    name = reserve(world)
    engine = engine_of(db_factory)
    pending_id = await queue(db_factory, world, name)
    async with db_factory() as session:
        again = await guard.record_pending(
            session,
            project_id=world.project.id,
            commit_sha=SHA,
            status_name=name,
            pipeline_id=PIPELINE,
            source="gitlab_pipeline_hook",
        )
        await session.commit()
    assert again is None
    host.add(TOKEN, SHA, name, "pending", PIPELINE)
    result = await guard.post_pending(engine, pending_id, seams=seams)
    assert (result.outcome, result.reason) == ("skipped", "status_on_host")
    assert host.posts == []


# ---------------------------------------------------------------------------
# Forgery
# ---------------------------------------------------------------------------


async def test_a_success_by_another_author_is_overwritten_and_audited(
    world: World, gitlab: tuple[FakeGitLab, Seams], db_factory: async_sessionmaker[Any]
) -> None:
    """A failing verdict is posted (no scan of the commit, D4-4); a
    developer posts ``success`` under our name on the same pipeline; the
    guard posts ours again, writes one audit row and tells the team
    admin."""
    host, seams = gitlab
    admin = admin_of(world)
    engine = engine_of(db_factory)
    submitted = await submit_verdict(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        pipeline_id=PIPELINE,
        resolver=seams.resolver,
        adapter_factory=seams.adapter_factory,
        http_client=seams.http_client,
    )
    verdict = submitted.verdict
    assert verdict.target_state == "failure"
    host.add(ATTACKER, SHA, verdict.status_name, "success", PIPELINE)

    key = HeadKey(world.project.id, SHA, verdict.status_name)
    assert await guard.check_head(engine, key, seams=seams) == "forged"
    shown = host.shown(SHA, verdict.status_name, PIPELINE)
    assert shown is not None
    assert (shown["status"], shown["author"]["id"]) == ("failed", PORTAL_USER)
    [audit] = forgery_rows(verdict.id)
    assert audit.target_table == "gate_verdicts" and audit.team_id == world.group.id
    assert audit.diff is not None and note_params(audit.diff)["forged_state"] == "success"
    assert audit.diff["forged_author_id"] == str(DEVELOPER_USER)
    assert audit.diff["reposted_state"] == "failure"
    [note] = notifications(admin)
    assert note.message_key == "commit_status_forged"
    params = note_params(note.params)
    assert params["author"] == "dev" and params["state"] == "success"
    assert notifications(world.member.id) == []
    # Ours again: the next read finds nothing to do.
    assert await guard.check_head(engine, key, seams=seams) == "ours"
    assert len(forgery_rows(verdict.id)) == 1


async def test_a_success_over_a_pending_is_overwritten_and_audited(
    world: World, gitlab: tuple[FakeGitLab, Seams], db_factory: async_sessionmaker[Any]
) -> None:
    """The job was removed and a developer posts ``success`` under our name
    to get past the pending: no verdict of ours exists, so it is not ours,
    and the pending goes back on."""
    host, seams = gitlab
    admin = admin_of(world)
    name = reserve(world)
    engine = engine_of(db_factory)
    pending_id = await queue(db_factory, world, name)
    await guard.post_pending(engine, pending_id, seams=seams)
    host.add(ATTACKER, SHA, name, "success", PIPELINE)

    assert await guard.check_pending(engine, pending_id, seams=seams) == "forged"
    shown = host.shown(SHA, name, PIPELINE)
    assert shown is not None and shown["status"] == "pending"
    assert shown["author"]["id"] == PORTAL_USER
    [audit] = forgery_rows(pending_id)
    assert audit.target_table == "commit_status_pendings"
    assert note_params(audit.diff)["forged_state"] == "success"
    assert len(notifications(admin)) == 1


async def test_a_status_written_before_our_pending_is_reported(
    world: World, gitlab: tuple[FakeGitLab, Seams], db_factory: async_sessionmaker[Any]
) -> None:
    """A success planted before the pending was posted: the pending goes
    over it and the forgery is reported."""
    host, seams = gitlab
    name = reserve(world)
    engine = engine_of(db_factory)
    pending_id = await queue(db_factory, world, name)
    host.add(ATTACKER, SHA, name, "success", PIPELINE)
    result = await guard.post_pending(engine, pending_id, seams=seams)
    assert result.outcome == "posted" and result.forged
    assert len(forgery_rows(pending_id)) == 1


async def test_a_head_of_an_unknown_account_is_compared_by_state(
    world: World, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """An app head posted before 4-14 recorded the bot (no poster, no
    connection account): a status in another state is replaced, a status in
    our state cannot be told apart and is left."""
    host = FakeGitHub()
    credential_id = uuid.uuid4()
    resolver = app_target(credential_id, REPO)
    monkeypatch.setattr(vcs_connection_service, "resolve_status_target", resolver)
    engine = engine_of(db_factory)
    async with httpx.AsyncClient(transport=httpx.MockTransport(host)) as http:
        seams = Seams(
            resolver=resolver,
            adapter_factory=lambda credential, **kw: GitHubAdapter(credential, **kw),
            http_client=http,
        )
        submitted = await submit_verdict(
            engine,
            project_id=world.project.id,
            commit_sha=SHA,
            resolver=resolver,
            adapter_factory=seams.adapter_factory,
            http_client=http,
        )
        verdict = submitted.verdict
        # The app's bot is recorded from the host's answer.
        assert submitted.delivery.author_id == "7001"
        with sync_session_scope() as s:
            s.execute(
                sa.update(GateVerdict)
                .where(GateVerdict.id == verdict.id)
                .values(delivery_poster_user_id=None)
            )
            s.commit()
        key = HeadKey(world.project.id, SHA, verdict.status_name)
        assert verdict.target_state == "failure"
        host.add(ATTACKER, SHA, verdict.status_name, "failure")
        assert await guard.check_head(engine, key, seams=seams) == "ours"
        host.add(ATTACKER, SHA, verdict.status_name, "success")
        assert await guard.check_head(engine, key, seams=seams) == "forged"
        assert host.statuses[-1]["state"] == "failure"
        assert host.statuses[-1]["creator"]["id"] == 7001


# ---------------------------------------------------------------------------
# Eligibility
# ---------------------------------------------------------------------------


async def test_a_project_that_never_posted_verdicts_gets_no_pending(
    world: World, gitlab: tuple[FakeGitLab, Seams], db_factory: async_sessionmaker[Any]
) -> None:
    async with db_factory() as session:
        project = await session.get(Project, world.project.id)
        assert project is not None
        result = await guard.pending_status_name(session, project, host_kind="gitlab")
    assert result == guard.PendingEligibility(None, "no_status_name")


async def test_an_observe_only_project_gets_no_pending(
    world: World, gitlab: tuple[FakeGitLab, Seams], db_factory: async_sessionmaker[Any]
) -> None:
    reserve(world)
    policy(world, "sca", enforcement_mode="observe")
    async with db_factory() as session:
        project = await session.get(Project, world.project.id)
        assert project is not None
        result = await guard.pending_status_name(session, project, host_kind="gitlab")
    assert result.reason == "observe_only"


async def test_a_project_on_another_host_gets_no_pending(
    world: World, gitlab: tuple[FakeGitLab, Seams], db_factory: async_sessionmaker[Any]
) -> None:
    name = reserve(world)
    async with db_factory() as session:
        project = await session.get(Project, world.project.id)
        assert project is not None
        assert (await guard.pending_status_name(session, project, host_kind="gitlab")) == (
            guard.PendingEligibility(name)
        )
        result = await guard.pending_status_name(session, project, host_kind="github")
    assert result.reason == "other_host"


# ---------------------------------------------------------------------------
# The GitLab receiver
# ---------------------------------------------------------------------------


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as http:
        yield http


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[uuid.UUID]:
    calls: list[uuid.UUID] = []
    monkeypatch.setattr(hooks, "send_pending_task", calls.append)
    return calls


def hook_body(**attributes: Any) -> bytes:
    payload = json.loads(json.dumps(MERGED))
    payload["object_attributes"]["created_at"] = datetime.now(tz=UTC).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )
    payload["object_attributes"].update(attributes)
    return json.dumps(payload).encode()


DELIVERY_HEADERS = {k: v for k, v in HOOKS["gitlab_delivery_headers"].items() if k[0] != "_"}


def gitlab_headers(token: str = SECRET, key: str | None = None) -> dict[str, str]:
    """A Pipeline Hook's headers as GitLab sends them: a fresh
    ``X-Gitlab-Webhook-UUID`` on every request, and ``Idempotency-Key`` (a
    fresh one, or ``key`` for a resend) as 17.4+ does."""
    return {
        **DELIVERY_HEADERS,
        "Content-Type": "application/json",
        "X-Gitlab-Token": token,
        "X-Gitlab-Webhook-UUID": str(uuid.uuid4()),
        "X-Gitlab-Event-UUID": str(uuid.uuid4()),
        "Idempotency-Key": key or str(uuid.uuid4()),
    }


def hook_url(project_id: uuid.UUID | str) -> str:
    return f"/v1/webhooks/gitlab/projects/{project_id}/pipeline"


def deliveries(project_id: uuid.UUID) -> list[WebhookDelivery]:
    with sync_session_scope() as s:
        return list(
            s.execute(
                select(WebhookDelivery).where(WebhookDelivery.project_id == project_id)
            ).scalars()
        )


async def test_a_pipeline_hook_queues_a_pending_on_the_pipeline_sha(
    world: World, client: AsyncClient, gitlab: Any, sent: list[uuid.UUID]
) -> None:
    """Merged results pipeline (4-00 c): the pending goes on
    ``object_attributes.sha`` (the merge commit) with ``object_attributes.id``;
    the hook's ``ref`` (the source branch) is not used."""
    name = reserve(world)
    response = await client.post(
        hook_url(world.project.id), content=hook_body(), headers=gitlab_headers()
    )
    assert response.status_code == 200, response.text
    assert response.json() == {"status": "queued", "reason": None}
    [row] = pendings(world.project.id)
    assert (row.commit_sha, row.pipeline_id, row.status_name) == (SHA, PIPELINE, name)
    assert row.source == "gitlab_pipeline_hook" and row.delivery_state == "queued"
    assert sent == [row.id]


async def test_a_wrong_token_is_refused_before_the_body_is_read(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """Defence alone: the token. The body is never read, so nothing in it
    is parsed; nothing is recorded."""
    reserve(world)
    read: list[bool] = []

    async def read_body() -> bytes:
        read.append(True)
        return hook_body()

    async with db_factory() as session:
        with pytest.raises(WebhookSignatureInvalid):
            await hooks.receive_gitlab_pipeline(
                session,
                project_ref=str(world.project.id),
                token="not-the-secret",
                event="Pipeline Hook",
                idempotency_key=str(uuid.uuid4()),
                read_body=read_body,
            )
    assert read == []
    assert deliveries(world.project.id) == []
    assert pendings(world.project.id) == []


async def test_an_unknown_project_answers_like_a_wrong_token(
    world: World, client: AsyncClient, gitlab: Any
) -> None:
    """Defence alone: existence. Unknown, malformed and secret-less ids get
    the same answer as a wrong token, and the token is not logged."""
    reserve(world)
    wrong = await client.post(
        hook_url(world.project.id), content=hook_body(), headers=gitlab_headers("nope")
    )
    answers = [wrong]
    for ref in (uuid.uuid4(), "not-a-uuid"):
        answers.append(
            await client.post(hook_url(ref), content=hook_body(), headers=gitlab_headers())
        )
    with sync_session_scope() as s:
        s.execute(
            sa.update(Project)
            .where(Project.id == world.project.id)
            .values(webhook_secret_encrypted=None)
        )
        s.commit()
    answers.append(
        await client.post(hook_url(world.project.id), content=hook_body(), headers=gitlab_headers())
    )
    assert {r.status_code for r in answers} == {401}
    assert len({r.json()["detail"] for r in answers}) == 1
    assert len({r.json()["title"] for r in answers}) == 1


async def test_a_replayed_delivery_does_nothing(
    world: World, client: AsyncClient, gitlab: Any, sent: list[uuid.UUID]
) -> None:
    """Defence alone: the delivery id. A resend keeps ``Idempotency-Key``
    (the documented header set) and gets a new ``X-Gitlab-Webhook-UUID``:
    it is a duplicate; the row and the send happen once."""
    reserve(world)
    key = str(uuid.uuid4())
    body = hook_body()
    first = await client.post(
        hook_url(world.project.id), content=body, headers=gitlab_headers(key=key)
    )
    again = await client.post(
        hook_url(world.project.id), content=body, headers=gitlab_headers(key=key)
    )
    assert first.json()["status"] == "queued"
    assert again.json() == {"status": "duplicate", "reason": None}
    assert len(pendings(world.project.id)) == 1 and len(sent) == 1


async def test_an_old_event_under_a_new_delivery_id_is_ignored(
    world: World, client: AsyncClient, gitlab: Any, sent: list[uuid.UUID]
) -> None:
    """Defence alone: the event's own time. A captured body sent again
    under a fresh id is older than a day and posts nothing."""
    reserve(world)
    old = (datetime.now(tz=UTC) - timedelta(hours=25)).strftime("%Y-%m-%d %H:%M:%S UTC")
    response = await client.post(
        hook_url(world.project.id), content=hook_body(created_at=old), headers=gitlab_headers()
    )
    assert response.json() == {"status": "ignored", "reason": "stale"}
    assert pendings(world.project.id) == [] and sent == []


async def test_without_a_key_the_delivery_is_named_by_pipeline_and_status(
    world: World, client: AsyncClient, gitlab: Any, sent: list[uuid.UUID]
) -> None:
    """A GitLab before 17.4 sends no ``Idempotency-Key``: the delivery is
    named by the pipeline and the status it announces. A resend of one
    status change is a duplicate although its ``X-Gitlab-Webhook-UUID`` is
    new; the next status change of the pipeline is a delivery of its own
    (the pending was already written, so it is ignored, not refused)."""
    reserve(world)

    def old_gitlab() -> dict[str, str]:
        headers = gitlab_headers()
        del headers["Idempotency-Key"], headers["X-Gitlab-Event-UUID"]
        return headers

    body = hook_body()
    first = await client.post(hook_url(world.project.id), content=body, headers=old_gitlab())
    again = await client.post(hook_url(world.project.id), content=body, headers=old_gitlab())
    running = await client.post(
        hook_url(world.project.id), content=hook_body(status="running"), headers=old_gitlab()
    )
    assert first.json()["status"] == "queued"
    assert again.json()["status"] == "duplicate"
    assert running.json() == {"status": "ignored", "reason": "pending_exists"}
    ids = sorted(d.delivery_id for d in deliveries(world.project.id))
    assert ids == sorted(
        [
            f"pipeline:{world.project.id.hex}:{PIPELINE}:pending",
            f"pipeline:{world.project.id.hex}:{PIPELINE}:running",
        ]
    )
    assert len(sent) == 1


def test_the_delivery_id_prefers_the_retry_key() -> None:
    """``Idempotency-Key`` (or ``webhook-id``) names the delivery when sent;
    ``X-Gitlab-Event-UUID`` only narrows the pipeline name; a malformed key
    is refused."""
    project_id = uuid.UUID(int=7)
    payload = json.loads(hook_body())
    key = DELIVERY_HEADERS["Idempotency-Key"]
    event = DELIVERY_HEADERS["X-Gitlab-Event-UUID"]
    assert hooks.gitlab_delivery_id(project_id, payload, key, event) == (
        f"pipeline:key:{project_id.hex}:{key}"
    )
    assert hooks.gitlab_delivery_id(project_id, payload, None, event) == (
        f"pipeline:{project_id.hex}:{PIPELINE}:pending:{event}"
    )
    assert hooks.gitlab_delivery_id(project_id, {"object_kind": "pipeline"}, None, None) is None
    with pytest.raises(WebhookHeaderMissing):
        hooks.gitlab_delivery_id(project_id, payload, "x" * 65, None)


async def test_a_hook_for_another_repository_is_ignored(
    world: World, client: AsyncClient, gitlab: Any
) -> None:
    reserve(world)
    payload = json.loads(hook_body())
    payload["project"]["git_http_url"] = "https://gitlab.example/other/app.git"
    response = await client.post(
        hook_url(world.project.id), content=json.dumps(payload).encode(), headers=gitlab_headers()
    )
    assert response.json() == {"status": "ignored", "reason": "other_repository"}


async def test_the_rate_limit_answers_429(
    world: World, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defence alone: the rate limit, even for requests that would be 401.
    The Pipeline Hook has its own budget (``PIPELINE_WEBHOOK_RATE_LIMIT``):
    a GitLab instance sends every project's status changes from one
    address, and the shared ``WEBHOOK_RATE_LIMIT`` does not apply to it."""
    monkeypatch.setenv("WEBHOOK_RATE_LIMIT", "1/minute")
    monkeypatch.setenv("PIPELINE_WEBHOOK_RATE_LIMIT", "2/minute")
    unknown = uuid.uuid4()
    seen = [
        (await client.post(hook_url(unknown), content=b"{}", headers=gitlab_headers())).status_code
        for _ in range(3)
    ]
    assert seen == [401, 401, 429]
    app = [
        (await client.post("/v1/webhooks/github-app", content=b"{}")).status_code for _ in range(2)
    ]
    assert app == [401, 429]


async def test_the_switch_off_hides_both_routes(
    world: World, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from main import app

    monkeypatch.setenv("COMMIT_STATUS_PENDING_ENABLED", "false")
    response = await client.post(
        hook_url(world.project.id), content=hook_body(), headers=gitlab_headers()
    )
    assert response.status_code == 404
    assert (await client.post("/v1/webhooks/github-app", content=b"{}")).status_code == 404
    paths = app.openapi()["paths"]
    assert "/v1/webhooks/github-app" not in paths
    monkeypatch.setenv("COMMIT_STATUS_PENDING_ENABLED", "true")
    assert "/v1/webhooks/github-app" in app.openapi()["paths"]


async def test_the_switch_needs_the_gate_verdicts_and_the_guard_beat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from core.config import commit_status_forgery_check_enabled, commit_status_pending_enabled
    from tasks.celery_app import celery_app

    assert commit_status_pending_enabled() and commit_status_forgery_check_enabled()
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "false")
    assert not commit_status_pending_enabled() and not commit_status_forgery_check_enabled()
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    schedule = {
        k: v
        for k, v in celery_app.conf.beat_schedule.items()
        if v.get("task") != "trustedoss.commit_status_guard"
    }
    monkeypatch.setattr(celery_app.conf, "beat_schedule", schedule)
    assert not commit_status_pending_enabled() and not commit_status_forgery_check_enabled()


# ---------------------------------------------------------------------------
# The app receiver
# ---------------------------------------------------------------------------


@pytest.fixture
def app_world(world: World, monkeypatch: pytest.MonkeyPatch) -> tuple[World, uuid.UUID]:
    """The project served by an app installation that posts statuses."""
    app_id = str(900000 + int(world.suffix[:4], 16))
    credential = GitHubAppCredential(
        team_id=world.group.id,
        app_id=app_id,
        private_key_encrypted=encrypt_secret("unused in these tests"),
        webhook_secret_encrypted=encrypt_secret(APP_SECRET),
    )
    world.s.add(credential)
    world.s.flush()
    world.s.add(
        GitHubAppInstallation(
            credential_id=credential.id,
            installation_id=str(HOOKS["github_pull_request_synchronize"]["installation"]["id"]),
            repository_full_name="Codertocat/Hello-World",
            project_id=world.project.id,
        )
    )
    world.s.execute(
        sa.update(Project)
        .where(Project.id == world.project.id)
        .values(git_url="https://github.com/Codertocat/Hello-World.git", webhook_provider="github")
    )
    world.s.commit()
    world.s.add(
        GateVerdictStatusName(
            project_id=world.project.id,
            repository_key=reservation_key(
                "https://github.com/Codertocat/Hello-World.git", world.project.id
            ),
            status_name=status_name_of(world.project.slug),
        )
    )
    world.s.commit()
    monkeypatch.setattr(vcs_connection_service, "resolve_status_target", app_target(credential.id))
    world.app_id = app_id  # type: ignore[attr-defined]
    return world, credential.id


def app_body(**pull: Any) -> bytes:
    payload = json.loads(json.dumps(HOOKS["github_pull_request_synchronize"]))
    payload["pull_request"]["updated_at"] = datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload["pull_request"].update(pull)
    return json.dumps(payload).encode()


def app_headers(app_id: str, body: bytes, secret: str = APP_SECRET, **extra: str) -> dict[str, str]:
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return {
        "Content-Type": "application/json",
        "X-Hub-Signature-256": f"sha256={digest}",
        "X-GitHub-Hook-Installation-Target-Type": "integration",
        "X-GitHub-Hook-Installation-Target-ID": app_id,
        "X-GitHub-Event": "pull_request",
        "X-GitHub-Delivery": str(uuid.uuid4()),
        **extra,
    }


async def test_an_app_pull_request_queues_a_pending_on_the_head(
    app_world: tuple[World, uuid.UUID], client: AsyncClient, sent: list[uuid.UUID]
) -> None:
    world, _ = app_world
    body = app_body()
    response = await client.post(
        "/v1/webhooks/github-app",
        content=body,
        headers=app_headers(world.app_id, body),  # type: ignore[attr-defined]
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "queued"
    [row] = pendings(world.project.id)
    head = HOOKS["github_pull_request_synchronize"]["pull_request"]["head"]["sha"]
    assert (row.commit_sha, row.pipeline_id, row.source) == (head, None, "github_pull_request")
    assert sent == [row.id]


async def test_an_app_event_with_a_bad_signature_or_unknown_app_is_401(
    app_world: tuple[World, uuid.UUID], client: AsyncClient, sent: list[uuid.UUID]
) -> None:
    """Defences alone: the signature, and existence of the app."""
    world, _ = app_world
    body = app_body()
    app_id = world.app_id  # type: ignore[attr-defined]
    forged = await client.post(
        "/v1/webhooks/github-app", content=body, headers=app_headers(app_id, body, "guess")
    )
    unknown = await client.post(
        "/v1/webhooks/github-app", content=body, headers=app_headers("1", body)
    )
    tampered = await client.post(
        "/v1/webhooks/github-app",
        content=body.replace(b"synchronize", b"reopened"),
        headers=app_headers(app_id, body),
    )
    assert [r.status_code for r in (forged, unknown, tampered)] == [401, 401, 401]
    assert len({r.json()["detail"] for r in (forged, unknown, tampered)}) == 1
    assert pendings(world.project.id) == [] and sent == []


async def test_an_app_event_replayed_is_a_duplicate(
    app_world: tuple[World, uuid.UUID], client: AsyncClient, sent: list[uuid.UUID]
) -> None:
    world, _ = app_world
    body = app_body()
    headers = app_headers(world.app_id, body)  # type: ignore[attr-defined]
    first = await client.post("/v1/webhooks/github-app", content=body, headers=headers)
    again = await client.post("/v1/webhooks/github-app", content=body, headers=headers)
    assert (first.json()["status"], again.json()["status"]) == ("queued", "duplicate")
    assert len(sent) == 1


async def test_an_app_event_of_another_action_is_ignored(
    app_world: tuple[World, uuid.UUID], client: AsyncClient, sent: list[uuid.UUID]
) -> None:
    world, _ = app_world
    payload = json.loads(app_body())
    payload["action"] = "labeled"
    body = json.dumps(payload).encode()
    response = await client.post(
        "/v1/webhooks/github-app",
        content=body,
        headers=app_headers(world.app_id, body),  # type: ignore[attr-defined]
    )
    assert response.json() == {"status": "ignored", "reason": "not_a_pull_request_update"}
    assert sent == []


# ---------------------------------------------------------------------------
# Each switch alone
# ---------------------------------------------------------------------------


async def test_the_forgery_switch_alone_checks_but_posts_no_owed_pending(
    world: World,
    gitlab: tuple[FakeGitLab, Seams],
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host, seams = gitlab
    name = reserve(world)
    engine = engine_of(db_factory)
    owed = await queue(db_factory, world, name, pipeline_id=PIPELINE + 1)
    posted = await queue(db_factory, world, name)
    await guard.post_pending(engine, posted, seams=seams)
    host.add(ATTACKER, SHA, name, "success", PIPELINE)
    only_this_project(world)

    monkeypatch.setenv("COMMIT_STATUS_PENDING_ENABLED", "false")
    summary = await guard.run_guard(engine, seams=seams)
    assert summary.forged == 1 and summary.pendings_posted == 0
    assert {r.id: r.delivery_state for r in pendings(world.project.id)}[owed] == "queued"


async def test_the_pending_switch_alone_posts_owed_pendings_and_checks_nothing(
    world: World,
    gitlab: tuple[FakeGitLab, Seams],
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host, seams = gitlab
    name = reserve(world)
    engine = engine_of(db_factory)
    owed = await queue(db_factory, world, name)
    only_this_project(world)

    monkeypatch.setenv("COMMIT_STATUS_FORGERY_CHECK_ENABLED", "false")
    summary = await guard.run_guard(engine, seams=seams)
    assert summary.pendings_posted == 1 and summary.checked == 0
    host.add(ATTACKER, SHA, name, "success", PIPELINE)
    summary = await guard.run_guard(engine, seams=seams)
    assert summary.checked == 0 and forgery_rows(owed) == []


def only_this_project(world: World) -> None:
    """Close every other test's rows (the beat run is global)."""
    old = datetime.now(tz=UTC) - timedelta(days=400)
    world.s.execute(
        sa.update(CommitStatusPending)
        .where(CommitStatusPending.project_id != world.project.id)
        .values(created_at=old)
    )
    world.s.execute(
        sa.update(GateVerdict)
        .where(GateVerdict.project_id != world.project.id, GateVerdict.is_head.is_(True))
        .values(created_at=old)
    )
    world.s.commit()


async def test_a_failed_post_is_tried_again_by_the_beat(
    world: World,
    gitlab: tuple[FakeGitLab, Seams],
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The host refused the first try: the row is ``failed`` and the beat
    posts it once its wait has passed."""
    host, seams = gitlab
    name = reserve(world)
    engine = engine_of(db_factory)
    pending_id = await queue(db_factory, world, name)
    only_this_project(world)

    def down(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    async with httpx.AsyncClient(transport=httpx.MockTransport(down)) as broken:
        failing = Seams(seams.resolver, seams.adapter_factory, broken)
        result = await guard.post_pending(engine, pending_id, seams=failing)
    assert result.outcome == "failed"
    assert (await guard.run_guard(engine, seams=seams)).pendings_posted == 0
    with sync_session_scope() as s:
        s.execute(
            sa.update(CommitStatusPending)
            .where(CommitStatusPending.id == pending_id)
            .values(attempted_at=datetime.now(tz=UTC) - timedelta(hours=1))
        )
        s.commit()
    assert (await guard.run_guard(engine, seams=seams)).pendings_posted == 1
    assert [p["state"] for p in host.posts] == ["pending"]


async def test_a_bad_token_or_signature_wins_over_a_body_that_does_not_parse(
    app_world: tuple[World, uuid.UUID], client: AsyncClient
) -> None:
    """Verification comes before parsing on both receivers: a broken body
    with a bad token or signature is 401, not 400."""
    world, _ = app_world
    with sync_session_scope() as s:
        s.execute(
            sa.update(Project)
            .where(Project.id == world.project.id)
            .values(webhook_provider="gitlab", git_url=GIT_URL)
        )
        s.commit()
    broken = b"{not json"
    gitlab_answer = await client.post(
        hook_url(world.project.id), content=broken, headers=gitlab_headers("nope")
    )
    app_answer = await client.post(
        "/v1/webhooks/github-app",
        content=broken,
        headers=app_headers(world.app_id, b"other", APP_SECRET),  # type: ignore[attr-defined]
    )
    assert (gitlab_answer.status_code, app_answer.status_code) == (401, 401)
    signed = await client.post(
        "/v1/webhooks/github-app",
        content=broken,
        headers=app_headers(world.app_id, broken),  # type: ignore[attr-defined]
    )
    assert signed.status_code == 400


def test_both_tasks_carry_the_gate_verdict_time_limits() -> None:
    """The pending post and the guard run under the gate verdict pair, not
    the default 45 minutes, and the guard is in the default beat."""
    import tasks.commit_status_guard  # noqa: F401 - registers both tasks
    from core.config import COMMIT_STATUS_GUARD_TASK, COMMIT_STATUS_PENDING_TASK
    from tasks.celery_app import (
        COMMIT_STATUS_GUARD_BEAT_ENTRY_NAME,
        GATE_VERDICT_TASK_TIME_LIMITS,
        celery_app,
    )

    for name in (COMMIT_STATUS_PENDING_TASK, COMMIT_STATUS_GUARD_TASK):
        task = celery_app.tasks[name]
        assert task.time_limit == GATE_VERDICT_TASK_TIME_LIMITS["time_limit"]
        assert task.soft_time_limit == GATE_VERDICT_TASK_TIME_LIMITS["soft_time_limit"]
    entry = celery_app.conf.beat_schedule[COMMIT_STATUS_GUARD_BEAT_ENTRY_NAME]
    assert entry["task"] == COMMIT_STATUS_GUARD_TASK


# ---------------------------------------------------------------------------
# Review fixes (PR #880)
# ---------------------------------------------------------------------------


def receipts(project_id: uuid.UUID) -> dict[str, datetime]:
    from models import CommitStatusHookReceipt

    with sync_session_scope() as s:
        return {
            r.source: r.received_at
            for r in s.execute(
                select(CommitStatusHookReceipt).where(
                    CommitStatusHookReceipt.project_id == project_id
                )
            ).scalars()
        }


async def test_a_verified_delivery_stamps_the_receipt_and_a_refused_one_does_not(
    world: World, client: AsyncClient, gitlab: Any
) -> None:
    """Item 8: the last verified delivery per project is recorded, so an
    admin can see when GitLab stopped sending (it disables a webhook that
    keeps failing). A wrong token stamps nothing."""
    reserve(world)
    await client.post(hook_url(world.project.id), content=hook_body(), headers=gitlab_headers("x"))
    assert receipts(world.project.id) == {}
    await client.post(hook_url(world.project.id), content=hook_body(), headers=gitlab_headers())
    first = receipts(world.project.id)["gitlab_pipeline_hook"]
    await client.post(
        hook_url(world.project.id), content=hook_body(status="running"), headers=gitlab_headers()
    )
    assert receipts(world.project.id)["gitlab_pipeline_hook"] >= first


async def test_a_retry_after_the_policy_turned_observe_posts_nothing(
    world: World,
    gitlab: tuple[FakeGitLab, Seams],
    db_factory: async_sessionmaker[Any],
) -> None:
    """Item 1: the first post failed; an admin then set every gate to
    observe. The retry judges the project again and posts nothing."""
    host, seams = gitlab
    name = reserve(world)
    engine = engine_of(db_factory)
    pending_id = await queue(db_factory, world, name)

    def down(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    async with httpx.AsyncClient(transport=httpx.MockTransport(down)) as broken:
        failing = Seams(seams.resolver, seams.adapter_factory, broken)
        assert (await guard.post_pending(engine, pending_id, seams=failing)).outcome == "failed"
    policy(world, "sca", enforcement_mode="observe")
    result = await guard.post_pending(engine, pending_id, seams=seams)
    assert (result.outcome, result.reason) == ("skipped", "observe_only")
    assert host.posts == [] and host.lists == 0
    [row] = pendings(world.project.id)
    assert (row.delivery_state, row.delivery_reason) == ("skipped", "observe_only")


async def test_our_pending_cancelled_with_its_pipeline_is_not_a_forgery(
    world: World,
    gitlab: tuple[FakeGitLab, Seams],
    db_factory: async_sessionmaker[Any],
) -> None:
    """Item 2: GitLab cancels the pending statuses of a cancelled (or
    auto-cancelled) pipeline and keeps their author (4-00 recording). Our
    own cancelled pending is left, the row is closed, nothing is reported
    or posted onto the dead pipeline; a retry of the row does the same."""
    host, seams = gitlab
    admin = admin_of(world)
    name = reserve(world)
    engine = engine_of(db_factory)
    pending_id = await queue(db_factory, world, name)
    await guard.post_pending(engine, pending_id, seams=seams)
    host.cancel(PIPELINE)

    assert await guard.check_pending(engine, pending_id, seams=seams) == "canceled"
    assert len(host.posts) == 1
    [row] = pendings(world.project.id)
    assert (row.delivery_state, row.delivery_reason) == ("skipped", "status_canceled")
    assert forgery_rows(pending_id) == [] and notifications(admin) == []

    retry = await queue(db_factory, world, name, pipeline_id=PIPELINE + 5)
    host.add(TOKEN, SHA, name, "pending", PIPELINE + 5)
    host.cancel(PIPELINE + 5)
    result = await guard.post_pending(engine, retry, seams=seams)
    assert (result.outcome, result.reason) == ("skipped", "status_canceled")
    assert len(host.posts) == 1 and forgery_rows(retry) == []


async def test_a_pending_another_account_posted_first_is_replaced_and_watched(
    world: World,
    gitlab: tuple[FakeGitLab, Seams],
    db_factory: async_sessionmaker[Any],
) -> None:
    """Item 6 (GitLab): a developer posts a pending under our name before
    ours. It is not ours: ours goes over it and it is reported. Later the
    developer turns theirs to success: the check catches it."""
    host, seams = gitlab
    name = reserve(world)
    engine = engine_of(db_factory)
    pending_id = await queue(db_factory, world, name)
    host.add(ATTACKER, SHA, name, "pending", PIPELINE)

    result = await guard.post_pending(engine, pending_id, seams=seams)
    assert result.outcome == "posted" and result.forged
    assert [p["token"] for p in host.posts] == [TOKEN]
    assert len(forgery_rows(pending_id)) == 1

    host.add(ATTACKER, SHA, name, "success", PIPELINE)
    assert await guard.check_pending(engine, pending_id, seams=seams) == "forged"
    shown = host.shown(SHA, name, PIPELINE)
    assert shown is not None and shown["author"]["id"] == PORTAL_USER


async def test_our_own_pending_found_on_the_host_is_still_checked(
    world: World,
    gitlab: tuple[FakeGitLab, Seams],
    db_factory: async_sessionmaker[Any],
) -> None:
    """Item 6: a row skipped because our own pending was already shown
    (``status_on_host``) stays in the beat's checks, so a later forged
    success on that commit is found."""
    host, seams = gitlab
    name = reserve(world)
    engine = engine_of(db_factory)
    pending_id = await queue(db_factory, world, name)
    host.add(TOKEN, SHA, name, "pending", PIPELINE)
    result = await guard.post_pending(engine, pending_id, seams=seams)
    assert (result.outcome, result.reason) == ("skipped", "status_on_host")
    [row] = pendings(world.project.id)
    assert row.poster_user_id == str(PORTAL_USER)
    only_this_project(world)

    host.add(ATTACKER, SHA, name, "success", PIPELINE)
    summary = await guard.run_guard(engine, seams=seams)
    assert summary.forged == 1
    assert len(forgery_rows(pending_id)) == 1


@pytest.fixture
async def github(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[tuple[FakeGitHub, Seams, uuid.UUID]]:
    """An app installation target whose credential's slug names the bot."""
    host = FakeGitHub()
    credential = GitHubAppCredential(
        team_id=world.group.id,
        app_id=str(800000 + int(world.suffix[:4], 16)),
        app_slug="portal-app",
        private_key_encrypted=encrypt_secret("unused in these tests"),
    )
    world.s.add(credential)
    world.s.commit()
    resolver = app_target(credential.id, REPO)
    monkeypatch.setattr(vcs_connection_service, "resolve_status_target", resolver)
    async with httpx.AsyncClient(transport=httpx.MockTransport(host)) as http:
        yield (
            host,
            Seams(
                resolver=resolver,
                adapter_factory=lambda credential, **kw: GitHubAdapter(credential, **kw),
                http_client=http,
            ),
            credential.id,
        )


async def test_a_pending_another_account_posted_first_is_replaced_on_the_app_host(
    world: World,
    github: tuple[FakeGitHub, Seams, uuid.UUID],
    db_factory: async_sessionmaker[Any],
) -> None:
    """Item 6 (app installation): before any post of ours the bot's id is
    not known; its login (``<slug>[bot]``) tells ours from another
    account's pending, which is replaced and reported."""
    host, seams, _ = github
    name = reserve(world)
    engine = engine_of(db_factory)
    async with db_factory() as session:
        pending_id = await guard.record_pending(
            session,
            project_id=world.project.id,
            commit_sha=SHA,
            status_name=name,
            pipeline_id=None,
            source="github_pull_request",
        )
        await session.commit()
    assert pending_id is not None
    host.add(ATTACKER, SHA, name, "pending")
    result = await guard.post_pending(engine, pending_id, seams=seams)
    assert result.outcome == "posted" and result.forged
    assert host.statuses[-1]["creator"]["id"] == 7001
    [row] = pendings(world.project.id)
    assert row.poster_user_id == "7001"

    host.add(TOKEN, SHA, name, "pending")
    assert await guard.check_pending(engine, pending_id, seams=seams) == "ours"


async def test_a_check_run_named_like_our_status_is_reported(
    world: World,
    github: tuple[FakeGitHub, Seams, uuid.UUID],
    db_factory: async_sessionmaker[Any],
) -> None:
    """Item 3: a required check matches by name across statuses and check
    runs. A workflow job named like our status is never ours: reported
    (kind ``check_run``) although our own status is in place."""
    host, seams, _ = github
    admin = admin_of(world)
    engine = engine_of(db_factory)
    submitted = await submit_verdict(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        resolver=seams.resolver,
        adapter_factory=seams.adapter_factory,
        http_client=seams.http_client,
    )
    verdict = submitted.verdict
    key = HeadKey(world.project.id, SHA, verdict.status_name)
    assert await guard.check_head(engine, key, seams=seams) == "ours"
    host.add_check_run(SHA, verdict.status_name)
    posts = len(host.posts)

    assert await guard.check_head(engine, key, seams=seams) == "forged"
    [audit] = forgery_rows(verdict.id)
    diff = note_params(audit.diff)
    assert diff["forged_kind"] == "check_run"
    assert diff["forged_author_username"] == "github-actions"
    assert diff["forged_state"] == "success"
    assert len(host.posts) == posts
    assert len(notifications(admin)) == 1


async def test_a_repeated_forgery_is_reposted_but_reported_once_an_hour(
    world: World,
    gitlab: tuple[FakeGitLab, Seams],
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Item 4: the same account forging the same row again is reposted over
    every time, written to the audit log and told once per hour."""
    host, seams = gitlab
    admin = admin_of(world)
    engine = engine_of(db_factory)
    submitted = await submit_verdict(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        pipeline_id=PIPELINE,
        resolver=seams.resolver,
        adapter_factory=seams.adapter_factory,
        http_client=seams.http_client,
    )
    verdict = submitted.verdict
    key = HeadKey(world.project.id, SHA, verdict.status_name)
    for _ in range(2):
        host.add(ATTACKER, SHA, verdict.status_name, "success", PIPELINE)
        assert await guard.check_head(engine, key, seams=seams) == "forged"
    assert [p["state"] for p in host.posts] == ["failed", "failed", "failed"]
    assert len(forgery_rows(verdict.id)) == 1
    assert len(notifications(admin)) == 1

    # Past the window (audit rows cannot be aged: they are immutable).
    monkeypatch.setattr(guard, "REPORT_WINDOW", timedelta(0))
    host.add(ATTACKER, SHA, verdict.status_name, "success", PIPELINE)
    assert await guard.check_head(engine, key, seams=seams) == "forged"
    assert len(forgery_rows(verdict.id)) == 2


async def test_a_newer_pipeline_of_a_judged_commit_gets_the_verdict(
    world: World,
    gitlab: tuple[FakeGitLab, Seams],
    db_factory: async_sessionmaker[Any],
) -> None:
    """Item 9: a verdict was posted on pipeline A; the commit runs again in
    pipeline B (run again, or with rules that skip the verdict job). The
    merge request reads B's statuses only, so without more the verdict is
    not among them and the gate is bypassed. The verdict is posted on B and
    the head follows B; a late hook of an older pipeline changes nothing."""
    host, seams = gitlab
    engine = engine_of(db_factory)
    submitted = await submit_verdict(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        pipeline_id=PIPELINE,
        resolver=seams.resolver,
        adapter_factory=seams.adapter_factory,
        http_client=seams.http_client,
    )
    name = submitted.verdict.status_name
    host.pipelines[PIPELINE + 10] = SHA
    newer = await queue(db_factory, world, name, pipeline_id=PIPELINE + 10)

    result = await guard.post_pending(engine, newer, seams=seams)
    assert (result.outcome, result.reason) == ("skipped", "verdict_carried")
    assert [(p["state"], p["pipeline_id"]) for p in host.posts] == [
        ("failed", PIPELINE),
        ("failed", PIPELINE + 10),
    ]
    with sync_session_scope() as s:
        head = s.get(GateVerdict, submitted.verdict.id)
        assert head is not None
        assert (head.delivery_pipeline_id, head.delivery_state) == (PIPELINE + 10, "posted")

    older = await queue(db_factory, world, name, pipeline_id=PIPELINE - 1)
    result = await guard.post_pending(engine, older, seams=seams)
    assert (result.outcome, result.reason) == ("skipped", "verdict_exists")
    assert len(host.posts) == 2


async def test_an_app_event_resent_under_a_new_id_writes_nothing(
    app_world: tuple[World, uuid.UUID], client: AsyncClient, sent: list[uuid.UUID]
) -> None:
    """Item 10: the same pull request update under a new delivery id gets
    past the delivery record, and the unique index keeps it to one row."""
    world, _ = app_world
    body = app_body()
    first = await client.post(
        "/v1/webhooks/github-app",
        content=body,
        headers=app_headers(world.app_id, body),  # type: ignore[attr-defined]
    )
    again = await client.post(
        "/v1/webhooks/github-app",
        content=body,
        headers=app_headers(world.app_id, body),  # type: ignore[attr-defined]
    )
    assert first.json()["status"] == "queued"
    assert again.json()["status"] == "ignored"
    assert len(pendings(world.project.id)) == 1 and len(sent) == 1
    assert "github_pull_request" in receipts(world.project.id)


# ---------------------------------------------------------------------------
# Verification follow-ups (PR #880)
# ---------------------------------------------------------------------------


async def _judged(
    world: World, seams: Seams, db_factory: async_sessionmaker[Any]
) -> tuple[Any, str]:
    engine = engine_of(db_factory)
    submitted = await submit_verdict(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        pipeline_id=PIPELINE,
        resolver=seams.resolver,
        adapter_factory=seams.adapter_factory,
        http_client=seams.http_client,
    )
    return engine, submitted.verdict.status_name


def head_pipeline(verdict_name: str, world: World) -> int | None:
    with sync_session_scope() as s:
        return s.scalar(
            select(GateVerdict.delivery_pipeline_id).where(
                GateVerdict.project_id == world.project.id,
                GateVerdict.status_name == verdict_name,
                GateVerdict.is_head.is_(True),
            )
        )


async def test_a_made_up_pipeline_id_is_not_carried(
    world: World,
    gitlab: tuple[FakeGitLab, Seams],
    db_factory: async_sessionmaker[Any],
) -> None:
    """Follow-up 1: the hook body's pipeline id is checked on the host
    before the head moves. An id the host does not know (2^62), or a
    pipeline of another commit, is refused (``pipeline_mismatch``) and the
    head stays, so a real newer pipeline is still carried later."""
    host, seams = gitlab
    engine, name = await _judged(world, seams, db_factory)
    forged = await queue(db_factory, world, name, pipeline_id=2**62)
    result = await guard.post_pending(engine, forged, seams=seams)
    assert (result.outcome, result.reason) == ("skipped", "pipeline_mismatch")
    host.pipelines[PIPELINE + 3] = "f" * 40
    other = await queue(db_factory, world, name, pipeline_id=PIPELINE + 3)
    result = await guard.post_pending(engine, other, seams=seams)
    assert (result.outcome, result.reason) == ("skipped", "pipeline_mismatch")
    assert head_pipeline(name, world) == PIPELINE
    assert len(host.posts) == 1

    host.pipelines[PIPELINE + 7] = SHA
    real = await queue(db_factory, world, name, pipeline_id=PIPELINE + 7)
    result = await guard.post_pending(engine, real, seams=seams)
    assert (result.outcome, result.reason) == ("skipped", "verdict_carried")
    assert head_pipeline(name, world) == PIPELINE + 7


async def test_no_carry_once_the_project_is_observe_only(
    world: World,
    gitlab: tuple[FakeGitLab, Seams],
    db_factory: async_sessionmaker[Any],
) -> None:
    """Follow-up 1: the carry judges the project again first; an admin who
    set every gate to observe stops it before the host is asked."""
    host, seams = gitlab
    engine, name = await _judged(world, seams, db_factory)
    policy(world, "sca", enforcement_mode="observe")
    host.pipelines[PIPELINE + 7] = SHA
    newer = await queue(db_factory, world, name, pipeline_id=PIPELINE + 7)
    result = await guard.post_pending(engine, newer, seams=seams)
    assert (result.outcome, result.reason) == ("skipped", "observe_only")
    assert host.pipeline_reads == 0 and len(host.posts) == 1
    assert head_pipeline(name, world) == PIPELINE


async def test_a_pending_no_longer_owed_is_closed_by_the_check(
    world: World,
    gitlab: tuple[FakeGitLab, Seams],
    db_factory: async_sessionmaker[Any],
) -> None:
    """Follow-up 2: the check refuses a pending no longer owed and closes
    its row, so the beat stops reading it."""
    host, seams = gitlab
    name = reserve(world)
    engine = engine_of(db_factory)
    pending_id = await queue(db_factory, world, name)
    await guard.post_pending(engine, pending_id, seams=seams)
    policy(world, "sca", enforcement_mode="observe")
    assert await guard.check_pending(engine, pending_id, seams=seams) == "skipped"
    [row] = pendings(world.project.id)
    assert (row.delivery_state, row.delivery_reason) == ("skipped", "observe_only")
    only_this_project(world)
    async with db_factory() as session:
        listed = await guard.pendings_to_check(session, now=datetime.now(tz=UTC))
    assert pending_id not in listed


async def test_two_check_runs_of_one_app_are_reported_apart(
    world: World,
    github: tuple[FakeGitHub, Seams, uuid.UUID],
    db_factory: async_sessionmaker[Any],
) -> None:
    """Follow-up 4: every workflow run of the shared app has one author; a
    second run is reported although the first was within the hour."""
    host, seams, _ = github
    engine = engine_of(db_factory)
    submitted = await submit_verdict(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        resolver=seams.resolver,
        adapter_factory=seams.adapter_factory,
        http_client=seams.http_client,
    )
    key = HeadKey(world.project.id, SHA, submitted.verdict.status_name)
    host.add_check_run(SHA, submitted.verdict.status_name)
    assert await guard.check_head(engine, key, seams=seams) == "forged"
    assert await guard.check_head(engine, key, seams=seams) == "forged"
    assert len(forgery_rows(submitted.verdict.id)) == 1
    host.add_check_run(SHA, submitted.verdict.status_name)
    assert await guard.check_head(engine, key, seams=seams) == "forged"
    assert len(forgery_rows(submitted.verdict.id)) == 2


def _super_admin() -> tuple[uuid.UUID, dict[str, str]]:
    from core.security import create_access_token
    from models import User

    with sync_session_scope() as s:
        user = User(
            email=f"root-{uuid.uuid4().hex[:8]}@example.com",
            hashed_password="x",
            full_name="Root",
            is_superuser=True,
        )
        s.add(user)
        s.commit()
        user_id = user.id
    token = create_access_token(subject=str(user_id), role="super_admin")
    return user_id, {"Authorization": f"Bearer {token}"}


def _bearer(user_id: uuid.UUID) -> dict[str, str]:
    from core.security import create_access_token

    return {"Authorization": f"Bearer {create_access_token(subject=str(user_id))}"}


async def test_a_refused_check_run_listing_shows_on_the_admin_health_view(
    world: World,
    github: tuple[FakeGitHub, Seams, uuid.UUID],
    db_factory: async_sessionmaker[Any],
    client: AsyncClient,
) -> None:
    """Follow-up 3: a 403 on the check-run listing (no checks permission)
    is a configuration problem the admin sees; it goes once listing works."""
    host, seams, _ = github
    engine = engine_of(db_factory)
    submitted = await submit_verdict(
        engine,
        project_id=world.project.id,
        commit_sha=SHA,
        resolver=seams.resolver,
        adapter_factory=seams.adapter_factory,
        http_client=seams.http_client,
    )
    key = HeadKey(world.project.id, SHA, submitted.verdict.status_name)
    _, admin = _super_admin()
    host.check_runs_forbidden = True
    assert await guard.check_head(engine, key, seams=seams) == "ours"
    body = (await client.get("/v1/admin/commit-status-hooks", headers=admin)).json()
    assert str(world.project.id) in {p["project_id"] for p in body["check_runs_refused"]}

    host.check_runs_forbidden = False
    assert await guard.check_head(engine, key, seams=seams) == "ours"
    body = (await client.get("/v1/admin/commit-status-hooks", headers=admin)).json()
    assert str(world.project.id) not in {p["project_id"] for p in body["check_runs_refused"]}


async def test_the_status_publisher_view_says_whether_deliveries_arrive(
    world: World, client: AsyncClient, gitlab: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The project settings notice: everyone who can read it learns whether
    the pending webhook's deliveries arrive; only developers and above see
    when. Absent while pending statuses are off or the project posts no
    verdicts."""
    monkeypatch.setenv("VCS_CONNECTIONS_ENABLED", "true")
    from models import User

    viewer = User(email=f"viewer-{world.suffix.lower()}@example.com", hashed_password="x")
    world.s.add(viewer)
    world.s.flush()
    world.s.add(Membership(user_id=viewer.id, team_id=world.group.id, role="viewer"))
    world.s.commit()
    url = f"/v1/projects/{world.project.id}/status-publisher"

    async def read(user_id: uuid.UUID) -> dict[str, Any]:
        response = await client.get(url, headers=_bearer(user_id))
        assert response.status_code == 200, response.text
        body: dict[str, Any] = response.json()
        return body

    assert "hook_deliveries" not in await read(world.member.id)
    reserve(world)
    assert (await read(world.member.id))["hook_deliveries"] == "none"
    assert (await read(world.member.id))["last_hook_delivery_at"] is None

    await client.post(hook_url(world.project.id), content=hook_body(), headers=gitlab_headers())
    developer = await read(world.member.id)
    assert developer["hook_deliveries"] == "recent"
    assert developer["last_hook_delivery_at"] is not None
    seen = await read(viewer.id)
    assert seen["hook_deliveries"] == "recent"
    assert "last_hook_delivery_at" not in seen

    with sync_session_scope() as s:
        s.execute(
            sa.text(
                "UPDATE commit_status_hook_receipts SET received_at = now() - interval '25 hours' "
                "WHERE project_id = :p"
            ).bindparams(p=world.project.id)
        )
        s.commit()
    assert (await read(viewer.id))["hook_deliveries"] == "stale"
    monkeypatch.setenv("COMMIT_STATUS_PENDING_ENABLED", "false")
    assert "hook_deliveries" not in await read(world.member.id)


async def test_the_admin_health_view_counts_projects_whose_deliveries_stopped(
    world: World,
    gitlab: tuple[FakeGitLab, Seams],
    db_factory: async_sessionmaker[Any],
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A project that gets pending statuses and posted a verdict in the last
    24 hours, with no delivery in that time, is stale; a delivery clears it;
    the view is super admin only and empty while pending statuses are off."""
    host, seams = gitlab
    await _judged(world, seams, db_factory)
    user_id, admin = _super_admin()

    async def stale_ids() -> set[str]:
        response = await client.get("/v1/admin/commit-status-hooks", headers=admin)
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["enabled"] is True
        assert body["stale_total"] >= len(body["stale"])
        return {p["project_id"] for p in body["stale"]}

    assert str(world.project.id) in await stale_ids()
    await client.post(hook_url(world.project.id), content=hook_body(), headers=gitlab_headers())
    assert str(world.project.id) not in await stale_ids()

    hidden = await client.get("/v1/admin/commit-status-hooks", headers=_bearer(world.member.id))
    assert hidden.status_code == 404
    monkeypatch.setenv("COMMIT_STATUS_PENDING_ENABLED", "false")
    off = (await client.get("/v1/admin/commit-status-hooks", headers=admin)).json()
    assert (off["enabled"], off["stale_total"], off["stale"]) == (False, 0, [])
    del user_id
