# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-11: ``POST /v1/projects/{id}/gate-verdicts`` and the post that
follows (``services.gate_verdict_posting``) against real Postgres.

What this pins:

* the switch: off is a 404 and no OpenAPI path; on stores and posts;
* the answer order: hidden project 404 (outsider, another project's key),
  role 403 (viewer, read-only key), then the body (422), the scan (404, then
  the commit 422, then the newest-of-commit 422), the repository (422), then
  the 409 states;
* enforcement: block fails the status, warn and observe keep success with a
  note and the would-block count; a missing run is ``failed`` (D4-4) where
  ``GET gate-result`` with no scan says pass; a scan in flight is pending;
* a post that fails keeps the verdict, answers ``posted: false`` with a
  reason code, and no token or host message reaches the answer or the log;
* two writes of one commit post in verdict order: the second waits on the
  head lock (seen in ``pg_locks``) while the first is held inside its post,
  reads the state after the first committed, and posts after it;
* a newer upload of the same commit replaces the older run in the next
  verdict, and the stored older verdict keeps the run it stood on.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from api.v1.gate_verdicts import router as verdict_router
from api.v1.policy_gate import router as gate_router
from integrations.vcs import (
    GitLabAdapter,
    PostedStatus,
    VcsBadGateway,
    VcsCredential,
    VcsNotFound,
    VcsUnauthorized,
)
from models import AuditLog, GateVerdict, Membership, Project, Scan, SecurityCheckPolicy
from services import gate_verdict_posting as posting
from services import (
    gate_verdict_refs,
    gate_verdict_service,
    sca_comment,
    vcs_connection_service,
)
from services.gate_verdict_posting import submit_verdict
from services.gate_verdict_service import HEAD_LOCK_CLASS
from services.vcs_connection_service import (
    PublisherTarget,
    PublisherUnavailable,
    ResolvedPublisher,
)
from tests._db_required import migrate_to_head
from tests._security_check_ingest import ingest_run, seed_upload
from tests._security_check_upload import build_app, issue_key, jwt_for
from tests.integration._sca_verdict_world import World
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

SHA = hashlib.sha1(b"4-11 commit").hexdigest()
OTHER_SHA = hashlib.sha1(b"4-11 other commit").hexdigest()
TOKEN = "glpat-secret-token-value"
REPO = "acme/app"
PROBLEM = "https://docs.trustedoss.io/errors/gate-verdict-"
SEMGREP = fx.encode(fx.load(fx.SEMGREP))
EMPTY_SARIF = b'{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[]}]}'


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _env(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    from core.config import GATE_VERDICT_REPOST_TASK
    from tasks.celery_app import celery_app

    monkeypatch.setitem(
        celery_app.conf.beat_schedule,
        "gate-verdict-repost",
        {"task": GATE_VERDICT_REPOST_TASK, "schedule": 60.0},
    )
    for name in (
        "GATE_CHECKS_ENABLED",
        "GATE_EPSS_THRESHOLD",
        "GATE_KEV_ENABLED",
        "GATE_REACHABLE_CRITICAL_ONLY",
        "GATE_EOL_ENABLED",
        "GATE_INCOMPLETE_SCAN_ENABLED",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


# ---------------------------------------------------------------------------
# The code host seam
# ---------------------------------------------------------------------------


@dataclass
class Host:
    """A fake host: records each post, can hold one inside the call, or fail."""

    posts: list[dict[str, Any]] = field(default_factory=list)
    error: Exception | None = None
    hold: asyncio.Event | None = None
    entered: asyncio.Event = field(default_factory=asyncio.Event)
    unchanged: bool = False

    def factory(self, credential: VcsCredential, **_: Any) -> FakeAdapter:
        return FakeAdapter(self, credential)


class FakeAdapter:
    def __init__(self, host: Host, credential: VcsCredential) -> None:
        self.host = host
        self.credential = credential

    async def __aenter__(self) -> FakeAdapter:
        return self

    async def __aexit__(self, *_: object) -> None:
        return None

    async def post_commit_status(self, **values: Any) -> PostedStatus:
        self.host.entered.set()
        if self.host.hold is not None:
            hold, self.host.hold = self.host.hold, None
            await hold.wait()
        if self.host.error is not None:
            raise self.host.error
        self.host.posts.append(values)
        return PostedStatus(status=None, unchanged=self.host.unchanged)


CONNECTION_ID = uuid.uuid4()


def resolver_for(host_kind: str = "gitlab", repo: str = REPO) -> Any:
    async def resolve(session: AsyncSession, project_id: uuid.UUID, **_: Any) -> PublisherTarget:
        api = "https://gitlab.example/api/v4" if host_kind == "gitlab" else "https://api.github.com"
        return PublisherTarget.fixed(
            ResolvedPublisher(
                credential=VcsCredential(
                    host_kind=host_kind,  # type: ignore[arg-type]
                    api_base_url=api,
                    token=TOKEN,
                    connection_id=CONNECTION_ID,
                    token_user_id="42",
                ),
                repo_full_name=repo,
                project_id=project_id,
            )
        )

    return resolve


def engine_of(factory: async_sessionmaker[Any]) -> AsyncEngine:
    bind = factory.kw["bind"]
    assert isinstance(bind, AsyncEngine)
    return bind


async def no_publisher(*_: Any, **__: Any) -> None:
    return None


@pytest.fixture
def host(monkeypatch: pytest.MonkeyPatch) -> Host:
    """The route's seam: every post goes to this fake host through a GitLab
    connection for ``acme/app``."""
    fake = Host()
    monkeypatch.setattr(posting, "adapter_for", fake.factory)
    monkeypatch.setattr(vcs_connection_service, "resolve_status_target", resolver_for())
    return fake


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    app = build_app()
    app.include_router(verdict_router)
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
# Scenes
# ---------------------------------------------------------------------------


def scan_of(
    world: World, sha: str | None, *, status: str = "succeeded", **values: Any
) -> uuid.UUID:
    scan_id = world.scan(ref="main")
    world.s.execute(
        sa.update(Scan)
        .where(Scan.id == scan_id)
        .values(
            scanned_sha=sha if status == "succeeded" else None,
            requested_sha=sha,
            sha_source="ref_head" if sha and status == "succeeded" else None,
            status=status,
            **values,
        )
    )
    world.s.commit()
    return scan_id


def critical_scan(world: World, sha: str = SHA) -> uuid.UUID:
    """A succeeded scan of ``sha`` with the captured report's criticals."""
    scan_id = scan_of(world, sha)
    world.link(world.persist(scan_id))
    world.cut_over()
    return scan_id


def policy(world: World, check_type: str, **values: Any) -> None:
    world.s.add(
        SecurityCheckPolicy(
            organization_id=world.group.organization_id,
            group_id=None,
            check_type=check_type,
            **values,
        )
    )
    world.s.commit()


def upload(world: World, data: bytes, *, received_at: datetime) -> uuid.UUID:
    run_id = seed_upload(
        world.project.id, data, check_type="sast", commit_sha=SHA, received_at=received_at
    )
    assert ingest_run(run_id)["status"] == "completed"
    return run_id


def url(world: World) -> str:
    return f"/v1/projects/{world.project.id}/gate-verdicts"


def bearer(token: str) -> dict[str, str]:
    return {"authorization": f"Bearer {token}"}


def member(world: World) -> dict[str, str]:
    return bearer(jwt_for(world.member))


async def post(
    client: AsyncClient, world: World, headers: dict[str, str] | None = None, **body: Any
) -> httpx.Response:
    payload = {"commit_sha": SHA, "pipeline_id": 7, **body}
    return await client.post(
        url(world), headers=member(world) if headers is None else headers, json=payload
    )


async def heads(factory: async_sessionmaker[Any], project_id: uuid.UUID) -> list[GateVerdict]:
    async with factory() as session:
        return list(
            (
                await session.execute(
                    select(GateVerdict)
                    .where(GateVerdict.project_id == project_id)
                    .order_by(GateVerdict.created_at, GateVerdict.id)
                )
            ).scalars()
        )


# ---------------------------------------------------------------------------
# The switch
# ---------------------------------------------------------------------------


async def test_the_switch_off_hides_the_route(
    world: World, client: AsyncClient, host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    from main import app

    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "false")
    response = await post(client, world)
    assert response.status_code == 404
    assert host.posts == []
    assert "/v1/projects/{project_id}/gate-verdicts" not in app.openapi()["paths"]
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    assert "/v1/projects/{project_id}/gate-verdicts" in app.openapi()["paths"]


# ---------------------------------------------------------------------------
# Enforcement
# ---------------------------------------------------------------------------


async def test_a_blocking_sca_violation_posts_failed_and_records_the_delivery(
    world: World, client: AsyncClient, host: Host, db_factory: async_sessionmaker[Any]
) -> None:
    scan_id = critical_scan(world)
    response = await post(client, world)
    assert response.status_code == 201, response.text
    body = response.json()
    assert (body["overall"], body["target_state"], body["posted"]) == ("fail", "failure", True)
    assert body["reason"] is None
    assert body["status_name"] == f"bomlens-portal/p-{world.suffix.lower()}"
    assert body["description"].startswith("Blocked: sca ")
    assert "at or above critical" in body["description"]
    assert body["evidence_scan_id"] == str(scan_id)
    assert {c["check_type"] for c in body["checks"]} >= {"sca", "sast"}

    [sent] = host.posts
    assert sent == {
        "repo_full_name": REPO,
        "sha": SHA,
        "state": "failed",
        "name": body["status_name"],
        "description": body["description"],
        "target_url": None,
        "pipeline_id": 7,
    }
    [row] = await heads(db_factory, world.project.id)
    assert row.is_head and row.target_state == "failure"
    assert row.delivery_posted and row.delivery_posted_at is not None
    assert (row.delivery_response_code, row.delivery_attempts) == (201, 1)
    assert row.delivery_poster_user_id == "42"
    assert row.delivery_connection_id == CONNECTION_ID
    assert row.created_by_user_id == world.member.id
    # What a repost needs is kept on the row.
    assert (row.delivery_state, row.delivery_reason) == ("posted", None)
    assert body["delivery_state"] == "posted"
    assert row.delivery_pipeline_id == 7
    assert row.delivery_description == body["description"]
    assert row.delivery_attempted_at is not None


async def test_the_status_links_to_the_verdict_page_and_the_comment_says_it(
    world: World, client: AsyncClient, host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PORTAL_PUBLIC_URL", "https://portal.example.com/")
    scan_id = critical_scan(world)
    body = (await post(client, world)).json()
    link = f"https://portal.example.com/projects/{world.project.id}/gate-verdicts/{body['id']}"
    assert body["verdict_url"] == link
    assert host.posts[0]["target_url"] == link

    # The response previews only the first lines, so keep the summary too.
    summaries: list[Any] = []
    real = sca_comment.post_pr_comment

    async def spy(**values: Any) -> Any:
        summaries.append(values["summary"])
        return await real(**values)

    monkeypatch.setattr("api.v1.policy_gate.post_pr_comment", spy)
    comment = {"repo_full_name": "acme/app", "pr_number": 1, "dry_run": True}
    path = f"/v1/scans/{scan_id}/post-pr-comment"
    said = await client.post(path, headers=member(world), json=comment)
    assert said.status_code == 200, said.text
    assert "**Commit status**: **FAILED**. Blocked: sca " in said.json()["body_preview"]
    assert summaries[-1].commit_status.verdict_url == link

    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "false")
    silent = await client.post(path, headers=member(world), json=comment)
    assert "Commit status" not in silent.json()["body_preview"]
    assert summaries[-1].commit_status is None


async def test_the_answer_names_the_worst_findings_and_where_to_except_them(
    world: World, client: AsyncClient, host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PORTAL_PUBLIC_URL", "https://portal.example.com")
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    policy(world, "sca", block_severity="low")
    scan_id = critical_scan(world)
    upload(world, SEMGREP, received_at=datetime.now(tz=UTC))
    policy(world, "sast", block_severity="low")
    body = (await post(client, world)).json()

    lines = body["summary_lines"]
    assert lines[0] == "=== BomLens Portal gate verdict ==="
    listed = lines[lines.index("Most severe findings:") + 1 :]
    findings = [line for line in listed if line.startswith("  [")]
    assert len(findings) == 5
    ranks = [
        ["critical", "high", "medium", "unknown", "low"].index(f.split("]")[0][3:])
        for f in findings
    ]
    assert ranks == sorted(ranks)
    total = sum(c["blocking_count"] for c in body["checks"] if c["state"] == "violation")
    assert listed[len(findings)] == f"  and {total - len(findings)} more"
    assert any(f.startswith("  [") and "sca: CVE-" in f for f in findings)
    assert any("gate-verdicts/" + body["id"] in line for line in lines)
    assert any("gate_check=" in line and "view=findings" in line for line in lines)

    comment = await client.post(
        f"/v1/scans/{scan_id}/post-pr-comment",
        headers=member(world),
        json={"repo_full_name": "acme/app", "pr_number": 1, "dry_run": True},
    )
    assert comment.status_code == 200, comment.text


async def test_the_korean_setting_reaches_the_status_and_the_log(
    world: World, client: AsyncClient, host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOST_TEXT_LANGUAGE", "ko")
    critical_scan(world)
    body = (await post(client, world)).json()
    assert body["description"].startswith("차단: sca ")
    assert host.posts[0]["description"] == body["description"]
    assert body["summary_lines"][0] == "=== BomLens Portal 게이트 판정 ==="


async def test_a_missing_scan_fails_where_the_legacy_gate_passes(
    world: World, client: AsyncClient, host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D4-4 and plan risk table: the endpoint does not use the no-scan pass."""
    legacy = await client.get(f"/v1/projects/{world.project.id}/gate-result", headers=member(world))
    assert legacy.json()["gate"] == "pass"

    response = await post(client, world)
    assert response.status_code == 201, response.text
    body = response.json()
    assert (body["overall"], body["target_state"]) == ("fail", "failure")
    assert "sca no completed run" in body["description"]
    assert host.posts[0]["state"] == "failed"


async def test_a_scan_in_flight_is_pending(world: World, client: AsyncClient, host: Host) -> None:
    scan_of(world, SHA, status="running")
    body = (await post(client, world)).json()
    assert (body["overall"], body["target_state"]) == ("pending", "pending")
    assert body["description"].startswith("Waiting: sca in progress")
    assert host.posts[0]["state"] == "pending"


async def test_missing_run_mode_pending_waits_instead_of_failing(
    world: World, client: AsyncClient, host: Host
) -> None:
    policy(world, "sca", missing_run_mode="pending")
    body = (await post(client, world)).json()
    assert body["target_state"] == "pending"
    assert host.posts[0]["state"] == "pending"


@pytest.mark.parametrize(
    ("mode", "fragment"),
    [("observe", "Observe mode, not enforced: "), ("warn", "Warning: sca ")],
)
async def test_observe_and_warn_keep_success_and_say_why(
    world: World, client: AsyncClient, host: Host, mode: str, fragment: str
) -> None:
    critical_scan(world)
    policy(world, "sca", enforcement_mode=mode)
    body = (await post(client, world)).json()
    assert body["target_state"] == "success", body
    assert body["description"].startswith("Passed. ")
    assert fragment in body["description"]
    if mode == "observe":
        sca = next(c for c in body["checks"] if c["check_type"] == "sca")
        assert "gate(s) would block; " in body["description"]
        assert f"sca {sca['blocking_count']} at or above" in body["description"]
        assert sca["blocking_count"] > 0
    # overall follows enforcement_mode: neither decides it.
    assert body["overall"] == "pass"
    assert host.posts[0]["state"] == "success"


@pytest.mark.parametrize("in_flight", [False, True])
@pytest.mark.parametrize("mode", ["observe", "warn"])
async def test_without_a_scan_or_an_upload_nothing_passes_until_one_is_there(
    world: World,
    client: AsyncClient,
    host: Host,
    db_factory: async_sessionmaker[Any],
    mode: str,
    in_flight: bool,
) -> None:
    """No gate blocks, and nothing was judged: pending, never success. The
    finished scan then decides."""
    policy(world, "sca", enforcement_mode=mode)
    if in_flight:
        scan_of(world, SHA, status="running")
    response = await post(client, world)
    assert response.status_code == 201, response.text
    body = response.json()
    assert (body["target_state"], body["overall"]) == ("pending", "pending")
    assert body["description"].startswith(
        "Waiting: no finished scan or upload of this commit; "
        "scan or upload, then run the pipeline again"
    )
    assert (body["evidence_scan_id"], body["evidence_run_ids"]) == (None, [])
    assert [p["state"] for p in host.posts] == ["pending"]
    [row] = await heads(db_factory, world.project.id)
    assert (row.target_state, row.overall) == ("pending", "pending")

    scan_id = scan_of(world, SHA)
    body = (await post(client, world)).json()
    assert (body["target_state"], body["overall"]) == ("success", "pass")
    assert body["evidence_scan_id"] == str(scan_id)
    assert [p["state"] for p in host.posts] == ["pending", "success"]


async def test_an_upload_ends_the_wait_for_evidence(
    world: World, client: AsyncClient, host: Host
) -> None:
    policy(world, "sca", enforcement_mode="observe")
    assert (await post(client, world)).json()["target_state"] == "pending"
    run_id = upload(world, EMPTY_SARIF, received_at=datetime.now(tz=UTC))
    body = (await post(client, world)).json()
    assert (body["target_state"], body["overall"]) == ("success", "pass")
    assert body["evidence_run_ids"] == [str(run_id)]


async def test_a_blocking_upload_gate_is_capped_at_observe_for_the_status(
    world: World, client: AsyncClient, host: Host
) -> None:
    """Stage 3 plan revision 1, D4-1: no protected verdict key yet, so a
    failing upload gate set to block fails neither the status nor the stored
    overall (which uses the same cap)."""
    scan_of(world, SHA)
    policy(world, "sast", enforcement_mode="block", block_severity="low")
    upload(world, SEMGREP, received_at=datetime.now(tz=UTC) - timedelta(minutes=5))
    body = (await post(client, world)).json()
    sast = next(c for c in body["checks"] if c["check_type"] == "sast")
    assert sast["state"] == "violation"
    assert sast["policy"]["commit_status_enforcement_mode"] == "observe"
    assert (body["overall"], body["target_state"]) == ("pass", "success")
    assert "sast " in body["description"] and "Observe mode" in body["description"]
    assert body["sha_source"] == "caller"


async def test_a_newer_upload_replaces_the_older_in_the_next_verdict(
    world: World, client: AsyncClient, host: Host, db_factory: async_sessionmaker[Any]
) -> None:
    """The decision of 4-11: a newer upload of the same commit supersedes
    the older run for the next verdict; the stored verdict keeps its run."""
    scan_of(world, SHA)
    now = datetime.now(tz=UTC)
    first = upload(world, SEMGREP, received_at=now - timedelta(minutes=10))
    one = (await post(client, world)).json()
    second = upload(world, EMPTY_SARIF, received_at=now - timedelta(minutes=1))
    two = (await post(client, world)).json()

    assert str(first) in one["evidence_run_ids"]
    assert str(second) in two["evidence_run_ids"]
    assert str(first) not in two["evidence_run_ids"]
    old, new = await heads(db_factory, world.project.id)
    assert (old.is_head, new.is_head) == (False, True)
    assert first in old.evidence_run_ids


@pytest.mark.parametrize("direction", ["fail_to_pass", "pass_to_fail"])
async def test_a_replacing_upload_moves_neither_status_nor_stored_overall_under_block(
    world: World, client: AsyncClient, host: Host, direction: str
) -> None:
    """Review item 6. Under a block policy an empty upload replaces a run
    with findings (and the other way round), which flips the gate's own
    verdict; the status and the stored overall stay where they were, since
    the upload gate is capped at observe for both."""
    scan_of(world, SHA)
    policy(world, "sast", enforcement_mode="block", block_severity="low")
    now = datetime.now(tz=UTC)
    older, newer = (SEMGREP, EMPTY_SARIF) if direction == "fail_to_pass" else (EMPTY_SARIF, SEMGREP)
    upload(world, older, received_at=now - timedelta(minutes=10))
    one = (await post(client, world)).json()
    upload(world, newer, received_at=now - timedelta(minutes=1))
    two = (await post(client, world)).json()

    def sast(body: dict[str, Any]) -> str:
        return str(next(c["verdict"] for c in body["checks"] if c["check_type"] == "sast"))

    flipped = ("fail", "pass") if direction == "fail_to_pass" else ("pass", "fail")
    assert (sast(one), sast(two)) == flipped
    assert (one["overall"], two["overall"]) == ("pass", "pass")
    assert (one["target_state"], two["target_state"]) == ("success", "success")
    assert [p["state"] for p in host.posts] == ["success", "success"]


# ---------------------------------------------------------------------------
# Posting failures
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("error", "reason", "code"),
    [
        (VcsUnauthorized(f"rejected {TOKEN}", response_code=401), "host_unauthorized", 401),
        (VcsNotFound(f"404 body {TOKEN}", response_code=404), "host_not_found", 404),
        (VcsBadGateway(f"ConnectError {TOKEN}"), "host_unavailable", None),
    ],
)
async def test_a_failed_post_keeps_the_verdict_and_hides_the_host(
    world: World,
    client: AsyncClient,
    host: Host,
    db_factory: async_sessionmaker[Any],
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    error: Exception,
    reason: str,
    code: int | None,
) -> None:
    critical_scan(world)
    host.error = error
    with caplog.at_level(logging.DEBUG):
        response = await post(client, world)
    assert response.status_code == 201, response.text
    body = response.json()
    assert (body["posted"], body["reason"]) == (False, reason)
    assert TOKEN not in response.text and "rejected" not in response.text
    captured = capsys.readouterr()
    assert TOKEN not in caplog.text + captured.out + captured.err
    [row] = await heads(db_factory, world.project.id)
    assert row.is_head and row.target_state == "failure"
    assert not row.delivery_posted and row.delivery_posted_at is None
    assert (row.delivery_response_code, row.delivery_attempts) == (code, 1)
    assert row.delivery_poster_user_id is None
    assert (row.delivery_state, row.delivery_reason) == ("failed", reason)
    assert body["delivery_state"] == "failed"


async def test_without_a_connection_the_verdict_is_stored_unposted(
    world: World,
    client: AsyncClient,
    host: Host,
    monkeypatch: pytest.MonkeyPatch,
    db_factory: async_sessionmaker[Any],
) -> None:
    monkeypatch.setattr(vcs_connection_service, "resolve_status_target", no_publisher)
    body = (await post(client, world)).json()
    assert (body["posted"], body["reason"], body["delivery_state"]) == (
        False,
        "no_connection",
        "none",
    )
    [row] = await heads(db_factory, world.project.id)
    assert (row.delivery_attempts, row.delivery_connection_id) == (0, None)
    assert (row.delivery_state, row.delivery_reason, row.delivery_attempted_at) == (
        "none",
        "no_connection",
        None,
    )


async def test_the_real_resolver_with_connections_off_posts_nothing(
    world: World, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VCS_CONNECTIONS_ENABLED", "false")
    body = (await post(client, world)).json()
    assert (body["posted"], body["reason"]) == (False, "no_connection")


async def test_gitlab_without_a_pipeline_is_not_posted(
    world: World, client: AsyncClient, host: Host, db_factory: async_sessionmaker[Any]
) -> None:
    response = await client.post(url(world), headers=member(world), json={"commit_sha": SHA})
    body = response.json()
    assert (body["posted"], body["reason"]) == (False, "pipeline_id_required")
    assert host.posts == []
    [row] = await heads(db_factory, world.project.id)
    assert row.delivery_attempts == 0


async def test_github_needs_no_pipeline(
    world: World, client: AsyncClient, host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(vcs_connection_service, "resolve_status_target", resolver_for("github"))
    response = await client.post(url(world), headers=member(world), json={"commit_sha": SHA})
    assert response.json()["posted"] is True
    assert host.posts[0]["pipeline_id"] is None


async def test_the_same_state_answer_counts_as_posted(
    world: World, client: AsyncClient, host: Host, db_factory: async_sessionmaker[Any]
) -> None:
    host.unchanged = True
    assert (await post(client, world)).json()["posted"] is True
    [row] = await heads(db_factory, world.project.id)
    assert row.delivery_posted and row.delivery_response_code == 400


async def test_the_real_gitlab_adapter_sends_the_status(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """One trip through the real adapter (MockTransport): the request the
    host gets, and the token only in the header."""
    seen: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(201, json={"id": 1, "name": "x", "status": "failed"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as http:
        submitted = await submit_verdict(
            engine_of(db_factory),
            project_id=world.project.id,
            commit_sha=SHA,
            pipeline_id=99,
            resolver=resolver_for(),
            adapter_factory=lambda credential, **kw: GitLabAdapter(credential, **kw),
            http_client=http,
        )
    assert submitted.delivery.posted
    [request] = seen
    assert request.url.raw_path.decode() == f"/api/v4/projects/acme%2Fapp/statuses/{SHA}"
    assert request.headers["private-token"] == TOKEN
    sent = httpx.Response(200, content=request.content).json()
    assert sent["state"] == "failed" and sent["pipeline_id"] == 99
    assert sent["name"] == submitted.verdict.status_name
    assert TOKEN not in request.content.decode()


# ---------------------------------------------------------------------------
# Answer order
# ---------------------------------------------------------------------------


async def test_an_outsider_and_another_projects_key_get_404(
    world: World, client: AsyncClient, host: Host, db_factory: async_sessionmaker[Any]
) -> None:
    sibling = Project(
        team_id=world.group.id, name=f"S {world.suffix}", slug=f"s-{world.suffix.lower()}"
    )
    world.s.add(sibling)
    world.s.commit()
    _, sibling_key = await issue_key(db_factory, issuer=world.member, project_id=sibling.id)
    for headers in (bearer(jwt_for(world.stranger)), bearer(sibling_key)):
        response = await post(client, world, headers)
        assert response.status_code == 404, response.text
        assert response.json()["title"] == "Project Not Found"
    missing = await client.post(
        f"/v1/projects/{uuid.uuid4()}/gate-verdicts", headers=member(world), json={}
    )
    assert missing.status_code == 404
    assert (await client.post(url(world), json={"commit_sha": SHA})).status_code == 401
    assert host.posts == [] and await heads(db_factory, world.project.id) == []


async def test_a_viewer_and_a_read_only_key_get_403(
    world: World, client: AsyncClient, host: Host, db_factory: async_sessionmaker[Any]
) -> None:
    world.s.execute(
        sa.update(Membership).where(Membership.user_id == world.member.id).values(role="viewer")
    )
    world.s.commit()
    assert (await post(client, world)).status_code == 403
    world.s.execute(
        sa.update(Membership).where(Membership.user_id == world.member.id).values(role="developer")
    )
    world.s.commit()
    _, read_only = await issue_key(
        db_factory, issuer=world.member, project_id=world.project.id, breadth="read_only"
    )
    assert (await post(client, world, bearer(read_only))).status_code == 403
    assert await heads(db_factory, world.project.id) == []


async def test_a_project_key_records_the_key(
    world: World, client: AsyncClient, host: Host, db_factory: async_sessionmaker[Any]
) -> None:
    key_id, key = await issue_key(db_factory, issuer=world.member, project_id=world.project.id)
    assert (await post(client, world, bearer(key))).status_code == 201
    [row] = await heads(db_factory, world.project.id)
    assert (row.created_by_api_key_id, row.created_by_user_id) == (key_id, None)


@pytest.mark.parametrize(
    ("payload", "slug"),
    [
        ({"commit_sha": "zz" * 20}, "invalid-commit-sha"),
        ({"commit_sha": SHA, "pipeline_id": 0}, "invalid-body"),
        ({"commit_sha": SHA, "extra": 1}, "invalid-body"),
        ({}, "invalid-body"),
        ([SHA], "invalid-body"),
    ],
)
async def test_a_malformed_body_is_422_after_access(
    world: World, client: AsyncClient, host: Host, payload: Any, slug: str
) -> None:
    response = await client.post(url(world), headers=member(world), json=payload)
    assert response.status_code == 422, response.text
    assert response.json()["type"] == PROBLEM + slug
    stranger = await client.post(url(world), headers=bearer(jwt_for(world.stranger)), json=payload)
    assert stranger.status_code == 404


@pytest.mark.parametrize(
    ("sent", "answered"),
    [
        (" refs/heads/main ", "refs/heads/main"),
        ("refs/tags/v1.2.0", "refs/tags/v1.2.0"),
        ("refs/pull/12/merge", "refs/pull/12/merge"),
        ("refs/merge-requests/7/head", "refs/merge-requests/7/head"),
        ("main", None),
        ("refs/heads/../main", None),
        ("refs/heads/a b", None),
        ("refs/heads/main\x00", None),
        ("refs/heads/" + "m" * 5000, None),
        ("refs/notes/main", None),
        ("", None),
    ],
)
async def test_the_ref_is_answered_and_a_malformed_one_is_none(
    world: World, client: AsyncClient, host: Host, sent: str, answered: str | None
) -> None:
    response = await post(client, world, ref=sent)
    assert response.status_code == 201, response.text
    assert response.json()["ref"] == answered
    stored = await read(client, world, f"/{response.json()['id']}", member(world))
    assert stored.json()["ref"] == answered
    assert response.json()["asked_refs"] == stored.json()["asked_refs"] == [answered]


async def test_every_ref_a_commit_was_asked_for_is_answered(
    world: World, client: AsyncClient, host: Host
) -> None:
    main = scan_of(world, SHA, scan_metadata={"ref": "refs/heads/main"})
    tag = scan_of(world, SHA, ref="v1", scan_metadata={"ref": "refs/tags/v1"})
    sent = ("refs/heads/main", "refs/tags/v1", None, "refs/heads/main", "v1")
    for ref in sent:
        response = await post(client, world, **({} if ref is None else {"ref": ref}))
        assert response.status_code == 201, response.text
    body = response.json()
    # Nothing is approved, so the result is the same for all: that of the one that asked.
    assert body["ref"] is None
    assert body["asked_refs"] == ["refs/heads/main", "refs/tags/v1", None]
    # Nothing is approved, so all are judged on the commit's newest scan.
    assert main != tag
    result = {"state": "success", "scan_id": str(tag), "kept": True}
    assert body["ref_results"] == [{"ref": ref, **result} for ref in body["asked_refs"]]
    stored = await read(client, world, f"/{body['id']}", member(world))
    for name in ("asked_refs", "ref_results"):
        assert stored.json()[name] == body[name]
    unknown = (await post(client, world, ref="refs/heads/none")).json()
    assert unknown["ref_results"][-1] == {**result, "ref": "refs/heads/none", "kept": False}


def _administered(world: World) -> dict[str, str]:
    world.s.execute(
        sa.update(Membership)
        .where(Membership.user_id == world.member.id)
        .values(role="group_admin")
    )
    world.s.commit()
    return member(world)


async def clear(
    client: AsyncClient, world: World, verdict_id: Any, headers: dict[str, str]
) -> httpx.Response:
    return await client.post(f"{url(world)}/{verdict_id}/clear-refs", headers=headers)


async def test_a_group_admin_clears_the_refs_of_a_commit(
    world: World,
    client: AsyncClient,
    host: Host,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A commit of too many refs passes again, and the audit log has who did it."""
    monkeypatch.setattr(gate_verdict_refs, "MAX_ASKED_REFS", 1)
    for ref in ("main", "other"):
        newest = scan_of(world, SHA, ref=ref, scan_metadata={"ref": ref})
    for ref in ("main", "other"):
        blocked = (await post(client, world, ref=f"refs/heads/{ref}")).json()
    assert blocked["target_state"] == "failure"
    response = await clear(client, world, blocked["id"], _administered(world))
    assert response.status_code == 201, response.text
    body = response.json()
    assert (body["target_state"], body["posted"], body["asked_refs"]) == ("success", True, [None])
    assert body["ref_results"] == [
        {"ref": None, "state": "success", "scan_id": str(newest), "kept": False}
    ]
    # To the pipeline of the verdict before.
    assert [(x["state"], x["pipeline_id"]) for x in host.posts] == [
        ("success", 7),
        ("failed", 7),
        ("success", 7),
    ]
    async with db_factory() as session:
        row = (
            await session.scalars(
                select(AuditLog).where(
                    AuditLog.target_table == "gate_verdicts",
                    AuditLog.target_id == body["id"],
                    AuditLog.action == "create",
                )
            )
        ).one()
    assert row.actor_user_id == world.member.id
    assert row.diff["cleared_refs"] == ["refs/heads/main", None]
    assert (await heads(db_factory, world.project.id))[-1].created_by_user_id == world.member.id
    # The one before it is not in force any more.
    again = await clear(client, world, blocked["id"], member(world))
    assert (again.status_code, again.json()["type"]) == (409, PROBLEM + "verdict-superseded")


async def test_clearing_waits_for_a_request_of_the_commit(
    world: World, client: AsyncClient, host: Host, db_factory: async_sessionmaker[Any]
) -> None:
    """The verdict of that request stays, with its refs."""
    scan_of(world, SHA, scan_metadata={"ref": "refs/heads/main"})
    before = (await post(client, world)).json()
    admin = _administered(world)
    locked, go = asyncio.Event(), asyncio.Event()

    async def hold() -> None:
        locked.set()
        await asyncio.wait_for(go.wait(), 10)

    asking = asyncio.create_task(
        posting.submit_verdict(
            engine_of(db_factory),
            project_id=world.project.id,
            commit_sha=SHA,
            ref="refs/heads/main",
            resolver=no_publisher,
            after_lock=hold,
        )
    )
    await asyncio.wait_for(locked.wait(), 10)
    clearing = asyncio.create_task(clear(client, world, before["id"], admin))
    key = f"{world.project.id}:{SHA}:{before['status_name']}"
    for _ in range(100):
        if await _waiting_on_head_lock(db_factory, key):
            break
        await asyncio.sleep(0.05)
    else:
        raise AssertionError("the clearing never waited for the request")
    go.set()
    first = (await asking).verdict
    refused = await clearing
    assert (refused.status_code, refused.json()["type"]) == (409, PROBLEM + "verdict-superseded")
    [head] = [row for row in await heads(db_factory, world.project.id) if row.is_head]
    assert head.id == first.id
    assert [one["ref"] for one in head.asked_refs or ()] == [None, "refs/heads/main"]


async def test_who_may_clear_the_refs_of_a_commit(
    world: World,
    client: AsyncClient,
    host: Host,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    verdict = (await post(client, world)).json()
    _, key = await issue_key(db_factory, issuer=world.member, project_id=world.project.id)
    refused = [
        (member(world), 403),
        # An admin of nothing is refused whatever the project (the matrix has the admin
        # of another group, who gets 404).
        (bearer(jwt_for(world.stranger)), 403),
        (bearer(key), 401),
        ({}, 401),
    ]
    for headers, expected in refused:
        response = await clear(client, world, verdict["id"], headers)
        assert response.status_code == expected, response.text
    admin = _administered(world)
    missing = await clear(client, world, uuid.uuid4(), admin)
    assert (missing.status_code, missing.json()["title"]) == (404, "Verdict Not Found")
    sibling = Project(
        team_id=world.group.id, name=f"S {world.suffix}", slug=f"s-{world.suffix.lower()}"
    )
    world.s.add(sibling)
    world.s.commit()
    through = f"/v1/projects/{sibling.id}/gate-verdicts/{verdict['id']}/clear-refs"
    assert (await client.post(through, headers=admin)).status_code == 404
    assert len(await heads(db_factory, world.project.id)) == 1
    monkeypatch.setenv("GATE_VERDICT_RATE_LIMIT", "1/minute")
    assert (await clear(client, world, verdict["id"], admin)).status_code == 201
    limited = await clear(client, world, verdict["id"], admin)
    assert (limited.status_code, limited.json()["type"]) == (429, PROBLEM + "rate-limited")
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "false")
    assert (await clear(client, world, verdict["id"], admin)).status_code == 404


async def test_an_oversized_body_is_422(world: World, client: AsyncClient, host: Host) -> None:
    """A valid body padded past the cap is refused for its size alone."""
    valid = f'{{"commit_sha": "{SHA}", "pipeline_id": 7}}'.encode()
    padded = valid[:-1] + b" " * 17000 + b"}"
    response = await client.post(url(world), headers=member(world), content=padded)
    assert response.status_code == 422
    assert "16384 bytes" in response.json()["detail"]
    assert (await client.post(url(world), headers=member(world), content=valid)).status_code == 201


async def test_the_scan_checks_in_order(
    world: World, client: AsyncClient, host: Host, db_factory: async_sessionmaker[Any]
) -> None:
    other_project_scan = uuid.uuid4()
    assert (await post(client, world, scan_id=str(other_project_scan))).status_code == 404
    other_commit = scan_of(world, OTHER_SHA)
    mismatch = await post(client, world, scan_id=str(other_commit))
    assert (mismatch.status_code, mismatch.json()["type"]) == (422, PROBLEM + "commit-mismatch")
    older = scan_of(world, SHA, created_at=datetime.now(tz=UTC) - timedelta(days=1))
    newest = scan_of(world, SHA)
    stale = await post(client, world, scan_id=str(older))
    assert (stale.status_code, stale.json()["type"]) == (422, PROBLEM + "scan-not-selectable")
    assert await heads(db_factory, world.project.id) == []
    ok = await post(client, world, scan_id=str(newest))
    assert ok.status_code == 201, ok.text
    assert ok.json()["evidence_scan_id"] == str(newest)


async def test_another_projects_scan_of_the_commit_is_404(
    world: World, client: AsyncClient, host: Host, sync_session: Session
) -> None:
    other = World(sync_session)
    foreign = scan_of(other, SHA)
    response = await post(client, world, scan_id=str(foreign))
    assert (response.status_code, response.json()["type"]) == (404, PROBLEM + "scan-not-found")


async def test_a_stale_scan_is_422_before_the_project_state(
    world: World, client: AsyncClient, host: Host
) -> None:
    """The scan checks come before the 409s, an archived project included."""
    older = scan_of(world, SHA, created_at=datetime.now(tz=UTC) - timedelta(days=1))
    scan_of(world, SHA)
    world.s.execute(
        sa.update(Project)
        .where(Project.id == world.project.id)
        .values(archived_at=datetime.now(tz=UTC))
    )
    world.s.commit()
    response = await post(client, world, scan_id=str(older))
    assert (response.status_code, response.json()["type"]) == (422, PROBLEM + "scan-not-selectable")


async def test_a_repository_that_is_not_the_connection_is_refused(
    world: World, client: AsyncClient, host: Host, db_factory: async_sessionmaker[Any]
) -> None:
    wrong = await post(client, world, repository="acme/other")
    assert (wrong.status_code, wrong.json()["type"]) == (422, PROBLEM + "repository-mismatch")
    assert host.posts == [] and await heads(db_factory, world.project.id) == []
    assert (await post(client, world, repository="ACME/App")).status_code == 201


async def test_without_a_connection_the_git_url_names_the_repository(
    world: World, client: AsyncClient, host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(vcs_connection_service, "resolve_status_target", no_publisher)
    world.s.execute(
        sa.update(Project)
        .where(Project.id == world.project.id)
        .values(git_url="https://gitlab.example/acme/app.git")
    )
    world.s.commit()
    assert (await post(client, world, repository="acme/other")).status_code == 422
    assert (await post(client, world, repository="acme/app")).status_code == 201


async def test_an_archived_project_is_409_for_a_member_and_404_for_an_outsider(
    world: World, client: AsyncClient, host: Host
) -> None:
    world.s.execute(
        sa.update(Project)
        .where(Project.id == world.project.id)
        .values(archived_at=datetime.now(tz=UTC))
    )
    world.s.commit()
    response = await post(client, world)
    assert (response.status_code, response.json()["type"]) == (409, PROBLEM + "project-archived")
    assert (await post(client, world, bearer(jwt_for(world.stranger)))).status_code == 404
    assert host.posts == []


async def test_a_held_head_lock_is_409_busy(
    world: World,
    client: AsyncClient,
    host: Host,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(gate_verdict_service, "HEAD_LOCK_TIMEOUT_SECONDS", 1)
    name = f"bomlens-portal/p-{world.suffix.lower()}"
    async with db_factory() as holder:
        await holder.execute(
            text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"),
            {"c": HEAD_LOCK_CLASS, "k": f"{world.project.id}:{SHA}:{name}"},
        )
        response = await post(client, world)
        await holder.rollback()
    assert (response.status_code, response.json()["type"]) == (409, PROBLEM + "verdict-busy")
    assert host.posts == [] and await heads(db_factory, world.project.id) == []


# ---------------------------------------------------------------------------
# Ordering
# ---------------------------------------------------------------------------


async def _waiting_on_head_lock(factory: async_sessionmaker[Any], key: str) -> bool:
    """Whether a session waits for the head lock of ``key`` (not another
    lock of the class, such as the repository's status name lock)."""
    async with factory() as session:
        waiting = await session.scalar(
            text(
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
                "AND classid = :c AND objid = hashtext(:k)::oid AND objsubid = 2 "
                "AND NOT granted"
            ),
            {"c": HEAD_LOCK_CLASS, "k": key},
        )
        return bool(waiting)


async def test_two_writes_post_in_verdict_order(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """Controlled interleaving. Writer A computes "no scan" (failure) and is
    held inside its post. Meanwhile a clean scan of the commit lands and
    writer B starts: it must wait on the head lock, not compute. A then
    posts and commits; B reads the new state (success) and posts after A.
    The older verdict never reaches the host after the newer one."""
    host = Host(hold=asyncio.Event())

    async def write() -> posting.SubmittedVerdict:
        return await submit_verdict(
            engine_of(db_factory),
            project_id=world.project.id,
            commit_sha=SHA,
            pipeline_id=1,
            resolver=resolver_for(),
            adapter_factory=host.factory,
        )

    # The status name is reserved beforehand, so the second writer meets the
    # head lock itself rather than the repository's name lock.
    async with db_factory() as session:
        project = await session.get(Project, world.project.id)
        assert project is not None
        name = await gate_verdict_service.status_name_for(session, project)
        await session.commit()
    head_key = f"{world.project.id}:{SHA}:{name}"
    hold = host.hold
    assert hold is not None
    first = asyncio.create_task(write())
    await asyncio.wait_for(host.entered.wait(), 30)
    scan_of(world, SHA)  # committed while A holds the lock inside its post
    second = asyncio.create_task(write())
    for _ in range(200):
        if await _waiting_on_head_lock(db_factory, head_key):
            break
        await asyncio.sleep(0.05)
    else:  # pragma: no cover - the assertion below reports it
        pytest.fail("the second writer never waited on the head lock")
    assert not second.done() and host.posts == []
    hold.set()
    a, b = await asyncio.wait_for(asyncio.gather(first, second), 60)

    assert [p["state"] for p in host.posts] == ["failed", "success"]
    assert (a.plan.target_state, b.plan.target_state) == ("failure", "success")
    old, new = await heads(db_factory, world.project.id)
    assert (old.id, new.id) == (a.verdict.id, b.verdict.id)
    assert (old.is_head, new.is_head) == (False, True)
    assert old.delivery_posted and new.delivery_posted
    assert old.delivery_posted_at is not None and new.delivery_posted_at is not None
    assert old.delivery_posted_at <= new.delivery_posted_at


async def test_a_writer_that_read_first_cannot_post_last(
    world: World, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reading happens under the lock too. Writer B reads "no scan" and
    is held at the end of its read. A clean scan of the commit lands, and
    writer A starts: A must wait on the head lock instead of reading the new
    state and posting first. Were the lock taken only when writing, A would
    post success and B would then post its older failure over it."""
    host = Host()
    gate = asyncio.Event()
    entered = asyncio.Event()
    real = posting.recent_rejection_codes
    calls = 0

    async def held_on_first_read(session: AsyncSession, project_id: uuid.UUID) -> list[int]:
        nonlocal calls
        calls += 1
        if calls == 1:
            entered.set()
            await gate.wait()
        return await real(session, project_id)

    monkeypatch.setattr(posting, "recent_rejection_codes", held_on_first_read)

    async def write() -> posting.SubmittedVerdict:
        return await submit_verdict(
            engine_of(db_factory),
            project_id=world.project.id,
            commit_sha=SHA,
            pipeline_id=1,
            resolver=resolver_for(),
            adapter_factory=host.factory,
        )

    async with db_factory() as session:
        project = await session.get(Project, world.project.id)
        assert project is not None
        name = await gate_verdict_service.status_name_for(session, project)
        await session.commit()
    b = asyncio.create_task(write())
    await asyncio.wait_for(entered.wait(), 30)
    scan_of(world, SHA)
    a = asyncio.create_task(write())
    for _ in range(200):
        if a.done() or await _waiting_on_head_lock(db_factory, f"{world.project.id}:{SHA}:{name}"):
            break
        await asyncio.sleep(0.05)
    waited = not a.done()
    gate.set()
    first, second = await asyncio.wait_for(asyncio.gather(b, a), 60)
    assert waited, "the second writer read and posted while the first held the lock"
    assert [p["state"] for p in host.posts] == ["failed", "success"]
    assert (first.plan.target_state, second.plan.target_state) == ("failure", "success")
    newest = (await heads(db_factory, world.project.id))[-1]
    assert newest.is_head and newest.target_state == "success"


async def test_a_failed_first_post_does_not_block_the_second(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    host = Host(error=VcsBadGateway("timeout"))
    one = await submit_verdict(
        engine_of(db_factory),
        project_id=world.project.id,
        commit_sha=SHA,
        pipeline_id=1,
        resolver=resolver_for(),
        adapter_factory=host.factory,
    )
    host.error = None
    two = await submit_verdict(
        engine_of(db_factory),
        project_id=world.project.id,
        commit_sha=SHA,
        pipeline_id=1,
        resolver=resolver_for(),
        adapter_factory=host.factory,
    )
    assert (one.delivery.posted, two.delivery.posted) == (False, True)
    assert len(host.posts) == 1


# ---------------------------------------------------------------------------
# Unknown posts and the repost (review item 1)
# ---------------------------------------------------------------------------


def _timed_out() -> VcsBadGateway:
    try:
        raise VcsBadGateway("gitlab post-status failed: ReadTimeout") from httpx.ReadTimeout("t")
    except VcsBadGateway as exc:
        return exc


@dataclass
class LateHost:
    """A host that keeps the status per name, and can apply a post later
    than the portal gave up on it (the request timed out for the portal)."""

    state: dict[str, str] = field(default_factory=dict)
    posts: list[dict[str, Any]] = field(default_factory=list)
    late: list[dict[str, Any]] = field(default_factory=list)
    time_out_next: bool = False
    fail_next: bool = False
    gateway_next: bool = False

    def factory(self, credential: VcsCredential, **_: Any) -> Any:
        host = self

        class _Adapter:
            async def __aenter__(self) -> Any:
                return self

            async def __aexit__(self, *_: object) -> None:
                return None

            async def post_commit_status(self, **values: Any) -> PostedStatus:
                host.posts.append(values)
                if host.time_out_next:
                    host.time_out_next = False
                    host.late.append(values)
                    raise _timed_out()
                if host.fail_next:
                    host.fail_next = False
                    # A host error answer (not a gateway one): not applied.
                    raise VcsBadGateway("500", response_code=500)
                if host.gateway_next:
                    host.gateway_next = False
                    host.late.append(values)
                    raise VcsBadGateway("504", response_code=504)
                host.state[values["name"]] = values["state"]
                return PostedStatus(status=None)

        return _Adapter()

    def land_late(self) -> None:
        for values in self.late:
            self.state[values["name"]] = values["state"]
        self.late.clear()


async def _write(db_factory: async_sessionmaker[Any], world: World, host: Any) -> Any:
    return await submit_verdict(
        engine_of(db_factory),
        project_id=world.project.id,
        commit_sha=SHA,
        pipeline_id=7,
        resolver=resolver_for(),
        adapter_factory=host.factory,
    )


async def test_an_older_post_that_lands_late_is_corrected_by_the_repost(
    world: World, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The interleaving the lock cannot order: writer A posts success and
    times out for the portal, writer B posts failure, then A's request lands
    on the host. A is ``unknown`` (host_timeout), B is accepted but stays
    ``unknown`` (earlier_post_unsettled) while A may still land; once A has
    settled, ``repost_head`` posts B again with the pipeline id and text it
    kept, and the host ends on the newest verdict."""
    host = LateHost()
    scan_of(world, SHA, created_at=datetime.now(tz=UTC) - timedelta(days=1))
    host.time_out_next = True
    a = await _write(db_factory, world, host)
    critical_scan(world)
    b = await _write(db_factory, world, host)
    host.land_late()
    name = b.verdict.status_name
    assert host.state[name] == "success"  # the stale status the lock could not stop

    assert (a.delivery.state, a.delivery.reason, a.delivery.posted) == (
        "unknown",
        "host_timeout",
        False,
    )
    assert (b.delivery.state, b.delivery.reason, b.delivery.posted) == (
        "unknown",
        "earlier_post_unsettled",
        True,
    )
    # While A may still land, a repost would settle nothing.
    assert (
        await posting.repost_head(
            engine_of(db_factory),
            project_id=world.project.id,
            commit_sha=SHA,
            status_name=name,
            resolver=resolver_for(),
            adapter_factory=host.factory,
        )
        is None
    )
    monkeypatch.setattr(posting, "SETTLE_SECONDS", 0)
    delivery = await posting.repost_head(
        engine_of(db_factory),
        project_id=world.project.id,
        commit_sha=SHA,
        status_name=name,
        resolver=resolver_for(),
        adapter_factory=host.factory,
    )
    assert delivery is not None and delivery.state == "posted"
    assert host.state[name] == "failed"
    assert host.posts[-1] == {**host.posts[1], "pipeline_id": 7}
    old, new = await heads(db_factory, world.project.id)
    assert (old.delivery_state, old.delivery_reason) == ("unknown", "host_timeout")
    assert (new.delivery_state, new.delivery_reason, new.delivery_attempts) == ("posted", None, 2)


async def test_a_failed_post_of_the_newest_verdict_is_posted_again(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """The older success stays on the host when the newer failure's post
    fails; the newest verdict is ``failed`` and the repost replaces it."""
    host = LateHost()
    scan_of(world, SHA, created_at=datetime.now(tz=UTC) - timedelta(days=1))
    a = await _write(db_factory, world, host)
    critical_scan(world)
    host.fail_next = True
    b = await _write(db_factory, world, host)
    name = b.verdict.status_name
    assert (a.delivery.state, b.delivery.state, host.state[name]) == ("posted", "failed", "success")

    delivery = await posting.repost_head(
        engine_of(db_factory),
        project_id=world.project.id,
        commit_sha=SHA,
        status_name=name,
        resolver=resolver_for(),
        adapter_factory=host.factory,
    )
    assert delivery is not None and delivery.state == "posted"
    assert host.state[name] == "failed"
    assert host.posts[-1]["description"] == b.plan.description
    # A posted head is left alone.
    assert (
        await posting.repost_head(
            engine_of(db_factory),
            project_id=world.project.id,
            commit_sha=SHA,
            status_name=name,
            resolver=resolver_for(),
            adapter_factory=host.factory,
        )
        is None
    )


async def _repost(db_factory: async_sessionmaker[Any], world: World, name: str, host: Any) -> Any:
    return await posting.repost_head(
        engine_of(db_factory),
        project_id=world.project.id,
        commit_sha=SHA,
        status_name=name,
        resolver=resolver_for(),
        adapter_factory=host.factory,
    )


async def test_a_rows_own_timed_out_post_still_counts_after_its_repost_succeeds(
    world: World, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A's success post times out; A is then posted again and accepted. The
    first request may still land, so B (failure), accepted after that, must
    stay ``unknown``: the settle check reads A's maybe-sent time, which the
    successful repost of A does not clear."""
    host = LateHost()
    scan_of(world, SHA, created_at=datetime.now(tz=UTC) - timedelta(days=1))
    host.time_out_next = True
    a = await _write(db_factory, world, host)
    name = a.verdict.status_name
    assert (a.delivery.state, a.delivery.reason) == ("unknown", "host_timeout")
    # Its own request may still land: nothing to settle by reposting yet.
    assert await _repost(db_factory, world, name, host) is None
    [row] = await heads(db_factory, world.project.id)
    assert row.delivery_maybe_sent_at == row.delivery_attempted_at is not None
    first_attempt = row.delivery_attempted_at

    monkeypatch.setattr(posting, "SETTLE_SECONDS", 0)
    again = await _repost(db_factory, world, name, host)
    assert again is not None and again.state == "posted"
    [row] = await heads(db_factory, world.project.id)
    assert row.delivery_state == "posted"
    assert row.delivery_attempted_at is not None and first_attempt is not None
    assert row.delivery_maybe_sent_at == first_attempt < row.delivery_attempted_at

    monkeypatch.setattr(posting, "SETTLE_SECONDS", 300)
    critical_scan(world)
    b = await _write(db_factory, world, host)
    assert (b.delivery.state, b.delivery.reason, b.delivery.posted) == (
        "unknown",
        "earlier_post_unsettled",
        True,
    )
    # B was accepted: not a request that may have gone out unanswered.
    assert (await heads(db_factory, world.project.id))[1].delivery_maybe_sent_at is None
    host.land_late()
    assert host.state[name] == "success"  # A's first request, landed last
    assert await _repost(db_factory, world, name, host) is None


async def test_a_gateway_timeout_is_unknown_and_holds_the_repost(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """A proxy 504 may have passed the request on: the verdict is
    ``unknown``, its maybe-sent time is kept, and a repost waits."""
    host = LateHost()
    host.gateway_next = True
    done = await _write(db_factory, world, host)
    assert (done.delivery.state, done.delivery.reason, done.delivery.response_code) == (
        "unknown",
        "host_unavailable",
        504,
    )
    [row] = await heads(db_factory, world.project.id)
    assert row.delivery_maybe_sent_at == row.delivery_attempted_at is not None
    assert await _repost(db_factory, world, row.status_name, host) is None


def _target_opening(opener: Any, *, host_kind: str = "gitlab") -> Any:
    app_credential_id = uuid.uuid4()

    async def resolve(session: AsyncSession, project_id: uuid.UUID, **_: Any) -> PublisherTarget:
        return PublisherTarget(
            host_kind=host_kind,  # type: ignore[arg-type]
            repo_full_name=REPO,
            project_id=project_id,
            source="app_installation",
            opener=opener,
            app_credential_id=app_credential_id,
        )

    resolve.app_credential_id = app_credential_id  # type: ignore[attr-defined]
    return resolve


async def test_a_failed_token_mint_keeps_the_target_for_the_repost(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """A mint that fails once is a failed attempt with a reason code; the
    row keeps the target (its app credential) and ``failed``, so the repost
    opens the credential again and posts."""
    host = LateHost()
    mints: list[str] = []

    async def flaky(session: Any, client: Any) -> ResolvedPublisher:
        mints.append("mint")
        if len(mints) == 1:
            raise PublisherUnavailable("credential_unavailable")
        return ResolvedPublisher(
            credential=VcsCredential(
                host_kind="gitlab",
                api_base_url="https://gitlab.example/api/v4",
                token=TOKEN,
                source="app_installation",
            ),
            repo_full_name=REPO,
            project_id=world.project.id,
        )

    resolve = _target_opening(flaky)
    done = await submit_verdict(
        engine_of(db_factory),
        project_id=world.project.id,
        commit_sha=SHA,
        pipeline_id=7,
        resolver=resolve,
        adapter_factory=host.factory,
    )
    assert (done.delivery.state, done.delivery.reason, done.delivery.attempted) == (
        "failed",
        "credential_unavailable",
        False,
    )
    assert host.posts == []
    [row] = await heads(db_factory, world.project.id)
    assert (row.delivery_state, row.delivery_reason) == ("failed", "credential_unavailable")
    assert row.delivery_app_credential_id == resolve.app_credential_id
    assert row.delivery_maybe_sent_at is None

    delivery = await posting.repost_head(
        engine_of(db_factory),
        project_id=world.project.id,
        commit_sha=SHA,
        status_name=row.status_name,
        resolver=resolve,
        adapter_factory=host.factory,
    )
    assert delivery is not None and delivery.state == "posted"
    assert len(mints) == 2
    assert host.state[row.status_name] == posting.HOST_STATES[row.target_state]


async def test_a_slow_token_endpoint_runs_after_the_slot_and_within_the_deadline(
    world: World, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The token is minted after the write slot and the head lock are held
    and inside the post's deadline: a token endpoint that hangs ends the
    write as a failed attempt in about the deadline, with the slot held
    while it waited."""
    from services.gate_verdict_service import SLOT_LOCK_CLASS

    monkeypatch.setattr(posting, "POST_DEADLINE_SECONDS", 0.5)
    held: list[int] = []

    async def hanging(session: Any, client: Any) -> ResolvedPublisher:
        async with db_factory() as other:
            held.append(
                int(
                    await other.scalar(
                        text(
                            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
                            "AND classid = :c AND granted"
                        ),
                        {"c": SLOT_LOCK_CLASS},
                    )
                    or 0
                )
            )
        await asyncio.sleep(30)
        raise AssertionError("unreachable")

    host = LateHost()
    started = time.monotonic()
    done = await submit_verdict(
        engine_of(db_factory),
        project_id=world.project.id,
        commit_sha=SHA,
        pipeline_id=7,
        resolver=_target_opening(hanging),
        adapter_factory=host.factory,
    )
    assert time.monotonic() - started < 10
    assert held == [1]
    assert (done.delivery.state, done.delivery.reason, done.delivery.attempted) == (
        "failed",
        "host_timeout",
        False,
    )
    assert host.posts == []


async def test_the_row_says_unknown_while_its_post_is_in_flight(
    world: World, db_factory: async_sessionmaker[Any]
) -> None:
    """The verdict is committed as ``unknown`` before the request goes out,
    so a process that stops mid-post leaves a row a repost picks up."""
    release = asyncio.Event()
    host = Host(hold=release)
    task = asyncio.create_task(_write(db_factory, world, host))
    await asyncio.wait_for(host.entered.wait(), 30)
    [row] = await heads(db_factory, world.project.id)
    assert (row.delivery_state, row.delivery_posted) == ("unknown", False)
    assert row.delivery_attempted_at is not None and row.delivery_pipeline_id == 7
    release.set()
    done = await asyncio.wait_for(task, 30)
    assert done.delivery.state == "posted"


# ---------------------------------------------------------------------------
# One connection per write, and a deadline on the host (review items 2, 8)
# ---------------------------------------------------------------------------


class _SlowHost:
    """A host that never answers in time."""

    def factory(self, credential: VcsCredential, **_: Any) -> Any:
        class _Adapter:
            async def __aenter__(self) -> Any:
                return self

            async def __aexit__(self, *_: object) -> None:
                return None

            async def post_commit_status(self, **values: Any) -> PostedStatus:
                await asyncio.sleep(60)
                raise AssertionError("unreachable")

        return _Adapter()


async def test_writes_of_several_commits_share_a_pool_of_two_with_a_slow_host(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Four writes of four commits on a pool of two connections, against a
    host that never answers: each write holds one connection at a time and
    gives up on the host at the deadline, so all four finish (``unknown``)
    instead of waiting on each other for a second connection until the pool
    times out."""
    from sqlalchemy.ext.asyncio import create_async_engine

    from core.config import database_url

    monkeypatch.setattr(posting, "POST_DEADLINE_SECONDS", 0.5)
    engine = create_async_engine(database_url(), pool_size=2, max_overflow=0, pool_timeout=5)
    shas = [hashlib.sha1(f"pool {i}".encode()).hexdigest() for i in range(4)]
    started = asyncio.get_running_loop().time()
    try:
        results = await asyncio.wait_for(
            asyncio.gather(
                *(
                    submit_verdict(
                        engine,
                        project_id=world.project.id,
                        commit_sha=sha,
                        pipeline_id=7,
                        resolver=resolver_for(),
                        adapter_factory=_SlowHost().factory,
                    )
                    for sha in shas
                )
            ),
            60,
        )
    finally:
        await engine.dispose()
    assert [r.delivery.state for r in results] == ["unknown"] * 4
    assert {r.delivery.reason for r in results} == {"host_timeout"}
    assert asyncio.get_running_loop().time() - started < 15


async def test_evidence_held_by_a_retention_sweep_is_409_busy(
    world: World,
    client: AsyncClient,
    host: Host,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review item 3. A success verdict locks its scan ``FOR KEY SHARE``; a
    sweep holding the row ``FOR UPDATE`` past the wait limit is 409 busy,
    not a 500, and nothing is written or posted."""
    monkeypatch.setattr(gate_verdict_service, "HEAD_LOCK_TIMEOUT_SECONDS", 1)
    scan_id = scan_of(world, SHA)
    async with db_factory() as sweep:
        await sweep.execute(text("SELECT id FROM scans WHERE id = :id FOR UPDATE"), {"id": scan_id})
        response = await post(client, world)
        await sweep.rollback()
    assert (response.status_code, response.json()["type"]) == (409, PROBLEM + "verdict-busy")
    assert host.posts == [] and await heads(db_factory, world.project.id) == []


# ---------------------------------------------------------------------------
# GitLab's refused transition (review item 4)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("current", "posted", "reason", "state"),
    [
        ("failed", True, None, "posted"),
        ("success", False, "host_refused", "failed"),
        (None, False, "host_refused", "failed"),
    ],
)
async def test_a_refused_gitlab_transition_is_same_state_only_when_read_back(
    world: World,
    db_factory: async_sessionmaker[Any],
    current: str | None,
    posted: bool,
    reason: str | None,
    state: str,
) -> None:
    """GitLab answers 400 "Cannot transition status" for any refused
    transition. Only a status that already has the asked-for state counts
    as posted; one in another state (or none) is refused."""
    name = f"bomlens-portal/p-{world.suffix.lower()}"
    reads: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(
                400, json={"message": "Cannot transition status via :drop from :success"}
            )
        reads.append(request)
        listed = (
            []
            if current is None
            else [{"id": 3, "name": name, "status": current, "pipeline_id": 99}]
        )
        return httpx.Response(200, json=listed)

    async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as http:
        submitted = await submit_verdict(
            engine_of(db_factory),
            project_id=world.project.id,
            commit_sha=SHA,
            pipeline_id=99,
            resolver=resolver_for(),
            adapter_factory=lambda credential, **kw: GitLabAdapter(credential, **kw),
            http_client=http,
        )
    assert submitted.plan.target_state == "failure"
    assert (submitted.delivery.posted, submitted.delivery.reason, submitted.delivery.state) == (
        posted,
        reason,
        state,
    )
    assert submitted.delivery.response_code == 400
    [read] = reads
    assert read.url.params["pipeline_id"] == "99"


# ---------------------------------------------------------------------------
# The log (review item 5)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "named",
    [
        "https://ci:SECRET-userinfo@gitlab.example/other/app?private_token=SECRET-query",
        "other/app?access_token=SECRET-query",
    ],
)
async def test_a_refused_repository_is_logged_without_userinfo_or_query(
    world: World,
    client: AsyncClient,
    host: Host,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    named: str,
) -> None:
    with caplog.at_level(logging.DEBUG):
        response = await post(client, world, repository=named)
    assert response.status_code == 422
    captured = capsys.readouterr()
    logged = caplog.text + captured.out + captured.err
    assert "repository_mismatch" in logged
    assert "SECRET" not in logged and "SECRET" not in response.text


# ---------------------------------------------------------------------------
# Limits (review item 7)
# ---------------------------------------------------------------------------


async def test_a_caller_over_the_rate_limit_gets_429_after_access(
    world: World, client: AsyncClient, host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GATE_VERDICT_RATE_LIMIT", "1/minute")
    first = await post(client, world)
    second = await post(client, world)
    assert first.status_code == 201
    assert (second.status_code, second.json()["type"]) == (429, PROBLEM + "rate-limited")
    assert int(second.headers["retry-after"]) >= 1
    # The limit is checked after access: a stranger still learns nothing.
    for _ in range(2):
        hidden = await post(client, world, headers=bearer(jwt_for(world.stranger)))
        assert hidden.status_code == 404


async def test_a_project_with_its_write_slots_taken_gets_429(
    world: World,
    client: AsyncClient,
    host: Host,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from services.gate_verdict_service import SLOT_LOCK_CLASS

    monkeypatch.setenv("GATE_VERDICT_MAX_CONCURRENT_PER_PROJECT", "2")
    async with db_factory() as holder:
        for slot in range(2):
            await holder.execute(
                text("SELECT pg_advisory_lock(:c, hashtext(:k))"),
                {"c": SLOT_LOCK_CLASS, "k": f"{world.project.id}:{slot}"},
            )
        refused = await post(client, world)
        await holder.execute(text("SELECT pg_advisory_unlock_all()"))
        await holder.commit()
    assert (refused.status_code, refused.json()["type"]) == (429, PROBLEM + "too-many-writes")
    assert refused.headers["retry-after"] == "1"
    assert host.posts == [] and await heads(db_factory, world.project.id) == []
    assert (await post(client, world)).status_code == 201


async def _session_locks(factory: async_sessionmaker[Any]) -> int:
    from services.gate_verdict_service import SLOT_LOCK_CLASS

    async with factory() as session:
        return int(
            await session.scalar(
                text(
                    "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
                    "AND classid IN (:head, :slot) AND granted"
                ),
                {"head": HEAD_LOCK_CLASS, "slot": SLOT_LOCK_CLASS},
            )
            or 0
        )


async def test_no_session_lock_outlives_a_write_or_a_refusal(
    world: World,
    client: AsyncClient,
    host: Host,
    db_factory: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The head lock and the write slot are held at session level on a
    pooled connection; they are given back after a write, a refusal after
    they were taken (busy), and an unexpected error."""
    critical_scan(world)
    assert (await post(client, world)).status_code == 201
    assert await _session_locks(db_factory) == 0

    monkeypatch.setattr(gate_verdict_service, "HEAD_LOCK_TIMEOUT_SECONDS", 1)
    name = f"bomlens-portal/p-{world.suffix.lower()}"
    async with db_factory() as holder:
        await holder.execute(
            text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"),
            {"c": HEAD_LOCK_CLASS, "k": f"{world.project.id}:{SHA}:{name}"},
        )
        busy = await post(client, world)
        await holder.rollback()
    assert busy.status_code == 409
    assert await _session_locks(db_factory) == 0

    async def boom(*_: Any, **__: Any) -> Any:
        raise RuntimeError("unexpected")

    monkeypatch.setattr(posting, "evaluate_refs_in_snapshot", boom)
    assert (await post(client, world)).status_code == 500
    assert await _session_locks(db_factory) == 0


async def test_route_writes_of_several_commits_share_a_pool_of_two_with_a_slow_host(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Through the route: the request's own session ends its transaction
    before the write takes its connection, so four requests on a pool of
    two finish instead of each holding one connection while waiting for a
    second."""
    monkeypatch.setenv("DB_POOL_SIZE", "2")
    monkeypatch.setenv("DB_MAX_OVERFLOW", "0")
    monkeypatch.setenv("DB_POOL_TIMEOUT", "5")
    monkeypatch.setenv("GATE_VERDICT_RATE_LIMIT", "100/minute")
    monkeypatch.setattr(posting, "POST_DEADLINE_SECONDS", 0.5)
    monkeypatch.setattr(posting, "adapter_for", _SlowHost().factory)
    monkeypatch.setattr(vcs_connection_service, "resolve_status_target", resolver_for())
    app = build_app()
    app.include_router(verdict_router)
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    shas = [hashlib.sha1(f"route pool {i}".encode()).hexdigest() for i in range(4)]
    try:
        async with AsyncClient(transport=transport, base_url="http://testserver") as http:
            answers = await asyncio.wait_for(
                asyncio.gather(
                    *(
                        http.post(
                            url(world),
                            headers=member(world),
                            json={"commit_sha": sha, "pipeline_id": 7},
                        )
                        for sha in shas
                    )
                ),
                60,
            )
    finally:
        engine = getattr(app.state, "engine", None)
        if engine is not None:
            await engine.dispose()
    assert [a.status_code for a in answers] == [201] * 4, [a.text[:200] for a in answers]
    assert {a.json()["delivery_state"] for a in answers} == {"unknown"}


async def test_the_gates_and_the_description_come_from_one_snapshot(
    world: World, db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Everything the verdict reads is read in one REPEATABLE READ snapshot:
    an upload refusal committed after the gates were evaluated is not in
    this verdict's description (it would be under READ COMMITTED), and is
    in the next one."""
    from models import SecurityCheckUploadRejection

    real = getattr(posting, "evaluate_refs_in_snapshot")  # noqa: B009 (imported name)
    refused = False

    async def evaluate_then_refuse(*args: Any, **kwargs: Any) -> Any:
        nonlocal refused
        result = await real(*args, **kwargs)
        if not refused:
            refused = True
            now = datetime.now(tz=UTC)
            async with db_factory() as other:
                other.add(
                    SecurityCheckUploadRejection(
                        project_id=world.project.id,
                        user_id=world.member.id,
                        status_code=413,
                        problem_type="too-large",
                        bucket_start=now.replace(minute=0, second=0, microsecond=0),
                        last_rejected_at=now,
                    )
                )
                await other.commit()
        return result

    monkeypatch.setattr(posting, "evaluate_refs_in_snapshot", evaluate_then_refuse)
    host = Host()
    first = await _write(db_factory, world, host)
    second = await _write(db_factory, world, host)
    assert first.plan.target_state == second.plan.target_state == "failure"
    assert "Upload refused" not in first.plan.description
    assert "Upload refused: HTTP 413" in second.plan.description


# ---------------------------------------------------------------------------
# Reads (unit 4-17)
# ---------------------------------------------------------------------------


async def read(
    client: AsyncClient, world: World, suffix: str = "", headers: dict[str, str] | None = None
) -> httpx.Response:
    return await client.get(
        url(world) + suffix, headers=member(world) if headers is None else headers
    )


async def test_the_reads_answer_the_stored_verdicts(
    world: World, client: AsyncClient, host: Host
) -> None:
    critical_scan(world)
    first = (await post(client, world)).json()
    second = (await post(client, world)).json()
    other = (await post(client, world, commit_sha=OTHER_SHA)).json()

    listed = (await read(client, world)).json()
    assert [i["id"] for i in listed["items"]] == [other["id"], second["id"], first["id"]]
    assert (listed["total"], listed["page"]) == (3, 1)
    assert [i["is_head"] for i in listed["items"]] == [True, True, False]
    assert "sca" in listed["items"][1]["failed_checks"]
    assert listed["items"][1]["posted"] is True

    heads_only = (await read(client, world, "?heads_only=true")).json()
    assert [i["id"] for i in heads_only["items"]] == [other["id"], second["id"]]
    assert heads_only["total"] == 2

    of_commit = (await read(client, world, f"?commit_sha={SHA.upper()}")).json()
    assert [i["id"] for i in of_commit["items"]] == [second["id"], first["id"]]

    paged = (await read(client, world, "?page=2&page_size=2")).json()
    assert [i["id"] for i in paged["items"]] == [first["id"]]
    assert paged["total"] == 3

    bad = await read(client, world, "?commit_sha=zz")
    assert bad.status_code == 422 and bad.json()["type"] == PROBLEM + "invalid-commit-sha"

    detail = (await read(client, world, f"/{second['id']}")).json()
    assert detail["description"] == second["description"]
    assert detail["evidence_scan_id"] == second["evidence_scan_id"]
    sca = next(c for c in detail["checks"] if c["check_type"] == "sca")
    assert (sca["state"], sca["verdict"]) == ("violation", "fail")
    assert sca["policy"]["block_severity"] == "critical"
    assert detail["excepted_count"] == sum(c["excepted_count"] for c in detail["checks"])
    # Only a blocking gate that fails is named; a warning gate is not.
    assert detail["failed_checks"] == [
        c["check_type"]
        for c in detail["checks"]
        if c["policy"]["commit_status_enforcement_mode"] == "block" and c["verdict"] == "fail"
    ]


async def test_the_detail_says_why_a_re_evaluation_left_the_verdict(
    world: World, client: AsyncClient, host: Host
) -> None:
    """Unit 4-22a: ``reevaluation_note`` and ``evaluated_at`` reach the
    detail; a fresh verdict has neither."""
    critical_scan(world)
    verdict = (await post(client, world)).json()
    fresh = (await read(client, world, f"/{verdict['id']}")).json()
    assert (fresh["reevaluation_note"], fresh["evaluated_at"]) == (None, None)

    world.s.execute(
        sa.update(GateVerdict)
        .where(GateVerdict.id == uuid.UUID(verdict["id"]))
        .values(reevaluation_note="scan_commit_changed", evaluated_at=sa.func.now())
    )
    world.s.commit()
    noted = (await read(client, world, f"/{verdict['id']}")).json()
    assert noted["reevaluation_note"] == "scan_commit_changed"
    assert noted["evaluated_at"] is not None


async def test_an_upload_gate_capped_for_the_status_is_not_listed_as_failed(
    world: World, client: AsyncClient, host: Host
) -> None:
    critical_scan(world)
    policy(world, "sast", enforcement_mode="block")
    verdict = (await post(client, world)).json()
    detail = (await read(client, world, f"/{verdict['id']}")).json()
    sast = next(c for c in detail["checks"] if c["check_type"] == "sast")
    # A blocking gate whose missing run fails it, capped at observe for the
    # status: it did not decide the stored verdict.
    assert (sast["verdict"], sast["decides_overall"]) == ("fail", True)
    assert sast["policy"]["commit_status_enforcement_mode"] == "observe"
    assert "sast" not in detail["failed_checks"]


async def test_a_warning_gate_is_not_listed_as_failed(
    world: World, client: AsyncClient, host: Host
) -> None:
    critical_scan(world)
    policy(world, "sca", enforcement_mode="warn")
    verdict = (await post(client, world)).json()
    detail = (await read(client, world, f"/{verdict['id']}")).json()
    sca = next(c for c in detail["checks"] if c["check_type"] == "sca")
    assert (sca["verdict"], sca["decides_overall"]) == ("fail", False)
    assert "sca" not in detail["failed_checks"]


async def test_a_viewer_reads_and_hidden_reads_are_404(
    world: World, client: AsyncClient, host: Host
) -> None:
    critical_scan(world)
    verdict = (await post(client, world)).json()
    sibling = Project(
        team_id=world.group.id, name=f"S {world.suffix}", slug=f"s-{world.suffix.lower()}"
    )
    world.s.add(sibling)
    world.s.commit()
    world.s.execute(
        sa.update(Membership).where(Membership.user_id == world.member.id).values(role="viewer")
    )
    world.s.commit()
    assert (await read(client, world)).status_code == 200
    assert (await read(client, world, f"/{verdict['id']}")).status_code == 200

    stranger = bearer(jwt_for(world.stranger))
    for suffix in ("", f"/{verdict['id']}", f"/{uuid.uuid4()}", "?commit_sha=zz"):
        hidden = await read(client, world, suffix, stranger)
        assert hidden.status_code == 404, (suffix, hidden.text)
    missing = await read(client, world, f"/{uuid.uuid4()}")
    assert missing.status_code == 404 and missing.json()["title"] == "Verdict Not Found"
    # A verdict of one project is not another's, even for a member of both.
    through_sibling = await client.get(
        f"/v1/projects/{sibling.id}/gate-verdicts/{verdict['id']}", headers=member(world)
    )
    assert through_sibling.status_code == 404
    assert (await client.get(url(world))).status_code == 401


async def test_the_switch_off_hides_the_reads(
    world: World, client: AsyncClient, host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    from main import app

    critical_scan(world)
    verdict = (await post(client, world)).json()
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "false")
    for suffix in ("", f"/{verdict['id']}"):
        assert (await read(client, world, suffix)).status_code == 404
    paths = app.openapi()["paths"]
    assert "/v1/projects/{project_id}/gate-verdicts" not in paths
    assert "/v1/projects/{project_id}/gate-verdicts/{verdict_id}" not in paths


async def test_an_api_key_cannot_read_verdicts(
    world: World, client: AsyncClient, host: Host, db_factory: async_sessionmaker[Any]
) -> None:
    critical_scan(world)
    verdict = (await post(client, world)).json()
    _, key = await issue_key(db_factory, issuer=world.member, project_id=world.project.id)
    for suffix in ("", f"/{verdict['id']}"):
        response = await read(client, world, suffix, bearer(key))
        assert response.status_code == 401, (suffix, response.text)
