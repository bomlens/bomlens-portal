# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Webhook deliveries pin the commit they name (unit 4-06), on real Postgres.

  - With ``COMMIT_PINNED_SCANS_ENABLED`` on, the scan's ``requested_sha`` is
    the delivery's commit: GitHub ``after`` (push) and
    ``pull_request.head.sha``; GitLab ``checkout_sha`` (push) and
    ``object_attributes.last_commit.id``. The pull request and merge request
    payloads are the recorded fixtures the webhook tests already use.
  - With it off, the scan and its metadata are what they were before 4-06.
  - A value that is not a full commit (a deleted branch's all-zero ``after``,
    an option-shaped string) pins nothing and the scan runs unpinned.
  - A deleted ref ends the source match decisions in force on it.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

from core.crypto import encrypt_secret
from core.db import sync_session_scope
from models import GateVerdict, Project, Scan, ScanFollowup
from models.auth import AuditLog
from models.source_match import SourceMatchBundle
from services import gate_verdict_triggers, webhook_service
from services.engine_login import CHANGE_REQUEST_KEY
from services.source_match_preview import end_bundles_of_deleted_ref
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_team, unique_suffix

pytestmark = pytest.mark.integration

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "webhooks"
GITHUB_PR_HEAD = "4f2c9a1b7d3e5081ac6420f9e8b1d7c3a5920e64"
GITLAB_MR_HEAD = "e83f4b71c0a29d6e5148b3f7a920dc61e473805b"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture(autouse=True)
def _no_celery(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "services.scan_service.enqueue_scan", lambda scan: f"celery-{scan.id}", raising=False
    )


async def _factory(client: AsyncClient) -> Any:
    app = client._transport.app  # type: ignore[attr-defined]
    factory = getattr(app.state, "session_factory", None)
    if factory is None:
        from core.db import _ensure_state

        factory = _ensure_state(app)
    return factory


async def _project(client: AsyncClient, provider: str) -> tuple[str, str]:
    factory = await _factory(client)
    async with factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        host = "github.com" if provider == "github" else "gitlab.com"
        project.git_url = f"https://{host}/acme/pinned-{unique_suffix()}"
        secret = secrets.token_urlsafe(32)
        project.webhook_secret_encrypted = encrypt_secret(secret)
        project.webhook_provider = provider
        await session.commit()
        return str(project.git_url), secret


async def _scan(client: AsyncClient, result: dict[str, Any]) -> Scan:
    assert result["status"] == "enqueued", result
    factory = await _factory(client)
    async with factory() as session:
        scan: Scan = (
            await session.execute(select(Scan).where(Scan.id == uuid.UUID(str(result["scan_id"]))))
        ).scalar_one()
        return scan


async def _github(
    client: AsyncClient,
    event: str,
    payload: dict[str, Any],
    secret: str,
    delivery: str | None = None,
) -> Any:
    body = json.dumps(payload).encode()
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    response = await client.post(
        "/v1/webhooks/github",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-Hub-Signature-256": f"sha256={digest}",
            "X-GitHub-Event": event,
            "X-GitHub-Delivery": delivery or str(uuid.uuid4()),
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


async def _gitlab(
    client: AsyncClient,
    event: str,
    payload: dict[str, Any],
    secret: str,
    delivery: str | None = None,
) -> Any:
    response = await client.post(
        "/v1/webhooks/gitlab",
        content=json.dumps(payload).encode(),
        headers={
            "Content-Type": "application/json",
            "X-Gitlab-Token": secret,
            "X-Gitlab-Event": event,
            "X-Gitlab-Webhook-UUID": delivery or str(uuid.uuid4()),
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def _github_push(url: str, after: object) -> dict[str, Any]:
    return {
        "ref": "refs/heads/main",
        "after": after,
        "repository": {"clone_url": url, "html_url": url},
        "pusher": {"name": "octocat"},
    }


def _github_pr(url: str) -> dict[str, Any]:
    payload: dict[str, Any] = json.loads(
        (FIXTURES / "github_pull_request_opened.json").read_text(encoding="utf-8")
    )
    payload["repository"]["clone_url"] = url
    payload["repository"]["html_url"] = url
    return payload


def _gitlab_push(url: str, checkout_sha: object) -> dict[str, Any]:
    return {
        "object_kind": "push",
        "ref": "refs/heads/main",
        "checkout_sha": checkout_sha,
        "project": {"git_http_url": url, "web_url": url},
    }


def _gitlab_mr(url: str) -> dict[str, Any]:
    payload: dict[str, Any] = json.loads(
        (FIXTURES / "gitlab_merge_request_update.json").read_text(encoding="utf-8")
    )
    payload["project"]["git_http_url"] = url
    payload["project"]["web_url"] = url
    return payload


async def _deliver(client: AsyncClient, case: str, value: object = None) -> Scan:
    if case == "github_push":
        url, secret = await _project(client, "github")
        return await _scan(client, await _github(client, "push", _github_push(url, value), secret))
    if case == "github_pr":
        url, secret = await _project(client, "github")
        return await _scan(client, await _github(client, "pull_request", _github_pr(url), secret))
    if case == "gitlab_push":
        url, secret = await _project(client, "gitlab")
        return await _scan(
            client, await _gitlab(client, "Push Hook", _gitlab_push(url, value), secret)
        )
    url, secret = await _project(client, "gitlab")
    # A fresh head per run: GitLab deliveries without a header id are keyed
    # on it, and the fixture's own value would collide across runs. The
    # header id is sent here, so the fixture value is kept.
    return await _scan(client, await _gitlab(client, "Merge Request Hook", _gitlab_mr(url), secret))


async def _finish(client: AsyncClient, scan_id: uuid.UUID) -> None:
    """Without a result, so nothing covers what waits."""
    async with (await _factory(client))() as session:
        await session.execute(update(Scan).where(Scan.id == scan_id).values(status="failed"))
        await session.commit()


def _follow_up(project_id: uuid.UUID, ref: str) -> dict[str, Any]:
    from tasks.scan_followup import process_followup

    with sync_session_scope() as session:
        done: dict[str, Any] = process_followup(
            session, project_id=project_id, ref=ref, attempt=0
        )
        return done


_PUSHED = "c0ffee" + "0" * 33 + "1"


@pytest.mark.parametrize("newer", [False, True])
@pytest.mark.parametrize("provider", ["github", "gitlab"])
async def test_a_push_and_its_pull_request_share_the_scan(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, provider: str, newer: bool
) -> None:
    """Of one commit they need one scan. Of a newer commit the second is scanned after
    the one that runs."""
    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", "true")
    monkeypatch.setattr("tasks.scan_followup.scan_followup_task.apply_async", lambda **_kw: None)
    url, secret = await _project(client, provider)
    if provider == "github":
        request, head = _github_pr(url), GITHUB_PR_HEAD
        branch = request["pull_request"]["head"]["ref"]
        push = {**_github_push(url, _PUSHED if newer else head), "ref": f"refs/heads/{branch}"}
        scan = await _scan(client, await _github(client, "push", push, secret))
        second = await _github(client, "pull_request", request, secret)
    else:
        request, head = _gitlab_mr(url), GITLAB_MR_HEAD
        branch = request["object_attributes"]["source_branch"]
        push = {**_gitlab_push(url, _PUSHED if newer else head), "ref": f"refs/heads/{branch}"}
        scan = await _scan(client, await _gitlab(client, "Push Hook", push, secret))
        second = await _gitlab(client, "Merge Request Hook", request, secret)
    assert scan.ref == branch
    assert second["status"] == "skipped_active_scan"
    async with (await _factory(client))() as session:
        waiting = await session.scalars(
            select(ScanFollowup).where(ScanFollowup.project_id == scan.project_id)
        )
        assert [(x.ref, x.commit_sha) for x in waiting] == ([(branch, head)] if newer else [])
    await _finish(client, scan.id)
    done = await asyncio.to_thread(_follow_up, scan.project_id, branch)
    if not newer:
        assert done == {"outcome": "nothing_pending"}
        return
    assert done["outcome"] == "enqueued", done
    followed = await _scan(client, {"status": "enqueued", "scan_id": done["scan_id"]})
    assert (followed.ref, followed.requested_sha) == (branch, head)
    assert followed.scan_metadata["ref"] == f"refs/heads/{branch}"


@pytest.mark.parametrize("provider", ["github", "gitlab"])
async def test_a_pull_request_event_that_comes_after_the_next_push(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, provider: str
) -> None:
    """The next push says which commit it came after, so that one is not scanned in
    its place."""
    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", "true")
    monkeypatch.setattr("tasks.scan_followup.scan_followup_task.apply_async", lambda **_kw: None)
    url, secret = await _project(client, provider)
    first = "a" * 40
    if provider == "github":
        request, head = _github_pr(url), GITHUB_PR_HEAD
        branch = request["pull_request"]["head"]["ref"]

        async def push(commit: str, before: str) -> dict[str, Any]:
            body = {**_github_push(url, commit), "ref": f"refs/heads/{branch}", "before": before}
            result: dict[str, Any] = await _github(client, "push", body, secret)
            return result

        scan = await _scan(client, await push(first, "0" * 40))
        assert "previous_commit_sha" not in scan.scan_metadata
        await push(_PUSHED, head)
        late = await _github(client, "pull_request", request, secret)
    else:
        request, head = _gitlab_mr(url), GITLAB_MR_HEAD
        branch = request["object_attributes"]["source_branch"]

        async def push(commit: str, before: str) -> dict[str, Any]:
            body = {**_gitlab_push(url, commit), "ref": f"refs/heads/{branch}", "before": before}
            result: dict[str, Any] = await _gitlab(client, "Push Hook", body, secret)
            return result

        scan = await _scan(client, await push(first, "0" * 40))
        assert "previous_commit_sha" not in scan.scan_metadata
        await push(_PUSHED, head)
        late = await _gitlab(client, "Merge Request Hook", request, secret)
    assert late["status"] == "skipped_active_scan"
    await _finish(client, scan.id)
    done = await asyncio.to_thread(_follow_up, scan.project_id, branch)
    followed = await _scan(client, {"status": "enqueued", "scan_id": done["scan_id"]})
    assert followed.requested_sha == _PUSHED


@pytest.mark.parametrize(
    ("case", "value", "expected"),
    [
        ("github_push", _PUSHED, _PUSHED),
        ("github_push", _PUSHED.upper(), _PUSHED),
        ("github_pr", None, GITHUB_PR_HEAD),
        ("gitlab_push", _PUSHED, _PUSHED),
        ("gitlab_mr", None, GITLAB_MR_HEAD),
    ],
)
async def test_a_delivery_pins_the_commit_it_names(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    case: str,
    value: object,
    expected: str,
) -> None:
    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", "true")
    scan = await _deliver(client, case, value)
    assert scan.requested_sha == expected
    assert scan.scan_metadata["commit_sha"] == expected
    assert (scan.scanned_sha, scan.sha_source) == (None, None)


@pytest.mark.parametrize(
    ("case", "value"),
    [
        ("github_push", "--upload-pack=touch /tmp/pwned"),
        ("github_push", "a" * 39),
        ("github_push", None),
        ("github_push", 12345),
        ("gitlab_push", "0" * 40),
        ("gitlab_push", "a" * 40 + " x"),
    ],
)
async def test_a_value_that_is_not_a_commit_pins_nothing(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, case: str, value: object
) -> None:
    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", "true")
    scan = await _deliver(client, case, value)
    assert scan.requested_sha is None
    assert "commit_sha" not in scan.scan_metadata


@pytest.mark.parametrize("case", ["github_push", "github_pr", "gitlab_push", "gitlab_mr"])
async def test_switch_off_leaves_the_scan_as_before(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """Golden: the metadata keys a webhook scan carried before unit 4-06, and
    the origin of a change request (``services.engine_login``)."""
    monkeypatch.delenv("COMMIT_PINNED_SCANS_ENABLED", raising=False)
    scan = await _deliver(client, case, _PUSHED)
    assert scan.requested_sha is None
    assert set(scan.scan_metadata) <= {
        "trigger",
        "source",
        "provider",
        "event_type",
        "delivery_id",
        "ref",
        "vcs_sender",
        CHANGE_REQUEST_KEY,
    }
    assert {"trigger", "source", "provider", "event_type", "delivery_id", "ref"} <= set(
        scan.scan_metadata
    )


# ---------------------------------------------------------------------------
# A newer commit while the ref is busy (PR #851 review item 5)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("switch", "follows_up"), [("true", True), ("false", False)])
async def test_a_push_while_another_commit_scans_leaves_one_follow_up(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, switch: str, follows_up: bool
) -> None:
    """Push A scans; pushes B and C arrive while it runs. The Git host is
    answered ``skipped_active_scan`` as before. With the switch on one
    follow-up is left for the ref, holding C (the newest); with it off
    nothing is, exactly as before."""
    from models import ScanFollowup

    dispatched: list[dict[str, Any]] = []
    monkeypatch.setattr(
        "tasks.scan_followup.scan_followup_task.apply_async",
        lambda *_a, **kw: dispatched.append(kw),
    )
    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", switch)
    url, secret = await _project(client, "github")
    first = await _github(client, "push", _github_push(url, "a" * 40), secret)
    scan = await _scan(client, first)
    for commit in ("b" * 40, "c" * 40):
        result = await _github(client, "push", _github_push(url, commit), secret)
        assert result["status"] == "skipped_active_scan"
        assert result.get("scan_id") is None

    factory = await _factory(client)
    async with factory() as session:
        rows = (
            await session.execute(
                select(ScanFollowup.ref, ScanFollowup.commit_sha).where(
                    ScanFollowup.project_id == scan.project_id
                )
            )
        ).all()
    if follows_up:
        assert [(r.ref, r.commit_sha) for r in rows] == [("main", "c" * 40)]
        assert [d["kwargs"] for d in dispatched] == [
            {"project_id": str(scan.project_id), "ref": "main"}
        ] * 2
    else:
        assert rows == []
        assert dispatched == []


@pytest.mark.parametrize("provider", ["github", "gitlab"])
async def test_a_deleted_ref_ends_its_source_match_decisions(
    client: AsyncClient, provider: str
) -> None:
    url, secret = await _project(client, provider)
    factory = await _factory(client)
    places = [("gone", "branch"), ("gone", "other_ref"), ("kept", "branch")]
    lists = ("before_libraries", "base_libraries", "after_libraries")
    empty: dict[str, Any] = {x: [] for x in (*lists, "allowed", "newly_blocking", "recheck")}
    async with factory() as session:
        project_id = await session.scalar(select(Project.id).where(Project.git_url == url))
        session.add_all(
            SourceMatchBundle(
                project_id=project_id,
                ref=ref,
                origin=origin,
                generation=1,
                last_sequence=1,
                input_sha256={},
                document=[],
                premises={},
                pinned_sha256="a" * 64,
                approval_settings={},
                state=state,
                **empty,
            )
            for ref, origin in places
            for state in ("effective", "queued", "failed")
        )
        await session.commit()

    async def deliver(ref: str) -> set[tuple[str | None, str, str]]:
        if provider == "github":
            push = {**_github_push(url, "0" * 40), "ref": ref, "deleted": True}
            answer = await _github(client, "push", push, secret)
        else:
            push = {**_gitlab_push(url, None), "ref": ref, "after": "0" * 40}
            event = "Tag Push Hook" if ref.startswith("refs/tags/") else "Push Hook"
            answer = await _gitlab(client, event, push, secret)
        assert answer["status"] == "ignored"
        async with factory() as session:
            rows = await session.execute(
                select(SourceMatchBundle.ref, SourceMatchBundle.origin, SourceMatchBundle.state)
                .where(SourceMatchBundle.project_id == project_id)
                .distinct()
            )
            return {(ref, origin, state) for ref, origin, state in rows}

    live = {(*place, state) for place in places for state in ("effective", "queued", "failed")}
    assert await deliver("refs/heads/other") == live
    ended = {("gone", "branch", state) for state in ("superseded", "failed")}
    after = {x for x in live if x[:2] != ("gone", "branch")} | ended
    assert await deliver("refs/heads/gone") == after
    ended |= {("gone", "other_ref", state) for state in ("superseded", "failed")}
    after = {x for x in live if x[0] != "gone"} | ended
    assert await deliver("refs/tags/gone") == after
    async with factory() as session:
        rows = await session.scalars(
            select(AuditLog)
            .where(AuditLog.action == "source_match.ref_deleted")
            .where(AuditLog.target_id == str(project_id))
        )
        audited = [(x.target_table, x.group_id, x.diff) for x in rows]
        team_id = await session.scalar(select(Project.team_id).where(Project.id == project_id))
    # One for each ref that had something, and none for the other.
    assert sorted(
        (table, group, x["ref"], x["origin"], len(x["bundles"])) for table, group, x in audited
    ) == [
        ("source_match_bundles", team_id, "gone", origin, 2) for origin in ("branch", "other_ref")
    ]


@pytest.mark.parametrize("provider", ["github", "gitlab"])
async def test_a_deleted_ref_has_the_verdicts_of_its_commits_judged_again(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, provider: str
) -> None:
    """Where the commit was asked for as another ref too."""
    from core.config import GATE_VERDICT_REPOST_TASK
    from tasks.celery_app import celery_app

    monkeypatch.setitem(
        celery_app.conf.beat_schedule,
        "gate-verdict-repost",
        {"task": GATE_VERDICT_REPOST_TASK, "schedule": 60.0},
    )
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    sent: list[dict[str, Any]] = []
    monkeypatch.setattr(gate_verdict_triggers, "_send", sent.append)
    url, secret = await _project(client, provider)
    factory = await _factory(client)

    def verdict(sha: str, head: bool, *refs: str) -> GateVerdict:
        return GateVerdict(
            project_id=project_id,
            commit_sha=sha * 40,
            status_name="bomlens-portal/x",
            is_head=head,
            checks=[],
            overall="fail",
            target_state="failure",
            ref=f"refs/{refs[0]}",
            asked_refs=[{"ref": f"refs/{ref}", "scan_id": None} for ref in refs],
        )

    async with factory() as session:
        project_id = await session.scalar(select(Project.id).where(Project.git_url == url))
        full = verdict("d", True, "heads/one")
        waiting = [{"ref": "refs/heads/waiting"}]
        nameless = {"ref": None, "scan_id": None, "waiting": waiting}
        full.asked_refs = [*(full.asked_refs or ()), nameless]
        session.add_all(
            [
                verdict("a", True, "heads/both", "tags/both"),
                verdict("b", True, "heads/alone"),
                verdict("c", False, "heads/before", "heads/both"),
                full,
            ]
        )
        await session.commit()

    async def judged_again(ref: str) -> bool:
        sent.clear()
        if provider == "github":
            push = {**_github_push(url, "0" * 40), "ref": ref, "deleted": True}
            await _github(client, "push", push, secret)
        else:
            push = {**_gitlab_push(url, None), "ref": ref, "after": "0" * 40}
            event = "Tag Push Hook" if ref.startswith("refs/tags/") else "Push Hook"
            await _gitlab(client, event, push, secret)
        assert sent in ([], [{"project_ids": [str(project_id)], "cause": "ref_deleted"}])
        return bool(sent)

    for ref, expected in (
        ("refs/heads/both", True),
        ("refs/tags/both", True),
        ("refs/heads/waiting", True),
        ("refs/heads/alone", False),
        ("refs/heads/before", False),
        ("refs/heads/other", False),
    ):
        assert await judged_again(ref) is expected, ref
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "false")
    assert not await judged_again("refs/heads/both")


@pytest.mark.parametrize("broken", ["ending", "commit"])
@pytest.mark.parametrize("provider", ["github", "gitlab"])
async def test_a_deleted_ref_whose_delivery_failed_is_sent_again(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, provider: str, broken: str
) -> None:
    url, secret = await _project(client, provider)
    factory = await _factory(client)
    delivery = str(uuid.uuid4())

    async def add(state: str) -> uuid.UUID:
        async with factory() as session:
            project_id = await session.scalar(select(Project.id).where(Project.git_url == url))
            empty: dict[str, Any] = {
                x: []
                for x in (
                    "before_libraries",
                    "base_libraries",
                    "after_libraries",
                    "allowed",
                    "newly_blocking",
                    "recheck",
                )
            }
            row = SourceMatchBundle(
                project_id=project_id,
                ref="gone",
                origin="branch",
                generation=1,
                last_sequence=1,
                input_sha256={},
                document=[],
                premises={},
                pinned_sha256="a" * 64,
                approval_settings={},
                state=state,
                **empty,
            )
            session.add(row)
            await session.commit()
            return row.id

    async def state(bundle_id: uuid.UUID) -> str | None:
        async with factory() as session:
            found: str | None = await session.scalar(
                select(SourceMatchBundle.state).where(SourceMatchBundle.id == bundle_id)
            )
            return found

    async def deliver() -> str:
        ref = "refs/heads/gone"
        if provider == "github":
            push = {**_github_push(url, "0" * 40), "ref": ref, "deleted": True}
            answer = await _github(client, "push", push, secret, delivery)
        else:
            push = {**_gitlab_push(url, None), "ref": ref, "after": "0" * 40}
            answer = await _gitlab(client, "Push Hook", push, secret, delivery)
        return str(answer["status"])

    bundle_id = await add("effective")
    real = end_bundles_of_deleted_ref

    async def fails(session: Any, *given: Any, **named: Any) -> int:
        if broken == "ending":
            raise RuntimeError("no")
        ended = await real(session, *given, **named)

        async def commit() -> None:
            raise RuntimeError("no")

        session.commit = commit
        return ended

    with monkeypatch.context() as patched:
        patched.setattr(webhook_service, "end_bundles_of_deleted_ref", fails)
        # The host is told, so that it can send it again.
        with pytest.raises((RuntimeError, AssertionError)):
            await deliver()
    assert await state(bundle_id) == "effective"

    # Somebody made the branch again, and decided about it, before that.
    later = await add("queued")
    assert await deliver() == "ignored"
    assert (await state(bundle_id), await state(later)) == ("superseded", "queued")
    assert await deliver() == "duplicate"
    assert await state(later) == "queued"
