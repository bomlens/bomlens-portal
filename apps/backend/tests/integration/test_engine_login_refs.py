# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Every way a source scan starts, against every kind of ref, up to the login.

Each case goes through the real entry point (a signed webhook delivery, the
capacity retry, the follow-up, a redelivery, the API with a session or an API
key, a batch, a schedule), then the worker's real fetch from a repository on
disk, and asks ``services.engine_login`` about the row that is left. Nothing
here writes the facts the decision reads.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import subprocess
import uuid
import zipfile
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

from core.crypto import encrypt_secret
from core.db import sync_session_scope
from core.security import create_access_token
from models import Project, Scan, ScanFollowup, ScanSchedule, Team
from services import engine_login
from services.engine_login import CHANGE_REQUEST_KEY, FETCHED_REF_KEY
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
    unique_suffix,
)

pytestmark = pytest.mark.integration

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "webhooks"
ORIGINS: dict[str, Any] = json.loads(
    (FIXTURES / "change_request_origins.json").read_text(encoding="utf-8")
)
SECRET = "webhook-secret-for-login-refs"  # noqa: S105 - a test value


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


# ---------------------------------------------------------------------------
# The repository the worker fetches from
# ---------------------------------------------------------------------------


def _git(*args: str, cwd: Path) -> str:
    done = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.strip()


class _Remote:
    def __init__(self, tmp_path: Path) -> None:
        work = tmp_path / "work"
        work.mkdir()
        _git("init", "-q", "-b", "main", ".", cwd=work)
        self.main = self._commit(work, "main")
        # On main's own commit, so a fetch of main meets a tag that points at it.
        _git("tag", "v1.0", cwd=work)
        _git("tag", "-a", "v1.0-annotated", "-m", "x", cwd=work)
        _git("branch", "pull/9/head", cwd=work)
        _git("checkout", "-q", "-b", "outside", cwd=work)
        self.request = self._commit(work, "request")
        _git("checkout", "-q", "main", cwd=work)
        _git("branch", "-q", "-D", "outside", cwd=work)
        self.path = tmp_path / "remote.git"
        _git("clone", "-q", "--bare", str(work), str(self.path), cwd=tmp_path)
        _git("fetch", "-q", str(work), self.request, cwd=self.path)
        for ref in (
            "refs/pull/12/head",
            "refs/pull/12/merge",
            "refs/merge-requests/7/head",
            # Those of the recorded deliveries.
            "refs/heads/feature/rate-limit",
            "refs/heads/chore/pin-oidc",
            f"refs/keep-around/{self.request}",
        ):
            _git("update-ref", ref, self.request, cwd=self.path)
        self._merge_request_8(work)
        # As GitHub and GitLab do: a commit by its id, a fork's included.
        _git("config", "uploadpack.allowAnySHA1InWant", "true", cwd=self.path)

    def _merge_request_8(self, work: Path) -> None:
        """Merge request 8 merges ``topic``. GitLab made two commits for it that
        are on no branch: the merged result and the merge train's."""
        _git("checkout", "-q", "-b", "topic", cwd=work)
        self.feature = self._commit(work, "feature")
        _git("push", "-q", str(self.path), "topic", cwd=work)
        _git("update-ref", "refs/merge-requests/8/head", self.feature, cwd=self.path)
        self.results = {}
        for kind in ("merge", "train"):
            (work / "which.txt").write_text(kind, encoding="utf-8")
            _git("add", "which.txt", cwd=work)
            sha = _git(
                "commit-tree", _git("write-tree", cwd=work),
                "-p", self.main, "-p", self.feature, "-m", kind, cwd=work,
            )  # fmt: skip
            _git("push", "-q", str(self.path), f"{sha}:refs/merge-requests/8/{kind}", cwd=work)
            self.results[kind] = sha

    @staticmethod
    def _commit(work: Path, label: str) -> str:
        (work / "which.txt").write_text(label, encoding="utf-8")
        _git("add", "which.txt", cwd=work)
        _git("commit", "-q", "-m", label, cwd=work)
        return _git("rev-parse", "HEAD", cwd=work)


@pytest.fixture
def remote(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Remote:
    made = _Remote(tmp_path)
    monkeypatch.setattr(
        "tasks.scan_source.validate_git_url_with_ip", lambda _url: (str(made.path), "127.0.0.1")
    )
    return made


@pytest.fixture(autouse=True)
def _no_broker(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        "services.scan_service.enqueue_scan", lambda scan: f"celery-{scan.id}", raising=False
    )
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "ws"))


def _after_checkout(scan_id: object, tmp_path: Path) -> tuple[str | None, dict[str, Any]]:
    """Fetch as the worker does, then decide as the engine worker does."""
    from tasks import scan_source

    scan_uuid = uuid.UUID(str(scan_id))
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_uuid)
        assert scan is not None
        project = session.get(Project, scan.project_id)
        assert project is not None
        facts = {
            "git_url": project.git_url,
            "project_id": project.id,
            "scan_metadata": dict(scan.scan_metadata),
            "requested_sha": scan.requested_sha,
        }
    scan_source._fetch_source(
        scan_uuid=scan_uuid, workspace=tmp_path / uuid.uuid4().hex, mock_only=False, **facts
    )
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_uuid)
        assert scan is not None
        return engine_login.withheld_reason(scan), dict(scan.scan_metadata)


#: Provider, event name, body.
_Delivery = tuple[str, str, dict[str, Any]]


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


async def _factory(client: AsyncClient) -> Any:
    from core.db import _ensure_state

    app = client._transport.app  # type: ignore[attr-defined]
    return getattr(app.state, "session_factory", None) or _ensure_state(app)


async def _seed(client: AsyncClient, provider: str = "github") -> tuple[Project, dict[str, str]]:
    factory = await _factory(client)
    async with factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        user = await make_user(session)
        await make_membership(session, user=user, team=team, role="group_admin")
        project = await make_project(session, team=team)
        project.git_url = f"https://{provider}.com/acme/login-{unique_suffix()}"
        project.webhook_secret_encrypted = encrypt_secret(SECRET)
        project.webhook_provider = provider
        await session.commit()
        token = create_access_token(subject=str(user.id))
        return project, {"Authorization": f"Bearer {token}"}


def _payload(case: str, url: str, remote: _Remote) -> _Delivery:
    """``(provider, event, body)``: a recorded delivery with a recorded origin."""
    provider, _, kind = case.partition(":")
    # GitLab's tag push event is one the receiver ignores.
    pushed = {"branch": "refs/heads/main", "tag": "refs/tags/v1.0"}
    if provider == "github":
        repository = {"clone_url": url, "html_url": url}
        if kind in pushed:
            return "github", "push", {
                "ref": pushed[kind], "after": remote.main, "repository": repository
            }  # fmt: skip
        body = json.loads((FIXTURES / "github_pull_request_opened.json").read_text("utf-8"))
        body["repository"].update(repository)
        for side in ("head", "base"):
            body["pull_request"][side]["repo"] = ORIGINS["github"][kind][side]["repo"]
        body["pull_request"]["head"]["sha"] = remote.request
        return "github", "pull_request", body
    repository = {"git_http_url": url, "web_url": url}
    if kind in pushed:
        return "gitlab", "Push Hook", {
            "object_kind": "push",
            "ref": pushed[kind],
            "checkout_sha": remote.main,
            "project": repository,
        }  # fmt: skip
    body = json.loads((FIXTURES / "gitlab_merge_request_update.json").read_text("utf-8"))
    body["project"].update(repository)
    for key in ("source_project_id", "target_project_id"):
        body["object_attributes"][key] = ORIGINS["gitlab"][kind][key]
    body["object_attributes"]["last_commit"]["id"] = remote.request
    return "gitlab", "Merge Request Hook", body


async def _deliver(
    client: AsyncClient, delivery: _Delivery, delivery_id: str
) -> dict[str, Any]:
    provider, event, payload = delivery
    body = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    if provider == "github":
        digest = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
        headers |= {
            "X-Hub-Signature-256": f"sha256={digest}",
            "X-GitHub-Event": event,
            "X-GitHub-Delivery": delivery_id,
        }
    else:
        headers |= {
            "X-Gitlab-Token": SECRET,
            "X-Gitlab-Event": event,
            "X-Gitlab-Webhook-UUID": delivery_id,
        }
    response = await client.post(f"/v1/webhooks/{provider}", content=body, headers=headers)
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


async def _block(client: AsyncClient, project_id: uuid.UUID, ref: str) -> uuid.UUID:
    factory = await _factory(client)
    async with factory() as session:
        project = await session.get(Project, project_id)
        scan = await make_scan(session, project=project, status="running", ref=ref)
        await session.commit()
        return uuid.UUID(str(scan.id))


async def _unblock(client: AsyncClient, scan_id: uuid.UUID) -> None:
    factory = await _factory(client)
    async with factory() as session:
        await session.execute(update(Scan).where(Scan.id == scan_id).values(status="succeeded"))
        await session.commit()


async def _direct(client: AsyncClient, delivery: _Delivery, **_: Any) -> object:
    result = await _deliver(client, delivery, str(uuid.uuid4()))
    assert result["status"] == "enqueued", result
    return result["scan_id"]


async def _capacity_retry(
    client: AsyncClient, delivery: _Delivery, project_id: uuid.UUID, monkeypatch: pytest.MonkeyPatch
) -> object:
    from tasks.webhook_capacity_retry import _process_capacity_retry

    sent: list[dict[str, Any]] = []
    monkeypatch.setattr(
        "tasks.webhook_capacity_retry.webhook_capacity_retry_task.apply_async",
        lambda **kw: sent.append(kw["kwargs"]),
    )
    monkeypatch.setenv("SCAN_CONCURRENCY_CAP_PER_TEAM", "1")
    blocker = await _block(client, project_id, "release/1.x")
    result = await _deliver(client, delivery, str(uuid.uuid4()))
    assert result["status"] == "skipped_team_at_capacity", result
    await _unblock(client, blocker)
    # As the broker carries it.
    (message,) = json.loads(json.dumps(sent, default=str))
    with sync_session_scope() as session:
        done = _process_capacity_retry(
            session,
            delivery_id=uuid.UUID(message["delivery_id"]),
            project_id=project_id,
            metadata=message["metadata"],
            attempt=0,
        )
    return done["scan_id"]


async def _redelivery(
    client: AsyncClient, delivery: _Delivery, project_id: uuid.UUID, monkeypatch: pytest.MonkeyPatch
) -> object:
    monkeypatch.setenv("WEBHOOK_CAPACITY_RETRY_ENABLED", "false")
    monkeypatch.setenv("SCAN_CONCURRENCY_CAP_PER_TEAM", "1")
    blocker = await _block(client, project_id, "release/1.x")
    same_id = str(uuid.uuid4())
    result = await _deliver(client, delivery, same_id)
    assert result["status"] == "skipped_team_at_capacity", result
    await _unblock(client, blocker)
    result = await _deliver(client, delivery, same_id)
    assert result["status"] == "enqueued", result
    return result["scan_id"]


async def _followup(
    client: AsyncClient, delivery: _Delivery, project_id: uuid.UUID, monkeypatch: pytest.MonkeyPatch
) -> object:
    from services.scan_service import normalize_ref
    from services.webhook_service import _github_ref, _gitlab_ref
    from tasks.scan_followup import process_followup

    # A follow-up exists for commit-pinned scans, so this path covers those.
    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", "true")
    monkeypatch.setattr("tasks.scan_followup.scan_followup_task.apply_async", lambda **_kw: None)
    provider, event, payload = delivery
    ref = normalize_ref((_github_ref if provider == "github" else _gitlab_ref)(payload, event))
    assert ref is not None
    blocker = await _block(client, project_id, ref)
    result = await _deliver(client, delivery, str(uuid.uuid4()))
    assert result["status"] == "skipped_active_scan", result
    await _unblock(client, blocker)
    with sync_session_scope() as session:
        assert session.scalar(select(ScanFollowup).where(ScanFollowup.project_id == project_id))
        done = process_followup(session, project_id=project_id, ref=ref, attempt=0)
    assert done["outcome"] == "enqueued", done
    return done["scan_id"]


_STARTS: dict[str, Any] = {
    "direct": _direct,
    "capacity_retry": _capacity_retry,
    "redelivery": _redelivery,
    "followup": _followup,
}


#: What git fetched. A pull request of the repository itself is its branch.
_FETCHED = {
    "github:branch": "refs/heads/main",
    "github:tag": "refs/tags/v1.0",
    "github:same_repository": "refs/heads/feature/rate-limit",
    "github:fork": "refs/pull/12/head",
    "github:fork_deleted": "refs/pull/12/head",
    "gitlab:branch": "refs/heads/main",
    "gitlab:same_repository": "refs/heads/chore/pin-oidc",
    "gitlab:fork": "refs/merge-requests/7/head",
}


@pytest.mark.parametrize("start", sorted(_STARTS))
@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("github:branch", None),
        ("github:tag", None),
        ("github:same_repository", None),
        ("github:fork", "change_request"),
        ("github:fork_deleted", "change_request"),
        ("gitlab:branch", None),
        ("gitlab:same_repository", None),
        ("gitlab:fork", "change_request"),
    ],
)
async def test_a_webhook_scan(
    client: AsyncClient,
    remote: _Remote,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    start: str,
    case: str,
    expected: str | None,
) -> None:
    project, _ = await _seed(client, case.partition(":")[0])
    delivery = _payload(case, str(project.git_url), remote)
    scan_id = await _STARTS[start](
        client, delivery, project_id=project.id, monkeypatch=monkeypatch
    )
    reason, metadata = _after_checkout(scan_id, tmp_path)
    assert reason == expected
    assert (CHANGE_REQUEST_KEY in metadata) is case.endswith("same_repository")
    assert metadata[FETCHED_REF_KEY] == _FETCHED[case]


@pytest.mark.parametrize("ref", ["topic", "refs/heads/topic"])
@pytest.mark.parametrize(
    ("event", "commit", "expected"),
    [
        ("merged_result", "merge", "change_request"),
        ("merge_train", "train", "change_request"),
        # A pipeline of the branch, and a merge request pipeline on the branch's
        # own commit: what is scanned is on the branch.
        (None, "feature", None),
        ("detached", "feature", None),
        ("merged_result", "feature", None),
    ],
)
async def test_a_gitlab_job_that_names_its_branch_and_commit(
    client: AsyncClient,
    remote: _Remote,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    event: str | None,
    commit: str,
    expected: str | None,
    ref: str,
) -> None:
    """The template sends the source branch as the ref, also when the commit is
    one GitLab made of the merge request."""
    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", "true")
    project, headers = await _seed(client, "gitlab")
    sha = remote.feature if commit == "feature" else remote.results[commit]
    metadata: dict[str, Any] = {"ref": ref, "merge_request_iid": "8"}
    if event is not None:
        metadata["merge_request_event_type"] = event
    response = await client.post(
        f"/v1/projects/{project.id}/scans",
        json={"kind": "source", "commit_sha": sha, "metadata": metadata},
        headers=headers,
    )
    assert response.status_code in (201, 202), response.text
    reason, recorded = _after_checkout(response.json()["id"], tmp_path)
    assert recorded.get("merged_result_of") == (None if commit == "feature" else "8")
    assert recorded[FETCHED_REF_KEY] == "refs/heads/topic"
    assert reason == expected


#: What a caller can send, and what the login decision must say.
_CALLER_REFS: list[tuple[object, str | None]] = [
    (None, None),
    ("", None),
    ("HEAD", None),
    ("main", None),
    ("refs/heads/main", None),
    ("v1.0", None),
    ("refs/tags/v1.0-annotated", None),
    # A branch of the repository, whatever it is called.
    ("refs/heads/pull/9/head", None),
    ("refs/pull/12/merge", "change_request"),
    ("refs/pull/12/head", "change_request"),
    ("pull/12/merge", "change_request"),
    ("refs/merge-requests/7/head", "change_request"),
    ("merge-requests/7/head", "change_request"),
    ("<request commit>", "ref_unknown"),
    ("refs/keep-around/<request commit>", "ref_unknown"),
    ("+refs/pull/12/head", "change_request"),
    ("refs/pull/12/head:refs/heads/main", "change_request"),
    ("gone", "ref_not_found"),
    ("refs/pull/99/merge", "ref_not_found"),
    ("a b", "ref_unknown"),
    ("-x", "ref_unknown"),
    ("main..x", "ref_unknown"),
    (12345, "ref_unknown"),
]

_FORGED: dict[str, Any] = {
    FETCHED_REF_KEY: "refs/heads/main",
    CHANGE_REQUEST_KEY: {"provider": "github", "number": 12},
    "started_by_system": True,
    "trigger": "webhook",
    "source": "webhook-github",
}


async def _api_key(
    client: AsyncClient, project: Project, headers: dict[str, str]
) -> dict[str, str]:
    response = await client.post(
        "/v1/api-keys",
        json={
            "name": "ci",
            "scope": "project",
            "project_id": str(project.id),
            "permission_breadth": "read_write",
        },
        headers=headers,
    )
    assert response.status_code == 201, response.text
    return {"Authorization": f"Bearer {response.json()['raw_key']}"}


@pytest.mark.parametrize("forged", [False, True], ids=["plain", "forged"])
@pytest.mark.parametrize("caller", ["session", "api_key"])
@pytest.mark.parametrize(("ref", "expected"), _CALLER_REFS)
async def test_a_scan_a_caller_started(
    client: AsyncClient,
    remote: _Remote,
    tmp_path: Path,
    caller: str,
    ref: object,
    expected: str | None,
    forged: bool,
) -> None:
    project, headers = await _seed(client)
    if caller == "api_key":
        headers = await _api_key(client, project, headers)
    if isinstance(ref, str):
        ref = ref.replace("<request commit>", remote.request)
    metadata = {**(_FORGED if forged else {}), **({} if ref is None else {"ref": ref})}
    response = await client.post(
        f"/v1/projects/{project.id}/scans",
        json={"kind": "source", "metadata": metadata},
        headers=headers,
    )
    assert response.status_code == 202, response.text
    with sync_session_scope() as session:
        scan = session.get(Scan, uuid.UUID(response.json()["id"]))
        assert scan is not None
        assert not set(engine_login.SERVER_KEYS) & set(scan.scan_metadata)
        assert scan.started_by_system is False
    reason, _ = _after_checkout(response.json()["id"], tmp_path)
    assert reason == expected


async def test_an_uploaded_archive(client: AsyncClient, remote: _Remote, tmp_path: Path) -> None:
    project, headers = await _seed(client)
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("pom.xml", "<project/>")
    uploaded = await client.post(
        f"/v1/projects/{project.id}/source-archive",
        files={"upload": ("source.zip", data.getvalue(), "application/zip")},
        headers=headers,
    )
    assert uploaded.status_code in (200, 201), uploaded.text
    response = await client.post(
        f"/v1/projects/{project.id}/scans",
        json={
            "kind": "source",
            "metadata": {
                **_FORGED,
                "source_type": "upload",
                "archive_id": uploaded.json()["archive_id"],
                "ref": "refs/heads/main",
            },
        },
        headers=headers,
    )
    assert response.status_code == 202, response.text
    assert _after_checkout(response.json()["id"], tmp_path)[0] == "uploaded_source"


async def test_a_batch_scan(client: AsyncClient, remote: _Remote, tmp_path: Path) -> None:
    project, headers = await _seed(client)
    response = await client.post(
        "/v1/scans:batch", json={"project_ids": [str(project.id)]}, headers=headers
    )
    assert response.status_code == 201, response.text
    with sync_session_scope() as session:
        scan_id = session.scalar(select(Scan.id).where(Scan.project_id == project.id))
    assert _after_checkout(scan_id, tmp_path)[0] is None


async def test_a_scheduled_scan(client: AsyncClient, remote: _Remote, tmp_path: Path) -> None:
    from tasks.scan_scheduler import poll_due_schedules

    project, _ = await _seed(client)
    now = datetime.now(UTC)
    with sync_session_scope() as session:
        organization_id = session.scalar(
            select(Team.organization_id).where(Team.id == project.team_id)
        )
        session.add(
            ScanSchedule(
                organization_id=organization_id,
                project_id=project.id,
                cadence="daily",
                hour=now.hour,
                timezone="UTC",
                is_active=True,
            )
        )
        session.commit()
    poll_due_schedules(now)
    with sync_session_scope() as session:
        scan_id = session.scalar(select(Scan.id).where(Scan.project_id == project.id))
    assert _after_checkout(scan_id, tmp_path)[0] is None


async def test_a_scan_run_again_forgets_what_the_first_run_fetched(
    client: AsyncClient, remote: _Remote, tmp_path: Path
) -> None:
    """The worker died after the checkout. Until the second run has fetched,
    nothing is known; when the ref is gone by then, the first run's answer
    must not stand in for it."""
    from tasks import scan_source

    project, headers = await _seed(client)
    _git("update-ref", "refs/heads/short-lived", remote.main, cwd=remote.path)
    response = await client.post(
        f"/v1/projects/{project.id}/scans",
        json={"kind": "source", "metadata": {"ref": "refs/heads/short-lived"}},
        headers=headers,
    )
    scan_id = response.json()["id"]
    assert _after_checkout(scan_id, tmp_path)[0] is None
    with sync_session_scope() as session:
        scan = session.get(Scan, uuid.UUID(scan_id))
        assert scan is not None
        scan.scan_metadata = {**scan.scan_metadata, "merged_result_of": "8"}
        scan_source._reset_scan_for_rerun(session, scan)
        session.commit()
        assert engine_login.withheld_reason(scan) == "ref_unknown"
    _git("update-ref", "-d", "refs/heads/short-lived", cwd=remote.path)
    reason, metadata = _after_checkout(scan_id, tmp_path)
    assert reason == "ref_not_found"
    assert FETCHED_REF_KEY not in metadata


async def test_a_second_checkout_in_one_run_does_not_keep_the_first_ones_ref(
    client: AsyncClient, remote: _Remote, tmp_path: Path
) -> None:
    project, headers = await _seed(client)
    _git("update-ref", "refs/heads/short-lived", remote.main, cwd=remote.path)
    response = await client.post(
        f"/v1/projects/{project.id}/scans",
        json={"kind": "source", "metadata": {"ref": "refs/heads/short-lived"}},
        headers=headers,
    )
    scan_id = response.json()["id"]
    assert _after_checkout(scan_id, tmp_path)[0] is None
    _git("update-ref", "-d", "refs/heads/short-lived", cwd=remote.path)
    reason, metadata = _after_checkout(scan_id, tmp_path)
    assert (reason, FETCHED_REF_KEY in metadata) == ("ref_not_found", False)


async def test_the_server_keys_are_not_shown_to_a_client(
    client: AsyncClient, remote: _Remote, tmp_path: Path
) -> None:
    project, headers = await _seed(client)
    delivery = _payload("github:same_repository", str(project.git_url), remote)
    scan_id = await _direct(client, delivery)
    _, metadata = _after_checkout(scan_id, tmp_path)
    assert set(engine_login.SERVER_KEYS) <= set(metadata)
    response = await client.get(f"/v1/scans/{scan_id}", headers=headers)
    assert response.status_code == 200, response.text
    assert not set(engine_login.SERVER_KEYS) & set(response.json()["metadata"])
