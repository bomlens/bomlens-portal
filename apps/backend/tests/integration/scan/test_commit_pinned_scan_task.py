# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Commit-pinned scans through the scan task, on real Postgres (unit 4-06).

Hardening rule 6: the worker writes ``scanned_sha`` and ``sha_source``, so a
test runs the task that does it (``scan_source_task.apply``) and reads the
committed row back. The remote is a bare repository on disk: the SSRF guard
refuses a filesystem path, so it is the one function replaced, and it hands
back the path as the validated URL. Everything after it (the fetch commands,
real git, the HEAD check, the row write and the mock scan backend) is the
production code.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from models import Scan
from tests._db_required import migrate_to_head
from tests._helpers import make_membership, make_organization, make_project, make_team, make_user

pytestmark = pytest.mark.integration

_GIT_ENV = {
    "GIT_AUTHOR_NAME": "BomLens Portal test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "BomLens Portal test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_SYSTEM": "/dev/null",
    "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _git(*args: str, cwd: Path) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, env=_GIT_ENV, capture_output=True, text=True, check=True
    ).stdout.strip()


@pytest.fixture
def remote(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    work = tmp_path / "work"
    work.mkdir()
    _git("init", "-b", "main", ".", cwd=work)
    shas: dict[str, str] = {}
    for label in ("old", "main"):
        (work / "package.json").write_text(
            json.dumps({"name": f"pinned-{label}", "version": "1.0.0"}), encoding="utf-8"
        )
        _git("add", "package.json", cwd=work)
        _git("commit", "-m", label, cwd=work)
        shas[label] = _git("rev-parse", "HEAD", cwd=work)
    # A commit main does not have, as a fork's commit would be.
    _git("checkout", "-q", "-b", "fork", shas["old"], cwd=work)
    (work / "package.json").write_text(
        json.dumps({"name": "pinned-fork", "version": "1.0.0"}), encoding="utf-8"
    )
    _git("commit", "-q", "-am", "fork", cwd=work)
    shas["fork"] = _git("rev-parse", "HEAD", cwd=work)
    _git("checkout", "-q", "main", cwd=work)
    bare = tmp_path / "remote.git"
    _git("clone", "--bare", str(work), str(bare), cwd=tmp_path)
    _git("symbolic-ref", "HEAD", "refs/heads/main", cwd=bare)
    return bare, shas


@pytest.fixture
def pipeline(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, remote: tuple[Path, dict[str, str]]
) -> None:
    """The mock scan backend, with the remote standing in for the forge."""
    from integrations.trivy import TrivyResult

    monkeypatch.setenv("TRUSTEDOSS_SCAN_BACKEND", "mock")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspaces"))
    monkeypatch.delenv("SCAN_LOAD_TEST_DELAY_ENABLED", raising=False)

    def _fake_run_trivy(sbom_path: Path, output_dir: Path, **_kwargs: Any) -> TrivyResult:  # noqa: ARG001
        output_dir.mkdir(parents=True, exist_ok=True)
        report = {"SchemaVersion": 2, "ArtifactType": "cyclonedx", "Results": []}
        report_path = output_dir / "trivy-sbom.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        return TrivyResult(report_path=report_path, report=report)

    monkeypatch.setattr("tasks.scan_source.run_trivy_sbom", _fake_run_trivy)
    bare, _ = remote
    monkeypatch.setattr(
        "tasks.scan_source.validate_git_url_with_ip", lambda _url: (str(bare), "127.0.0.1")
    )


def _seed(*, requested_sha: str | None, ref: str | None) -> uuid.UUID:
    return _seed_with_prior(requested_sha=requested_sha, ref=ref, prior=False)[0]


def _seed_with_prior(
    *,
    requested_sha: str | None,
    ref: str | None,
    prior: bool,
    iid: int | None = None,
    provider: str | None = None,
    event: str | None = "merged_result",
) -> tuple[uuid.UUID, uuid.UUID | None]:
    """The queued scan, and with *prior* an earlier succeeded scan of the
    same ref: the live verdict a new success on the ref retires."""
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from core.config import database_url
    from services.scan_service import normalize_ref

    async def _build() -> tuple[uuid.UUID, uuid.UUID | None]:
        engine = create_async_engine(database_url(), future=True)
        factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
        async with factory() as s:
            org = await make_organization(s)
            team = await make_team(s, organization=org)
            user = await make_user(s)
            await make_membership(s, user=user, team=team, role="developer")
            project = await make_project(
                s, team=team, git_url=f"https://github.com/acme/pinned-{uuid.uuid4().hex[:8]}"
            )
            project.webhook_provider = provider
            prior_id: uuid.UUID | None = None
            if prior:
                earlier = Scan(
                    project_id=project.id,
                    kind="source",
                    status="succeeded",
                    progress_percent=100,
                    requested_by_user_id=user.id,
                    scan_metadata={"ref": ref} if ref else {},
                    ref=normalize_ref(ref),
                )
                s.add(earlier)
                await s.flush()
                prior_id = earlier.id
            scan = Scan(
                project_id=project.id,
                kind="source",
                status="queued",
                progress_percent=0,
                requested_by_user_id=user.id,
                scan_metadata={
                    **({"ref": ref} if ref else {}),
                    **({"merge_request_iid": iid} if iid else {}),
                    **({"merge_request_event_type": event} if iid and event else {}),
                },
                ref=normalize_ref(ref) if prior else None,
                requested_sha=requested_sha,
            )
            s.add(scan)
            await s.commit()
            scan_id = scan.id
        await engine.dispose()
        return scan_id, prior_id

    return asyncio.run(_build())


def _run(scan_id: uuid.UUID, session: Session) -> Scan:
    from tasks.scan_source import scan_source_task

    result = scan_source_task.apply(args=[str(scan_id)])
    assert result.successful(), result.traceback
    session.expire_all()
    return session.execute(select(Scan).where(Scan.id == scan_id)).scalar_one()


@pytest.mark.usefixtures("pipeline")
def test_a_pinned_scan_scans_the_commit_and_records_it(
    remote: tuple[Path, dict[str, str]], sync_session: Session
) -> None:
    _, shas = remote
    scan = _run(_seed(requested_sha=shas["old"], ref="refs/heads/main"), sync_session)
    assert scan.status == "succeeded", scan.error_message
    assert (scan.requested_sha, scan.scanned_sha, scan.sha_source) == (
        shas["old"],
        shas["old"],
        "pinned",
    )
    assert "ref_fallback" not in scan.scan_metadata


@pytest.mark.usefixtures("pipeline")
def test_a_pinned_scan_of_a_missing_commit_fails_and_records_no_commit(
    sync_session: Session,
) -> None:
    missing = "1" * 40
    scan = _run(_seed(requested_sha=missing, ref="refs/heads/main"), sync_session)
    assert scan.status == "failed"
    assert (scan.error_message or "").startswith(
        f"fetch aborted: the requested commit {missing} could not be fetched"
    )
    assert (scan.scanned_sha, scan.sha_source) == (None, None)
    assert "ref_fallback" not in scan.scan_metadata


@pytest.mark.usefixtures("pipeline")
@pytest.mark.parametrize(
    ("ref", "source"),
    [
        (None, "default_branch"),
        ("refs/heads/main", "ref_head"),
        ("refs/heads/gone", "ref_fallback"),
    ],
)
def test_an_unpinned_scan_runs_as_before_and_records_its_commit(
    remote: tuple[Path, dict[str, str]], sync_session: Session, ref: str | None, source: str
) -> None:
    _, shas = remote
    scan = _run(_seed(requested_sha=None, ref=ref), sync_session)
    assert scan.status == "succeeded", scan.error_message
    assert (scan.requested_sha, scan.scanned_sha, scan.sha_source) == (None, shas["main"], source)
    fallback = scan.scan_metadata.get("ref_fallback")
    if source == "ref_fallback":
        assert isinstance(fallback, dict)
        assert fallback["requested_ref"] == "refs/heads/gone"
        assert fallback["reason"]
    else:
        assert fallback is None


@pytest.mark.usefixtures("pipeline")
def test_a_rerun_does_not_inherit_the_dead_runs_commit(
    sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A redelivered task re-fetches. A commit left by the run that died is
    cleared first, so a re-run whose HEAD cannot be read records nothing
    rather than the old run's commit."""
    scan_id = _seed(requested_sha=None, ref=None)
    row = sync_session.get(Scan, scan_id)
    assert row is not None
    row.status, row.scanned_sha, row.sha_source = "running", "e" * 40, "ref_head"
    row.ref_tip_sha = "e" * 40
    sync_session.commit()
    monkeypatch.setattr("tasks.scan_source.read_checked_out_sha", lambda _target: None)
    scan = _run(scan_id, sync_session)
    assert scan.status == "succeeded", scan.error_message
    assert (scan.scanned_sha, scan.sha_source, scan.ref_tip_sha) == (None, None, None)


@pytest.mark.usefixtures("pipeline")
@pytest.mark.parametrize("label", ["main", "old", "fork"])
def test_only_a_pin_of_the_refs_tip_replaces_its_result(
    remote: tuple[Path, dict[str, str]], sync_session: Session, label: str
) -> None:
    """A pin of main's tip scans and, like an unpinned scan, replaces the
    earlier result of the ref. An older commit of main scans and is that
    commit's result, but the ref's current result stays: old code is not the
    ref's state. A commit main does not have fails and replaces nothing."""
    _, shas = remote
    scan_id, prior_id = _seed_with_prior(
        requested_sha=shas[label], ref="refs/heads/main", prior=True
    )
    scan = _run(scan_id, sync_session)
    prior = sync_session.get(Scan, prior_id)
    assert prior is not None
    sync_session.refresh(prior)
    if label == "fork":
        assert scan.status == "failed"
        assert scan.error_message == (
            f"fetch aborted: the requested commit {shas['fork']} is not on"
            f" refs/heads/main (its tip is {shas['main']})"
        )
        assert (scan.scanned_sha, scan.sha_source, scan.ref_tip_sha) == (None, None, None)
        assert (prior.superseded_at, prior.superseded_by_scan_id) == (None, None)
        return
    assert scan.status == "succeeded", scan.error_message
    assert (scan.scanned_sha, scan.sha_source, scan.ref_tip_sha) == (
        shas[label],
        "pinned",
        shas["main"],
    )
    assert scan.superseded_at is None
    if label == "main":
        assert prior.superseded_by_scan_id == scan_id
    else:
        assert (prior.superseded_at, prior.superseded_by_scan_id) == (None, None)


@pytest.mark.usefixtures("pipeline")
@pytest.mark.parametrize("label", ["result", "forged"])
def test_a_merged_result_belongs_to_its_commit_only(
    remote: tuple[Path, dict[str, str]], sync_session: Session, tmp_path: Path, label: str
) -> None:
    """What GitLab's merged results pipeline asks for, through the task. The
    result GitLab made is scanned as that commit's; the branch keeps its own
    result. A commit somebody made with the same parents fails, so no gate,
    neither the real result's nor the branch's, can read its scan."""
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from core.config import database_url
    from services.gate_checks import newest_scan_of_commit
    from services.scan_resolution import gate_fallback_scan_id, latest_succeeded_scan_id

    bare, shas = remote
    work = tmp_path / "work"
    for name in ("result", "forged"):
        (work / "package.json").write_text(
            json.dumps({"name": f"pinned-{name}", "version": "1.0.0"}), encoding="utf-8"
        )
        _git("add", "package.json", cwd=work)
        tree = _git("write-tree", cwd=work)
        parents = ("-p", shas["main"], "-p", shas["fork"])
        shas[name] = _git("commit-tree", tree, *parents, "-m", name, cwd=work)
        _git("push", "-q", str(bare), f"{shas[name]}:refs/keep/{name}", cwd=work)
    _git("update-ref", "refs/merge-requests/7/head", shas["fork"], cwd=bare)
    _git("update-ref", "refs/merge-requests/7/merge", shas["result"], cwd=bare)

    scan_id, prior_id = _seed_with_prior(
        requested_sha=shas[label], ref="fork", prior=True, iid=7, provider="gitlab"
    )
    scan = _run(scan_id, sync_session)

    async def _read_by_gates() -> dict[str, uuid.UUID | None]:
        engine = create_async_engine(database_url(), future=True)
        try:
            async with AsyncSession(engine) as session:
                return {
                    "result": await newest_scan_of_commit(
                        session, scan.project_id, shas["result"]
                    ),
                    "forged": await newest_scan_of_commit(
                        session, scan.project_id, shas["forged"]
                    ),
                    "branch": await latest_succeeded_scan_id(
                        session, scan.project_id, ref="fork"
                    ),
                    "without a result": await gate_fallback_scan_id(
                        session, scan.project_id, "fork"
                    ),
                }
        finally:
            await engine.dispose()

    read = asyncio.run(_read_by_gates())
    prior = sync_session.get(Scan, prior_id)
    assert prior is not None
    assert (prior.superseded_at, prior.superseded_by_scan_id) == (None, None)
    assert (read["forged"], read["branch"]) == (None, prior_id)
    if label == "forged":
        assert scan.status == "failed"
        assert "start a new pipeline" in (scan.error_message or "")
        assert (scan.scanned_sha, scan.ref_tip_sha) == (None, None)
        assert (read["result"], read["without a result"]) == (None, None)
        return
    assert scan.status == "succeeded", scan.error_message
    assert (scan.scanned_sha, scan.sha_source, scan.ref_tip_sha) == (
        shas["result"],
        "pinned",
        shas["fork"],
    )
    # The last one is why a commit with the right parents is not enough: a
    # branch with no other succeeded scan is judged by its merged result.
    assert (read["result"], read["without a result"]) == (scan_id, scan_id)
    assert scan.scan_metadata["merged_result_of"] == "7"


@pytest.mark.usefixtures("pipeline")
@pytest.mark.parametrize("template", ["0.31.0", "current"])
def test_a_pinned_job_is_judged_on_its_own_commit_or_not_at_all(
    remote: tuple[Path, dict[str, str]], sync_session: Session, tmp_path: Path, template: str
) -> None:
    """The branch has a clean earlier result. The 0.31.0 template asks for the
    gate by ref and would be given that one, so its scan fails and the job
    stops. The current template says what it scans and asks for that scan."""
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from core.config import database_url
    from services.policy_gate import evaluate_gate

    bare, shas = remote
    work = tmp_path / "work"
    (work / "package.json").write_text('{"name": "pinned-result"}', encoding="utf-8")
    _git("add", "package.json", cwd=work)
    parents = ("-p", shas["main"], "-p", shas["fork"])
    result = _git("commit-tree", _git("write-tree", cwd=work), *parents, "-m", "r", cwd=work)
    _git("push", "-q", str(bare), f"{result}:refs/keep/result", cwd=work)
    _git("update-ref", "refs/merge-requests/7/head", shas["fork"], cwd=bare)
    _git("update-ref", "refs/merge-requests/7/merge", result, cwd=bare)
    scan_id, prior_id = _seed_with_prior(
        requested_sha=result,
        ref="fork",
        prior=True,
        iid=7,
        provider="gitlab",
        event=None if template == "0.31.0" else "merged_result",
    )
    scan = _run(scan_id, sync_session)

    async def _judged(named: uuid.UUID | None) -> uuid.UUID | None:
        engine = create_async_engine(database_url(), future=True)
        try:
            async with AsyncSession(engine) as session:
                answer = await evaluate_gate(session, scan.project_id, scan_id=named, ref="fork")
                return answer.scan_id
        finally:
            await engine.dispose()

    assert asyncio.run(_judged(None)) == prior_id
    if template == "0.31.0":
        assert scan.status == "failed"
        assert "copy the GitLab template again" in (scan.error_message or "")
    else:
        assert scan.status == "succeeded", scan.error_message
        assert asyncio.run(_judged(scan_id)) == scan_id


@pytest.mark.usefixtures("pipeline")
def test_a_merged_result_never_speaks_for_the_default_branch(
    remote: tuple[Path, dict[str, str]], sync_session: Session, tmp_path: Path
) -> None:
    """A request from ``main`` into its author's branch: the head is on
    ``main``, so the scan is accepted under it, and the result holds the other
    branch's contents. It must not close or reopen findings of ``main``."""
    from models import Project
    from services.baseline_scan import baseline_scan_condition, is_baseline_scan

    bare, shas = remote
    work = tmp_path / "work"
    (work / "package.json").write_text(
        json.dumps({"name": "pinned-result", "version": "1.0.0"}), encoding="utf-8"
    )
    _git("add", "package.json", cwd=work)
    parents = ("-p", shas["fork"], "-p", shas["main"])
    result = _git("commit-tree", _git("write-tree", cwd=work), *parents, "-m", "r", cwd=work)
    _git("push", "-q", str(bare), f"{result}:refs/keep/result", cwd=work)
    _git("update-ref", "refs/merge-requests/9/head", shas["main"], cwd=bare)
    _git("update-ref", "refs/merge-requests/9/merge", result, cwd=bare)

    def _baseline(sha: str, iid: int | None) -> tuple[bool, bool]:
        scan_id, _ = _seed_with_prior(
            requested_sha=sha, ref="main", prior=True, iid=iid, provider="gitlab"
        )
        scan = _run(scan_id, sync_session)
        assert scan.status == "succeeded", scan.error_message
        assert scan.ref_tip_sha == shas["main"]
        project = sync_session.get(Project, scan.project_id)
        assert project is not None
        in_sql = sync_session.execute(
            select(
                baseline_scan_condition(
                    kind=Scan.kind,
                    metadata=Scan.scan_metadata,
                    scan_ref=Scan.ref,
                    default_branch=Project.default_branch,
                    pins=Scan,
                )
            )
            .join(Project, Project.id == Scan.project_id)
            .where(Scan.id == scan_id)
        ).scalar_one()
        in_python = is_baseline_scan(
            kind=str(scan.kind),
            metadata=scan.scan_metadata,
            scan_ref=scan.ref,
            default_branch=project.default_branch,
            requested_sha=scan.requested_sha,
            scanned_sha=scan.scanned_sha,
            ref_tip_sha=scan.ref_tip_sha,
        )
        return in_python, in_sql

    assert _baseline(shas["main"], None) == (True, True)
    assert _baseline(result, 9) == (False, False)


@pytest.mark.usefixtures("pipeline")
def test_the_worker_alone_marks_a_merged_result(
    remote: tuple[Path, dict[str, str]], sync_session: Session
) -> None:
    _, shas = remote
    scan_id = _seed(requested_sha=shas["old"], ref="main")
    row = sync_session.get(Scan, scan_id)
    assert row is not None
    row.scan_metadata = {**row.scan_metadata, "merged_result_of": "7"}
    sync_session.commit()
    scan = _run(scan_id, sync_session)
    assert scan.status == "succeeded", scan.error_message
    assert "merged_result_of" not in scan.scan_metadata


@pytest.mark.parametrize(
    ("host", "provider", "connections", "expected"),
    [
        ("gitlab.com", None, [], True),
        ("{own}", None, [], False),
        ("{own}", "gitlab", [], True),
        ("{own}", "github", [], False),
        ("{own}", None, ["gitlab"], True),
        ("{own}", "gitlab", ["github"], False),
        ("{own}", "github", ["gitlab"], True),
    ],
)
def test_what_tells_the_portal_that_a_repository_is_on_gitlab(
    sync_session: Session, host: str, provider: str | None, connections: list[str], expected: bool
) -> None:
    from models import Project
    from models.vcs_connection import VcsConnection
    from tasks.scan_source import project_is_on_gitlab

    own = f"git-{uuid.uuid4().hex[:10]}.example.com"
    scan_id, _ = _seed_with_prior(requested_sha=None, ref=None, prior=False, provider=provider)
    scan = sync_session.get(Scan, scan_id)
    assert scan is not None
    project = sync_session.get(Project, scan.project_id)
    assert project is not None
    git_url = f"https://{host.format(own=own)}/acme/api"
    rows = [
        VcsConnection(
            name=f"c-{uuid.uuid4().hex[:8]}",
            host_kind=kind,
            base_url=f"https://{own}",
            api_base_url=f"https://{own}/api",
            token_encrypted="x",
            token_user_id="1",
        )
        for kind in connections
    ]
    sync_session.add_all(rows)
    sync_session.commit()
    try:
        assert project_is_on_gitlab(project.id, git_url) is expected
    finally:
        for row in rows:
            sync_session.delete(row)
        sync_session.commit()


_TOKEN = "s3cr3t-token-value"
_URL = f"https://x-access-token:{_TOKEN}@git.example.invalid/acme/api"


@pytest.mark.usefixtures("pipeline")
@pytest.mark.parametrize("pinned", [False, True])
def test_a_git_timeout_leaves_the_credential_nowhere(
    remote: tuple[Path, dict[str, str]],
    sync_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    pinned: bool,
) -> None:
    """The clone URL carries the project's credential. A git that times out
    used to raise ``TimeoutExpired`` with that URL in its argv into the task's
    catch-all, which logs the traceback and writes ``str(exc)`` to the scan."""
    import structlog

    _, shas = remote
    monkeypatch.setattr(
        "tasks.scan_source.validate_git_url_with_ip",
        lambda _url: ("https://git.example.invalid/acme/api", "203.0.113.7"),
    )
    monkeypatch.setattr("tasks.scan_source._decrypt_project_credential", lambda **_kwargs: _TOKEN)
    real_run = subprocess.run
    seen: list[list[str]] = []

    def _time_out(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        """Networked git times out, with the authenticated URL in its argv
        (clone) or in what it printed (fetch reads the URL from the remote)."""
        if isinstance(cmd, list) and cmd and cmd[0] == "git":
            seen.append(cmd)
            if "clone" in cmd or "fetch" in cmd:
                raise subprocess.TimeoutExpired(cmd, 600, output=_URL, stderr=_URL)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr("tasks.scan_source.subprocess.run", _time_out)
    scan_id = _seed(requested_sha=shas["main"] if pinned else None, ref=None)
    with structlog.testing.capture_logs() as logs:
        scan = _run(scan_id, sync_session)
    # The credential did reach git's argv (clone, or remote add before a
    # fetch): the test exercises the real hazard.
    assert any(_TOKEN in arg for cmd in seen for arg in cmd)
    step = "fetch" if pinned else "clone"
    assert scan.status == "failed"
    assert scan.error_message == f"fetch aborted: git {step} timed out after 600s"
    out, err = capfd.readouterr()
    for text in (
        scan.error_message,
        json.dumps(scan.scan_metadata),
        repr(logs),
        out,
        err,
    ):
        assert _TOKEN not in text
    assert not [entry for entry in logs if entry.get("event") == "scan_source_unhandled_error"]
