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
    *, requested_sha: str | None, ref: str | None, prior: bool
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
                scan_metadata={"ref": ref} if ref else {},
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
