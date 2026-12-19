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
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from core.config import database_url

    async def _build() -> uuid.UUID:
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
            scan = Scan(
                project_id=project.id,
                kind="source",
                status="queued",
                progress_percent=0,
                requested_by_user_id=user.id,
                scan_metadata={"ref": ref} if ref else {},
                requested_sha=requested_sha,
            )
            s.add(scan)
            await s.commit()
            scan_id = scan.id
        await engine.dispose()
        return scan_id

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
    # Not asserted: ``metadata.ref_fallback``. ``_record_ref_fallback`` does
    # not commit, so the key is never stored (found here, left as it is on
    # main because unpinned scans must not change in this unit; reported in
    # the 4-06 report). ``sha_source = 'ref_fallback'`` now records the fact.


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
    sync_session.commit()
    monkeypatch.setattr("tasks.scan_source.read_checked_out_sha", lambda _target: None)
    scan = _run(scan_id, sync_session)
    assert scan.status == "succeeded", scan.error_message
    assert (scan.scanned_sha, scan.sha_source) == (None, None)
