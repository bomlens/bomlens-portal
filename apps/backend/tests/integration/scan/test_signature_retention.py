# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The signed SBOM stays downloadable after the scan's workspace is gone.

The scan task empties its workspace when it returns and ``workspace_cleaner``
removes what is left, so the signing files are copied to ``sbom-signatures/``
first. Every test here runs the real scan task (mock tools), then the cleanup
tasks, and only then downloads.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import os
import shutil
import uuid
import zipfile
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest
from celery.exceptions import SoftTimeLimitExceeded
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, update
from sqlalchemy.exc import SQLAlchemyError

from core.db import sync_session_scope
from core.security import create_access_token
from integrations.trivy import TrivyResult
from models import Project, Scan, ScanArtifact, User
from services.scan_outcome import STAGE_OUTCOMES_KEY
from services.signature_preservation_service import (
    preserve_signing_files,
    signature_dir,
    signatures_root,
)
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)

pytestmark = pytest.mark.integration

ENDPOINTS = ("signature", "public-key", "attestation", "signature-bundle")
PUBLIC_KEY = b"-----BEGIN PUBLIC KEY-----\nKEPT\n-----END PUBLIC KEY-----\n"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "workspace"
    root.mkdir()
    keys = tmp_path / "keys"
    keys.mkdir()
    (keys / "cosign.key").write_bytes(b"PRIVATE-KEY-NEVER-COPIED")
    (keys / "cosign.pub").write_bytes(PUBLIC_KEY)
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(root))
    monkeypatch.setenv("TRUSTEDOSS_SCAN_BACKEND", "mock")
    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")
    monkeypatch.setenv("COSIGN_KEYLESS", "false")
    monkeypatch.setenv("COSIGN_KEY_PATH", str(keys / "cosign.key"))
    monkeypatch.delenv("COSIGN_PUBLIC_KEY_PATH", raising=False)

    def empty_trivy(sbom_path: Path, output_dir: Path, **_kwargs: object) -> TrivyResult:
        output_dir.mkdir(parents=True, exist_ok=True)
        report = {"SchemaVersion": 2, "ArtifactType": "cyclonedx", "Results": []}
        path = output_dir / "trivy-sbom.json"
        path.write_text("{}", encoding="utf-8")
        return TrivyResult(report_path=path, report=report)

    monkeypatch.setattr("tasks.scan_source.run_trivy_sbom", empty_trivy)
    return root


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


async def _seed_project(client: AsyncClient) -> tuple[uuid.UUID, dict[str, str], dict[str, str]]:
    """A project, its developer's headers and another team's developer's headers."""
    from core.db import _ensure_state

    app: Any = client._transport.app  # type: ignore[attr-defined]
    factory = getattr(app.state, "session_factory", None) or _ensure_state(app)
    async with factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        member = await make_user(session)
        await make_membership(session, user=member, team=team, role="developer")
        other_team = await make_team(session, organization=org)
        outsider = await make_user(session)
        await make_membership(session, user=outsider, team=other_team, role="developer")
        project = await make_project(session, team=team, git_url=None)
        await session.commit()
        return project.id, _bearer(member), _bearer(outsider)


def _bearer(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=None)}"}


def _add_scan(
    project_id: uuid.UUID, *, status: str = "queued", kind: str = "source", ref: str | None = None
) -> uuid.UUID:
    with sync_session_scope() as session:
        scan = Scan(
            project_id=project_id, kind=kind, status=status, ref=ref, scan_metadata={}
        )
        session.add(scan)
        session.commit()
        return scan.id


async def _run_scan(project_id: uuid.UUID, *, ref: str | None = None) -> uuid.UUID:
    from tasks.scan_source import scan_source_task

    scan_id = _add_scan(project_id, ref=ref)
    result = await asyncio.to_thread(scan_source_task.apply, args=[str(scan_id)])
    assert result.successful(), result.traceback
    with sync_session_scope() as session:
        assert session.get_one(Scan, scan_id).status == "succeeded"
    return scan_id


def _clean_up(workspace: Path) -> None:
    """Both cleanup tasks, with every scan workspace old enough to reclaim."""
    from tasks.scan_source_cleaner import scan_source_cleaner_task
    from tasks.workspace_cleaner import workspace_cleaner_task

    for child in workspace.iterdir():
        os.utime(child, (0, 0))
    workspace_cleaner_task()
    scan_source_cleaner_task()


async def _statuses(
    client: AsyncClient, project_id: uuid.UUID, headers: dict[str, str]
) -> dict[str, int]:
    out = {}
    for name in ENDPOINTS:
        response = await client.get(f"/v1/projects/{project_id}/sbom/{name}", headers=headers)
        out[name] = response.status_code
    return out


async def test_signed_sbom_is_downloadable_after_cleanup(
    client: AsyncClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project_id, headers, _ = await _seed_project(client)
    scan_id = await _run_scan(project_id)
    _clean_up(workspace)
    assert not (workspace / str(scan_id)).exists()
    # The API service mounts no key directory: only the worker sees the key.
    monkeypatch.delenv("COSIGN_KEY_PATH")

    assert await _statuses(client, project_id, headers) == dict.fromkeys(ENDPOINTS, 200)
    bundle = await client.get(f"/v1/projects/{project_id}/sbom/signature-bundle", headers=headers)
    with zipfile.ZipFile(io.BytesIO(bundle.content)) as zf:
        members = {name: zf.read(name) for name in zf.namelist()}
    (sbom,) = [data for name, data in members.items() if name.endswith(".cdx.json")]
    with sync_session_scope() as session:
        signed_digest = session.execute(
            select(ScanArtifact.sha256).where(
                ScanArtifact.scan_id == scan_id, ScanArtifact.kind == "sbom_cyclonedx_sig"
            )
        ).scalar_one()
    assert hashlib.sha256(sbom).hexdigest() == signed_digest
    assert members["cosign.pub"] == PUBLIC_KEY
    kept = [p.read_bytes() for p in signature_dir(project_id, scan_id).iterdir()]
    assert not any(b"PRIVATE-KEY" in data for data in kept)


@pytest.mark.parametrize(("setting", "logged"), [(None, False), ("false", False), ("true", True)])
async def test_the_bundle_says_how_this_signature_is_verified(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, setting: str | None, logged: bool
) -> None:
    monkeypatch.delenv("COSIGN_KEY_REKOR_UPLOAD_ENABLED", raising=False)
    if setting is not None:
        monkeypatch.setenv("COSIGN_KEY_REKOR_UPLOAD_ENABLED", setting)
    project_id, headers, _ = await _seed_project(client)
    scan_id = await _run_scan(project_id)
    # Changed after the scan: the bundle describes the signature, not the setting.
    monkeypatch.setenv("COSIGN_KEY_REKOR_UPLOAD_ENABLED", "false" if logged else "true")

    with sync_session_scope() as session:
        assert session.get_one(Scan, scan_id).scan_metadata["signature_public_log"] is logged
    response = await client.get(
        f"/v1/projects/{project_id}/sbom/signature-bundle", headers=headers
    )
    with zipfile.ZipFile(io.BytesIO(response.content)) as zf:
        readme = zf.read("VERIFY.md").decode()
    assert ("      --insecure-ignore-tlog=true \\" in readme) is not logged


async def test_an_unreadable_upload_setting_leaves_the_scan_unsigned(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COSIGN_KEY_REKOR_UPLOAD_ENABLED", "nonsense")
    project_id, headers, _ = await _seed_project(client)
    scan_id = await _run_scan(project_id)
    assert (await _statuses(client, project_id, headers))["signature"] == 404
    with sync_session_scope() as session:
        outcomes = session.get_one(Scan, scan_id).scan_metadata["stage_outcomes"]
    assert outcomes["sign"] == {"reason": "failed"}


async def test_another_team_gets_the_same_answer_as_for_an_unknown_project(
    client: AsyncClient, workspace: Path
) -> None:
    project_id, headers, outsider = await _seed_project(client)
    await _run_scan(project_id)
    _clean_up(workspace)
    assert (await _statuses(client, project_id, headers))["signature"] == 200

    unknown = uuid.uuid4()
    for name in ENDPOINTS:
        hidden = await client.get(f"/v1/projects/{project_id}/sbom/{name}", headers=outsider)
        absent = await client.get(f"/v1/projects/{unknown}/sbom/{name}", headers=outsider)
        assert hidden.status_code == absent.status_code == 404
        # Everything but the path the caller sent.
        assert {**hidden.json(), "instance": None} == {**absent.json(), "instance": None}
    hidden = await client.get(f"/v1/projects/{project_id}/sbom", headers=outsider)
    absent = await client.get(f"/v1/projects/{unknown}/sbom", headers=outsider)
    assert hidden.status_code == absent.status_code == 404
    assert {**hidden.json(), "instance": None} == {**absent.json(), "instance": None}


async def test_only_the_served_scan_and_active_scans_are_kept(
    client: AsyncClient, workspace: Path
) -> None:
    project_id, headers, _ = await _seed_project(client)
    first = await _run_scan(project_id)
    second = await _run_scan(project_id)
    running = _add_scan(project_id, status="running")
    failed = _add_scan(project_id, status="failed")
    for scan_id in (running, failed):
        signature_dir(project_id, scan_id).mkdir()
    # Of a copy that was cut short. The second scan's own re-run succeeded.
    for scan_id in (first, second):
        signature_dir(project_id, scan_id).with_name(f"{scan_id}.abc.tmp").mkdir()

    _clean_up(workspace)

    kept = {p.name for p in signature_dir(project_id, second).parent.iterdir()}
    assert kept == {str(second), str(running)}
    assert (await _statuses(client, project_id, headers))["signature-bundle"] == 200


async def test_nothing_is_left_after_the_scan_is_deleted(
    client: AsyncClient, workspace: Path
) -> None:
    project_id, headers, _ = await _seed_project(client)
    scan_id = await _run_scan(project_id)
    assert signature_dir(project_id, scan_id).is_dir()

    response = await client.delete(f"/v1/scans/{scan_id}", headers=headers)
    assert response.status_code == 204, response.text
    assert (await _statuses(client, project_id, headers))["signature"] == 404
    _clean_up(workspace)
    assert not (signatures_root() / str(project_id)).exists()


async def test_nothing_is_left_after_the_project_is_deleted(
    client: AsyncClient, workspace: Path
) -> None:
    project_id, _, _ = await _seed_project(client)
    scan_id = await _run_scan(project_id)
    assert signature_dir(project_id, scan_id).is_dir()

    with sync_session_scope() as session:
        session.execute(
            update(Project).where(Project.id == project_id).values(latest_scan_id=None)
        )
        session.execute(delete(Project).where(Project.id == project_id))
        session.commit()
    _clean_up(workspace)
    assert not (signatures_root() / str(project_id)).exists()


async def test_a_signed_scan_without_its_files_says_so(
    client: AsyncClient, workspace: Path
) -> None:
    """Scans from versions that did not keep the files have only the rows, and
    so do all of them after a restore that did not bring the files back."""
    project_id, headers, _ = await _seed_project(client)
    scan_id = await _run_scan(project_id)
    shutil.rmtree(signature_dir(project_id, scan_id))

    for name in ("signature", "attestation", "signature-bundle"):
        response = await client.get(f"/v1/projects/{project_id}/sbom/{name}", headers=headers)
        assert response.status_code == 404
        assert response.headers["content-type"].startswith("application/problem+json")
        assert "no signature files are stored" in response.json()["detail"], name


async def test_an_unsigned_scan_keeps_nothing_and_is_not_called_signed(
    client: AsyncClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("tasks.scan_source._sign_sbom", lambda **_kwargs: False)
    project_id, headers, _ = await _seed_project(client)
    scan_id = await _run_scan(project_id)

    assert not signature_dir(project_id, scan_id).exists()
    response = await client.get(
        f"/v1/projects/{project_id}/sbom/signature-bundle", headers=headers
    )
    assert response.status_code == 404
    assert "no signed scan" in response.json()["detail"]


async def test_an_sbom_changed_after_signing_is_not_kept(
    client: AsyncClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tasks.scan_source as mod

    def change_then_keep(**kwargs: Any) -> None:
        with sync_session_scope() as session:
            path = session.execute(
                select(ScanArtifact.storage_path).where(
                    ScanArtifact.scan_id == kwargs["scan_uuid"],
                    ScanArtifact.kind == "sbom_cyclonedx",
                )
            ).scalar_one()
        with Path(path).open("a", encoding="utf-8") as fh:
            fh.write("\n")
        original(**kwargs)

    original = mod._preserve_signing_files
    monkeypatch.setattr(mod, "_preserve_signing_files", change_then_keep)
    project_id, _, _ = await _seed_project(client)
    scan_id = await _run_scan(project_id)

    assert not signature_dir(project_id, scan_id).exists()
    with sync_session_scope() as session:
        outcomes = (session.get_one(Scan, scan_id).scan_metadata or {})[STAGE_OUTCOMES_KEY]
    assert outcomes["sign"]["reason"] == "failed"


async def test_files_too_large_to_serve_are_not_kept(
    client: AsyncClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "services.signature_preservation_service.sbom_download_max_bytes", lambda: 10
    )
    project_id, _, _ = await _seed_project(client)
    scan_id = await _run_scan(project_id)
    assert not signature_dir(project_id, scan_id).exists()


async def _served(client: AsyncClient, project_id: uuid.UUID, headers: dict[str, str]) -> Any:
    """The bundle response, after checking every download names the same scan."""
    responses = [
        await client.get(f"/v1/projects/{project_id}/sbom/{name}", headers=headers)
        for name in ENDPOINTS
    ]
    assert [r.status_code for r in responses] == [200] * len(ENDPOINTS)
    assert len({r.headers["x-signed-scan-id"] for r in responses}) == 1
    return responses[-1]


async def test_a_pull_request_scan_does_not_replace_the_main_line_signature(
    client: AsyncClient, workspace: Path
) -> None:
    project_id, headers, _ = await _seed_project(client)
    main = await _run_scan(project_id, ref="main")
    pull_request = await _run_scan(project_id, ref="pr-7/\uae30\ub2a5")
    assert (await _served(client, project_id, headers)).headers["x-signed-scan-id"] == str(main)

    _clean_up(workspace)

    bundle = await _served(client, project_id, headers)
    assert bundle.headers["x-signed-scan-id"] == str(main)
    assert bundle.headers["x-signed-scan-ref"] == "main"
    assert datetime.fromisoformat(bundle.headers["x-signed-scan-at"]).tzinfo is not None
    with zipfile.ZipFile(io.BytesIO(bundle.content)) as zf:
        assert str(main) in zf.read("VERIFY.md").decode()
    assert not signature_dir(project_id, pull_request).exists()


async def test_a_failed_copy_does_not_replace_the_kept_signature(
    client: AsyncClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project_id, headers, _ = await _seed_project(client)
    kept = await _run_scan(project_id, ref="main")

    def disk_full(**_kwargs: Any) -> None:
        raise OSError("no space left on device")

    monkeypatch.setattr("tasks.scan_source.preserve_signing_files", disk_full)
    await _run_scan(project_id, ref="main")

    assert (await _served(client, project_id, headers)).headers["x-signed-scan-id"] == str(kept)
    _clean_up(workspace)
    assert (await _served(client, project_id, headers)).headers["x-signed-scan-id"] == str(kept)


async def test_a_new_scan_helps_when_an_earlier_version_kept_no_files(
    client: AsyncClient, workspace: Path
) -> None:
    """The old scan is on the default branch, the new one has no ref."""
    project_id, headers, _ = await _seed_project(client)
    old = await _run_scan(project_id, ref="main")
    shutil.rmtree(signature_dir(project_id, old))
    assert (await _statuses(client, project_id, headers))["signature"] == 404

    new = await _run_scan(project_id)
    assert (await _served(client, project_id, headers)).headers["x-signed-scan-id"] == str(new)
    _clean_up(workspace)
    assert (await _served(client, project_id, headers)).headers["x-signed-scan-id"] == str(new)


async def test_changing_the_default_branch_keeps_the_stored_signature(
    client: AsyncClient, workspace: Path
) -> None:
    project_id, headers, _ = await _seed_project(client)
    await _run_scan(project_id, ref="develop")
    main = await _run_scan(project_id, ref="main")
    _clean_up(workspace)
    with sync_session_scope() as session:
        session.execute(
            update(Project).where(Project.id == project_id).values(default_branch="develop")
        )
        session.commit()

    assert (await _served(client, project_id, headers)).headers["x-signed-scan-id"] == str(main)
    _clean_up(workspace)
    assert (await _served(client, project_id, headers)).headers["x-signed-scan-id"] == str(main)

    develop = await _run_scan(project_id, ref="develop")
    bundle = await _served(client, project_id, headers)
    assert bundle.headers["x-signed-scan-id"] == str(develop)


async def test_deleting_the_served_scan_says_why_nothing_is_left(
    client: AsyncClient, workspace: Path
) -> None:
    project_id, headers, _ = await _seed_project(client)
    await _run_scan(project_id, ref="main")
    served = await _run_scan(project_id, ref="main")
    _clean_up(workspace)
    response = await client.delete(f"/v1/scans/{served}", headers=headers)
    assert response.status_code == 204, response.text

    response = await client.get(f"/v1/projects/{project_id}/sbom/signature", headers=headers)
    assert response.status_code == 404
    assert "if that scan was deleted" in response.json()["detail"]


async def test_a_workspace_that_moved_still_serves_its_signature(
    client: AsyncClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The rows hold absolute paths, and a restore can change the root."""
    project_id, headers, _ = await _seed_project(client)
    scan_id = await _run_scan(project_id)
    moved = workspace.rename(workspace.with_name("moved"))
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(moved))
    for _ in range(2):
        bundle = await _served(client, project_id, headers)
        assert bundle.headers["x-signed-scan-id"] == str(scan_id)
        _clean_up(moved)


async def test_a_ref_that_is_not_ascii_is_encoded_in_the_header(
    client: AsyncClient, workspace: Path
) -> None:
    project_id, headers, _ = await _seed_project(client)
    await _run_scan(project_id, ref="pr-7/\uae30\ub2a5")
    bundle = await _served(client, project_id, headers)
    assert unquote(bundle.headers["x-signed-scan-ref"]) == "pr-7/\uae30\ub2a5"


@pytest.mark.parametrize("kind", ["container", "source"])
async def test_an_unsigned_scan_does_not_hide_an_earlier_signature(
    client: AsyncClient, workspace: Path, kind: str
) -> None:
    project_id, headers, _ = await _seed_project(client)
    signed = await _run_scan(project_id, ref="main")
    _add_scan(project_id, status="succeeded", kind=kind, ref="main")
    _clean_up(workspace)
    bundle = await _served(client, project_id, headers)
    assert bundle.headers["x-signed-scan-id"] == str(signed)


async def test_an_unsigned_scan_does_not_hide_why_the_files_are_missing(
    client: AsyncClient, workspace: Path
) -> None:
    project_id, headers, _ = await _seed_project(client)
    signed = await _run_scan(project_id, ref="main")
    shutil.rmtree(signature_dir(project_id, signed))
    _add_scan(project_id, status="succeeded", ref="main")
    response = await client.get(f"/v1/projects/{project_id}/sbom/signature", headers=headers)
    assert response.status_code == 404
    assert "no signature files are stored" in response.json()["detail"]


async def test_files_of_a_scan_that_is_no_longer_signed_are_not_served(
    client: AsyncClient, workspace: Path
) -> None:
    """A re-run cleared the scan's rows and then could not sign."""
    project_id, headers, _ = await _seed_project(client)
    signed = await _run_scan(project_id)
    rerun = await _run_scan(project_id)
    with sync_session_scope() as session:
        session.execute(delete(ScanArtifact).where(ScanArtifact.scan_id == rerun))
        session.commit()
    assert signature_dir(project_id, rerun).is_dir()
    assert (await _served(client, project_id, headers)).headers["x-signed-scan-id"] == str(signed)
    _clean_up(workspace)
    assert not signature_dir(project_id, rerun).exists()
    assert (await _served(client, project_id, headers)).headers["x-signed-scan-id"] == str(signed)


async def test_a_bundle_holds_one_scans_files_when_another_scan_succeeds_meanwhile(
    client: AsyncClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import services.sbom_signature as sig

    project_id, headers, _ = await _seed_project(client)
    second = await _run_scan(project_id)
    first = await _run_scan(project_id)
    for scan_id, content in ((first, b"FIRST"), (second, b"SECOND")):
        for path in signature_dir(project_id, scan_id).iterdir():
            if path.name != "cosign.pub":
                path.write_bytes(content)
    original = sig._load_artifact_path

    async def load_then_switch(*args: Any, **kwargs: Any) -> Any:
        located = await original(*args, **kwargs)
        with sync_session_scope() as session:
            session.execute(
                update(Scan).where(Scan.id == second).values(created_at=datetime.now(UTC))
            )
            session.commit()
        return located

    monkeypatch.setattr(sig, "_load_artifact_path", load_then_switch)
    bundle = await client.get(f"/v1/projects/{project_id}/sbom/signature-bundle", headers=headers)
    assert bundle.headers["x-signed-scan-id"] == str(first)
    with zipfile.ZipFile(io.BytesIO(bundle.content)) as zf:
        contents = {
            zf.read(n) for n in zf.namelist() if n not in ("VERIFY.md", "cosign.pub")
        }
    assert contents == {b"FIRST"}
    after = await client.get(f"/v1/projects/{project_id}/sbom/signature", headers=headers)
    assert after.headers["x-signed-scan-id"] == str(second)


def _during_preserve(monkeypatch: pytest.MonkeyPatch, name: str, value: Any) -> None:
    """Replace *name* in the pipeline module only while the files are kept."""
    import tasks.scan_source as mod

    original = mod._preserve_signing_files

    def patched(**kwargs: Any) -> None:
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(mod, name, value)
            original(**kwargs)

    monkeypatch.setattr(mod, "_preserve_signing_files", patched)


async def test_a_failed_commit_keeps_no_files_and_says_why(
    client: AsyncClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    copied: list[bool] = []

    @contextmanager
    def scope() -> Iterator[Any]:
        with sync_session_scope() as session:

            def fail() -> None:
                copied.append(any(signatures_root().rglob("sbom.cdx.json.sig")))
                raise SQLAlchemyError("commit failed")

            session.commit = fail  # type: ignore[method-assign]
            yield session

    _during_preserve(monkeypatch, "sync_session_scope", scope)
    project_id, headers, _ = await _seed_project(client)
    scan_id = await _run_scan(project_id)

    assert copied == [True]
    assert not signature_dir(project_id, scan_id).exists()
    with sync_session_scope() as session:
        outcomes = (session.get_one(Scan, scan_id).scan_metadata or {})[STAGE_OUTCOMES_KEY]
    assert outcomes["sign"]["reason"] == "failed"
    response = await client.get(f"/v1/projects/{project_id}/sbom/signature", headers=headers)
    assert response.status_code == 404
    assert "no signature files are stored" in response.json()["detail"]


async def test_the_time_limit_ends_the_scan_and_leaves_no_files(
    client: AsyncClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def copy_then_time_out(**kwargs: Any) -> None:
        preserve_signing_files(**kwargs)
        raise SoftTimeLimitExceeded

    _during_preserve(monkeypatch, "preserve_signing_files", copy_then_time_out)
    from tasks.scan_source import scan_source_task

    project_id, _, _ = await _seed_project(client)
    scan_id = _add_scan(project_id)
    await asyncio.to_thread(scan_source_task.apply, args=[str(scan_id)])
    with sync_session_scope() as session:
        scan = session.get_one(Scan, scan_id)
        assert scan.status == "failed"
        assert "time limit" in (scan.error_message or "")
    assert not signature_dir(project_id, scan_id).exists()


async def test_a_scan_that_succeeds_during_the_sweep_keeps_its_files(
    client: AsyncClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tasks.scan_source_cleaner as cleaner

    project_id, _, _ = await _seed_project(client)
    scan_id = await _run_scan(project_id)

    def set_status(status: str) -> None:
        with sync_session_scope() as session:
            session.execute(update(Scan).where(Scan.id == scan_id).values(status=status))
            session.commit()

    set_status("running")
    reads: list[str] = []

    def succeed_before_the_second(name: str) -> None:
        original = getattr(cleaner, name)

        def read(*args: Any) -> Any:
            reads.append(name)
            if len(reads) == 2:
                set_status("succeeded")
            return original(*args)

        monkeypatch.setattr(cleaner, name, read)

    succeed_before_the_second("_active_scan_ids")
    succeed_before_the_second("signed_scan_stmt")
    cleaner._sweep_signing_files()
    assert len(reads) == 2
    assert signature_dir(project_id, scan_id).is_dir()


def _orphan(root: Path) -> Path:
    """Signing files of a project that does not exist."""
    path = root / str(uuid.uuid4()) / str(uuid.uuid4())
    path.mkdir(parents=True)
    return path


def test_a_failed_signature_sweep_stops_neither_the_rest_nor_the_sources(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tasks.scan_source_cleaner as cleaner

    broken, other = _orphan(signatures_root()), _orphan(signatures_root())
    source = workspace / "scan-sources" / str(uuid.uuid4()) / f"{uuid.uuid4()}.tar.gz"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"source")
    original = cleaner._sweep_project_signing_files

    def sweep(project_dir: Path, project_id: uuid.UUID) -> None:
        if project_dir == broken.parent:
            raise SQLAlchemyError("no connection")
        original(project_dir, project_id)

    monkeypatch.setattr(cleaner, "_sweep_project_signing_files", sweep)
    cleaner.scan_source_cleaner_task()
    assert broken.exists()
    assert not other.exists()
    assert not source.exists()


@pytest.mark.parametrize("level", ["root", "project", "scan"])
def test_the_sweep_does_not_follow_links(workspace: Path, tmp_path: Path, level: str) -> None:
    import tasks.scan_source_cleaner as cleaner

    outside = tmp_path / "outside"
    target = _orphan(outside)
    (target / "file").write_bytes(b"not ours")
    root = signatures_root()
    if level == "root":
        root.symlink_to(outside)
    elif level == "project":
        root.mkdir()
        (root / target.parent.name).symlink_to(target.parent)
    else:
        link = root / target.parent.name / target.name
        link.parent.mkdir(parents=True)
        link.symlink_to(target)
    cleaner._sweep_signing_files()
    assert (target / "file").read_bytes() == b"not ours"
    if level == "scan":
        assert not link.is_symlink()
