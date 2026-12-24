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
import uuid
import zipfile
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, update

from core.db import sync_session_scope
from core.security import create_access_token
from integrations.trivy import TrivyResult
from models import Project, Scan, ScanArtifact, User
from services.scan_outcome import STAGE_OUTCOMES_KEY
from services.signature_preservation_service import signature_dir, signatures_root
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


def _add_scan(project_id: uuid.UUID, *, status: str = "queued") -> uuid.UUID:
    with sync_session_scope() as session:
        scan = Scan(project_id=project_id, kind="source", status=status, scan_metadata={})
        session.add(scan)
        session.commit()
        return scan.id


async def _run_scan(project_id: uuid.UUID) -> uuid.UUID:
    from tasks.scan_source import scan_source_task

    scan_id = _add_scan(project_id)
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


async def test_other_team_gets_the_unknown_project_answer(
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
        assert hidden.json()["title"] == absent.json()["title"]
        assert "sign" not in hidden.json()["detail"].lower()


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
    leftover = signature_dir(project_id, first).with_name(f"{first}.abc.tmp")
    leftover.mkdir()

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
    """Scans from versions that did not keep the files have only the rows."""
    project_id, headers, _ = await _seed_project(client)
    scan_id = await _run_scan(project_id)
    with sync_session_scope() as session:
        session.execute(
            update(ScanArtifact)
            .where(ScanArtifact.scan_id == scan_id)
            .values(storage_path=str(workspace / str(scan_id) / "cosign" / "gone"))
        )
        session.commit()

    for name in ("signature", "attestation", "signature-bundle"):
        response = await client.get(f"/v1/projects/{project_id}/sbom/{name}", headers=headers)
        assert response.status_code == 404
        assert response.headers["content-type"].startswith("application/problem+json")
        assert "no longer stored" in response.json()["detail"], name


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
    assert "may not have been signed" in response.json()["detail"]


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
