# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Where a package mirror's address ends up after an engine scan, as the scan engine guide says.

A mirror that writes its own address into package data puts it in the engine's
SBOM. BomLens Portal keeps that SBOM as the engine wrote it, so the address is
in the signed bundle and in a component's raw data. The SBOMs the export endpoint
builds leave those fields out but keep the PURL, and the PURL of a Cargo crate
from another registry than crates.io holds the index address.

The SBOM is the engine's own output (``tests/fixtures/bomlens/source-ok``) with
the registry's address replaced, written through the real persist path and read
back over HTTP.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import shutil
import uuid
import zipfile
from collections.abc import AsyncIterator
from pathlib import Path
from typing import get_args

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from api.v1.sbom import SBOMFormat, SBOMProfile
from core.security import create_access_token
from models import Project, Scan, ScanArtifact, ScanComponent
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
)

pytestmark = pytest.mark.integration

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "bomlens" / "source-ok"
SBOM_NAME = "node_1.0.0_bom.json"
PUBLIC = "https://registry.npmjs.org"
HOST = "nexus.corp.example"
FOLDER = "npm-group-7f3a"
MIRROR = f"https://{HOST}:8443/{FOLDER}"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


#: As cdxgen 13.8.0 wrote it in a scan through a Cargo mirror, with the host replaced.
CARGO_PURL = f"pkg:cargo/itoa@1.0.19?repository_url=https:%2F%2F{HOST}%2F{FOLDER}%2F"


def _engine_output(target: Path, purl: str | None) -> Path:
    """The engine's output folder as a scan through the mirror leaves it."""
    shutil.copytree(FIXTURE, target)
    sbom = target / SBOM_NAME
    text = sbom.read_text(encoding="utf-8")
    assert text.count(PUBLIC) == 2, "the download address and the resolved address"
    text = text.replace(PUBLIC, MIRROR)
    if purl:
        assert "pkg:npm/lodash@4.17.21" in text
        text = text.replace("pkg:npm/lodash@4.17.21", purl)
    sbom.write_text(text, encoding="utf-8")
    manifest_path = target / "bomlens-result.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entry = next(o for o in manifest["outputs"] if o["role"] == "sbom.cyclonedx")
    entry["sha256"] = hashlib.sha256(sbom.read_bytes()).hexdigest()
    if "bytes" in entry:
        entry["bytes"] = sbom.stat().st_size
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return target


@pytest.fixture
async def scanned(
    client: AsyncClient,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
) -> tuple[uuid.UUID, uuid.UUID, dict[str, str]]:
    """A finished, signed engine scan: project id, component version id, headers."""
    from core.db import _ensure_state
    from tasks.bomlens_result import apply_bomlens_result

    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    factory = _ensure_state(client._transport.app)  # type: ignore[attr-defined]
    async with factory() as session:
        team = await make_team(session, organization=await make_organization(session))
        user = await make_user(session)
        await make_membership(session, user=user, team=team, role="developer")
        project = await make_project(session, team=team)
        scan = await make_scan(session, project=project, status="running")
        await session.commit()
        project_id, scan_id, user_id = project.id, scan.id, user.id

    folder = _engine_output(tmp_path / str(scan_id) / "out", getattr(request, "param", None))
    await asyncio.to_thread(apply_bomlens_result, scan_uuid=scan_id, output_dir=folder)

    signature = tmp_path / str(scan_id) / "sbom.cdx.json.sig"
    signature.write_bytes(b"MOCK-SIGNATURE-BYTES")
    async with factory() as session:
        finished = await session.get_one(Scan, scan_id)
        finished.status = "succeeded"
        (await session.get_one(Project, project_id)).latest_scan_id = scan_id
        session.add(
            ScanArtifact(
                scan_id=scan_id,
                kind="sbom_cyclonedx_sig",
                storage_path=str(signature),
                byte_size=signature.stat().st_size,
            )
        )
        await session.commit()
        component = (
            await session.execute(
                select(ScanComponent.component_version_id).where(ScanComponent.scan_id == scan_id)
            )
        ).scalar_one()
    token = create_access_token(subject=str(user_id), role=None)
    return project_id, component, {"Authorization": f"Bearer {token}"}


async def test_the_signed_bundle_holds_the_mirrors_address(
    client: AsyncClient, scanned: tuple[uuid.UUID, uuid.UUID, dict[str, str]]
) -> None:
    project_id, _, headers = scanned
    response = await client.get(f"/v1/projects/{project_id}/sbom/signature-bundle", headers=headers)
    assert response.status_code == 200, response.text
    with zipfile.ZipFile(io.BytesIO(response.content)) as bundle:
        name = next(n for n in bundle.namelist() if n.endswith(".json"))
        sbom = json.loads(bundle.read(name))
    component = next(c for c in sbom["components"] if c["name"] == "lodash")
    address = f"{MIRROR}/lodash/-/lodash-4.17.21.tgz"
    assert address in [r["url"] for r in component["externalReferences"]]
    assert address in [p["value"] for p in component["properties"]]


async def test_the_component_detail_holds_the_mirrors_address(
    client: AsyncClient, scanned: tuple[uuid.UUID, uuid.UUID, dict[str, str]]
) -> None:
    _, component_id, headers = scanned
    response = await client.get(f"/v1/components/{component_id}", headers=headers)
    assert response.status_code == 200, response.text
    assert f"{MIRROR}/lodash/-/lodash-4.17.21.tgz" in json.dumps(response.json()["raw_data"])


@pytest.mark.parametrize("profile", [None, *get_args(SBOMProfile)])
@pytest.mark.parametrize("fmt", get_args(SBOMFormat))
async def test_no_exported_sbom_holds_the_download_address(
    fmt: str,
    profile: str | None,
    client: AsyncClient,
    scanned: tuple[uuid.UUID, uuid.UUID, dict[str, str]],
) -> None:
    project_id, _, headers = scanned
    params = {"format": fmt} | ({"profile": profile} if profile else {})
    response = await client.get(f"/v1/projects/{project_id}/sbom", params=params, headers=headers)
    assert response.status_code == 200, response.text
    # The component is there, so an empty document cannot pass.
    assert "lodash" in response.text
    assert HOST not in response.text
    assert FOLDER not in response.text


@pytest.mark.parametrize("scanned", [CARGO_PURL], indirect=True, ids=["cargo"])
@pytest.mark.parametrize("fmt", get_args(SBOMFormat))
async def test_a_cargo_registrys_address_is_in_every_exported_sbom(
    fmt: str, client: AsyncClient, scanned: tuple[uuid.UUID, uuid.UUID, dict[str, str]]
) -> None:
    """What the guide warns about. If the export starts to drop it, change the guide too."""
    project_id, _, headers = scanned
    response = await client.get(
        f"/v1/projects/{project_id}/sbom", params={"format": fmt}, headers=headers
    )
    assert response.status_code == 200, response.text
    assert CARGO_PURL in response.text
