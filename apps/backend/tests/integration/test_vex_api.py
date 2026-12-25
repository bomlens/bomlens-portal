"""
Integration tests for the VEX export HTTP surface — v2.1 Track A (A1).

Endpoint:
  - GET /v1/projects/{project_id}/vex?format=openvex|cyclonedx

Pins:
  - Both formats return 200 with the right Content-Type + filename.
  - Outsiders see 404 (existence-hide) — never 403.
  - Anonymous → 401.
  - Bad format → 422 problem+json (Pydantic Literal validator).
  - Super admin bypasses the team check.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from core.security import create_access_token
from models import (
    Component,
    ComponentVersion,
    ReportDownload,
    User,
    Vulnerability,
    VulnerabilityFinding,
)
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
from tests._verdicts import give_verdict

PROBLEM_JSON = "application/problem+json"

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def app():
    from main import app as fastapi_app

    return fastapi_app


@pytest.fixture
async def client(app) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _bearer_for(user: User) -> dict[str, str]:
    role = "super_admin" if user.is_superuser else None
    token = create_access_token(subject=str(user.id), role=role)
    return {"Authorization": f"Bearer {token}"}


async def _factory(client: AsyncClient):
    app = client._transport.app  # type: ignore[attr-defined]
    factory = getattr(app.state, "session_factory", None)
    if factory is None:
        from core.db import _ensure_state

        factory = _ensure_state(app)
    return factory


async def _seed(client: AsyncClient, *, role: str = "developer", is_superuser: bool = False):
    factory = await _factory(client)
    async with factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        user = await make_user(session, is_superuser=is_superuser)
        if not is_superuser:
            await make_membership(session, user=user, team=team, role=role)
        project = await make_project(session, team=team)
        scan = await make_scan(session, project=project, status="succeeded")
        project.latest_scan_id = scan.id
        project.updated_at = datetime.now(tz=UTC)
        await session.commit()
        await session.refresh(project)
    return team, user, project


# ---------------------------------------------------------------------------
# Auth gate
# ---------------------------------------------------------------------------


async def test_vex_without_auth_returns_401(client: AsyncClient) -> None:
    response = await client.get(f"/v1/projects/{uuid.uuid4()}/vex")
    assert response.status_code == 401
    assert response.headers["content-type"].startswith(PROBLEM_JSON)


# ---------------------------------------------------------------------------
# Happy path — both formats
# ---------------------------------------------------------------------------


async def test_vex_openvex_default_format(client: AsyncClient) -> None:
    _, user, project = await _seed(client)
    headers = _bearer_for(user)

    response = await client.get(f"/v1/projects/{project.id}/vex", headers=headers)
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("application/json")
    assert (
        response.headers["content-disposition"]
        == f'attachment; filename="vex-{project.slug}.openvex.json"'
    )
    parsed = json.loads(response.text)
    assert parsed["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert parsed["statements"] == []


async def test_vex_cyclonedx_returns_bom(client: AsyncClient) -> None:
    _, user, project = await _seed(client)
    headers = _bearer_for(user)

    response = await client.get(
        f"/v1/projects/{project.id}/vex",
        headers=headers,
        params={"format": "cyclonedx"},
    )
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("application/json")
    assert (
        response.headers["content-disposition"]
        == f'attachment; filename="vex-{project.slug}.vex.cdx.json"'
    )
    parsed = json.loads(response.text)
    assert parsed["bomFormat"] == "CycloneDX"
    assert parsed["specVersion"] == "1.5"


# ---------------------------------------------------------------------------
# IDOR / RBAC
# ---------------------------------------------------------------------------


async def test_vex_other_team_returns_404_existence_hide(client: AsyncClient) -> None:
    """Outsiders see 404 — same response shape as a missing project."""
    _, _, target_project = await _seed(client)
    _, outsider, _ = await _seed(client)
    headers = _bearer_for(outsider)

    response = await client.get(
        f"/v1/projects/{target_project.id}/vex",
        headers=headers,
    )
    assert response.status_code == 404
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    assert response.json()["title"] == "Project Not Found"


async def test_vex_unknown_project_returns_404(client: AsyncClient) -> None:
    _, admin, _ = await _seed(client, is_superuser=True)
    headers = _bearer_for(admin)

    response = await client.get(
        f"/v1/projects/{uuid.uuid4()}/vex",
        headers=headers,
    )
    assert response.status_code == 404
    assert response.headers["content-type"].startswith(PROBLEM_JSON)


async def test_vex_unknown_and_hidden_project_get_the_same_404(
    client: AsyncClient,
) -> None:
    _, _, hidden = await _seed(client)
    _, outsider, _ = await _seed(client)
    headers = _bearer_for(outsider)

    answers = [
        (await client.get(f"/v1/projects/{project_id}/vex", headers=headers)).json()
        for project_id in (hidden.id, uuid.uuid4())
    ]

    for answer in answers:
        answer.pop("instance")
    assert answers[0] == answers[1]


@pytest.mark.parametrize("status", ["failed", "running"])
async def test_vex_scan_id_of_an_unfinished_scan_is_404(
    client: AsyncClient, status: str
) -> None:
    _, user, project = await _seed(client)
    factory = await _factory(client)
    async with factory() as session:
        scan = await make_scan(session, project=project, status=status)

    response = await client.get(
        f"/v1/projects/{project.id}/vex",
        headers=_bearer_for(user),
        params={"scan_id": str(scan.id)},
    )

    assert response.status_code == 404, response.text
    assert response.json()["title"] == "Scan Snapshot Not Found"


async def test_vex_super_admin_bypasses_team_check(client: AsyncClient) -> None:
    _, _, target_project = await _seed(client)
    _, admin, _ = await _seed(client, is_superuser=True)
    headers = _bearer_for(admin)

    response = await client.get(
        f"/v1/projects/{target_project.id}/vex",
        headers=headers,
    )
    assert response.status_code == 200, response.text


# ---------------------------------------------------------------------------
# Format validation
# ---------------------------------------------------------------------------


async def test_vex_unknown_format_returns_422(client: AsyncClient) -> None:
    _, user, project = await _seed(client)
    headers = _bearer_for(user)

    response = await client.get(
        f"/v1/projects/{project.id}/vex",
        headers=headers,
        params={"format": "totally-bogus"},
    )
    assert response.status_code == 422
    assert response.headers["content-type"].startswith(PROBLEM_JSON)


# ---------------------------------------------------------------------------
# Release / scan anchor
# ---------------------------------------------------------------------------


async def _seed_two_releases(client: AsyncClient):
    """A project with releases 1.0 and 1.1, each with its own finding."""
    _, user, project = await _seed(client)
    suffix = unique_suffix()
    factory = await _factory(client)
    scans: dict[str, uuid.UUID] = {}
    cves = {"1.0": f"CVE-2025-{suffix}", "1.1": f"CVE-2026-{suffix}"}
    async with factory() as session:
        component = Component(
            purl=f"pkg:npm/vexlib-{suffix}", package_type="npm", name=f"vexlib-{suffix}"
        )
        session.add(component)
        await session.flush()
        for index, label in enumerate(("1.0", "1.1")):
            scan = await make_scan(
                session,
                project=project,
                status="succeeded",
                scan_metadata={"release": label},
                created_at=datetime(2030, 1, 1 + index, tzinfo=UTC),
            )
            version = ComponentVersion(
                component_id=component.id,
                version=label,
                purl_with_version=f"{component.purl}@{label}",
            )
            vulnerability = Vulnerability(
                external_id=cves[label], source="NVD", severity="high"
            )
            session.add_all([version, vulnerability])
            await session.flush()
            finding = VulnerabilityFinding(
                scan_id=scan.id,
                component_version_id=version.id,
                vulnerability_id=vulnerability.id,
            )
            session.add(finding)
            await session.commit()
            await give_verdict(session, finding, status="not_affected")
            scans[label] = scan.id
    return user, project, scans, cves


@pytest.mark.parametrize("fmt", ["openvex", "cyclonedx"])
async def test_vex_release_exports_that_snapshot(client: AsyncClient, fmt: str) -> None:
    user, project, scans, cves = await _seed_two_releases(client)
    headers = _bearer_for(user)
    url = f"/v1/projects/{project.id}/vex"
    ext = "openvex.json" if fmt == "openvex" else "vex.cdx.json"

    async def export(**params: str):
        response = await client.get(url, headers=headers, params={"format": fmt, **params})
        assert response.status_code == 200, response.text
        return response

    latest = await export()
    old = await export(release="1.0")
    new = await export(release="1.1")

    assert cves["1.0"] in old.text and cves["1.1"] not in old.text
    assert cves["1.1"] in latest.text and cves["1.0"] not in latest.text
    assert (await export(scan_id=str(scans["1.0"]))).content == old.content
    # scan_id wins over release, as on the other exports.
    both = await export(scan_id=str(scans["1.0"]), release="1.1")
    assert both.content == old.content
    # Pinning the latest scan changes the file name only.
    assert new.content == latest.content
    assert latest.headers["content-disposition"] == (
        f'attachment; filename="vex-{project.slug}.{ext}"'
    )
    for response, label in ((old, "1.0"), (new, "1.1")):
        assert response.headers["content-disposition"] == (
            f'attachment; filename="vex-{project.slug}-{scans[label].hex[:8]}.{ext}"'
        )
    document_key = "@id" if fmt == "openvex" else "serialNumber"
    assert old.json()[document_key] != new.json()[document_key]


@pytest.mark.parametrize(
    "params",
    [{"release": "9.9"}, {"scan_id": str(uuid.uuid4())}],
    ids=["unknown-release", "unknown-scan"],
)
async def test_vex_unusable_anchor_is_404(
    client: AsyncClient, params: dict[str, str]
) -> None:
    user, project, _, _ = await _seed_two_releases(client)

    response = await client.get(
        f"/v1/projects/{project.id}/vex", headers=_bearer_for(user), params=params
    )

    assert response.status_code == 404, response.text
    assert response.json()["title"] == "Scan Snapshot Not Found"


async def test_vex_scan_id_of_another_project_is_404(client: AsyncClient) -> None:
    user, project, _, _ = await _seed_two_releases(client)
    _, _, other_scans, _ = await _seed_two_releases(client)

    response = await client.get(
        f"/v1/projects/{project.id}/vex",
        headers=_bearer_for(user),
        params={"scan_id": str(other_scans["1.0"])},
    )

    assert response.status_code == 404, response.text


async def test_vex_download_history_names_the_pinned_snapshot(client: AsyncClient) -> None:
    user, project, scans, _ = await _seed_two_releases(client)
    headers = _bearer_for(user)
    url = f"/v1/projects/{project.id}/vex"

    for params in ({}, {"release": "1.0"}):
        assert (await client.get(url, headers=headers, params=params)).status_code == 200

    factory = await _factory(client)
    async with factory() as session:
        recorded = await session.scalars(
            select(ReportDownload.scan_id).where(ReportDownload.project_id == project.id)
        )
    assert sorted(recorded, key=str) == sorted([None, scans["1.0"]], key=str)
