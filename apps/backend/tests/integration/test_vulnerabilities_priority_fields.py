# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The Vulnerabilities tab's ``sort=priority`` keeps its meaning (stage 3,
unit 3-07, D3-5), and its rows carry the stored priority of their finding.

The order is the one the API has always promised: KEV first, then severity,
then EPSS (missing last), then the CVE id. The golden lists below were taken
from ``origin/main`` before unit 3-07 (this module's golden test passes
there unchanged). The stored tiers set here contradict that order on
purpose, so a list that sorted by them would fail the golden.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import update

from core.security import create_access_token
from models import SecurityFinding, User
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
)
from tests._verdicts import give_verdict, identity_of

pytestmark = pytest.mark.integration

#: ``letter: (severity, kev, epss score)``. E and F tie on every key but the
#: CVE id.
ROWS: dict[str, tuple[str, bool, float | None]] = {
    "a": ("medium", True, 0.10),
    "b": ("critical", False, 0.90),
    "c": ("critical", False, 0.10),
    "d": ("critical", False, None),
    "e": ("high", False, 0.50),
    "f": ("high", False, 0.50),
    "g": ("low", True, None),
    "h": ("info", False, None),
}
#: Taken from ``origin/main`` (ac0c40ec).
GOLDEN_DESC = ["a", "g", "b", "c", "d", "e", "f", "h"]
GOLDEN_ASC = ["b", "c", "d", "e", "f", "h", "a", "g"]

#: Stored tiers that disagree with the order above (``h`` most urgent).
CONTRARY: dict[str, tuple[str, int, list[str]]] = {
    "h": ("urgent", 1, ["kev"]),
    "a": ("low", 3 << 26, ["exposure_unknown"]),
}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _bearer(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=None)}"}


async def _factory(client: AsyncClient) -> Any:
    app = client._transport.app  # type: ignore[attr-defined]
    factory = getattr(app.state, "session_factory", None)
    if factory is None:
        from core.db import _ensure_state

        factory = _ensure_state(app)
    return factory


async def _world(client: AsyncClient) -> tuple[uuid.UUID, User, dict[str, uuid.UUID]]:
    """A project whose latest scan holds one finding per :data:`ROWS` letter.
    The CVE ids share a run prefix and sort by letter."""
    from models import Component, ComponentVersion, Vulnerability, VulnerabilityFinding

    run = uuid.uuid4().hex[:8]
    factory = await _factory(client)
    async with factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        user = await make_user(session)
        await make_membership(session, user=user, team=team, role="developer")
        project = await make_project(session, team=team)
        scan = await make_scan(session, project=project, status="succeeded")
        project.latest_scan_id = scan.id
        project.updated_at = datetime.now(tz=UTC)
        await session.commit()
        ids: dict[str, uuid.UUID] = {}
        for letter, (severity, kev, epss) in ROWS.items():
            name = f"pkg-{run}-{letter}"
            component = Component(purl=f"pkg:npm/{name}", package_type="npm", name=name)
            session.add(component)
            await session.flush()
            version = ComponentVersion(
                component_id=component.id,
                version="1.0.0",
                purl_with_version=f"pkg:npm/{name}@1.0.0",
            )
            vulnerability = Vulnerability(
                external_id=f"CVE-2099-{run}-{letter}",
                source="NVD",
                severity=severity,
                summary=letter,
                epss_score=epss,
                kev=kev,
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
            await give_verdict(session, finding, status="new")
            ids[letter] = finding.id
        return project.id, user, ids


async def _order(
    client: AsyncClient, project_id: uuid.UUID, user: User, ids: dict[str, uuid.UUID], order: str
) -> tuple[list[str], list[dict[str, Any]]]:
    response = await client.get(
        f"/v1/projects/{project_id}/vulnerabilities",
        params={"sort": "priority", "order": order, "limit": 100},
        headers=_bearer(user),
    )
    assert response.status_code == 200, response.text
    letters = {str(v): k for k, v in ids.items()}
    items = response.json()["items"]
    return [letters[i["id"]] for i in items], items


async def test_sort_priority_keeps_its_golden_order(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Passes on ``origin/main`` before unit 3-07 too (the golden's source)."""
    project_id, user, ids = await _world(client)
    for switch in ("false", "true"):
        monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", switch)
        assert (await _order(client, project_id, user, ids, "desc"))[0] == GOLDEN_DESC
        assert (await _order(client, project_id, user, ids, "asc"))[0] == GOLDEN_ASC


async def _store_contrary(client: AsyncClient, ids: dict[str, uuid.UUID]) -> None:
    factory = await _factory(client)
    async with factory() as session:
        for letter, (tier, key, reasons) in CONTRARY.items():
            identity = await identity_of(session, ids[letter])
            await session.execute(
                update(SecurityFinding)
                .where(SecurityFinding.id == identity.id)
                .values(
                    priority_tier=tier,
                    priority_key=key,
                    priority_reasons=reasons,
                    priority_model="p1",
                    priority_computed_at=datetime(2026, 12, 19, tzinfo=UTC),
                )
            )
        await session.commit()


async def test_stored_tiers_ride_along_and_move_nothing(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "false")
    project_id, user, ids = await _world(client)
    await _store_contrary(client, ids)
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    letters, items = await _order(client, project_id, user, ids, "desc")
    assert letters == GOLDEN_DESC
    by_letter = dict(zip(letters, items, strict=True))
    for letter, item in by_letter.items():
        if letter in CONTRARY:
            tier, _key, reasons = CONTRARY[letter]
            assert (item["priority_tier"], item["priority_reasons"]) == (tier, reasons)
            assert item["priority_model"] == "p1"
            assert item["priority_computed_at"] == "2026-12-19T00:00:00Z"
        else:
            # Not computed yet: present and null.
            assert {k: item[k] for k in ("priority_tier", "priority_reasons")} == {
                "priority_tier": None,
                "priority_reasons": None,
            }
    # The counts and the page do not move with the switch.
    on = (
        await client.get(
            f"/v1/projects/{project_id}/vulnerabilities",
            params={"sort": "priority", "segment": "kev"},
            headers=_bearer(user),
        )
    ).json()
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "false")
    off = (
        await client.get(
            f"/v1/projects/{project_id}/vulnerabilities",
            params={"sort": "priority", "segment": "kev"},
            headers=_bearer(user),
        )
    ).json()
    assert (on["total"], on["segment_counts"]) == (off["total"], off["segment_counts"])
    assert [i["id"] for i in on["items"]] == [i["id"] for i in off["items"]]


async def test_switched_off_the_rows_read_as_before(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from schemas.vulnerability_detail import VULNERABILITY_PRIORITY_FIELDS, VulnerabilityListItem

    project_id, user, ids = await _world(client)
    await _store_contrary(client, ids)
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "false")
    _letters, items = await _order(client, project_id, user, ids, "desc")
    before = set(VulnerabilityListItem.model_fields) - set(VULNERABILITY_PRIORITY_FIELDS)
    for item in items:
        assert set(item) == before
