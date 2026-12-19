# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-09: per-gate checks on ``GET /v1/projects/{id}/gate-result``.

The golden file was recorded by running :func:`test_the_switch_off_answers_as_before`
unchanged against the code before the unit (``UPDATE_GOLDEN=1``). It holds
every answer byte for byte, with the ids, the evaluation time and the world's
suffix replaced by placeholders. With ``GATE_CHECKS_ENABLED`` off the route
must still give exactly those bytes.

The SCA world is captured Trivy output persisted through the real path
(``_sca_verdict_world``), as in ``test_gate_checks.py``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Session

from api.v1.policy_gate import router as gate_router
from models import FindingException, Project, Scan
from tests._db_required import migrate_to_head
from tests._security_check_upload import build_app, issue_key, jwt_for
from tests.integration._sca_verdict_world import MINIMIST, World, keys_of

pytestmark = pytest.mark.integration

GOLDEN = Path(__file__).parent.parent / "fixtures" / "gate_result_checks_off.json"
SHA = hashlib.sha1(b"4-09 commit").hexdigest()
OTHER_SHA = hashlib.sha1(b"4-09 other commit").hexdigest()
T0 = datetime.now(tz=UTC).replace(microsecond=0) - timedelta(days=2)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _env(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    for name in (
        "GATE_CHECKS_ENABLED",
        "GATE_EPSS_THRESHOLD",
        "GATE_EPSS_ON_MISSING_DATA",
        "GATE_KEV_ENABLED",
        "GATE_KEV_ON_MISSING_DATA",
        "GATE_REACHABLE_CRITICAL_ONLY",
        "GATE_EOL_ENABLED",
        "GATE_INCOMPLETE_SCAN_ENABLED",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    app = build_app()
    app.include_router(gate_router)
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    try:
        async with AsyncClient(transport=transport, base_url="http://testserver") as http:
            yield http
    finally:
        engine = getattr(app.state, "engine", None)
        if engine is not None:
            await engine.dispose()


# ---------------------------------------------------------------------------
# Scene
# ---------------------------------------------------------------------------


@dataclass
class Scene:
    world: World
    older: uuid.UUID
    current: uuid.UUID
    sibling: uuid.UUID
    key: str
    sibling_key: str

    @property
    def project_id(self) -> uuid.UUID:
        return self.world.project.id

    @property
    def url(self) -> str:
        return f"/v1/projects/{self.project_id}/gate-result"

    def member(self) -> dict[str, str]:
        return {"authorization": f"Bearer {jwt_for(self.world.member)}"}

    def stranger(self) -> dict[str, str]:
        return {"authorization": f"Bearer {jwt_for(self.world.stranger)}"}

    def api_key(self) -> dict[str, str]:
        return {"authorization": f"Bearer {self.key}"}

    def other_key(self) -> dict[str, str]:
        return {"authorization": f"Bearer {self.sibling_key}"}


def scan_with_sha(world: World, sha: str | None, **values: Any) -> uuid.UUID:
    scan_id = world.scan(ref="main")
    world.s.execute(
        sa.update(Scan)
        .where(Scan.id == scan_id)
        .values(scanned_sha=sha, sha_source="ref_head" if sha else None, **values)
    )
    world.s.commit()
    return scan_id


def sca_exception(world: World, finding_id: uuid.UUID, *, days: int = 10) -> uuid.UUID:
    now = datetime.now(tz=UTC)
    row = FindingException(
        project_id=world.project.id,
        check_type="sca",
        justification="Accepted while the handler is rewritten",
        decision_kind="accept",
        requested_by_user_id=world.member.id,
        approver_user_id=world.stranger.id,
        approved_at=now,
        status="approved",
        expires_on=now.date() + timedelta(days=days),
        requested_at=now - timedelta(minutes=1),
        scope_kind="finding",
        security_finding_id=finding_id,
    )
    world.s.add(row)
    world.s.commit()
    world.set_finding(finding_id, active_exception_id=row.id)
    return row.id


async def scene(
    world: World, factory: async_sessionmaker[Any], *, excepted: bool = True
) -> Scene:
    """An older scan of another commit with a release label, and the current
    scan of ``SHA`` whose one critical an exception releases (D4-10: the
    legacy fields still count it)."""
    older = scan_with_sha(
        world, OTHER_SHA, created_at=T0, scan_metadata={"release": "1.0"}
    )
    world.link(world.persist(older))
    current = scan_with_sha(world, SHA, created_at=T0 + timedelta(hours=1))
    rows = world.persist(current)
    identities = world.link(rows)
    world.cut_over()
    if excepted:
        critical = next(
            k for k in keys_of(rows, MINIMIST) if k[0] == world.cve("CVE-2021-44906")
        )
        sca_exception(world, identities[critical])
    sibling = Project(
        team_id=world.group.id,
        name=f"S {world.suffix}",
        slug=f"s-{world.suffix.lower()}",
        visibility="team",
    )
    world.s.add(sibling)
    world.s.commit()
    _, key = await issue_key(factory, issuer=world.member, project_id=world.project.id)
    _, sibling_key = await issue_key(factory, issuer=world.member, project_id=sibling.id)
    return Scene(world, older, current, sibling.id, key, sibling_key)


# ---------------------------------------------------------------------------
# Golden: the switch off
# ---------------------------------------------------------------------------

_EVALUATED_AT = re.compile(r'"evaluated_at":"[^"]+"')


def _normalised(scene: Scene, text: str) -> str:
    replacements = {
        str(scene.project_id): "<project>",
        str(scene.older): "<older-scan>",
        str(scene.current): "<current-scan>",
        str(scene.sibling): "<sibling>",
        scene.world.suffix: "<suffix>",
        scene.world.suffix.lower(): "<suffix>",
    }
    for value, placeholder in replacements.items():
        text = text.replace(value, placeholder)
    return _EVALUATED_AT.sub('"evaluated_at":"<time>"', text)


def _golden_requests(s: Scene) -> list[tuple[str, dict[str, str], dict[str, str]]]:
    missing = str(uuid.uuid4())
    return [
        ("member", s.member(), {}),
        ("member-ref-main", s.member(), {"ref": "main"}),
        ("member-ref-elsewhere", s.member(), {"ref": "feature/none"}),
        ("member-current-scan", s.member(), {"scan_id": str(s.current)}),
        ("member-older-scan", s.member(), {"scan_id": str(s.older)}),
        ("member-release", s.member(), {"release": "1.0"}),
        ("member-commit", s.member(), {"commit_sha": SHA}),
        ("member-other-commit", s.member(), {"commit_sha": OTHER_SHA}),
        ("member-bad-commit", s.member(), {"commit_sha": "not-a-commit"}),
        (
            "member-older-scan-bad-commit",
            s.member(),
            {"scan_id": str(s.older), "commit_sha": "zz"},
        ),
        ("member-missing-scan", s.member(), {"scan_id": missing}),
        ("member-missing-release", s.member(), {"release": "9.9"}),
        ("key", s.api_key(), {}),
        ("key-older-scan", s.api_key(), {"scan_id": str(s.older)}),
        ("key-commit", s.api_key(), {"commit_sha": SHA}),
        ("sibling-key", s.other_key(), {}),
        ("sibling-key-bad-commit", s.other_key(), {"commit_sha": "zz"}),
        ("stranger", s.stranger(), {}),
        ("stranger-older-scan", s.stranger(), {"scan_id": str(s.older)}),
        ("anonymous", {}, {}),
    ]


async def _snapshot(client: AsyncClient, s: Scene) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, headers, params in _golden_requests(s):
        response = await client.get(s.url, headers=headers, params=params)
        out[name] = {
            "status": response.status_code,
            "content_type": response.headers.get("content-type"),
            "body": _normalised(s, response.text),
        }
    return out


@pytest.mark.parametrize("setting", [None, "false", "no"])
async def test_the_switch_off_answers_as_before(
    world, db_factory, client, monkeypatch, setting: str | None
) -> None:
    if setting is not None:
        monkeypatch.setenv("GATE_CHECKS_ENABLED", setting)
    s = await scene(world, db_factory)
    snapshot = await _snapshot(client, s)
    if os.getenv("UPDATE_GOLDEN") == "1" and setting is None:
        GOLDEN.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n")
    expected = json.loads(GOLDEN.read_text())
    assert snapshot == expected
