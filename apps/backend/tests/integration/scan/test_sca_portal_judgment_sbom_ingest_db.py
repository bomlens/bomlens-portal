# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The portal judgment of SBOM uploads, on rows the real ingest path made
(stage 2b-09a, regression check R1 and R2).

Each scan is created by ``POST /v1/projects/{id}/sbom-ingest`` with a recorded
CycloneDX document (``tests/fixtures/sbom_ingest/realistic.cdx.json``) and run
by the ingest task itself; only Trivy is replaced by its recorded report
(``realistic-trivy-sbom.json``), as in ``test_ingest_sbom_pipeline``. The
cut-over is written straight into the test database (2b-10a comes later).
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from core.db import sync_session_scope
from core.security import create_access_token
from integrations.trivy import TrivyResult
from models import (
    Scan,
    SecurityCheckJudgmentState,
    SecurityCheckRun,
    SecurityFinding,
    User,
    VulnerabilityFinding,
)
from services.security_check_ingest_service import acquire_judgment_lock
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)

pytestmark = pytest.mark.integration

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "sbom_ingest"
SBOM = FIXTURES / "realistic.cdx.json"
TRIVY = FIXTURES / "realistic-trivy-sbom.json"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[uuid.UUID]:
    """Isolated workspace, no broker, the recorded Trivy report, the findings
    workflow on. Returns the link task's would-be sends."""
    import services.sbom_ingest_service as svc
    from tasks import sca_identity_link as link_task

    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setattr(svc, "enqueue_scan", lambda scan: "stub-task-id")
    sent: list[uuid.UUID] = []
    monkeypatch.setattr(link_task, "enqueue_link", sent.append)
    report = json.loads(TRIVY.read_text(encoding="utf-8"))

    def recorded(sbom_path: Path, output_dir: Path, **_: object) -> TrivyResult:
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / "trivy-sbom.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        return TrivyResult(report_path=report_path, report=report)

    monkeypatch.setattr("tasks.ingest_sbom.run_trivy_sbom", recorded)
    return sent


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _bearer(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=None)}"}


async def _seed(client: AsyncClient) -> tuple[User, uuid.UUID]:
    from core.db import _ensure_state

    app = client._transport.app  # type: ignore[attr-defined]
    factory = getattr(app.state, "session_factory", None) or _ensure_state(app)
    async with factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        user = await make_user(session)
        await make_membership(session, user=user, team=team, role="developer")
        project = await make_project(session, team=team, git_url=None)
    with sync_session_scope() as session:
        session.add(
            SecurityCheckJudgmentState(
                project_id=project.id, check_type="sca", sca_verdict_cutover_at=datetime.now(UTC)
            )
        )
        session.commit()
    return user, project.id


async def _upload(
    client: AsyncClient, user: User, project_id: uuid.UUID, ref: str | None
) -> uuid.UUID:
    response = await client.post(
        f"/v1/projects/{project_id}/sbom-ingest",
        headers=_bearer(user),
        files={"sbom": ("bom.cdx.json", SBOM.read_bytes(), "application/json")},
        data={"ref": ref} if ref is not None else {},
    )
    assert response.status_code == 202, response.text
    return uuid.UUID(response.json()["id"])


def _ingest(scan_id: uuid.UUID) -> None:
    from tasks.ingest_sbom import ingest_sbom_task

    result = ingest_sbom_task.apply(args=[str(scan_id)])
    assert result.successful(), result.traceback


def _statuses(project_id: uuid.UUID) -> set[str | None]:
    with sync_session_scope() as session:
        return set(
            session.execute(
                select(SecurityFinding.status).where(SecurityFinding.project_id == project_id)
            ).scalars()
        )


def _scan(scan_id: uuid.UUID) -> Scan:
    with sync_session_scope() as session:
        scan = session.execute(select(Scan).where(Scan.id == scan_id)).scalar_one()
        session.expunge(scan)
    return scan


#: The raw ref a CI upload sends, and whether the scan speaks for the
#: default branch (``main`` here).
REFS: list[tuple[str | None, bool]] = [
    (None, True),
    ("main", True),
    ("refs/heads/main", True),
    ("refs/heads/feature/x", False),
    ("feature/x", False),
    ("refs/tags/main", False),
    ("feat#1", False),
]


@pytest.mark.parametrize(("ref", "baseline"), REFS)
async def test_an_sbom_upload_is_judged_only_from_the_default_branch(
    client: AsyncClient, ref: str | None, baseline: bool
) -> None:
    user, project_id = await _seed(client)
    scan_id = await _upload(client, user, project_id, ref)
    _ingest(scan_id)

    scan = _scan(scan_id)
    assert scan.status == "succeeded"
    # The raw ref is what the judgment reads; the retention key is kept too.
    assert scan.scan_metadata.get("ref") == ref
    assert (scan.input_document or {}).get("subject_key") == "purl:pkg:npm/ingest-fixture-app"
    statuses = _statuses(project_id)
    assert statuses and statuses == ({"new"} if baseline else {None})


class _Retried(Exception):
    pass


@pytest.fixture
def busy_pair(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """The pair's judgment lock held elsewhere, with a one-second wait and no
    sleeping between attempts, so the save step defers in about 3 seconds."""
    from services import security_check_ingest_service

    monkeypatch.setattr(
        security_check_ingest_service, "security_check_ingest_lock_timeout_seconds", lambda: 1
    )
    monkeypatch.setattr("tasks._scan_pipeline.time.sleep", lambda _s: None)
    holders: list[Any] = []

    def hold(project_id: uuid.UUID) -> None:
        scope = sync_session_scope()
        session = scope.__enter__()
        acquire_judgment_lock(session, project_id, "sca")
        holders.append((scope, session))

    yield hold
    for scope, session in holders:
        session.rollback()
        scope.__exit__(None, None, None)


async def test_a_scan_cancelled_while_its_save_waits_stays_cancelled(
    client: AsyncClient, busy_pair: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R1: save deferred, the user cancels, the retry fires: the scan stays
    cancelled and nothing is written."""
    from tasks.ingest_sbom import ingest_sbom_task

    user, project_id = await _seed(client)
    scan_id = await _upload(client, user, project_id, "main")
    asked: list[dict[str, Any]] = []

    def retry(**kwargs: Any) -> Exception:
        asked.append(kwargs)
        return _Retried()

    monkeypatch.setattr(ingest_sbom_task, "retry", retry)
    busy_pair(project_id)
    ingest_sbom_task.push_request(id=str(uuid.uuid4()), retries=0)
    try:
        with pytest.raises(_Retried):
            ingest_sbom_task.__wrapped__(str(scan_id))
    finally:
        ingest_sbom_task.pop_request()
    assert _scan(scan_id).status == "running" and len(asked) == 1

    with patch("tasks.celery_app.celery_app.control.revoke"):
        response = await client.post(f"/v1/scans/{scan_id}/cancel", headers=_bearer(user))
    assert response.status_code == 200, response.text

    # The retry fires (the lock is long free by then).
    ingest_sbom_task.push_request(id=str(uuid.uuid4()), retries=1)
    try:
        ingest_sbom_task.__wrapped__(str(scan_id))
    finally:
        ingest_sbom_task.pop_request()
    scan = _scan(scan_id)
    assert scan.status == "cancelled" and scan.completed_at is not None
    with sync_session_scope() as session:
        rows = session.execute(
            select(func.count()).where(VulnerabilityFinding.scan_id == scan_id)
        ).scalar_one()
        runs = session.execute(
            select(func.count()).where(SecurityCheckRun.scan_id == scan_id)
        ).scalar_one()
    assert (rows, runs) == (0, 0)
    assert _statuses(project_id) == set()
    assert len(asked) == 1
