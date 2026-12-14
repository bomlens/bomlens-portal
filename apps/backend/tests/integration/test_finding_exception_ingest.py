# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""An upload records approved exceptions on the findings it brings (2a-11, R11).

Runs go through the real ingest task path; the documents are the recorded
Semgrep output of ``tests/fixtures/sarif`` (hardening rule 3), and every
assertion reads committed rows through a session that did not write them.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.db import sync_session_scope
from models import AuditLog, FindingException, SecurityFinding
from services.finding_exception_apply import recompute_pair
from services.security_finding_ingest import AUDIT_REQUEST_ID
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_team, make_user
from tests._security_check_ingest import findings_of, ingest_run, seed_upload
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

T0 = datetime.now(tz=UTC).replace(microsecond=0) - timedelta(days=2)
SEMGREP = fx.encode(fx.load(fx.SEMGREP))


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def workspace(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    return tmp_path


@pytest.fixture
async def scene(db_factory: async_sessionmaker[Any]) -> dict[str, Any]:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        asker = await make_user(session)
        approver = await make_user(session)
        return {"project": project, "asker": asker, "approver": approver}


def _one_fixed() -> bytes:
    document = fx.load(fx.SEMGREP)
    document["runs"][0]["results"].pop()
    return fx.encode(document)


def _upload(project_id: uuid.UUID, data: bytes, hours: float) -> uuid.UUID:
    run_id = seed_upload(
        project_id, data, check_type="sast", received_at=T0 + timedelta(hours=hours)
    )
    assert ingest_run(run_id)["status"] == "completed"
    return run_id


def _approved_exception(scene: dict[str, Any], *, days: int, **scope: Any) -> uuid.UUID:
    now = datetime.now(tz=UTC)
    with sync_session_scope() as session:
        row = FindingException(
            project_id=scene["project"].id,
            justification="Accepted while the handler is rewritten",
            decision_kind="accept",
            requested_by_user_id=scene["asker"].id,
            approver_user_id=scene["approver"].id,
            approved_at=now,
            status="approved",
            expires_on=now.date() + timedelta(days=days),
            # The table wants the expiry after the request day (0108).
            requested_at=min(now, now + timedelta(days=days - 1)),
            **scope,
        )
        session.add(row)
        session.commit()
        return row.id


def _recorded(project_id: uuid.UUID) -> dict[uuid.UUID, uuid.UUID | None]:
    with sync_session_scope() as session:
        rows = session.execute(
            select(SecurityFinding.id, SecurityFinding.active_exception_id).where(
                SecurityFinding.project_id == project_id
            )
        ).all()
    return dict(rows)


def _ingest_audits(finding_ids: set[uuid.UUID]) -> list[AuditLog]:
    with sync_session_scope() as session:
        rows = session.execute(
            select(AuditLog).where(
                AuditLog.target_table == "security_findings",
                AuditLog.request_id == AUDIT_REQUEST_ID,
                AuditLog.diff["cause"].astext == "ingest",
                AuditLog.target_id.in_([str(f) for f in finding_ids]),
            )
        ).scalars()
        result = list(rows)
        session.expunge_all()
    return result


def test_a_new_finding_in_scope_records_the_exception_on_upload(scene) -> None:
    project_id = scene["project"].id
    _upload(project_id, _one_fixed(), hours=0)
    before = _recorded(project_id)
    assert len(before) == 3 and not any(before.values())

    rule = next(iter({f.rule_id for f in findings_of(project_id)}))
    exception_id = _approved_exception(
        scene, days=30, scope_kind="project_rule", check_type="sast", rule_id=rule
    )
    # What the approval does for the findings that exist (under the lock in
    # the API; nothing else runs here).
    with sync_session_scope() as session:
        assert len(recompute_pair(session, project_id, "sast", today=T0.date() + timedelta(days=2)))
        session.commit()

    _upload(project_id, SEMGREP, hours=1)

    after = _recorded(project_id)
    new = set(after) - set(before)
    assert len(new) == 1
    assert set(after.values()) == {exception_id}
    # One audit row, for the one finding the upload changed.
    audits = _ingest_audits(set(after))
    assert [a.target_id for a in audits] == [str(next(iter(new)))]
    diff = audits[0].diff
    assert diff is not None
    assert diff["active_exception_id"] == str(exception_id)
    assert diff["previous"] == {"active_exception_id": None}
    assert audits[0].actor_user_id is None
    # The upload did not change the finding's own status (N5).
    assert {f.status for f in findings_of(project_id)} == {"new"}


def test_an_upload_does_not_apply_an_exception_past_its_day(scene) -> None:
    project_id = scene["project"].id
    _approved_exception(scene, days=-1, scope_kind="path_pattern", path_pattern="app/**")

    _upload(project_id, SEMGREP, hours=0)

    recorded = _recorded(project_id)
    assert len(recorded) == 4 and not any(recorded.values())
    assert _ingest_audits(set(recorded)) == []


def test_an_upload_applies_a_path_pattern_and_leaves_other_paths(scene) -> None:
    project_id = scene["project"].id
    covering = _approved_exception(
        scene, days=10, scope_kind="path_pattern", path_pattern="app/*.py"
    )
    _approved_exception(scene, days=10, scope_kind="path_pattern", path_pattern="lib/**")

    _upload(project_id, SEMGREP, hours=0)

    recorded = _recorded(project_id)
    assert set(recorded.values()) == {covering}
    assert len(_ingest_audits(set(recorded))) == 4
