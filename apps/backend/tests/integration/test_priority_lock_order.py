# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Every writer of a pair locks its finding rows before the pair's state row
(stage 4, unit 4-23, ``services.priority_debt``).

A scan delete empties ``portal_last_seen_scan_id`` on finding rows without
the pair's judgment lock and then marks the pair. A save that held the state
row while it still wrote findings deadlocked with it, and a judgment that lost
was only logged."""

from __future__ import annotations

import threading
import time
import uuid
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import SecurityFinding
from services import priority_debt, sca_identity_backfill
from services.security_finding_ingest import flag_set
from tasks.sca_identity_link import run_link
from tests._helpers import principal_for
from tests._lock_order import LockOrder
from tests._security_check_ingest import ingest_run, seed_upload
from tests.integration.scan import test_sca_identity_backfill_db as identity
from tests.integration.scan import test_sca_portal_judgment_db as judged
from tests.integration.test_finding_priority_store import (
    _catalogue,
    _cve,
    _finding,
    _portal_observation,
    _project,
)
from tests.integration.test_gate_checks import _env, _migrate_once  # noqa: F401
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

STORAGE = "PRIORITY_STORAGE_ENABLED"


@pytest.fixture(autouse=True)
def _nothing_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    import tasks.finding_priority as priorities
    import tasks.sca_identity_link as links

    monkeypatch.setattr(priorities, "enqueue_recompute", lambda **kw: None)
    monkeypatch.setattr(links, "enqueue_link", lambda scan_id: None)
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")


@pytest.fixture(params=["true", "false"], ids=["stored", "off"])
def storage(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setenv(STORAGE, request.param)
    return str(request.param)


def _ready(project_id: uuid.UUID, storage: str, check_type: str = "sca") -> None:
    """Give the writer a state row to write: with storage on a computation of
    the pair settles one that owes, with it off a change marks a settled one."""
    _settle(project_id, check_type)
    if storage == "true":
        with sync_session_scope() as s:
            priority_debt.inputs_changed(s, [(project_id, check_type)])
            s.commit()


def _settle(project_id: uuid.UUID, check_type: str = "sca") -> None:
    with sync_session_scope() as s:
        priority_debt.settle(s, project_id, check_type, priority_debt.Debt(0, False))
        s.execute(
            sa.text(
                "UPDATE security_check_judgment_states SET "
                "priority_settled_revision = priority_inputs_revision "
                "WHERE project_id = :p AND check_type = :c"
            ),
            {"p": project_id, "c": check_type},
        )
        s.commit()


def _statuses(project_id: uuid.UUID) -> list[str | None]:
    with sync_session_scope() as s:
        return list(
            s.execute(
                sa.select(sa.cast(SecurityFinding.status, sa.String)).where(
                    SecurityFinding.project_id == project_id
                )
            ).scalars()
        )


def _scanned(sync_session: Session, storage: str) -> tuple[judged.World, uuid.UUID, dict[str, Any]]:
    world = judged.World(sync_session)
    report = judged.load(judged.NPM)
    scan_id = world.run("source", report)
    _ready(world.project.id, storage)
    return world, scan_id, report


def test_a_rematch_judges_before_it_marks(sync_session: Session, storage: str) -> None:
    world, scan_id, report = _scanned(sync_session, storage)
    with LockOrder().watching() as order:
        world.save(scan_id, judged.without(report, "axios"), "source")
    assert len(set(_statuses(world.project.id))) > 1, "the judgment resolved nothing"
    order.assert_findings_first()


def test_the_link_task_judges_before_it_marks(sync_session: Session, storage: str) -> None:
    world, scan_id, _ = _scanned(sync_session, storage)
    with LockOrder().watching() as order:
        assert run_link(scan_id)["judgment"] == "judged"
    order.assert_findings_first()


@pytest.mark.parametrize("by", ["beat", "upload"])
def test_the_identity_recompute_marks_after_its_last_finding(
    sync_session: Session,
    storage: str,
    by: str,
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "checks"))
    world = identity.World(sync_session)
    identity.upload_rocky(world.project.id)
    identity.to_rule_1(world.s, world.project.id)
    world.rocky_scan()
    identity.to_rule_1(world.s, world.project.id)
    project_id = world.project.id
    _settle(project_id, "container")
    upload = seed_upload(
        project_id,
        (fx.FIXTURES / fx.GRYPE_EPOCH).read_bytes(),
        check_type="container",
        ref="main",
    )
    with LockOrder().watching() as order:
        if by == "beat":
            assert sca_identity_backfill._recompute_one(project_id, "container").merged == 2
        else:
            assert ingest_run(upload)["status"] == "completed"
    order.assert_findings_first()
    with sync_session_scope() as s:
        assert not priority_debt.read(s, project_id, "container").settled


def test_linking_several_scans_again_marks_after_the_last_one(
    sync_session: Session, storage: str
) -> None:
    world = identity.World(sync_session)
    scan_id, case = identity._rule_1_merged(world, keep_other=False)
    second = world.scan("source")
    world.s.execute(
        sa.text(
            "INSERT INTO vulnerability_findings (scan_id, component_version_id, "
            "vulnerability_id, analysis_response, security_finding_id) "
            "SELECT :second, component_version_id, vulnerability_id, analysis_response, "
            "security_finding_id FROM vulnerability_findings WHERE scan_id = :first"
        ),
        {"first": scan_id, "second": second},
    )
    world.s.commit()
    _ready(world.project.id, storage)
    with LockOrder().watching() as order:
        assert sca_identity_backfill._recompute_one(world.project.id, "sca").relinked_scans == 2
    order.assert_findings_first()
    identity._assert_split(world, scan_id, case)


def test_the_first_upload_sets_the_flag_after_its_findings(
    storage: str, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "checks"))
    project_id, _, _ = _project()
    run_id = seed_upload(
        project_id, (fx.FIXTURES / fx.GRYPE_EPOCH).read_bytes(), check_type="container", ref="main"
    )
    with LockOrder().watching() as order:
        assert ingest_run(run_id)["status"] == "completed"
    order.assert_findings_first()
    assert set(_statuses(project_id)) == {"new"}
    with sync_session_scope() as s:
        assert flag_set(s, project_id, "container")


async def test_a_scan_delete_marks_after_the_findings(storage: str, db_factory: Any) -> None:
    from services.scan_service import delete_scan

    project_id, group_id, admin = _project()
    cve = _cve()
    finding_id = _finding(project_id, ref=cve)
    scan_id = _portal_observation(
        project_id,
        finding_id,
        _catalogue(cve, score=None, percentile=None),
        reachable=False,
        fixed_version=None,
    )
    _settle(project_id)
    with LockOrder().watching() as order:
        async with db_factory() as session:
            await delete_scan(
                session,
                scan_id=scan_id,
                actor=principal_for(admin, team_ids=[group_id], role="group_admin"),
            )
    order.assert_findings_first()


def _wait_for_a_blocked_backend(session: Session, holder: int) -> None:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        blocked = session.execute(
            sa.text(
                "SELECT count(*) FROM pg_stat_activity WHERE :pid = ANY (pg_blocking_pids(pid))"
            ),
            {"pid": holder},
        ).scalar_one()
        session.rollback()
        if blocked:
            return
        time.sleep(0.05)
    raise AssertionError("the save never waited for the delete's finding rows")


def test_a_scan_delete_and_a_rematch_of_its_pair_do_not_deadlock(
    sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two sessions. The delete holds the finding rows, the save waits for
    them, and the delete can still mark the pair: the save holds no state
    row yet."""
    monkeypatch.setenv(STORAGE, "true")
    world, scan_id, report = _scanned(sync_session, "true")
    failures: list[BaseException] = []

    def rematch() -> None:
        from services.vulnerability_matching import persist_trivy_findings

        try:
            with sync_session_scope() as s:
                persist_trivy_findings(s, scan_uuid=scan_id, trivy_report=report)
                s.commit()
        except BaseException as exc:  # noqa: BLE001 - asserted below
            failures.append(exc)

    thread = threading.Thread(target=rematch)
    with sync_session_scope() as deleting, sync_session_scope() as looking:
        pid = deleting.execute(sa.text("SELECT pg_backend_pid()")).scalar_one()
        # What the foreign key of the deleted scan does to its findings.
        deleting.execute(
            sa.text("UPDATE security_findings SET updated_at = updated_at WHERE project_id = :p"),
            {"p": world.project.id},
        )
        thread.start()
        _wait_for_a_blocked_backend(looking, pid)
        deleting.execute(sa.text("SET LOCAL lock_timeout = '500ms'"))
        priority_debt.inputs_changed(deleting, [(world.project.id, "sca")])
        deleting.commit()
    thread.join(60)
    assert not thread.is_alive()
    assert failures == []


def test_the_order_watcher_sees_a_wrong_order() -> None:
    project_id, _, _ = _project()
    _finding(project_id, ref=_cve())
    with LockOrder().watching() as order, sync_session_scope() as s:
        s.execute(sa.insert(priority_debt.J).values(project_id=project_id, check_type="sca"))
        s.execute(
            sa.update(SecurityFinding)
            .where(SecurityFinding.project_id == project_id)
            .values(seen_run_count=1)
        )
        s.commit()
    with pytest.raises(AssertionError):
        order.assert_findings_first()
