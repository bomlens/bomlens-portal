# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-13: what asks for gate verdicts to be re-evaluated
(``services.gate_verdict_triggers``), and the trigger task on a real worker.

What this pins:

* the session listener: a policy written sends one request for every
  project once the transaction commits; a project's not-applicable
  declaration reaches its project; an exception counts only when it comes
  into force or stops being so; a new organisation sends nothing and a
  change of its settings does; a rollback, a released savepoint, a row set
  to the value it had, an empty project list and the setting off send
  nothing;
* the writes made with Core statements send their own: a person's verdict on
  a package finding, a stage 2a status, a baseline source switch;
* a real worker (hardening rule 6) runs ``trustedoss.gate_verdict_reevaluate``
  from the broker and commits the new head: the approved exception turns the
  commit's verdict to ``success``.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import (
    FindingException,
    GateVerdict,
    Organization,
    ProjectSecurityCheckSetting,
    SecurityCheckPolicy,
)
from services.gate_verdict_posting import submit_verdict
from services.gate_verdict_triggers import REEVALUATE_TASK
from tests._celery_worker import celery_command
from tests._db_required import migrate_to_head
from tests._helpers import principal_for
from tests.integration._sca_verdict_world import MINIMIST, World, keys_of
from tests.integration.test_finding_priority_store import _finding, _project
from tests.integration.test_gate_verdict_endpoint import engine_of, no_publisher, scan_of

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]
SHA = hashlib.sha1(b"4-13 trigger commit").hexdigest()


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _env(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    for name in ("GATE_EPSS_THRESHOLD", "GATE_KEV_ENABLED", "GATE_EOL_ENABLED"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    from services import gate_verdict_triggers

    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(gate_verdict_triggers, "_send", calls.append)
    return calls


def policy(world: World, **values: Any) -> SecurityCheckPolicy:
    row = SecurityCheckPolicy(
        organization_id=world.group.organization_id,
        group_id=world.group.id,
        check_type="sast",
        block_severity="high",
        **values,
    )
    world.s.add(row)
    return row


# ---------------------------------------------------------------------------
# The listener
# ---------------------------------------------------------------------------


def test_a_policy_write_asks_once_for_every_project_after_the_commit(
    world: World, sent: list[dict[str, Any]]
) -> None:
    policy(world)
    world.s.flush()
    assert sent == []  # not before the commit
    world.s.commit()
    assert sent == [{"project_ids": None, "cause": "security_check_policies_write"}]


def test_a_rollback_and_a_released_savepoint_send_nothing(
    world: World, sent: list[dict[str, Any]]
) -> None:
    policy(world)
    world.s.flush()
    world.s.rollback()
    assert sent == []
    world.s.commit()  # nothing of the rolled back write is left to send
    assert sent == []
    # A savepoint released is not the commit; the commit after it sends.
    nested = world.s.begin_nested()
    policy(world)
    nested.commit()
    assert sent == []
    world.s.commit()
    assert [c["cause"] for c in sent] == ["security_check_policies_write"]
    # The next, unrelated commit sends nothing again.
    world.s.commit()
    assert len(sent) == 1


def test_a_not_applicable_declaration_reaches_its_project(
    world: World, sent: list[dict[str, Any]]
) -> None:
    world.s.add(
        ProjectSecurityCheckSetting(
            project_id=world.project.id, check_type="iac", not_applicable=True, reason="no IaC"
        )
    )
    world.s.commit()
    assert sent == [
        {"project_ids": [str(world.project.id)], "cause": "project_security_check_settings_write"}
    ]


def test_an_exception_counts_only_coming_into_force_or_leaving_it(
    world: World, sent: list[dict[str, Any]]
) -> None:
    now = datetime.now(tz=UTC)
    row = FindingException(
        project_id=world.project.id,
        check_type="sast",
        scope_kind="project_rule",
        rule_id="some.rule",
        justification="Accepted while the handler is rewritten",
        decision_kind="accept",
        requested_by_user_id=world.member.id,
        status="requested",
        expires_on=now.date() + timedelta(days=10),
        requested_at=now,
    )
    world.s.add(row)
    world.s.commit()
    row.justification = "Accepted while the handler is rewritten, reworded"
    world.s.commit()
    assert sent == []

    row.status = "approved"
    row.approver_user_id = world.stranger.id
    row.approved_at = now
    world.s.commit()
    row.status = "revoked"
    row.closed_at = now
    row.closed_by_user_id = world.stranger.id
    row.revoke_reason = "Ended"
    world.s.commit()
    expected = {"project_ids": [str(world.project.id)], "cause": "finding_exceptions_write"}
    assert sent == [expected, expected]


def test_a_new_organisation_sends_nothing_and_its_settings_do(
    world: World, sent: list[dict[str, Any]]
) -> None:
    suffix = uuid.uuid4().hex[:8]
    org = Organization(name=f"Org {suffix}", slug=f"org-{suffix}")
    world.s.add(org)
    world.s.commit()
    org.name = f"Org {suffix} renamed"
    world.s.commit()
    assert sent == []
    org.settings = {**(org.settings or {}), "gate_policy_floor": True}
    world.s.commit()
    assert sent == [{"project_ids": None, "cause": "organizations_write"}]


def test_nothing_is_sent_while_the_setting_is_off(
    world: World, sent: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import gate_verdict_triggers

    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "false")
    policy(world)
    world.s.flush()
    assert gate_verdict_triggers._PENDING_KEY not in world.s.info  # nothing noted
    world.s.commit()
    gate_verdict_triggers.request_reevaluation([world.project.id], cause="direct")
    gate_verdict_triggers.request_reevaluation(None, cause="direct")
    assert sent == []


def test_an_empty_project_list_or_an_unchanged_row_sends_nothing(
    world: World, sent: list[dict[str, Any]]
) -> None:
    from services import gate_verdict_triggers

    gate_verdict_triggers.request_reevaluation([], cause="direct")
    assert sent == []
    row = policy(world)
    world.s.commit()
    sent.clear()
    row.block_severity = row.block_severity  # dirty, but nothing changed
    assert row in world.s.dirty
    world.s.commit()
    assert sent == []


# ---------------------------------------------------------------------------
# Core writes
# ---------------------------------------------------------------------------


async def test_a_verdict_on_a_package_finding_sends_after_the_commit(
    world: World, sent: list[dict[str, Any]], db_factory: async_sessionmaker[Any]
) -> None:
    from services import sca_verdict

    snapshot = world.persist(world.scan())
    first = sorted(snapshot.values())[0]
    async with db_factory() as session:
        await sca_verdict.write_verdicts(
            session,
            project_id=world.project.id,
            check_type="sca",
            snapshot_ids=[first],
            change=sca_verdict.VerdictChange(target="analyzing", analyst_id=world.member.id),
        )
        assert sent == []
        await session.commit()
    assert sent == [{"project_ids": [str(world.project.id)], "cause": "verdict_write"}]


async def test_a_status_write_sends_after_the_commit(
    sent: list[dict[str, Any]], db_factory: async_sessionmaker[Any]
) -> None:
    from services.security_finding_write_service import transition_finding

    project_id, group_id, admin = _project()
    finding = _finding(project_id, check_type="sast", severity="high")
    actor = principal_for(admin, team_ids=[group_id], role="group_admin")
    async with db_factory() as session:
        await transition_finding(
            session,
            actor,
            project_id,
            finding,
            target="analyzing",
            justification=None,
            expected_status=None,
            revocation_confirmed=False,
        )
        await session.commit()
    assert sent == [{"project_ids": [str(project_id)], "cause": "status_write"}]


async def test_a_baseline_source_switch_sends_for_its_project(
    sent: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch, db_factory: async_sessionmaker[Any]
) -> None:
    from httpx import ASGITransport, AsyncClient

    import tasks.notify
    from api.v1.security_check_projects import router as projects_router
    from models import Project
    from tests._helpers import make_scan
    from tests._security_check_ingest import ingest_run, seed_upload
    from tests._security_check_upload import build_app, jwt_for
    from tests.unit.integrations.sarif import _fixtures as fx

    monkeypatch.setattr(tasks.notify.send_notification_task, "delay", lambda *a, **k: None)
    project_id, _, admin = _project()
    async with db_factory() as session:
        project = await session.get(Project, project_id)
        assert project is not None
        await make_scan(session, project=project, kind="source", status="succeeded")
    run_id = seed_upload(project_id, (fx.FIXTURES / fx.GRYPE_CVE).read_bytes(), check_type="sca")
    assert ingest_run(run_id)["status"] == "completed"
    sent.clear()

    app = build_app()
    app.include_router(projects_router)
    async with AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://testserver"
    ) as client:
        response = await client.put(
            f"/v1/projects/{project_id}/security-checks/sca/baseline-source",
            json={"baseline_source": "sarif_upload", "reason": "the team triages in CI"},
            headers={"authorization": f"Bearer {jwt_for(admin)}"},
        )
    assert response.status_code == 200, response.text
    [request] = sent
    assert request["project_ids"] == [str(project_id)]
    assert "baseline_source" in request["cause"].split(",")


# ---------------------------------------------------------------------------
# A real worker (rule 6)
# ---------------------------------------------------------------------------

_TIMEOUT_SECONDS = 90.0


@pytest.fixture
def worker_queue(tmp_path: Path) -> Iterator[tuple[str, Path]]:
    url = os.getenv("REDIS_URL")
    if not url:
        pytest.skip("REDIS_URL not set: skip the real-worker test")
    queue = f"test.gate-verdict.{uuid.uuid4().hex}"
    log_path = tmp_path / "worker.log"
    env = {**os.environ, "PYTHONUNBUFFERED": "1", "GATE_VERDICTS_ENABLED": "true"}
    for name in ("DOCKER_HOST", "GITHUB_TOKEN", "GITLAB_TOKEN", "VCS_CONNECTIONS_ENABLED"):
        env.pop(name, None)
    client: Any = redis.Redis.from_url(url, decode_responses=True)
    with log_path.open("w") as log_file:
        proc = subprocess.Popen(
            celery_command(
                "-A",
                "tasks.celery_app:celery_app",
                "worker",
                "--loglevel=info",
                "--concurrency=1",
                "--pool=prefork",
                "--without-mingle",
                "--without-gossip",
                "-Q",
                queue,
            ),
            cwd=BACKEND_ROOT,
            env=env,
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + _TIMEOUT_SECONDS
            while "ready." not in log_path.read_text():
                if time.monotonic() > deadline or proc.poll() is not None:
                    pytest.fail(f"the worker did not start\n{log_path.read_text()[-4000:]}")
                time.sleep(0.2)
            yield queue, log_path
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            client.delete(queue, f"_kombu.binding.{queue}")
            client.close()


async def test_a_real_worker_runs_the_trigger_and_commits_the_new_head(
    world: World,
    db_factory: async_sessionmaker[Any],
    worker_queue: tuple[str, Path],
    sent: list[dict[str, Any]],
) -> None:
    from tasks.celery_app import celery_app

    queue, log_path = worker_queue
    scan_id = scan_of(world, SHA)
    identities = world.link(world.persist(scan_id))
    world.cut_over()
    rows = world.rows(scan_id)
    critical = next(k for k in keys_of(rows, MINIMIST) if k[0] == world.cve("CVE-2021-44906"))
    finding_id = identities[critical]
    first = (
        await submit_verdict(
            engine_of(db_factory),
            project_id=world.project.id,
            commit_sha=SHA,
            scan_id=scan_id,
            resolver=no_publisher,
        )
    ).verdict
    assert first.target_state == "failure"

    now = datetime.now(tz=UTC)
    exception = FindingException(
        project_id=world.project.id,
        check_type="sca",
        scope_kind="finding",
        security_finding_id=finding_id,
        justification="Accepted while the handler is rewritten",
        decision_kind="accept",
        requested_by_user_id=world.member.id,
        approver_user_id=world.stranger.id,
        approved_at=now,
        status="approved",
        expires_on=now.date() + timedelta(days=10),
        requested_at=now,
    )
    world.s.add(exception)
    world.s.commit()
    world.set_finding(finding_id, active_exception_id=exception.id)
    assert [c["project_ids"] for c in sent] == [[str(world.project.id)]]

    result = celery_app.send_task(REEVALUATE_TASK, kwargs=sent[0], queue=queue)
    try:
        outcome = result.get(timeout=_TIMEOUT_SECONDS)
    except Exception:
        pytest.fail(f"the task did not finish\n{log_path.read_text()[-4000:]}")
    finally:
        result.forget()
    assert (outcome["enabled"], outcome["changed"], outcome["failed"]) == (True, 1, 0)

    # Read through a session that did not write it: the worker committed.
    with sync_session_scope() as s:
        head = s.execute(
            select(GateVerdict).where(
                GateVerdict.project_id == world.project.id,
                GateVerdict.commit_sha == SHA,
                GateVerdict.is_head.is_(True),
            )
        ).scalar_one()
        s.expunge(head)
    assert head is not None and head.id != first.id, log_path.read_text()[-4000:]
    assert (head.target_state, head.overall, head.delivery_reason) == (
        "success",
        "pass",
        "no_connection",
    )
    assert "gate_verdict.reevaluate_run_done" in log_path.read_text()
