# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Restoring an archived project: ``PATCH /v1/projects/{id}`` with
``{"archived": false}``.

The settings screen always sent this body, and the schema always refused it,
because the screen's tests replaced the API. These drive the real route.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import time
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient, Response

from core.crypto import encrypt_secret
from core.db import sync_session_scope
from core.security import create_access_token
from models import AuditLog, Organization, Project, Scan, ScanSchedule, Team, User, WebhookDelivery
from services import project_restore
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
    unique_suffix,
)

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture(autouse=True)
def dispatched(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []

    def fake(scan: Any) -> str:
        calls.append(str(scan.id))
        return f"celery-{secrets.token_hex(4)}"

    monkeypatch.setattr("services.scan_service.enqueue_scan", fake, raising=False)
    return calls


def _factory(client: AsyncClient) -> Any:
    from core.db import _ensure_state

    return _ensure_state(client._transport.app)  # type: ignore[attr-defined]


def _auth(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=None)}"}


@dataclass
class Scene:
    org_id: uuid.UUID
    team_id: uuid.UUID
    project_id: uuid.UUID
    git_url: str
    admin: User
    developer: User
    viewer: User
    stranger: User

    @property
    def url(self) -> str:
        return f"/v1/projects/{self.project_id}"


async def _seed(client: AsyncClient, *, archived: bool = True) -> Scene:
    async with _factory(client)() as s:
        org = await make_organization(s)
        team = await make_team(s, organization=org)
        other = await make_team(s, organization=org)
        people: dict[str, User] = {}
        for name, where, role in (
            ("admin", team, "group_admin"),
            ("developer", team, "developer"),
            ("viewer", team, "viewer"),
            ("stranger", other, "group_admin"),
        ):
            people[name] = await make_user(s)
            await make_membership(s, user=people[name], team=where, role=role)
        git_url = f"https://github.com/acme/restore-{unique_suffix()}"
        project = await make_project(s, team=team, archived=archived, git_url=git_url)
        return Scene(org.id, team.id, project.id, git_url, **people)


async def _restore(client: AsyncClient, scene: Scene, user: User | None = None) -> Response:
    return await client.patch(
        scene.url, headers=_auth(user or scene.admin), json={"archived": False}
    )


async def _project(client: AsyncClient, scene: Scene) -> Project | None:
    async with _factory(client)() as s:
        project: Project | None = await s.get(Project, scene.project_id)
        return project


async def _audit_actions(client: AsyncClient, scene: Scene) -> list[str]:
    async with _factory(client)() as s:
        rows = await s.scalars(
            sa.select(AuditLog.action)
            .where(AuditLog.target_table == "projects", AuditLog.target_id == str(scene.project_id))
            .order_by(AuditLog.created_at, AuditLog.id)
        )
        return list(rows)


async def test_archive_then_restore_then_use(client: AsyncClient, dispatched: list[str]) -> None:
    scene = await _seed(client, archived=False)
    before = await _audit_actions(client, scene)
    scan = {"kind": "source"}

    archived = await client.delete(scene.url, headers=_auth(scene.developer))
    assert archived.status_code == 204, archived.text
    refused = await client.post(f"{scene.url}/scans", headers=_auth(scene.admin), json=scan)
    assert refused.status_code == 409 and "archived" in refused.json()["detail"], refused.text
    assert dispatched == []

    restored = await _restore(client, scene)
    assert restored.status_code == 200, restored.text
    assert restored.json()["archived_at"] is None
    assert await _audit_actions(client, scene) == [*before, "archive", "unarchive"]
    async with _factory(client)() as s:
        row = (
            await s.scalars(
                sa.select(AuditLog).where(
                    AuditLog.target_id == str(scene.project_id), AuditLog.action == "unarchive"
                )
            )
        ).one()
        assert (row.actor_user_id, row.group_id) == (scene.admin.id, scene.team_id)

    listed = await client.get(
        "/v1/projects", headers=_auth(scene.admin), params={"team_id": str(scene.team_id)}
    )
    assert [p["id"] for p in listed.json()["items"]] == [str(scene.project_id)]
    renamed = await client.patch(scene.url, headers=_auth(scene.admin), json={"name": "Back"})
    assert renamed.status_code == 200 and renamed.json()["name"] == "Back", renamed.text
    scanned = await client.post(f"{scene.url}/scans", headers=_auth(scene.developer), json=scan)
    assert scanned.status_code == 202, scanned.text
    assert dispatched == [scanned.json()["id"]]

    # And round again: the same project can be archived and restored twice.
    assert (await client.delete(scene.url, headers=_auth(scene.admin))).status_code == 204
    assert (await _restore(client, scene)).json()["archived_at"] is None


async def test_restoring_an_active_project_writes_nothing(client: AsyncClient) -> None:
    scene = await _seed(client, archived=False)
    before, actions = await _project(client, scene), await _audit_actions(client, scene)
    response = await _restore(client, scene)
    assert response.status_code == 200, response.text
    after = await _project(client, scene)
    assert before is not None and after is not None
    assert after.updated_at == before.updated_at
    assert await _audit_actions(client, scene) == actions


async def test_a_restore_can_carry_other_fields(client: AsyncClient) -> None:
    """One request, one audit row; on an active project the fields still apply."""
    scene = await _seed(client)
    for name, expected in (("First", ["unarchive"]), ("Second", ["unarchive", "update"])):
        response = await client.patch(
            scene.url, headers=_auth(scene.admin), json={"archived": False, "name": name}
        )
        assert response.status_code == 200, response.text
        assert (response.json()["name"], response.json()["archived_at"]) == (name, None)
        assert (await _audit_actions(client, scene))[-len(expected) :] == expected


async def test_the_patch_route_does_not_archive(client: AsyncClient) -> None:
    scene = await _seed(client, archived=False)
    response = await client.patch(scene.url, headers=_auth(scene.admin), json={"archived": True})
    assert response.status_code == 422, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert "DELETE /v1/projects/" in response.json()["detail"]
    # Who may not write the project hears that first.
    denied = await client.patch(scene.url, headers=_auth(scene.developer), json={"archived": True})
    assert denied.status_code == 403, denied.text
    project = await _project(client, scene)
    assert project is not None and project.archived_at is None


async def test_a_judgment_in_progress_answers_busy_and_holds_no_project_lock(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The ingest takes the judgment lock and then the project row. A restore
    that locked the project first would wait on it in the opposite order."""
    from services.security_check_ingest_service import _JUDGMENT_LOCK_SQL, _judgment_lock_params

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setattr(
        "services.finding_exception_service.security_finding_api_lock_timeout_seconds", lambda: 2
    )
    scene = await _seed(client)
    async with _factory(client)() as holder:
        await holder.execute(_JUDGMENT_LOCK_SQL, _judgment_lock_params(scene.project_id, "sca"))
        waiting = asyncio.create_task(_restore(client, scene))
        await asyncio.sleep(0.7)
        assert not waiting.done()
        await holder.execute(
            sa.select(Project.id)
            .where(Project.id == scene.project_id)
            .with_for_update(read=True, nowait=True)
        )
        response = await waiting
        await holder.rollback()
    assert response.status_code == 503, response.text
    assert response.json()["title"] == "Project Busy"
    assert response.headers["retry-after"] == "5"
    project = await _project(client, scene)
    assert project is not None and project.archived_at is not None
    assert (await _restore(client, scene)).status_code == 200


def _source_match_locks(scene: Scene) -> tuple[Any, Any]:
    from services.source_match_switch import lock_project, lock_registration

    return (
        lock_registration(exclusive=False),
        lock_project(scene.project_id, exclusive=False),
    )


async def _hold_rows(session: Any, scene: Scene) -> None:
    """Fails at once when the request holds the group or the project row."""
    for model, row in ((Team, scene.team_id), (Project, scene.project_id)):
        await session.execute(
            sa.select(model.id).where(model.id == row).with_for_update(nowait=True)
        )


async def test_a_restore_that_moves_the_branch_takes_the_locks_as_a_scan_does(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A finishing scan takes the judgment lock, source matching's, then rows.
    While the request waits for one of them, the scan must get the rest."""
    from services.security_check_ingest_service import _JUDGMENT_LOCK_SQL, _judgment_lock_params

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    scene = await _seed(client)
    judgment = (_JUDGMENT_LOCK_SQL, _judgment_lock_params(scene.project_id, "sca"))
    body = {"archived": False, "default_branch": "develop"}

    async with _factory(client)() as scan:
        await scan.execute(*judgment)
        waiting = asyncio.create_task(
            client.patch(scene.url, headers=_auth(scene.admin), json=body)
        )
        await asyncio.sleep(0.7)
        assert not waiting.done()
        await scan.execute(sa.text("SET LOCAL lock_timeout = '500ms'"))
        for lock in _source_match_locks(scene):
            await scan.execute(lock)
        # Free the judgment lock only: the request now waits for the next one.
        await scan.rollback()
        for lock in _source_match_locks(scene):
            await scan.execute(lock)
        await asyncio.sleep(0.3)
        if not waiting.done():
            await _hold_rows(scan, scene)
        await scan.rollback()
        response = await waiting
    assert response.status_code == 200, response.text
    assert (response.json()["archived_at"], response.json()["default_branch"]) == (None, "develop")


async def test_a_request_waiting_for_source_matching_holds_no_row(client: AsyncClient) -> None:
    scene = await _seed(client)
    body = {"archived": False, "default_branch": "develop"}
    async with _factory(client)() as scan:
        for lock in _source_match_locks(scene):
            await scan.execute(lock)
        waiting = asyncio.create_task(
            client.patch(scene.url, headers=_auth(scene.admin), json=body)
        )
        await asyncio.sleep(0.7)
        assert not waiting.done()
        await _hold_rows(scan, scene)
        await scan.rollback()
        assert (await waiting).status_code == 200


@pytest.mark.parametrize("held", ["source matching", "the project row"])
async def test_a_branch_change_that_waits_too_long_answers_busy(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, held: str
) -> None:
    monkeypatch.setattr("services.project_service.LOCK_TIMEOUT_SECONDS", 1)
    scene = await _seed(client, archived=False)

    async def change() -> Response:
        return await client.patch(
            scene.url, headers=_auth(scene.admin), json={"default_branch": "develop", "name": "new"}
        )

    async with _factory(client)() as holder:
        if held == "source matching":
            await holder.execute(_source_match_locks(scene)[1])
        else:
            await _hold_rows(holder, scene)
        response = await asyncio.wait_for(change(), 10)
        await holder.rollback()
    assert (response.status_code, response.json()["title"]) == (503, "Project Busy"), response.text
    assert response.headers["retry-after"] == "5"
    project = await _project(client, scene)
    assert project is not None and project.name != "new" and project.default_branch != "develop"
    assert (await change()).status_code == 200


@pytest.mark.parametrize("meanwhile", ["demoted", "moved away", "moved along"])
@pytest.mark.parametrize("archived", [False, True])
async def test_rights_and_the_group_are_read_again_after_the_wait(
    client: AsyncClient, archived: bool, meanwhile: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from models import Membership

    locked: list[Any] = []

    async def lock_rows(session: Any, project: Project) -> None:
        locked.append(project.team_id)
        await steps.lock_rows(session, project)

    steps = project_restore._STEPS
    monkeypatch.setattr(project_restore, "_STEPS", replace(steps, lock_rows=lock_rows))
    scene = await _seed(client, archived=archived)
    async with _factory(client)() as s:
        org = await s.get(Organization, scene.org_id)
        assert org is not None
        target = await make_team(s, organization=org)
        target_id = target.id
        if meanwhile == "moved along":
            await make_membership(s, user=scene.admin, team=target, role="group_admin")
    body = {"default_branch": "develop"} | ({"archived": False} if archived else {})

    async with _factory(client)() as holder:
        await holder.execute(_source_match_locks(scene)[1])
        waiting = asyncio.create_task(
            client.patch(scene.url, headers=_auth(scene.admin), json=body)
        )
        await asyncio.sleep(0.7)
        assert not waiting.done()
        async with _factory(client)() as other:
            if meanwhile == "demoted":
                await other.execute(
                    sa.update(Membership)
                    .where(Membership.user_id == scene.admin.id)
                    .values(role="developer")
                )
            else:
                await other.execute(
                    sa.update(Project)
                    .where(Project.id == scene.project_id)
                    .values(team_id=target_id)
                )
            await other.commit()
        await holder.rollback()
        response = await waiting

    project = await _project(client, scene)
    assert project is not None
    if meanwhile != "moved along":
        assert response.status_code == 403, response.text
        assert project.default_branch != "develop" and (project.archived_at is not None) is archived
        return
    assert response.status_code == 200, response.text
    async with _factory(client)() as s:
        groups = await s.scalars(
            sa.select(AuditLog.team_id).where(
                AuditLog.target_table == "projects",
                AuditLog.target_id == str(scene.project_id),
                AuditLog.actor_user_id == scene.admin.id,
            )
        )
        assert set(groups) == {target_id}
    # The rows of the group it is in now, not of the one it left.
    assert locked == ([target_id] if archived else [])


async def test_a_long_calculation_is_not_a_busy_project(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The limit is for waiting on a lock. Nobody holds one here; bringing the
    findings of a large project up to date only takes longer than the limit."""
    from services import finding_exception_apply

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setattr(
        "services.finding_exception_service.security_finding_api_lock_timeout_seconds", lambda: 1
    )
    calculate = finding_exception_apply.recompute_pair

    def slowly(*args: Any, **kwargs: Any) -> Any:
        time.sleep(0.6)
        return calculate(*args, **kwargs)

    monkeypatch.setattr(finding_exception_apply, "recompute_pair", slowly)
    scene = await _seed(client)
    response = await _restore(client, scene)
    assert response.status_code == 200, response.text
    assert response.json()["archived_at"] is None


async def test_two_restores_at_once_restore_once(client: AsyncClient) -> None:
    scene = await _seed(client)
    async with _factory(client)() as holder:
        await holder.execute(
            sa.select(Project.id).where(Project.id == scene.project_id).with_for_update()
        )
        both = [asyncio.create_task(_restore(client, scene)) for _ in range(2)]
        await asyncio.sleep(0.7)
        assert not any(task.done() for task in both)
        await holder.rollback()
        answers = await asyncio.gather(*both)
    assert [a.status_code for a in answers] == [200, 200]
    assert (await _audit_actions(client, scene)).count("unarchive") == 1


async def test_a_group_delete_in_progress_wins_over_the_restore(client: AsyncClient) -> None:
    """The delete found no active project and removes the archived ones."""
    scene = await _seed(client)
    async with _factory(client)() as deleter:
        await deleter.execute(sa.select(Team.id).where(Team.id == scene.team_id).with_for_update())
        waiting = asyncio.create_task(_restore(client, scene))
        await asyncio.sleep(0.7)
        assert not waiting.done()
        await deleter.execute(sa.delete(Team).where(Team.id == scene.team_id))
        await deleter.commit()
        response = await waiting
    assert response.status_code == 404, response.text
    assert await _project(client, scene) is None


async def test_a_skipped_delivery_sent_again_after_the_restore_is_scanned(
    client: AsyncClient, dispatched: list[str]
) -> None:
    from tasks.webhook_capacity_retry import _process_capacity_retry

    scene = await _seed(client, archived=False)
    secret, delivery_id = secrets.token_urlsafe(32), str(uuid.uuid4())
    async with _factory(client)() as s:
        project = await s.get(Project, scene.project_id)
        project.webhook_secret_encrypted = encrypt_secret(secret)
        project.webhook_provider = "github"
        delivery = WebhookDelivery(
            provider="github",
            delivery_id=delivery_id,
            event_type="push",
            payload_hash="0" * 64,
            project_id=scene.project_id,
            outcome="skipped_team_at_capacity",
        )
        s.add(delivery)
        await s.commit()
        row_id = delivery.id
    body = json.dumps(
        {"ref": "refs/heads/main", "repository": {"clone_url": scene.git_url}}
    ).encode()

    async def send(delivery: str) -> Response:
        signature = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        return await client.post(
            "/v1/webhooks/github",
            content=body,
            headers={
                "Content-Type": "application/json",
                "X-Hub-Signature-256": f"sha256={signature}",
                "X-GitHub-Event": "push",
                "X-GitHub-Delivery": delivery,
            },
        )

    assert (await client.delete(scene.url, headers=_auth(scene.admin))).status_code == 204
    with sync_session_scope() as sync:
        ended = _process_capacity_retry(
            sync, delivery_id=row_id, project_id=scene.project_id, metadata={}, attempt=0
        )
    assert ended == {"outcome": "skipped_project_archived"}
    sent_while_archived = str(uuid.uuid4())
    assert (await send(delivery_id)).status_code == 401
    assert (await send(sent_while_archived)).status_code == 401

    # The same webhook works again, with the same secret.
    assert (await _restore(client, scene)).status_code == 200
    again = await send(delivery_id)
    assert again.json()["status"] == "enqueued", again.text
    assert dispatched == [again.json()["scan_id"]]
    # One refused while archived was never recorded, so it is no duplicate
    # either: it reaches the scan step, where the scan above is still active.
    assert (await send(sent_while_archived)).json()["status"] == "skipped_active_scan"
    assert (await send(delivery_id)).json()["status"] == "duplicate"


async def test_a_schedule_missed_while_archived_runs_once(client: AsyncClient) -> None:
    from tasks.scan_scheduler import poll_due_schedules

    scene = await _seed(client)
    now = datetime.now(tz=UTC).replace(minute=0, second=0, microsecond=0)
    async with _factory(client)() as s:
        s.add(
            ScanSchedule(
                organization_id=scene.org_id,
                project_id=scene.project_id,
                cadence="daily",
                hour=now.hour,
                timezone="UTC",
                is_active=True,
                last_triggered_at=now - timedelta(days=30),
            )
        )
        await s.commit()

    async def scans() -> int:
        async with _factory(client)() as s:
            await s.execute(
                sa.update(Scan)
                .where(Scan.project_id == scene.project_id)
                .values(status="succeeded")
            )
            await s.commit()
            return int(
                await s.scalar(
                    sa.select(sa.func.count()).where(Scan.project_id == scene.project_id)
                )
            )

    poll_due_schedules(now)
    assert await scans() == 0
    assert (await _restore(client, scene)).status_code == 200
    for minutes in (0, 15, 30, 45, 60):
        poll_due_schedules(now + timedelta(minutes=minutes))
        assert await scans() == 1


async def test_the_restore_asks_for_what_the_archive_skipped(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Priorities and open gate verdicts, once the restore has committed."""
    asked: list[tuple[str, list[str], str]] = []

    def recorder(kind: str) -> Any:
        def note(project_ids: Any = None, *, cause: str, **_: Any) -> None:
            with sync_session_scope() as sync:
                committed = sync.scalar(
                    sa.select(Project.archived_at).where(Project.id == scene.project_id)
                )
            assert committed is None
            asked.append((kind, [str(p) for p in project_ids], cause))

        return note

    monkeypatch.setattr("services.gate_verdict_triggers.gate_verdicts_enabled", lambda: True)
    monkeypatch.setattr("services.finding_priority_store.priority_storage_enabled", lambda: True)
    monkeypatch.setattr("services.gate_verdict_triggers.request_reevaluation", recorder("verdicts"))
    monkeypatch.setattr("services.finding_priority_store.request_recompute", recorder("priorities"))
    scene = await _seed(client)
    assert (await _restore(client, scene)).status_code == 200
    pid = [str(scene.project_id)]
    assert sorted(asked) == [
        ("priorities", pid, "project_restored"),
        ("verdicts", pid, "project_restored"),
    ]
    assert (await _restore(client, scene)).status_code == 200
    assert len(asked) == 2
