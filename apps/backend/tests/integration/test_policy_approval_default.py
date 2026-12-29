# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Who approves a loosening in an organization nobody configured (D4-6).

What this pins, with no test code setting the mode or either switch:

* every path that makes an organization leaves it at ``loosening_only``: the
  installer's bootstrap, a sign-up, and SQL that names no value;
* migration 0146 changes the default and no row;
* one administrator: a loosening waits, the requester cannot approve it, and a
  second super admin made with the documented command can;
* a personal organization: its only member asks and a super admin decides;
* ``CHANGE_REQUESTS_ENABLED=false`` refuses and says what to turn on;
* ``CHECK_POLICIES_WRITE_ENABLED`` decides nothing about how a gate resolves.
"""

from __future__ import annotations

import os
import subprocess
import sys
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.engine import make_url

from core.security import create_access_token
from models import ChangeRequest, Membership, Organization, Team, User
from models.security_check_vocab import CHECK_TYPE_VALUES
from tests._check_policies import (
    assert_default_mode,
    put_row,
    seed_policy_world,
    set_mode,
    stored_row,
)
from tests._db_required import migrate_to_head
from tests._existing_policy_writes import designate
from tests._helpers import make_organization, make_team, make_user, unique_suffix
from tests._security_check_upload import issue_key

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]
BLOCK = {"enforcement_mode": "block"}
OBSERVE = {"enforcement_mode": "observe"}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _default_switches(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CHANGE_REQUESTS_ENABLED", raising=False)
    monkeypatch.delenv("CHECK_POLICIES_WRITE_ENABLED", raising=False)


@pytest.fixture
def app():
    from main import app as fastapi_app

    return fastapi_app


@pytest.fixture
async def client(app) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _factory(client: AsyncClient) -> Any:
    from core.db import _ensure_state

    app = client._transport.app  # type: ignore[attr-defined]
    return getattr(app.state, "session_factory", None) or _ensure_state(app)


def _bearer(user: User) -> dict[str, str]:
    role = "super_admin" if user.is_superuser else None
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=role)}"}


def _gate(group_id: uuid.UUID) -> str:
    return f"/v1/check-policies/groups/{group_id}/gates/sast"


async def _decide(client: AsyncClient, user: User, request_id: str) -> Any:
    return await client.post(
        f"/v1/change-requests/{request_id}/decision", json={"approve": True}, headers=_bearer(user)
    )


# ---------------------------------------------------------------------------
# The value an organization starts with
# ---------------------------------------------------------------------------


async def test_sql_that_names_no_value_gets_the_default(client: AsyncClient) -> None:
    async with _factory(client)() as session:
        suffix = unique_suffix()
        org_id = (
            await session.execute(
                sa.text("INSERT INTO organizations (name, slug) VALUES (:n, :n) RETURNING id"),
                {"n": f"raw-{suffix}"},
            )
        ).scalar_one()
        await session.commit()
        await assert_default_mode(session, org_id)


def test_migration_0146_changes_the_default_no_row_and_the_bootstrap_uses_it() -> None:
    from core.config import database_url_sync

    url = make_url(database_url_sync())
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    name = f"bp_mig0146_{uuid.uuid4().hex[:10]}"
    with admin.connect() as conn:
        conn.execute(sa.text(f'CREATE DATABASE "{name}"'))
    target = url.set(database=name)
    env = {
        **os.environ,
        "DATABASE_URL": target.set(drivername="postgresql+asyncpg").render_as_string(
            hide_password=False
        ),
    }
    env.pop("DATABASE_URL_OWNER", None)
    env.pop("DATABASE_URL_APP", None)

    def upgrade(to: str) -> None:
        done = subprocess.run(
            ["alembic", "upgrade", to],
            cwd=BACKEND_ROOT,
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=600,
        )
        assert done.returncode == 0, done.stderr[-2000:]

    rows = sa.text(
        "SELECT slug, policy_change_approval, updated_at FROM organizations ORDER BY slug"
    )
    engine = sa.create_engine(target)
    try:
        upgrade("0145")
        with engine.begin() as conn:
            conn.execute(sa.text("INSERT INTO organizations (name, slug) VALUES ('d', 'd')"))
            conn.execute(
                sa.text(
                    "INSERT INTO organizations (name, slug, policy_change_approval) VALUES "
                    "('a', 'a', 'all'), ('l', 'l', 'loosening_only'), ('o', 'o', 'off')"
                )
            )
            before = [tuple(row) for row in conn.execute(rows)]
        assert [row[:2] for row in before] == [
            ("a", "all"),
            ("d", "off"),
            ("l", "loosening_only"),
            ("o", "off"),
        ]
        upgrade("0146")
        with engine.begin() as conn:
            assert [tuple(row) for row in conn.execute(rows)] == before
            made = conn.execute(
                sa.text(
                    "INSERT INTO organizations (name, slug) VALUES ('n', 'n') "
                    "RETURNING policy_change_approval"
                )
            ).scalar_one()
        assert made == "loosening_only"

        # 0154: exceptions in the gate, off for the rows there are and on for
        # the ones made afterwards.
        upgrade("0154")
        reads = sa.text("SELECT slug, gate_reflects_exceptions FROM organizations ORDER BY slug")
        with engine.begin() as conn:
            conn.execute(sa.text("INSERT INTO organizations (name, slug) VALUES ('z', 'z')"))
            assert {slug: on for slug, on in conn.execute(reads)} == {
                "a": False, "d": False, "l": False, "n": False, "o": False, "z": True,
            }  # fmt: skip
            kept = [tuple(row) for row in conn.execute(rows)]
        assert [row for row in kept if row[0] not in ("n", "z")] == before

        # The installer's bootstrap makes the platform organization when none
        # exists, which only a database of its own can show.
        upgrade("head")
        with engine.begin() as conn:
            conn.execute(sa.text("DELETE FROM organizations"))
        done = subprocess.run(
            [sys.executable, "-m", "scripts.create_super_admin"],
            cwd=BACKEND_ROOT,
            capture_output=True,
            text=True,
            check=False,
            env={
                **env,
                "ADMIN_EMAIL": "first@example.com",
                "ADMIN_PASSWORD": "First-Admin-Password-1",
            },
            timeout=120,
        )
        assert done.returncode == 0, done.stderr[-2000:]
        with engine.begin() as conn:
            stored = conn.execute(
                sa.text("SELECT is_personal, policy_change_approval, gate_reflects_exceptions "
                    "FROM organizations"
                )
            ).all()
        assert [tuple(row) for row in stored] == [(False, "loosening_only", True)]
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


# ---------------------------------------------------------------------------
# One administrator
# ---------------------------------------------------------------------------


async def test_one_super_admin_waits_for_a_second_made_with_the_documented_command(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from scripts import create_super_admin

    async with _factory(client)() as session:
        org = await make_organization(session)
        group = await make_team(session, organization=org)
        only = await make_user(session, is_superuser=True)
    # A tightening does not wait.
    tightened = await client.put(_gate(group.id), json=BLOCK, headers=_bearer(only))
    assert (tightened.status_code, tightened.json()["outcome"]) == (200, "applied")

    held = await client.put(_gate(group.id), json=OBSERVE, headers=_bearer(only))
    assert (held.status_code, held.json()["outcome"]) == (202, "requested")
    request_id = held.json()["change_request_id"]
    own = await _decide(client, only, request_id)
    assert (own.status_code, own.json()["reason"]) == (403, "self_decision")

    # Turning approval off is a loosening of its own, so it is no way round.
    off = await client.put(
        f"/v1/check-policies/organizations/{org.id}/settings",
        json={"policy_change_approval": "off"},
        headers=_bearer(only),
    )
    assert off.status_code == 202
    async with _factory(client)() as session:
        await assert_default_mode(session, org.id)
        row = await stored_row(session, org.id, group.id, "sast")
        assert row is not None and row["enforcement_mode"] == "block"

    email = f"second-{unique_suffix()}@example.com"
    monkeypatch.setenv("ADMIN_EMAIL", email)
    monkeypatch.setenv("ADMIN_PASSWORD", "Second-Admin-Password-1")
    assert await create_super_admin._main() == 0
    async with _factory(client)() as session:
        second = (await session.execute(select(User).where(User.email == email))).scalar_one()
    approved = await _decide(client, second, request_id)
    assert (approved.status_code, approved.json()["state"]) == (200, "applied")
    async with _factory(client)() as session:
        row = await stored_row(session, org.id, group.id, "sast")
    assert row is not None and row["enforcement_mode"] == "observe"


@pytest.mark.parametrize("check_type", CHECK_TYPE_VALUES)
async def test_a_first_baseline_key_waits_only_where_the_gate_blocks_by_default(
    client: AsyncClient, check_type: str
) -> None:
    """No policy is written anywhere: ``sca`` blocks by itself, so its first
    key needs a second person, and the other checks take theirs at once."""
    factory = _factory(client)
    async with factory() as session:
        world = await seed_policy_world(session)
        only = await make_user(session, is_superuser=True)
        await assert_default_mode(session, world.org.id)
    key, _ = await issue_key(factory, issuer=world.child_admin, project_id=world.p_grand.id)
    first = await designate(client, only, world.p_grand, check_type, key)
    assert first.status_code == (202 if check_type == "sca" else 201), first.text
    if check_type == "sca":
        own = await _decide(client, only, first.json()["change_request_id"])
        assert (own.status_code, own.json()["reason"]) == (403, "self_decision")


@pytest.mark.parametrize("mode", ["loosening_only", "all"])
async def test_choosing_the_baseline_source_never_waits(client: AsyncClient, mode: str) -> None:
    async with _factory(client)() as session:
        world = await seed_policy_world(session)
        await set_mode(session, world.org.id, mode)
        await put_row(session, world.org.id, None, "container", **BLOCK)
    url = f"/v1/projects/{world.p_grand.id}/security-checks/container/baseline-source"
    body = {"baseline_source": "sarif_upload", "reason": "CI uploads are triaged"}
    changed = await client.put(url, json=body, headers=_bearer(world.child_admin))
    assert changed.status_code == 200, changed.text
    async with _factory(client)() as session:
        waiting = await session.scalar(
            select(sa.func.count())
            .select_from(ChangeRequest)
            .where(ChangeRequest.organization_id == world.org.id)
        )
    assert waiting == 0
    read = await client.get(url, headers=_bearer(world.child_admin))
    assert (read.json()["baseline_source"], read.json()["origin"]) == ("sarif_upload", "pinned")


async def test_a_sign_ups_own_organization_is_decided_by_a_super_admin(
    client: AsyncClient,
) -> None:
    email = f"signup-{unique_suffix()}@example.com"
    signed_up = await client.post(
        "/auth/register", json={"email": email, "password": "Sign-Up-Password-1"}
    )
    assert signed_up.status_code == 201, signed_up.text
    async with _factory(client)() as session:
        user = (await session.execute(select(User).where(User.email == email))).scalar_one()
        group, personal = (
            await session.execute(
                select(Team, Organization.is_personal)
                .join(Membership, Membership.team_id == Team.id)
                .join(Organization, Organization.id == Team.organization_id)
                .where(Membership.user_id == user.id)
            )
        ).one()
        super_admin = await make_user(session, is_superuser=True)
        await assert_default_mode(session, group.organization_id)
    assert personal is True

    assert (
        await client.put(_gate(group.id), json=BLOCK, headers=_bearer(user))
    ).status_code == 200
    held = await client.put(_gate(group.id), json=OBSERVE, headers=_bearer(user))
    assert held.status_code == 202, held.text
    request_id = held.json()["change_request_id"]
    assert (await _decide(client, user, request_id)).json()["reason"] == "self_decision"
    # The super admin can see the request without being a member of that
    # organization. Read by id: the queue answers in pages.
    seen = await client.get(f"/v1/change-requests/{request_id}", headers=_bearer(super_admin))
    assert seen.status_code == 200, seen.text
    assert (await _decide(client, super_admin, request_id)).status_code == 200


# ---------------------------------------------------------------------------
# The switches
# ---------------------------------------------------------------------------


async def test_requests_switched_off_refuse_and_name_the_setting_to_turn_on(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _factory(client)() as session:
        world = await seed_policy_world(session)
        await put_row(session, world.org.id, world.child.id, "sast", **BLOCK)
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "false")
    refused = await client.put(
        _gate(world.child.id), json=OBSERVE, headers=_bearer(world.child_admin)
    )
    assert (refused.status_code, refused.json()["reason"]) == (409, "change_requests_disabled")
    detail = refused.json()["detail"]
    assert "Nothing changed" in detail
    assert "CHANGE_REQUESTS_ENABLED=true" in detail
    assert "env.changeRequests" in detail
    # Lowering the setting goes through the check policy API, which has a
    # switch of its own.
    assert "CHECK_POLICIES_WRITE_ENABLED=true" in detail
    assert "env.checkPoliciesWrite" in detail
    # Following it works.
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "true")
    held = await client.put(
        _gate(world.child.id), json=OBSERVE, headers=_bearer(world.child_admin)
    )
    assert held.status_code == 202


async def test_the_write_switch_does_not_change_how_a_gate_is_judged(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "true")
    async with _factory(client)() as session:
        world = await seed_policy_world(session)
        await put_row(
            session,
            world.org.id,
            world.child.id,
            "sast",
            enforcement_mode="block",
            missing_run_mode="failed",
        )
    answers = []
    for value in ("false", "true"):
        monkeypatch.setenv("CHECK_POLICIES_WRITE_ENABLED", value)
        response = await client.get(
            f"/v1/projects/{world.p_grand.id}/gate-result", headers=_bearer(world.child_admin)
        )
        assert response.status_code == 200, response.text
        body = response.json()
        body.pop("evaluated_at", None)
        answers.append(body)
    assert answers[0] == answers[1]
    # The stored row is what decided in both, so the comparison is not of two
    # answers that ignore it.
    sast = next(c for c in answers[0]["checks"] if c["check_type"] == "sast")
    assert sast["policy"]["enforcement_mode"] == "block"


async def test_the_write_switch_does_not_change_the_commit_status(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services.gate_checks import evaluate_checks
    from services.gate_verdict_posting import enforced_overall, plan_status

    async def verdict() -> tuple[Any, ...]:
        # What a verdict posts and stores, worked out as submit_verdict does.
        async with _factory(client)() as session:
            checks = (await evaluate_checks(session, world.p_grand.id)).checks
        plan = plan_status(checks)
        return plan.target_state, plan.description, enforced_overall(checks)

    async with _factory(client)() as session:
        world = await seed_policy_world(session)
    without_a_row = await verdict()
    async with _factory(client)() as session:
        # SCA is the gate a commit status enforces without further setup, and
        # with no scan its built-in default fails. The row says otherwise.
        await put_row(session, world.org.id, None, "sca", enforcement_mode="observe")
    answers = []
    for value in ("false", "true"):
        monkeypatch.setenv("CHECK_POLICIES_WRITE_ENABLED", value)
        answers.append(await verdict())
    assert answers[0] == answers[1]
    # The stored row decided in both: the gate no longer fails the commit,
    # which waits for a scan or an upload instead.
    assert (without_a_row[0], without_a_row[2]) == ("failure", "fail")
    assert (answers[0][0], answers[0][2]) == ("pending", "pending")
