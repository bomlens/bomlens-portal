# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-10: stored gate verdicts (``services.gate_verdict_service``)
against real Postgres.

What this pins:

* a new verdict becomes the head and demotes the previous one; the history
  keeps both, newest first;
* two writers of the same commit and status name, run in two sessions with
  the second held on the head lock until the first commits, leave exactly
  one head, with and without a head before them; without the writer the
  partial unique index refuses a second head;
* commit and status name validation in the service and in the CHECKs;
* the status name and its collision suffix across projects of one
  repository, and that a project keeps the name it posted under;
* a verdict whose scan was deleted keeps its state, and a ``success`` whose
  evidence is gone is refused with the head unchanged;
* writes are audited under the project's group;
* the live CHECKs and indexes match the model.
"""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import delete, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from models import APIKey, AuditLog, GateVerdict, Project, Scan
from services import gate_verdict_service as service
from services.gate_verdict_service import (
    HEAD_LOCK_CLASS,
    EvidenceMissing,
    ProjectMissing,
    head_verdict,
    record_verdict,
    status_name_for,
    verdict_history,
)
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_scan, make_team, make_user

pytestmark = pytest.mark.integration

SHA = hashlib.sha1(b"4-10 commit").hexdigest()
SHA256 = hashlib.sha256(b"4-10 commit").hexdigest()
NAME = "bomlens-portal/app"
CHECKS: list[dict[str, Any]] = [{"check_type": "sca", "state": "pass", "verdict": "pass"}]


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def project(db_factory: async_sessionmaker[Any]) -> Project:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        return await make_project(
            session, team=team, git_url=f"https://github.com/acme/{uuid.uuid4().hex}.git"
        )


async def write(
    factory: async_sessionmaker[Any],
    project_id: uuid.UUID,
    *,
    target_state: str = "failure",
    commit: bool = True,
    **values: Any,
) -> GateVerdict:
    async with factory() as session:
        verdict = await record_verdict(
            session,
            project_id=project_id,
            commit_sha=values.pop("commit_sha", SHA),
            status_name=values.pop("status_name", NAME),
            checks=values.pop("checks", CHECKS),
            overall=values.pop("overall", "fail"),
            target_state=target_state,
            **values,
        )
        if commit:
            await session.commit()
        return verdict


async def rows(factory: async_sessionmaker[Any], project_id: uuid.UUID) -> list[GateVerdict]:
    async with factory() as session:
        return list(
            (
                await session.execute(
                    select(GateVerdict)
                    .where(GateVerdict.project_id == project_id)
                    .order_by(GateVerdict.created_at, GateVerdict.id)
                )
            ).scalars()
        )


async def wait_for_head_lock_waiter(factory: async_sessionmaker[Any]) -> None:
    """Until a session waits on a gate verdict head lock (10 s at most)."""
    query = text(
        "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted "
        "AND classid = CAST(:class_id AS oid) AND objsubid = 2"
    )
    async with factory() as session:
        for _ in range(200):
            waiting = await session.scalar(query, {"class_id": HEAD_LOCK_CLASS})
            await session.rollback()
            if waiting:
                return
            await asyncio.sleep(0.05)
    raise AssertionError("the second writer never waited on the head lock")


# ---------------------------------------------------------------------------
# Head and history
# ---------------------------------------------------------------------------


async def test_a_new_verdict_demotes_the_previous_head(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    first = await write(db_factory, project.id, target_state="failure")
    second = await write(db_factory, project.id, target_state="success", overall="pass")

    stored = await rows(db_factory, project.id)
    assert [(v.id, v.is_head) for v in stored] == [(first.id, False), (second.id, True)]
    async with db_factory() as session:
        head = await head_verdict(session, project.id, SHA.upper(), NAME)
        assert head is not None and head.id == second.id
        assert head.target_state == "success"
        history = await verdict_history(session, project.id)
        assert [v.id for v in history] == [second.id, first.id]
        # The demoted row keeps everything it said.
        assert history[1].target_state == "failure"
        assert history[1].checks == CHECKS


async def test_heads_are_per_commit_and_status_name(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    a = await write(db_factory, project.id)
    b = await write(db_factory, project.id, commit_sha=SHA256)
    c = await write(db_factory, project.id, status_name="bomlens-portal/app-12345678")

    assert all(v.is_head for v in await rows(db_factory, project.id))
    async with db_factory() as session:
        assert [v.id for v in await verdict_history(session, project.id, commit_sha=SHA)] == [
            c.id,
            a.id,
        ]
        only = await verdict_history(session, project.id, commit_sha=SHA, status_name=NAME)
        assert [v.id for v in only] == [a.id]
        assert [v.id for v in await verdict_history(session, project.id, limit=1)] == [c.id]
        assert {v.id for v in await verdict_history(session, project.id, limit=0)} <= {
            a.id,
            b.id,
            c.id,
        }
        assert await head_verdict(session, project.id, SHA, "bomlens-portal/other") is None


async def test_the_stored_row_keeps_evidence_delivery_and_creator(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    async with db_factory() as session:
        user = await make_user(session)
        scan = await make_scan(session, project=project, status="succeeded")
    run_ids = [uuid.uuid4(), uuid.uuid4()]
    exception = uuid.uuid4()
    connection = uuid.uuid4()
    verdict = await write(
        db_factory,
        project.id,
        evidence_scan_id=scan.id,
        evidence_run_ids=[*run_ids, run_ids[0]],
        sha_source="caller",
        exception_ids=[exception, exception],
        created_by_user_id=user.id,
        delivery_connection_id=connection,
    )
    async with db_factory() as session:
        stored = await session.get(GateVerdict, verdict.id)
        assert stored is not None
        assert stored.evidence_scan_id == scan.id
        assert stored.evidence_run_ids == run_ids
        assert stored.exception_ids == [exception]
        assert stored.sha_source == "caller"
        assert stored.created_by_user_id == user.id
        assert stored.created_by_api_key_id is None
        assert stored.delivery_connection_id == connection
        assert stored.delivery_posted is False
        assert stored.delivery_posted_at is None
        assert stored.delivery_attempts == 0
        assert stored.created_at is not None and stored.updated_at is not None


# ---------------------------------------------------------------------------
# Two writers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("head_before", [False, True])
async def test_two_writers_leave_one_head(
    db_factory: async_sessionmaker[Any], project: Project, head_before: bool
) -> None:
    earlier = await write(db_factory, project.id) if head_before else None

    async with db_factory() as first, db_factory() as second:
        a = await record_verdict(
            first,
            project_id=project.id,
            commit_sha=SHA,
            status_name=NAME,
            checks=CHECKS,
            overall="fail",
            target_state="failure",
        )
        # The first writer holds the head lock, uncommitted.
        racing = asyncio.create_task(
            record_verdict(
                second,
                project_id=project.id,
                commit_sha=SHA,
                status_name=NAME,
                checks=CHECKS,
                overall="pass",
                target_state="success",
            )
        )
        await wait_for_head_lock_waiter(db_factory)
        assert not racing.done()
        await first.commit()
        b = await asyncio.wait_for(racing, timeout=10)
        await second.commit()

    stored = await rows(db_factory, project.id)
    heads = [v for v in stored if v.is_head]
    assert [v.id for v in heads] == [b.id]
    assert {v.id for v in stored if not v.is_head} == {a.id} | (
        {earlier.id} if earlier is not None else set()
    )


async def test_the_index_refuses_a_second_head(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    await write(db_factory, project.id)
    async with db_factory() as session:
        session.add(
            GateVerdict(
                project_id=project.id,
                commit_sha=SHA,
                status_name=NAME,
                is_head=True,
                checks=[],
                overall="pass",
                target_state="success",
            )
        )
        with pytest.raises(IntegrityError, match="uq_gate_verdicts_head"):
            await session.flush()


async def test_a_head_lock_waiter_gives_up_after_the_timeout(
    db_factory: async_sessionmaker[Any], project: Project, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(service, "HEAD_LOCK_TIMEOUT_SECONDS", 1)
    async with db_factory() as first, db_factory() as second:
        await service.lock_head(first, project.id, SHA, NAME)
        with pytest.raises(sa.exc.DBAPIError, match="lock timeout"):
            await service.lock_head(second, project.id, SHA, NAME)
        await second.rollback()
        await first.rollback()


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("commit_sha", "abc123"),
        ("commit_sha", "g" * 40),
        ("commit_sha", "a" * 41),
        ("status_name", "trustedoss/app"),
        ("status_name", "bomlens-portal/App"),
        ("overall", "advisory"),
        ("target_state", "passed"),
        ("sha_source", "guess"),
    ],
)
async def test_the_service_refuses_malformed_values(
    db_factory: async_sessionmaker[Any], project: Project, field: str, value: str
) -> None:
    with pytest.raises(ValueError):
        await write(db_factory, project.id, **{field: value})
    assert await rows(db_factory, project.id) == []


async def test_the_service_refuses_two_creators_and_two_credentials(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    with pytest.raises(ValueError, match="user or an API key"):
        await write(
            db_factory,
            project.id,
            created_by_user_id=uuid.uuid4(),
            created_by_api_key_id=uuid.uuid4(),
        )
    with pytest.raises(ValueError, match="connection or a credential"):
        await write(
            db_factory,
            project.id,
            delivery_connection_id=uuid.uuid4(),
            delivery_app_credential_id=uuid.uuid4(),
        )


async def test_an_upper_case_commit_is_stored_lower_case(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    verdict = await write(db_factory, project.id, commit_sha=f"  {SHA256.upper()} ")
    assert verdict.commit_sha == SHA256


async def test_a_missing_project_is_refused(db_factory: async_sessionmaker[Any]) -> None:
    with pytest.raises(ProjectMissing):
        await write(db_factory, uuid.uuid4())


@pytest.mark.parametrize(
    ("column", "value", "constraint"),
    [
        ("commit_sha", "A" * 40, "ck_gate_verdicts_commit_sha"),
        ("commit_sha", "a" * 39, "ck_gate_verdicts_commit_sha"),
        ("status_name", "bomlens-portal/a b", "ck_gate_verdicts_status_name"),
        ("overall", "advisory", "ck_gate_verdicts_overall"),
        ("target_state", "passed", "ck_gate_verdicts_target_state"),
        ("sha_source", "guess", "ck_gate_verdicts_sha_source"),
        ("checks", {"a": 1}, "ck_gate_verdicts_checks_array"),
        ("delivery_posted", True, "ck_gate_verdicts_posted_at_when_posted"),
        ("delivery_attempts", -1, "ck_gate_verdicts_delivery_attempts"),
        ("delivery_response_code", 42, "ck_gate_verdicts_delivery_response_code"),
    ],
)
async def test_the_checks_refuse_what_the_service_would(
    db_factory: async_sessionmaker[Any], project: Project, column: str, value: Any, constraint: str
) -> None:
    values: dict[str, Any] = {
        "project_id": project.id,
        "commit_sha": SHA,
        "status_name": NAME,
        "checks": [],
        "overall": "pass",
        "target_state": "success",
        column: value,
    }
    async with db_factory() as session:
        with pytest.raises(IntegrityError, match=constraint):
            await session.execute(sa.insert(GateVerdict).values(**values))


async def test_the_creator_and_credential_checks(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    async with db_factory() as session:
        user = await make_user(session)
    base: dict[str, Any] = {
        "project_id": project.id,
        "commit_sha": SHA,
        "status_name": NAME,
        "checks": [],
        "overall": "pass",
        "target_state": "success",
    }
    async with db_factory() as session:
        with pytest.raises(IntegrityError, match="ck_gate_verdicts_one_delivery_credential"):
            await session.execute(
                sa.insert(GateVerdict).values(
                    **base,
                    delivery_connection_id=uuid.uuid4(),
                    delivery_app_credential_id=uuid.uuid4(),
                )
            )
    async with db_factory() as session:
        key = APIKey(
            key_prefix=f"tos_{uuid.uuid4().hex[:12]}",
            key_hash="x",
            name="ci",
            scope="project",
            permission_breadth="read_write",
            project_id=project.id,
            created_by_user_id=user.id,
        )
        session.add(key)
        await session.commit()
    async with db_factory() as session:
        with pytest.raises(IntegrityError, match="ck_gate_verdicts_one_creator"):
            await session.execute(
                sa.insert(GateVerdict).values(
                    **base, created_by_user_id=user.id, created_by_api_key_id=key.id
                )
            )
    # A key alone is a creator the table accepts.
    verdict = await write(db_factory, project.id, created_by_api_key_id=key.id)
    assert verdict.created_by_api_key_id == key.id


# ---------------------------------------------------------------------------
# Status name
# ---------------------------------------------------------------------------


async def _project_in_new_team(
    factory: async_sessionmaker[Any], *, slug: str, git_url: str | None
) -> Project:
    async with factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        return await make_project(session, team=team, slug=slug, git_url=git_url)


async def test_the_status_name_is_the_slug_until_a_repository_shares_it(
    db_factory: async_sessionmaker[Any],
) -> None:
    repo = uuid.uuid4().hex
    first = await _project_in_new_team(
        db_factory, slug="Payments API", git_url=f"https://github.com/acme/{repo}.git"
    )
    second = await _project_in_new_team(
        db_factory, slug="payments-api", git_url=f"git@github.com:ACME/{repo}"
    )
    other_repo = await _project_in_new_team(
        db_factory, slug="payments-api", git_url=f"https://github.com/acme/{repo}-fork"
    )
    no_repo = await _project_in_new_team(db_factory, slug="payments-api", git_url=None)

    async with db_factory() as session:
        assert await status_name_for(session, first) == "bomlens-portal/payments-api"
        assert (
            await status_name_for(session, second)
            == f"bomlens-portal/payments-api-{second.id.hex[:8]}"
        )
        assert await status_name_for(session, other_repo) == "bomlens-portal/payments-api"
        assert await status_name_for(session, no_repo) == "bomlens-portal/payments-api"


async def test_a_name_already_posted_by_a_later_project_suffixes_the_other(
    db_factory: async_sessionmaker[Any],
) -> None:
    repo = uuid.uuid4().hex
    url = f"https://gitlab.example.com/grp/{repo}"
    older = await _project_in_new_team(db_factory, slug="other", git_url=url)
    newer = await _project_in_new_team(db_factory, slug="api", git_url=url)
    # The newer project posts first, under the plain name.
    async with db_factory() as session:
        assert await status_name_for(session, newer) == "bomlens-portal/api"
    await write(db_factory, newer.id, status_name="bomlens-portal/api")
    # The older one is renamed to the same slug afterwards.
    async with db_factory() as session:
        row = await session.get(Project, older.id)
        assert row is not None
        row.slug = "api"
        await session.commit()
        await session.refresh(row)
        assert await status_name_for(session, row) == f"bomlens-portal/api-{older.id.hex[:8]}"
        # The newer project keeps the name it posted under.
        assert await status_name_for(session, newer) == "bomlens-portal/api"


async def test_a_project_keeps_its_posted_name_after_a_slug_change(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    async with db_factory() as session:
        name = await status_name_for(session, project)
    await write(db_factory, project.id, status_name=name)
    async with db_factory() as session:
        row = await session.get(Project, project.id)
        assert row is not None
        row.slug = "renamed"
        await session.commit()
        await session.refresh(row)
        assert await status_name_for(session, row) == name


# ---------------------------------------------------------------------------
# Evidence that disappears
# ---------------------------------------------------------------------------


async def test_a_deleted_scan_leaves_the_head_in_its_last_state(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    async with db_factory() as session:
        scan = await make_scan(session, project=project, status="succeeded")
    verdict = await write(db_factory, project.id, evidence_scan_id=scan.id, target_state="failure")

    async with db_factory() as session:
        await session.execute(delete(Scan).where(Scan.id == scan.id))
        await session.commit()

    async with db_factory() as session:
        head = await head_verdict(session, project.id, SHA, NAME)
        assert head is not None and head.id == verdict.id
        assert head.evidence_scan_id is None
        assert head.target_state == "failure"
        assert head.checks == CHECKS


@pytest.mark.parametrize("gone", ["scan", "run"])
async def test_a_success_without_its_evidence_is_refused(
    db_factory: async_sessionmaker[Any], project: Project, gone: str
) -> None:
    async with db_factory() as session:
        scan = await make_scan(session, project=project, status="succeeded")
    before = await write(db_factory, project.id, evidence_scan_id=scan.id, target_state="failure")
    missing_run = uuid.uuid4()
    values: dict[str, Any] = (
        {"evidence_scan_id": uuid.uuid4()}
        if gone == "scan"
        else {"evidence_run_ids": [missing_run]}
    )
    with pytest.raises(EvidenceMissing) as caught:
        await write(db_factory, project.id, target_state="success", overall="pass", **values)
    assert caught.value.missing_scan is (gone == "scan")
    assert caught.value.missing_run_ids == (() if gone == "scan" else (missing_run,))

    stored = await rows(db_factory, project.id)
    assert [(v.id, v.is_head, v.target_state) for v in stored] == [(before.id, True, "failure")]


async def test_a_failure_may_name_evidence_that_is_gone(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    verdict = await write(
        db_factory, project.id, target_state="failure", evidence_run_ids=[uuid.uuid4()]
    )
    assert verdict.is_head


async def test_a_success_with_its_evidence_is_written(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    async with db_factory() as session:
        scan = await make_scan(session, project=project, status="succeeded")
    verdict = await write(
        db_factory, project.id, target_state="success", overall="pass", evidence_scan_id=scan.id
    )
    assert verdict.is_head and verdict.target_state == "success"


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


@pytest.fixture
async def audited_factory() -> AsyncIterator[async_sessionmaker[Any]]:
    from sqlalchemy.ext.asyncio import create_async_engine

    from core.audit import install_audit_listeners
    from core.config import database_url

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    install_audit_listeners(factory)
    try:
        yield factory
    finally:
        await engine.dispose()


async def test_writes_are_audited_under_the_project_group(
    audited_factory: async_sessionmaker[Any], project: Project
) -> None:
    first = await write(audited_factory, project.id)
    second = await write(audited_factory, project.id)

    async with audited_factory() as session:
        audit = (
            await session.execute(
                select(AuditLog.action, AuditLog.target_id, AuditLog.team_id).where(
                    AuditLog.target_table == "gate_verdicts",
                    AuditLog.target_id.in_([str(first.id), str(second.id)]),
                )
            )
        ).all()
    assert sorted((a, t) for a, t, _ in audit) == sorted(
        [("create", str(first.id)), ("update", str(first.id)), ("create", str(second.id))]
    )
    assert {team for *_, team in audit} == {project.team_id}


# ---------------------------------------------------------------------------
# Live schema
# ---------------------------------------------------------------------------


async def test_the_live_checks_and_head_index_match_the_model(
    db_factory: async_sessionmaker[Any],
) -> None:
    table = GateVerdict.__table__
    assert isinstance(table, sa.Table)
    declared = {c.name for c in table.constraints if isinstance(c, sa.CheckConstraint)}
    async with db_factory() as session:
        live = set(
            (
                await session.execute(
                    text(
                        "SELECT conname FROM pg_constraint "
                        "WHERE conrelid = 'gate_verdicts'::regclass AND contype = 'c'"
                    )
                )
            ).scalars()
        )
        index = await session.scalar(
            text("SELECT indexdef FROM pg_indexes WHERE indexname = 'uq_gate_verdicts_head'")
        )
        fks = dict(
            (
                await session.execute(
                    text(
                        "SELECT conname, confdeltype::text FROM pg_constraint "
                        "WHERE conrelid = 'gate_verdicts'::regclass AND contype = 'f'"
                    )
                )
            ).all()
        )
        count = await session.scalar(select(func.count()).select_from(GateVerdict))
    assert live == declared
    assert index is not None
    assert "UNIQUE" in index and "(project_id, commit_sha, status_name)" in index
    assert "WHERE is_head" in index
    # projects CASCADE, scans users api_keys SET NULL; no FK on delivery ids.
    assert sorted(fks.values()) == ["c", "n", "n", "n"]
    assert count is not None
