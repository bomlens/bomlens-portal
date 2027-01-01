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
from datetime import UTC, datetime
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import delete, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from models import APIKey, AuditLog, GateVerdict, GateVerdictStatusName, Project, Scan
from models.gate_verdict import (
    MAX_ASKED,
    MAX_CHECKS,
    MAX_CHECKS_BYTES,
    MAX_EVIDENCE_RUN_IDS,
    MAX_EXCEPTION_IDS,
)
from services import gate_verdict_service as service
from services.gate_verdict_service import (
    HEAD_LOCK_CLASS,
    AskedEntry,
    EvidenceForeign,
    EvidenceMissing,
    EvidenceRequired,
    ProjectMissing,
    StatusNameTaken,
    asked_entries,
    head_verdict,
    record_verdict,
    status_name_for,
    verdict_history,
)
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_scan, make_team, make_user
from tests._security_check_ingest import seed_upload

pytestmark = pytest.mark.integration

SHA = hashlib.sha1(b"4-10 commit").hexdigest()
SHA256 = hashlib.sha256(b"4-10 commit").hexdigest()
NAME = "bomlens-portal/app"
CHECKS: list[dict[str, Any]] = [{"check_type": "sca", "state": "pass", "verdict": "pass"}]
#: A success that needs no evidence: no gate applies.
NOT_APPLICABLE: list[dict[str, Any]] = [
    {"check_type": "sast", "state": "not_applicable", "verdict": "pass"}
]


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
    second = await write(
        db_factory, project.id, target_state="success", overall="pass", checks=NOT_APPLICABLE
    )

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
    # A project posts under one name: another is refused, nothing written.
    with pytest.raises(StatusNameTaken):
        await write(db_factory, project.id, status_name="bomlens-portal/app-12345678")

    assert all(v.is_head for v in await rows(db_factory, project.id))
    async with db_factory() as session:
        assert [v.id for v in await verdict_history(session, project.id, commit_sha=SHA)] == [a.id]
        only = await verdict_history(session, project.id, commit_sha=SHA, status_name=NAME)
        assert [v.id for v in only] == [a.id]
        assert [v.id for v in await verdict_history(session, project.id, limit=1)] == [b.id]
        assert {v.id for v in await verdict_history(session, project.id, limit=0)} <= {
            a.id,
            b.id,
        }
        assert await head_verdict(session, project.id, SHA, "bomlens-portal/other") is None


async def test_the_stored_row_keeps_evidence_delivery_and_creator(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    async with db_factory() as session:
        user = await make_user(session)
        scan = await make_scan(session, project=project, status="succeeded")
    run_ids = sorted(seed_upload(project.id, b"{}", write_file=False) for _ in range(2))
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
                overall="pass",
                target_state="success",
                checks=NOT_APPLICABLE,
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


async def test_a_success_needs_the_scan_of_every_ref(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    async with db_factory() as session:
        one = await make_scan(session, project=project, status="succeeded")
        two = await make_scan(session, project=project, status="succeeded")
    named: dict[str, Any] = {"ref": "refs/heads/a", "evidence_scan_id": one.id}
    asked = [
        AskedEntry("refs/heads/a", one.id, "success"),
        AskedEntry(None, two.id, "success", kept=False),
    ]
    passed = {"target_state": "success", "overall": "pass"}
    verdict = await write(db_factory, project.id, asked=asked, **named, **passed)
    assert asked_entries(verdict) == asked
    gone = [asked[0], AskedEntry(None, uuid.uuid4())]
    with pytest.raises(EvidenceMissing) as caught:
        await write(db_factory, project.id, asked=gone, **named, **passed)
    assert caught.value.missing_scan
    verdict = await write(db_factory, project.id, asked=gone, **named)
    assert (verdict.evidence_scan_id, asked_entries(verdict)) == (one.id, gone)
    # Without a list it is for its own ref alone.
    verdict = await write(db_factory, project.id, **named)
    assert verdict.asked_refs is None


@pytest.mark.parametrize(
    "asked",
    [
        [("refs/heads/b", None)],
        [("refs/heads/a", None), ("refs/heads/a", None)],
        [("refs/heads/a", None), ("b", None)],
        [("refs/heads/a", "no id")],
        [("refs/heads/a", None, "passed")],
        [("refs/heads/a", None), *((f"refs/heads/{i}", None) for i in range(MAX_ASKED))],
    ],
)
async def test_a_malformed_list_of_refs_is_refused(
    db_factory: async_sessionmaker[Any], project: Project, asked: Any
) -> None:
    with pytest.raises(ValueError, match="asked"):
        entries = [AskedEntry(*one) for one in asked]
        await write(db_factory, project.id, ref="refs/heads/a", asked=entries)
    assert await rows(db_factory, project.id) == []


async def test_further_refs_need_an_entry_without_a_ref(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    listed = [AskedEntry("refs/heads/a")]
    with pytest.raises(ValueError, match="asked"):
        await write(
            db_factory, project.id, ref="refs/heads/a", asked=listed, more_asked=True
        )
    assert await rows(db_factory, project.id) == []


async def test_the_scan_of_another_project_is_refused_for_any_ref(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    async with db_factory() as session:
        team = await make_team(session, organization=await make_organization(session))
        stranger = await make_project(session, team=team)
        scan = await make_scan(session, project=stranger, status="succeeded")
    with pytest.raises(EvidenceForeign):
        listed = [AskedEntry(None), AskedEntry("refs/heads/a", scan.id)]
        await write(db_factory, project.id, asked=listed)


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


# ---------------------------------------------------------------------------
# Review of PR #864: evidence of the project, derived and bounded input
# ---------------------------------------------------------------------------


async def _other_project(factory: async_sessionmaker[Any]) -> Project:
    async with factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        return await make_project(session, team=team, git_url=None)


@pytest.mark.parametrize("kind", ["scan", "run"])
@pytest.mark.parametrize("target_state", ["success", "failure"])
async def test_evidence_of_another_project_is_refused(
    db_factory: async_sessionmaker[Any], project: Project, kind: str, target_state: str
) -> None:
    other = await _other_project(db_factory)
    async with db_factory() as session:
        scan = await make_scan(session, project=other, status="succeeded")
    values: dict[str, Any] = (
        {"evidence_scan_id": scan.id}
        if kind == "scan"
        else {"evidence_run_ids": [seed_upload(other.id, b"{}", write_file=False)]}
    )
    with pytest.raises(EvidenceForeign):
        await write(db_factory, project.id, target_state=target_state, **values)
    assert await rows(db_factory, project.id) == []


async def test_evidence_is_taken_from_the_checks_when_not_named(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    async with db_factory() as session:
        scan = await make_scan(session, project=project, status="succeeded")
    run_a, run_b = (seed_upload(project.id, b"{}", write_file=False) for _ in range(2))
    checks = [
        {"check_type": "sca", "state": "pass", "scan_id": str(scan.id), "run_ids": []},
        {"check_type": "sast", "state": "pass", "scan_id": None, "run_ids": [str(run_a)]},
        {"check_type": "secret", "state": "pass", "run_ids": [str(run_b), str(run_a)]},
    ]
    verdict = await write(
        db_factory, project.id, target_state="success", overall="pass", checks=checks
    )
    assert verdict.evidence_scan_id == scan.id
    assert verdict.evidence_run_ids == [run_a, run_b]


async def test_evidence_is_taken_from_check_results(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    from services.gate_checks import CheckResult
    from services.security_check_policy import ResolvedCheckPolicy

    async with db_factory() as session:
        scan = await make_scan(session, project=project, status="succeeded")
    policy = ResolvedCheckPolicy(
        check_type="sca",
        block_severity="high",
        enforcement_mode="block",
        missing_run_mode="block",
        commit_status_enforcement_mode="block",
        commit_status_observe_reason=None,
    )
    result = CheckResult(
        check_type="sca", state="pass", verdict="pass", policy=policy, scan_id=scan.id
    )
    verdict = await write(
        db_factory, project.id, target_state="success", overall="pass", checks=[result]
    )
    assert verdict.evidence_scan_id == scan.id
    assert verdict.checks[0]["scan_id"] == str(scan.id)


@pytest.mark.parametrize(
    "values",
    [
        {"evidence_run_ids": [None]},
        {"evidence_run_ids": ["not-a-uuid"]},
        {"evidence_run_ids": "0" * 32},
        {"exception_ids": [None]},
        {"evidence_scan_id": "nope"},
        {"checks": [{"check_type": "sca", "state": "pass", "run_ids": [None]}]},
        {"checks": [{"check_type": "sca", "state": "pass", "run_ids": "x"}]},
        {"checks": [{"check_type": "sca", "state": "pass", "scan_id": 7}]},
        {"checks": ["sca"]},
        {"checks": {"check_type": "sca"}},
        {"checks": [{"bad": {1, 2}}]},
    ],
)
async def test_null_and_non_uuid_entries_are_refused(
    db_factory: async_sessionmaker[Any], project: Project, values: dict[str, Any]
) -> None:
    with pytest.raises(ValueError):
        await write(db_factory, project.id, **values)
    assert await rows(db_factory, project.id) == []


async def test_string_ids_are_accepted_as_uuids(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    run = seed_upload(project.id, b"{}", write_file=False)
    exception = uuid.uuid4()
    verdict = await write(
        db_factory, project.id, evidence_run_ids=[str(run)], exception_ids=[str(exception)]
    )
    assert verdict.evidence_run_ids == [run]
    assert verdict.exception_ids == [exception]


@pytest.mark.parametrize(
    ("checks", "refused"),
    [
        (CHECKS, True),
        ([], True),
        ([*NOT_APPLICABLE, *CHECKS], True),
        (NOT_APPLICABLE, False),
        ([*NOT_APPLICABLE, {"check_type": "secret", "state": "not_applicable"}], False),
    ],
)
async def test_a_success_needs_evidence_unless_no_gate_applies(
    db_factory: async_sessionmaker[Any],
    project: Project,
    checks: list[dict[str, Any]],
    refused: bool,
) -> None:
    if refused:
        with pytest.raises(EvidenceRequired):
            await write(
                db_factory, project.id, target_state="success", overall="pass", checks=checks
            )
        assert await rows(db_factory, project.id) == []
    else:
        verdict = await write(
            db_factory, project.id, target_state="success", overall="pass", checks=checks
        )
        assert verdict.evidence_scan_id is None and verdict.evidence_run_ids == []
    # A failure needs none.
    failure = await write(db_factory, project.id, checks=checks, commit_sha=SHA256)
    assert failure.is_head


@pytest.mark.parametrize("target_state", ["failure", "pending", "error"])
async def test_a_non_success_citing_gone_evidence_is_stored(
    db_factory: async_sessionmaker[Any], project: Project, target_state: str
) -> None:
    async with db_factory() as session:
        scan = await make_scan(session, project=project, status="succeeded")
    kept_run = seed_upload(project.id, b"{}", write_file=False)
    gone_scan, gone_run = scan.id, uuid.uuid4()
    async with db_factory() as session:
        await session.execute(delete(Scan).where(Scan.id == gone_scan))
        await session.commit()
    checks = [
        {"check_type": "sca", "state": "violation", "scan_id": str(gone_scan), "run_ids": []},
        {"check_type": "sast", "state": "pass", "run_ids": [str(gone_run), str(kept_run)]},
    ]
    verdict = await write(
        db_factory, project.id, target_state=target_state, overall="fail", checks=checks
    )
    async with db_factory() as session:
        stored = await session.get(GateVerdict, verdict.id)
        assert stored is not None and stored.is_head
        assert stored.evidence_scan_id is None
        assert stored.evidence_run_ids == [kept_run]
        assert stored.checks == checks


@pytest.mark.parametrize(
    ("values", "match"),
    [
        ({"checks": CHECKS * (MAX_CHECKS + 1)}, "at most 32 entries"),
        ({"checks": [{"check_type": "sca", "note": "x" * MAX_CHECKS_BYTES}]}, "bytes"),
        (
            {"evidence_run_ids": [uuid.uuid4() for _ in range(MAX_EVIDENCE_RUN_IDS + 1)]},
            "at most 500",
        ),
        ({"exception_ids": [uuid.uuid4() for _ in range(MAX_EXCEPTION_IDS + 1)]}, "at most 1000"),
        (
            {
                "checks": [
                    {
                        "check_type": f"c{i}",
                        "run_ids": [str(uuid.uuid4()) for _ in range(30)],
                    }
                    for i in range(20)
                ]
            },
            "at most 500",
        ),
    ],
)
async def test_oversized_input_is_refused(
    db_factory: async_sessionmaker[Any], project: Project, values: dict[str, Any], match: str
) -> None:
    with pytest.raises(ValueError, match=match):
        await write(db_factory, project.id, **values)


async def test_the_largest_input_is_accepted(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    verdict = await write(
        db_factory,
        project.id,
        checks=CHECKS * MAX_CHECKS,
        exception_ids=[uuid.uuid4() for _ in range(MAX_EXCEPTION_IDS)],
    )
    assert len(verdict.checks) == MAX_CHECKS


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"checks": [{}] * (MAX_CHECKS + 1)}, "ck_gate_verdicts_checks_size"),
        ({"checks": [{"x": "y" * MAX_CHECKS_BYTES}]}, "ck_gate_verdicts_checks_size"),
        ({"asked_refs": []}, "ck_gate_verdicts_asked_refs"),
        ({"asked_refs": {}}, "ck_gate_verdicts_asked_refs"),
        ({"asked_refs": [{}] * (MAX_ASKED + 1)}, "ck_gate_verdicts_asked_refs"),
        ({"evidence_run_ids": [None]}, "ck_gate_verdicts_evidence_run_ids"),
        (
            {"evidence_run_ids": [uuid.uuid4() for _ in range(MAX_EVIDENCE_RUN_IDS + 1)]},
            "ck_gate_verdicts_evidence_run_ids",
        ),
        ({"exception_ids": [uuid.uuid4(), None]}, "ck_gate_verdicts_exception_ids"),
        (
            {"exception_ids": [uuid.uuid4() for _ in range(MAX_EXCEPTION_IDS + 1)]},
            "ck_gate_verdicts_exception_ids",
        ),
    ],
)
async def test_the_size_checks_refuse_what_the_service_would(
    db_factory: async_sessionmaker[Any],
    project: Project,
    values: dict[str, Any],
    constraint: str,
) -> None:
    row: dict[str, Any] = {
        "project_id": project.id,
        "commit_sha": SHA,
        "status_name": NAME,
        "checks": [],
        "overall": "pass",
        "target_state": "success",
        **values,
    }
    async with db_factory() as session:
        with pytest.raises(IntegrityError, match=constraint):
            await session.execute(sa.insert(GateVerdict).values(**row))


# ---------------------------------------------------------------------------
# Review of PR #864: commit case, lock_timeout
# ---------------------------------------------------------------------------


async def test_lock_head_normalises_the_commit(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    verdict = await write(db_factory, project.id)
    async with db_factory() as session:
        head = await service.lock_head(session, project.id, f" {SHA.upper()} ", NAME)
        assert head is not None and head.id == verdict.id
        await session.rollback()
        with pytest.raises(ValueError):
            await service.lock_head(session, project.id, "abc", NAME)


async def _lock_timeout_of(session: AsyncSession) -> str:
    value = await session.scalar(text("SELECT current_setting('lock_timeout')"))
    assert isinstance(value, str)
    return value


async def test_the_lock_timeout_does_not_leak_to_the_caller(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    async with db_factory() as session:
        await session.execute(text("SET LOCAL lock_timeout = '3s'"))
        await record_verdict(
            session,
            project_id=project.id,
            commit_sha=SHA,
            status_name=NAME,
            checks=CHECKS,
            overall="fail",
            target_state="failure",
        )
        assert await _lock_timeout_of(session) == "3s"
        await service.lock_head(session, project.id, SHA, NAME)
        assert await _lock_timeout_of(session) == "3s"
        # Restored when the service refuses inside the block too.
        with pytest.raises(StatusNameTaken):
            await record_verdict(
                session,
                project_id=project.id,
                commit_sha=SHA,
                status_name="bomlens-portal/elsewhere",
                checks=CHECKS,
                overall="fail",
                target_state="failure",
            )
        assert await _lock_timeout_of(session) == "3s"
        async with db_factory() as other:
            other_scan = await make_scan(
                other, project=await _other_project(db_factory), status="succeeded"
            )
        with pytest.raises(EvidenceForeign):
            await record_verdict(
                session,
                project_id=project.id,
                commit_sha=SHA,
                status_name=NAME,
                checks=CHECKS,
                overall="fail",
                target_state="failure",
                evidence_scan_id=other_scan.id,
            )
        assert await _lock_timeout_of(session) == "3s"
        await session.rollback()
    async with db_factory() as session:
        await service.status_name_for(session, project)
        # The session default, not the service's 10 s.
        assert await _lock_timeout_of(session) != "10s"


# ---------------------------------------------------------------------------
# Review of PR #864: status name reserved per repository
# ---------------------------------------------------------------------------


async def _project_with_id(
    factory: async_sessionmaker[Any], *, project_id: uuid.UUID, slug: str, git_url: str
) -> Project:
    async with factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = Project(
            id=project_id, team_id=team.id, name=f"P {slug}", slug=slug, git_url=git_url
        )
        session.add(project)
        await session.commit()
        await session.refresh(project)
        return project


async def test_a_suffixed_name_another_project_holds_gets_a_longer_suffix(
    db_factory: async_sessionmaker[Any],
) -> None:
    url = f"https://github.com/acme/{uuid.uuid4().hex}"
    # Another group's "api", created first, takes the plain name.
    first_api = await _project_in_new_team(db_factory, slug="api", git_url=url)
    # A project whose slug is "api-deadbeef" takes that plain name.
    literal = await _project_in_new_team(db_factory, slug="api-deadbeef", git_url=url)
    # A later "api" whose id starts with deadbeef: its 8-digit suffix name is
    # the literal project's plain name.
    later_id = uuid.UUID("deadbeef" + uuid.uuid4().hex[8:])
    later = await _project_with_id(db_factory, project_id=later_id, slug="api", git_url=url)

    async with db_factory() as session:
        assert await status_name_for(session, first_api) == "bomlens-portal/api"
        assert await status_name_for(session, literal) == "bomlens-portal/api-deadbeef"
        assert await status_name_for(session, later) == f"bomlens-portal/api-{later_id.hex[:12]}"
        await session.commit()
    # Reserved: the same answer every time, and posting under another
    # project's name is refused.
    async with db_factory() as session:
        assert await status_name_for(session, later) == f"bomlens-portal/api-{later_id.hex[:12]}"
    with pytest.raises(StatusNameTaken):
        await write(db_factory, later.id, status_name="bomlens-portal/api-deadbeef")
    verdict = await write(
        db_factory, later.id, status_name=f"bomlens-portal/api-{later_id.hex[:12]}"
    )
    assert verdict.is_head


async def test_two_projects_claiming_one_name_at_once_get_two(
    db_factory: async_sessionmaker[Any],
) -> None:
    url = f"https://github.com/acme/{uuid.uuid4().hex}"
    a = await _project_in_new_team(db_factory, slug="api", git_url=url)
    b = await _project_in_new_team(db_factory, slug="api", git_url=url)
    async with db_factory() as first, db_factory() as second:
        # b claims first and holds the repository lock, uncommitted; a waits.
        # The plain name is the older project's, so b takes a suffix even
        # while nothing holds the plain name yet.
        name_b = await status_name_for(first, b)
        racing = asyncio.create_task(status_name_for(second, a))
        await wait_for_head_lock_waiter(db_factory)
        await first.commit()
        name_a = await asyncio.wait_for(racing, timeout=10)
        await second.commit()
    assert name_a == "bomlens-portal/api"
    assert name_b == f"bomlens-portal/api-{b.id.hex[:8]}"


async def test_a_written_name_wins_over_a_racing_claim(
    db_factory: async_sessionmaker[Any],
) -> None:
    url = f"https://github.com/acme/{uuid.uuid4().hex}"
    a = await _project_in_new_team(db_factory, slug="one", git_url=url)
    b = await _project_in_new_team(db_factory, slug="two", git_url=url)
    async with db_factory() as first, db_factory() as second:
        # a posts under "shared" (a caller-chosen name), uncommitted.
        await record_verdict(
            first,
            project_id=a.id,
            commit_sha=SHA,
            status_name="bomlens-portal/shared",
            checks=CHECKS,
            overall="fail",
            target_state="failure",
        )
        racing = asyncio.create_task(
            record_verdict(
                second,
                project_id=b.id,
                commit_sha=SHA,
                status_name="bomlens-portal/shared",
                checks=CHECKS,
                overall="fail",
                target_state="failure",
            )
        )
        await wait_for_head_lock_waiter(db_factory)
        await first.commit()
        with pytest.raises(StatusNameTaken):
            await asyncio.wait_for(racing, timeout=10)
        await second.rollback()


async def test_the_reservation_table_refuses_a_shared_name(
    db_factory: async_sessionmaker[Any],
) -> None:
    url = f"https://github.com/acme/{uuid.uuid4().hex}"
    a = await _project_in_new_team(db_factory, slug="api", git_url=url)
    b = await _project_in_new_team(db_factory, slug="api", git_url=url)
    key = service.reservation_key(url, a.id)
    async with db_factory() as session:
        session.add(GateVerdictStatusName(project_id=a.id, repository_key=key, status_name=NAME))
        await session.commit()
    async with db_factory() as session:
        session.add(GateVerdictStatusName(project_id=b.id, repository_key=key, status_name=NAME))
        with pytest.raises(IntegrityError, match="uq_gate_verdict_status_names_repository_name"):
            await session.flush()
    async with db_factory() as session:
        session.add(
            GateVerdictStatusName(
                project_id=a.id, repository_key=key, status_name="bomlens-portal/b"
            )
        )
        with pytest.raises(IntegrityError, match="uq_gate_verdict_status_names_project_id"):
            await session.flush()


async def test_every_suffix_taken_is_refused(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    url = f"https://github.com/acme/{uuid.uuid4().hex}"
    older = await _project_in_new_team(db_factory, slug="api", git_url=url)
    project = await _project_in_new_team(db_factory, slug="api", git_url=url)
    monkeypatch.setattr(service, "SUFFIX_LENGTHS", (8,))
    key = service.reservation_key(url, project.id)
    async with db_factory() as session:
        holder = await _project_in_new_team(db_factory, slug="x", git_url=None)
        session.add(
            GateVerdictStatusName(
                project_id=holder.id,
                repository_key=key,
                status_name=f"bomlens-portal/api-{project.id.hex[:8]}",
            )
        )
        await session.commit()
    async with db_factory() as session:
        await session.execute(text("SET LOCAL lock_timeout = '3s'"))
        with pytest.raises(service.StatusNameUnavailable):
            await status_name_for(session, project)
        # Restored on the refusal: status_name_for runs outside a savepoint.
        assert await _lock_timeout_of(session) == "3s"
    assert older.id != project.id


def test_the_reservation_key() -> None:
    project_id = uuid.uuid4()
    assert service.reservation_key(None, project_id) == f"project/{project_id}"
    assert service.reservation_key("https://h/a/b.git", project_id) == "h/a/b"
    long_url = "https://h/" + "a" * 3000
    key = service.reservation_key(long_url, project_id)
    assert key.startswith("sha256/") and len(key) == len("sha256/") + 64


# ---------------------------------------------------------------------------
# Review of PR #864: a deleted project's verdicts
# ---------------------------------------------------------------------------


async def test_deleting_a_group_counts_its_projects_verdicts_in_the_audit_log(
    db_factory: async_sessionmaker[Any],
) -> None:
    from services.admin_team_service import delete_team
    from tests._helpers import principal_for

    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = await make_project(session, team=team, archived=True, git_url=None)
        empty = await make_project(session, team=team, archived=True, git_url=None)
        admin = await make_user(session, is_superuser=True)
    await write(db_factory, project.id)
    await write(db_factory, project.id, commit_sha=SHA256)
    await write(db_factory, project.id)

    async with db_factory() as session:
        await delete_team(session, actor=principal_for(admin, role="super_admin"), team_id=team.id)

    async with db_factory() as session:
        assert await rows(db_factory, project.id) == []
        audit = (
            await session.execute(
                select(AuditLog.target_id, AuditLog.team_id, AuditLog.diff).where(
                    AuditLog.request_id == service.PROJECT_DELETION_REQUEST_ID,
                    AuditLog.target_id.in_([str(project.id), str(empty.id)]),
                )
            )
        ).all()
    # The group went in the same delete, so team_id is NULL (SET NULL); the
    # group is kept in the diff.
    assert [a.target_id for a in audit] == [str(project.id)]
    assert audit[0].diff == {
        "reason": "project_deleted",
        "project_id": str(project.id),
        "group_id": str(team.id),
        "count": 3,
    }


# ---------------------------------------------------------------------------
# Second review of PR #864
# ---------------------------------------------------------------------------


async def test_the_evidence_is_every_id_in_the_checks_and_the_named_ones(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    async with db_factory() as session:
        scan = await make_scan(session, project=project, status="succeeded")
    named, in_checks = (seed_upload(project.id, b"{}", write_file=False) for _ in range(2))
    checks = [
        {"check_type": "sca", "state": "pass", "scan_id": str(scan.id), "run_ids": []},
        {"check_type": "sast", "state": "pass", "run_ids": [str(in_checks)]},
        {"check_type": "secret", "state": "pass", "scan_id": str(scan.id), "run_ids": []},
    ]
    verdict = await write(
        db_factory,
        project.id,
        target_state="success",
        overall="pass",
        checks=checks,
        evidence_run_ids=[named],
    )
    assert verdict.evidence_scan_id == scan.id
    assert verdict.evidence_run_ids == [named, in_checks]


async def test_a_named_run_does_not_hide_a_gone_scan_in_the_checks(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    named = seed_upload(project.id, b"{}", write_file=False)
    gone_scan, gone_run = uuid.uuid4(), uuid.uuid4()
    checks = [
        {"check_type": "sca", "state": "pass", "scan_id": str(gone_scan), "run_ids": []},
        {"check_type": "sast", "state": "pass", "run_ids": [str(gone_run)]},
    ]
    with pytest.raises(EvidenceMissing) as caught:
        await write(
            db_factory,
            project.id,
            target_state="success",
            overall="pass",
            checks=checks,
            evidence_run_ids=[named],
        )
    assert caught.value.missing_scan
    assert caught.value.missing_run_ids == (gone_run,)
    assert await rows(db_factory, project.id) == []


async def test_a_named_run_does_not_hide_a_foreign_run_in_the_checks(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    named = seed_upload(project.id, b"{}", write_file=False)
    other = await _other_project(db_factory)
    foreign = seed_upload(other.id, b"{}", write_file=False)
    checks = [{"check_type": "sast", "state": "pass", "run_ids": [str(foreign)]}]
    for target_state in ("success", "failure"):
        with pytest.raises(EvidenceForeign):
            await write(
                db_factory,
                project.id,
                target_state=target_state,
                checks=checks,
                evidence_run_ids=[named],
            )
    assert await rows(db_factory, project.id) == []


async def test_a_verdict_stands_on_one_scan(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    async with db_factory() as session:
        first = await make_scan(session, project=project, status="succeeded")
        second = await make_scan(session, project=project, status="succeeded")
    two = [
        {"check_type": "sca", "state": "pass", "scan_id": str(first.id)},
        {"check_type": "license", "state": "pass", "scan_id": str(second.id)},
    ]
    with pytest.raises(ValueError, match="one scan"):
        await write(db_factory, project.id, checks=two)
    one = [{"check_type": "sca", "state": "pass", "scan_id": str(first.id)}]
    with pytest.raises(ValueError, match="one scan"):
        await write(db_factory, project.id, checks=one, evidence_scan_id=second.id)
    verdict = await write(db_factory, project.id, checks=one, evidence_scan_id=first.id)
    assert verdict.evidence_scan_id == first.id


@pytest.mark.parametrize("target_state", ["success", "failure"])
async def test_a_run_whose_content_was_pruned_is_not_success_evidence(
    db_factory: async_sessionmaker[Any], project: Project, target_state: str
) -> None:
    from models import SecurityCheckRun

    run = seed_upload(project.id, b"{}", write_file=False)
    async with db_factory() as session:
        await session.execute(
            sa.update(SecurityCheckRun)
            .where(SecurityCheckRun.id == run)
            .values(content_pruned_at=func.now())
        )
        await session.commit()
    checks = [{"check_type": "sast", "state": "pass", "run_ids": [str(run)]}]
    if target_state == "success":
        with pytest.raises(EvidenceMissing) as caught:
            await write(
                db_factory, project.id, target_state="success", overall="pass", checks=checks
            )
        assert caught.value.pruned_run_ids == (run,)
        assert caught.value.missing_run_ids == ()
        assert await rows(db_factory, project.id) == []
    else:
        verdict = await write(db_factory, project.id, checks=checks)
        # The row is still there, so a failure keeps naming it.
        assert verdict.evidence_run_ids == [run]


async def test_a_moved_repository_reserves_again_and_keeps_the_old_row(
    db_factory: async_sessionmaker[Any],
) -> None:
    old_url = f"https://github.com/acme/{uuid.uuid4().hex}"
    new_url = f"https://github.com/acme/{uuid.uuid4().hex}"
    moving = await _project_in_new_team(db_factory, slug="api", git_url=old_url)
    resident = await _project_in_new_team(db_factory, slug="api", git_url=new_url)
    async with db_factory() as session:
        assert await status_name_for(session, moving) == "bomlens-portal/api"
        assert await status_name_for(session, resident) == "bomlens-portal/api"
        await session.commit()

    async with db_factory() as session:
        row = await session.get(Project, moving.id)
        assert row is not None
        row.git_url = new_url
        await session.commit()
        await session.refresh(row)
        # "api" is the resident's on the new repository: the mover takes a
        # suffix there, and keeps it.
        moved_name = f"bomlens-portal/api-{moving.id.hex[:8]}"
        assert await status_name_for(session, row) == moved_name
        await session.commit()
        assert await status_name_for(session, row) == moved_name
        with pytest.raises(StatusNameTaken):
            await record_verdict(
                session,
                project_id=row.id,
                commit_sha=SHA,
                status_name="bomlens-portal/api",
                checks=CHECKS,
                overall="fail",
                target_state="failure",
            )
        await session.rollback()

    async with db_factory() as session:
        reservations = (
            await session.execute(
                select(
                    GateVerdictStatusName.repository_key,
                    GateVerdictStatusName.status_name,
                    GateVerdictStatusName.released_at,
                )
                .where(GateVerdictStatusName.project_id == moving.id)
                .order_by(GateVerdictStatusName.created_at)
            )
        ).all()
    assert [(r.repository_key, r.status_name) for r in reservations] == [
        (service.reservation_key(old_url, moving.id), "bomlens-portal/api"),
        (service.reservation_key(new_url, moving.id), moved_name),
    ]
    assert reservations[0].released_at is not None
    assert reservations[1].released_at is None
    # The old repository's "api" is free again for another of its projects.
    newcomer = await _project_in_new_team(db_factory, slug="api", git_url=old_url)
    async with db_factory() as session:
        assert await status_name_for(session, newcomer) == "bomlens-portal/api"


async def test_a_moved_repository_keeps_the_name_when_it_is_free_there(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    async with db_factory() as session:
        name = await status_name_for(session, project)
        await session.commit()
    await write(db_factory, project.id, status_name=name)
    async with db_factory() as session:
        row = await session.get(Project, project.id)
        assert row is not None
        row.git_url = f"git@gitlab.example.com:grp/{uuid.uuid4().hex}.git"
        await session.commit()
        await session.refresh(row)
    # The writer re-reserves on the new repository by itself.
    verdict = await write(db_factory, project.id, status_name=name, commit_sha=SHA256)
    assert verdict.status_name == name
    async with db_factory() as session:
        live = await session.scalar(
            select(GateVerdictStatusName.repository_key).where(
                GateVerdictStatusName.project_id == project.id,
                GateVerdictStatusName.released_at.is_(None),
            )
        )
    assert live == service.reservation_key(row.git_url, project.id)


async def test_the_live_reservation_indexes(db_factory: async_sessionmaker[Any]) -> None:
    url = f"https://github.com/acme/{uuid.uuid4().hex}"
    a = await _project_in_new_team(db_factory, slug="api", git_url=url)
    key = service.reservation_key(url, a.id)
    async with db_factory() as session:
        session.add(
            GateVerdictStatusName(
                project_id=a.id,
                repository_key=key,
                status_name=NAME,
                released_at=datetime.now(tz=UTC),
            )
        )
        session.add(GateVerdictStatusName(project_id=a.id, repository_key=key, status_name=NAME))
        # A released row does not count: one live row per project and name.
        await session.commit()


@pytest.mark.parametrize("refusal", ["missing", "foreign", "taken_head_lock"])
async def test_a_refused_verdict_leaves_no_reservation_or_demotion(
    db_factory: async_sessionmaker[Any],
    project: Project,
    refusal: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if refusal == "taken_head_lock":
        # A head written first, so the refused write would demote it.
        name = f"bomlens-portal/{project.slug}"
        async with db_factory() as session:
            await session.execute(
                sa.insert(GateVerdict).values(
                    project_id=project.id,
                    commit_sha=SHA,
                    status_name=name,
                    checks=[],
                    overall="fail",
                    target_state="failure",
                )
            )
            await session.commit()
        monkeypatch.setattr(service, "HEAD_LOCK_TIMEOUT_SECONDS", 1)
        async with db_factory() as holder, db_factory() as session:
            await service.lock_head(holder, project.id, SHA, name)
            await session.execute(text("SET LOCAL lock_timeout = '3s'"))
            with pytest.raises(sa.exc.DBAPIError, match="lock timeout"):
                await record_verdict(
                    session,
                    project_id=project.id,
                    commit_sha=SHA,
                    status_name=name,
                    checks=CHECKS,
                    overall="fail",
                    target_state="failure",
                )
            # The savepoint took the error: the transaction goes on, with
            # the caller's own lock_timeout.
            assert await _lock_timeout_of(session) == "3s"
            await session.commit()
            await holder.rollback()
        name_value = name
    else:
        name_value = f"bomlens-portal/{project.slug}"
        if refusal == "missing":
            values: dict[str, Any] = {"evidence_scan_id": uuid.uuid4()}
            expected: type[Exception] = EvidenceMissing
        else:
            other = await _other_project(db_factory)
            values = {"evidence_run_ids": [seed_upload(other.id, b"{}", write_file=False)]}
            expected = EvidenceForeign
        async with db_factory() as session:
            with pytest.raises(expected):
                await record_verdict(
                    session,
                    project_id=project.id,
                    commit_sha=SHA,
                    status_name=name_value,
                    checks=CHECKS,
                    overall="pass",
                    target_state="success",
                    **values,
                )
            # The caller catches the refusal and commits anyway.
            await session.commit()
    async with db_factory() as session:
        reserved = await session.scalar(
            select(func.count())
            .select_from(GateVerdictStatusName)
            .where(GateVerdictStatusName.project_id == project.id)
        )
        heads = (
            (
                await session.execute(
                    select(GateVerdict.is_head).where(GateVerdict.project_id == project.id)
                )
            )
            .scalars()
            .all()
        )
    assert reserved == 0
    assert list(heads) == ([True] if refusal == "taken_head_lock" else [])
    assert name_value


async def test_the_size_bound_is_the_one_the_check_measures(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    def payload(size: int) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = [
            {"check_type": "sca", "state": "fail", "reason_codes": ["a", "b"], "note": ""}
        ]
        records[0]["note"] = "x" * (size - service.checks_size(records))
        assert service.checks_size(records) == size
        return records

    verdict = await write(db_factory, project.id, checks=payload(MAX_CHECKS_BYTES))
    async with db_factory() as session:
        stored = await session.scalar(
            text("SELECT octet_length(checks::text) FROM gate_verdicts WHERE id = :id"),
            {"id": verdict.id},
        )
    assert stored == MAX_CHECKS_BYTES
    with pytest.raises(ValueError, match="bytes"):
        await write(db_factory, project.id, checks=payload(MAX_CHECKS_BYTES + 1))
    # Non-ASCII text is counted in UTF-8 bytes on both sides.
    wide = [{"check_type": "sca", "note": "판정" * 10}]
    verdict = await write(db_factory, project.id, checks=wide, commit_sha=SHA256)
    async with db_factory() as session:
        stored = await session.scalar(
            text("SELECT octet_length(checks::text) FROM gate_verdicts WHERE id = :id"),
            {"id": verdict.id},
        )
    assert stored == service.checks_size(wide)


async def test_a_number_postgres_writes_longer_is_measured_as_stored(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    # Python writes 1e+100 in 6 bytes; jsonb writes the 101 digits.
    def payload(size: int) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = [{"check_type": "sca", "score": 1e100, "note": ""}]
        records[0]["note"] = "x" * (size - service.checks_size(records))
        return records

    growth = len("1" + "0" * 100) - len("1e+100")
    near = payload(MAX_CHECKS_BYTES - growth + 1)
    assert service.checks_size(near) <= MAX_CHECKS_BYTES
    async with db_factory() as session:
        assert await service.stored_checks_size(session, near) == MAX_CHECKS_BYTES + 1
    with pytest.raises(ValueError, match="bytes"):
        await write(db_factory, project.id, checks=near)

    exact = payload(MAX_CHECKS_BYTES - growth)
    verdict = await write(db_factory, project.id, checks=exact)
    async with db_factory() as session:
        stored = await session.scalar(
            text("SELECT octet_length(checks::text) FROM gate_verdicts WHERE id = :id"),
            {"id": verdict.id},
        )
    assert stored == MAX_CHECKS_BYTES


async def test_json_postgres_refuses_is_a_value_error_that_spares_the_caller(
    db_factory: async_sessionmaker[Any], project: Project
) -> None:
    async with db_factory() as session:
        with pytest.raises(ValueError, match="Postgres can store"):
            await service.stored_checks_size(session, [{"note": "a\x00b"}])
        assert await session.scalar(text("SELECT 1")) == 1
    with pytest.raises(ValueError):
        await write(db_factory, project.id, checks=[{"check_type": "sca", "n": float("nan")}])


async def test_a_moved_project_keeps_its_suffixed_name_where_it_is_free(
    db_factory: async_sessionmaker[Any],
) -> None:
    old_url = f"https://github.com/acme/{uuid.uuid4().hex}"
    await _project_in_new_team(db_factory, slug="api", git_url=old_url)
    later = await _project_in_new_team(db_factory, slug="api", git_url=old_url)
    suffixed = f"bomlens-portal/api-{later.id.hex[:8]}"
    async with db_factory() as session:
        assert await status_name_for(session, later) == suffixed
        await session.commit()
        row = await session.get(Project, later.id)
        assert row is not None
        row.git_url = f"https://github.com/acme/{uuid.uuid4().hex}"
        await session.commit()
        await session.refresh(row)
        # Alone on the new repository the plain name would do; the name the
        # host already requires is kept instead.
        assert await status_name_for(session, row) == suffixed
