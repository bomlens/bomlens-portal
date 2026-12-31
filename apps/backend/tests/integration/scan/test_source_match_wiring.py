# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The engine task and the switches of the source match, from the queue to the
verdict. The containers and the service are played; everything else is real."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import OperationalError

from core.crypto import encrypt_secret
from core.db import sync_session_scope
from integrations.bomlens import source_match as match_run
from integrations.bomlens.source_match import MatchTarget
from models import Project, Scan
from models.source_match import SourceMatchEvidence, SourceMatchResult, SourceMatchReview
from models.source_match_registration import SourceMatchProject, SourceMatchRegistration
from services import source_match, source_match_pause, source_match_plan
from services.source_match_files import repository_digest
from services.source_match_switch import follow_switch
from tasks import (
    _scan_pipeline,
    scan_container_bomlens,
    scan_source,
    scan_source_bomlens,
    source_match_run,
)
from tests._bomlens_engine import Behaviour, FakeBackend, plan_as_published, write_result
from tests._source_match_settings import one_registration  # noqa: F401 - a fixture
from tests.integration.scan.test_bomlens_engine_pipeline import (
    _engine_env,
    _install,
    _migrate_once,
    _project_id,
)
from tests.integration.scan.test_bomlens_result import _metadata, _seed_running_source_scan

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("one_registration")]
__all__ = ["_engine_env", "_migrate_once"]  # fixtures of the other module

KEY = "k3y-of-the-match-service"
HOST = "match.example.com"


@pytest.fixture
def generation() -> Iterator[int]:
    number = uuid.uuid4().int % 10**9
    yield number
    source_match_pause.record_success(number)


@pytest.fixture(autouse=True)
def checks(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    asked: list[str] = []
    monkeypatch.setattr(source_match_run, "check_service", lambda url, _proxies: asked.append(url))
    monkeypatch.setenv("TRUSTEDOSS_SCAN_BACKEND", "mock")
    return asked


def _register(generation: int) -> None:
    with sync_session_scope() as session:
        session.add(
            SourceMatchRegistration(
                generation=generation,
                url=f"https://{HOST}",
                host=HOST,
                api_key_encrypted=encrypt_secret(KEY),
                agreed_at=datetime.now(UTC),
            )
        )
        session.commit()


def _switch(project_id: uuid.UUID, generation: int, *, on: bool) -> None:
    with sync_session_scope() as session:
        row = session.scalars(
            select(SourceMatchProject).where(SourceMatchProject.project_id == project_id)
        ).one_or_none() or SourceMatchProject(project_id=project_id, generation=generation)
        row.state = "enabled" if on else "excluded"
        row.confirmed_branch = "main"
        session.add(row)
        session.flush()
        for statement in follow_switch(project_id):
            session.execute(statement)
        session.commit()


def _seed(project_id: uuid.UUID | None = None) -> uuid.UUID:
    scan_id = _seed_running_source_scan()
    if project_id is not None:
        with sync_session_scope() as session:
            session.execute(update(Scan).where(Scan.id == scan_id).values(project_id=project_id))
            session.commit()
    return scan_id


def _run(
    monkeypatch: pytest.MonkeyPatch,
    scan_id: uuid.UUID,
    case: str,
    meanwhile: Callable[[], None] = lambda: None,
    during: Callable[[], None] | None = None,
) -> FakeBackend:
    """Run the engine task. ``meanwhile`` happens after the scan has read the
    switches and before the container that could send, ``during`` while that
    container runs: it does not end by itself then."""
    from tasks.scan_source import scan_source_engine_task

    write_plan = plan_as_published("node-ok")

    def planned(*args: Any, **kwargs: Any) -> Any:
        meanwhile()
        return write_plan(*args, **kwargs)

    sending: list[Behaviour] = []
    if during is not None:
        sending.append(Behaviour(hang=True, effect=lambda _run: during()))
    backend = (
        FakeBackend()
        .behave("plan", Behaviour(effect=planned))
        .behave("stage2", *sending, Behaviour(effect=write_result(case)))
    )
    _install(monkeypatch, backend)
    result = scan_source_engine_task.apply(args=[str(scan_id)])
    assert result.successful(), result.traceback
    return backend


def _stored(scan_id: uuid.UUID) -> SourceMatchResult | None:
    with sync_session_scope() as session:
        scan = session.get_one(Scan, scan_id)
        assert scan.status == "succeeded", scan.error_message
        row = session.get(SourceMatchResult, scan_id)
        session.expunge_all()
        return row


def _networks(backend: FakeBackend) -> list[str]:
    return [run.spec.network for run in backend.runs_of("stage2")]


@pytest.mark.parametrize("registered", [False, True])
def test_a_project_nobody_turned_on_is_scanned_as_before(
    monkeypatch: pytest.MonkeyPatch,
    sync_session: Any,
    generation: int,
    checks: list[str],
    registered: bool,
) -> None:
    if registered:
        _register(generation)
    scan_id = _seed()
    backend = _run(monkeypatch, scan_id, "source-ok")
    assert _stored(scan_id) is None
    assert (_networks(backend), checks) == (["none"], [])
    assert "source_match" not in str(_metadata(sync_session, scan_id))
    with sync_session_scope() as session:
        rows = select(SourceMatchEvidence).where(
            SourceMatchEvidence.project_id == _project_id(scan_id)
        )
        assert session.scalars(rows).all() == []


def test_a_project_that_is_on_is_matched(
    monkeypatch: pytest.MonkeyPatch, sync_session: Any, generation: int, checks: list[str]
) -> None:
    _register(generation)
    scan_id = _seed()
    _switch(_project_id(scan_id), generation, on=True)
    backend = _run(monkeypatch, scan_id, "../bomlens-match/matched")
    result = _stored(scan_id)
    assert result is not None
    assert (result.status, result.generation, result.host) == ("verified", generation, HOST)
    assert checks == [f"https://{HOST}"]
    assert _networks(backend) != ["none"]
    record = str(_metadata(sync_session, scan_id))
    assert KEY not in record and HOST not in record


def test_a_match_turned_off_while_the_scan_runs_sends_nothing(
    monkeypatch: pytest.MonkeyPatch, generation: int, checks: list[str]
) -> None:
    _register(generation)
    scan_id = _seed()
    project_id = _project_id(scan_id)
    _switch(project_id, generation, on=True)
    backend = _run(
        monkeypatch,
        scan_id,
        "../bomlens-match/no-source",
        meanwhile=lambda: _switch(project_id, generation, on=False),
    )
    result = _stored(scan_id)
    assert result is not None
    assert (result.status, result.reason) == ("withdrawn", "project_disabled")
    assert (_networks(backend), checks) == (["none"], [])


def _registration(**values: Any) -> None:
    with sync_session_scope() as session:
        session.execute(
            update(SourceMatchRegistration)
            .where(SourceMatchRegistration.deleted_at.is_(None))
            .values(**values)
        )
        session.commit()


@pytest.mark.parametrize(
    ("what", "status", "reason"),
    [
        ("project off", "withdrawn", "project_disabled"),
        ("service off", "withdrawn", "registration_disabled"),
        ("deleted", "withdrawn", "registration_deleted"),
        ("key replaced", "unverified", "precheck_failed"),
        ("database gone", "unverified", "precheck_failed"),
        ("cancel check gone", "unverified", "precheck_failed"),
        ("cancel check silent", "unverified", "precheck_failed"),
    ],
)
def test_a_match_turned_off_while_it_is_made_is_stopped(
    monkeypatch: pytest.MonkeyPatch,
    generation: int,
    request: pytest.FixtureRequest,
    what: str,
    status: str,
    reason: str,
) -> None:
    _register(generation)
    scan_id = _seed()
    project_id = _project_id(scan_id)
    _switch(project_id, generation, on=True)

    def closed(*_args: Any) -> Any:
        raise OperationalError("select", {}, Exception("closed"))

    def during() -> None:
        if what == "project off":
            _switch(project_id, generation, on=False)
        elif what == "service off":
            _registration(enabled=False)
        elif what == "deleted":
            _registration(enabled=False, deleted_at=datetime.now(UTC), api_key_encrypted=None)
        elif what == "key replaced":
            _registration(api_key_encrypted=encrypt_secret("another"), revision=2)
        elif what == "database gone":
            monkeypatch.setattr(source_match_plan, "sync_session_scope", closed)
        elif what == "cancel check gone":
            monkeypatch.setattr(_scan_pipeline, "limit_statements", closed)
        else:
            monkeypatch.setattr(match_run, "WATCH_SECONDS", 0.5)
            monkeypatch.setattr(_scan_pipeline, "limit_statements", lambda *_args: silent.wait(30))

    silent = threading.Event()
    request.addfinalizer(silent.set)
    # The scan after it would find something, were it still matched.
    backend = _run(monkeypatch, scan_id, "source-ok", during=during)
    result = _stored(scan_id)
    assert result is not None
    assert (result.status, result.reason) == (status, reason)
    first, second = _networks(backend)
    assert (first, second) == ("egress", "none")
    # A container that was stopped leaves files behind: none is kept.
    assert len(backend.runs_of("stage1")) == 2
    with source_match_pause._client() as client:
        assert client.keys(f"source_match:{generation}:*") == []


@pytest.mark.parametrize(
    ("how", "reason"),
    [("project", "project_disabled"), ("service", "registration_disabled")],
)
def test_turning_it_off_and_scanning_again_does_not_clear_what_was_found(
    monkeypatch: pytest.MonkeyPatch, generation: int, how: str, reason: str
) -> None:
    _register(generation)
    first = _seed()
    project_id = _project_id(first)
    _switch(project_id, generation, on=True)
    _run(monkeypatch, first, "../bomlens-match/matched")
    with sync_session_scope() as session:
        kept = session.scalars(
            select(SourceMatchEvidence).where(SourceMatchEvidence.project_id == project_id)
        ).one()
        purls = [item["purl"] for item in kept.components]
        assert purls
    if how == "project":
        _switch(project_id, generation, on=False)
    else:
        with sync_session_scope() as session:
            session.execute(
                update(SourceMatchRegistration)
                .where(SourceMatchRegistration.generation == generation)
                .values(enabled=False)
            )
            for statement in follow_switch():
                session.execute(statement)
            session.commit()

    # As often as anybody likes.
    for _ in range(2):
        again = _seed(project_id)
        backend = _run(monkeypatch, again, "source-ok")
        result = _stored(again)
        assert result is not None and result.evidence is not None
        assert (result.status, result.reason, result.host) == ("withdrawn", reason, HOST)
        assert [item["purl"] for item in result.evidence["components"]] == purls
        assert _networks(backend) == ["none"]


@pytest.mark.parametrize(("table", "asks"), [("scans", "cancel"), ("projects", "switch")])
def test_the_queries_while_a_match_runs_end_by_themselves(
    monkeypatch: pytest.MonkeyPatch, generation: int, table: str, asks: str
) -> None:
    _register(generation)
    scan_id = _seed()
    project_id = _project_id(scan_id)
    monkeypatch.setattr(source_match_plan, "QUERY_SECONDS", 1)
    target = MatchTarget(generation=generation, url=f"https://{HOST}")

    def ask() -> Any:
        if asks == "cancel":
            return _scan_pipeline.is_cancelled(scan_id, seconds=1)
        return source_match_plan.withdrawn_reason(project_id, target)

    def limits() -> set[str]:
        """Of every connection the pool has ready."""
        scopes = [sync_session_scope() for _ in range(3)]
        found = {str(scope.__enter__().scalar(text("SHOW statement_timeout"))) for scope in scopes}
        for scope in scopes:
            scope.__exit__(None, None, None)
        return found

    before = limits()
    ask()
    with sync_session_scope() as session:
        # The lock goes by itself, for a query that would wait for it.
        session.execute(text("SET LOCAL idle_in_transaction_session_timeout = '8s'"))
        session.execute(text(f"LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))
        with pytest.raises(OperationalError, match="statement timeout"):
            ask()
    assert limits() == before


def test_the_run_record_has_one_name() -> None:
    names = {
        source_match.ENGINE_RUN,
        scan_source_bomlens.ENGINE_RUN_METADATA_KEY,
        scan_container_bomlens.ENGINE_RUN_METADATA_KEY,
    }
    assert len(names) == 1


def test_a_review_is_of_the_repository_the_scan_started_with(
    monkeypatch: pytest.MonkeyPatch, _engine_env: Any, generation: int
) -> None:
    def address(url: str) -> None:
        with sync_session_scope() as session:
            session.execute(update(Project).where(Project.id == project_id).values(git_url=url))
            session.commit()

    fetch = scan_source._fetch_source
    # Nothing is cloned: without an address it writes its own small source.
    monkeypatch.setattr(
        scan_source, "_fetch_source", lambda **more: fetch(**{**more, "git_url": None})
    )
    scan_id = _seed()
    project_id = _project_id(scan_id)
    _register(generation)
    _switch(project_id, generation, on=True)
    first = "https://git.example.com/a/b"
    address(first)
    _run(
        monkeypatch,
        scan_id,
        "../bomlens-match/matched",
        lambda: address("https://git.example.com/a/other"),
    )
    result = _stored(scan_id)
    assert result is not None and result.status == "verified"
    with sync_session_scope() as session:
        kept = session.scalar(
            select(SourceMatchReview.repository_sha256).where(SourceMatchReview.scan_id == scan_id)
        )
    assert kept == repository_digest(first)
