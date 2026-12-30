# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A scan with a match service, from the pipeline to the stored result.

Nothing registers such a service yet, so the target is handed in. The containers
and the service are played; the database and Redis are real.
"""

from __future__ import annotations

import gzip
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import redis
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from integrations.bomlens.source_match import MatchServiceUnreachable, MatchTarget
from models import Scan, ScanArtifact
from models.source_match import SourceMatchResult
from services import source_match_pause
from tasks import scan_source_bomlens, source_match_run
from tasks._progress import remove_scan_workspace
from tests._bomlens_engine import Behaviour, FakeBackend, plan_as_published, write_result
from tests.integration.scan.test_bomlens_engine_pipeline import (
    GOLDEN_NODE,
    _engine_env,
    _install,
    _migrate_once,
    _project_id,
    _workspace,
)
from tests.integration.scan.test_bomlens_result import _metadata, _seed_running_source_scan

pytestmark = pytest.mark.integration
__all__ = ["_engine_env", "_migrate_once"]  # fixtures of the other module

MATCH = "../bomlens-match"
URL = "https://match.internal.example"
KEY = "k3y-of-the-match-service"


@pytest.fixture
def generation() -> Iterator[int]:
    number = uuid.uuid4().int % 10**9
    yield number
    source_match_pause.record_success(number)


@pytest.fixture
def checks(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The addresses the check before a match was made for."""
    asked: list[str] = []
    monkeypatch.setattr(
        source_match_run, "check_service", lambda url, _proxies: asked.append(url)
    )
    return asked


def _scan(
    monkeypatch: pytest.MonkeyPatch,
    root: Path,
    generation: int,
    *stage2: Behaviour,
    withdrawn: Callable[[], str | None] = lambda: None,
    project_id: uuid.UUID | None = None,
    plan: str = "node-ok",
    **target: Any,
) -> tuple[uuid.UUID, FakeBackend]:
    from tasks.scan_source_bomlens import run_bomlens_pipeline

    backend = (
        FakeBackend()
        .behave("plan", Behaviour(effect=plan_as_published(plan)))
        .behave("stage2", *stage2)
    )
    _install(monkeypatch, backend)
    scan_id = _seed_running_source_scan()
    if project_id is not None:
        with sync_session_scope() as session:
            session.execute(
                update(Scan).where(Scan.id == scan_id).values(project_id=project_id)
            )
            session.commit()
    workspace, project_root = _workspace(root, scan_id, GOLDEN_NODE)
    run_bomlens_pipeline(
        scan_uuid=scan_id,
        project_id=_project_id(scan_id),
        workspace=workspace,
        source_dir=workspace / "source",
        project_root=project_root,
        manifest_inventory=None,
        match_target=MatchTarget(
            **{"generation": generation, "url": URL, "read_key": lambda: KEY, **target}
        ),
        match_withdrawn=withdrawn,
    )
    return scan_id, backend


def _said(
    session: Session, scan_id: uuid.UUID, host: str = "match.internal.example"
) -> tuple[str, str, str | None]:
    session.expire_all()
    scan, result = session.get(Scan, scan_id), session.get(SourceMatchResult, scan_id)
    assert scan is not None and result is not None
    assert result.host == host
    return str(scan.status), result.status, result.reason


def _case(name: str) -> Behaviour:
    return Behaviour(effect=write_result(f"{MATCH}/{name}"))


def _failures(generation: int) -> int:
    with source_match_pause._client() as client:
        return int(client.scard(f"source_match:{generation}:failures"))


def test_a_confirmed_match_is_stored_and_clears_the_failures(
    monkeypatch: pytest.MonkeyPatch,
    _engine_env: Path,
    sync_session: Session,
    generation: int,
    checks: list[str],
) -> None:
    source_match_pause.record_failure(generation, uuid.uuid4())
    scan_id, _ = _scan(monkeypatch, _engine_env, generation, _case("matched"))
    assert _said(sync_session, scan_id) == ("succeeded", "verified", None)
    assert checks == [URL]
    assert _failures(generation) == 0
    record = str(_metadata(sync_session, scan_id))
    assert "source_match" in record
    assert KEY not in record and "match.internal.example" not in record


@pytest.mark.parametrize(
    ("case", "reason", "failures"),
    [
        ("refused", "service_unavailable", 2),
        # Neither says that the service works, nor that it does not.
        ("empty-object", "no_result", 1),
        ("merge-failed", "merge_failed", 1),
    ],
)
def test_what_counts_as_a_failure_of_the_service(
    monkeypatch: pytest.MonkeyPatch,
    _engine_env: Path,
    sync_session: Session,
    generation: int,
    checks: list[str],
    case: str,
    reason: str,
    failures: int,
) -> None:
    source_match_pause.record_failure(generation, uuid.uuid4())
    scan_id, _ = _scan(monkeypatch, _engine_env, generation, _case(case))
    assert _said(sync_session, scan_id) == ("succeeded", "unverified", reason)
    assert _failures(generation) == failures


def test_the_paths_a_match_leaves_behind_are_kept_nowhere(
    monkeypatch: pytest.MonkeyPatch,
    _engine_env: Path,
    sync_session: Session,
    generation: int,
    checks: list[str],
) -> None:
    """``bad_json-*`` and ``vendored.raw`` list the scanned files with their
    hashes. They stay in the engine's folder, which goes with the scan's."""
    scan_id, _ = _scan(monkeypatch, _engine_env, generation, _case("not-json"))
    assert _said(sync_session, scan_id) == ("succeeded", "unverified", "service_unavailable")
    workspace = _engine_env / str(scan_id)

    def left() -> set[Path]:
        return {p for p in _engine_env.rglob("*") if p.is_file() and _lists_files(p)}

    assert {p.name.split("-")[0] for p in left()} == {"bad_json", "demo_1.0.0_vendored_raw.json"}
    assert all(p.is_relative_to(workspace / "bomlens" / "out") for p in left())
    for path in sync_session.scalars(
        select(ScanArtifact.storage_path).where(ScanArtifact.scan_id == scan_id)
    ):
        assert not _lists_files(Path(path)), path
    remove_scan_workspace(scan_id, workspace)
    assert left() == set()


def _lists_files(path: Path) -> bool:
    data = path.read_bytes()
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    return "vendored_raw" in path.name or (b"file=" in data and b"src/single" in data)


def test_a_slow_service_does_not_fail_the_scan(
    monkeypatch: pytest.MonkeyPatch,
    _engine_env: Path,
    sync_session: Session,
    generation: int,
    checks: list[str],
) -> None:
    stages: list[str] = []
    lines: list[str] = []
    advance = scan_source_bomlens._advance
    monkeypatch.setattr(
        scan_source_bomlens,
        "_advance",
        lambda scan, stage: (stages.append(stage), advance(scan, stage))[1],  # type: ignore[func-returns-value]
    )
    # Room for a full stage 2 with the match and another without.
    monkeypatch.setenv("SCAN_SOFT_TIME_LIMIT_SECONDS", "6000")
    monkeypatch.setattr(
        source_match_run, "publish_log", lambda _scan, *, line, **_: lines.append(line)
    )
    scan_id, backend = _scan(
        monkeypatch, _engine_env, generation, Behaviour(hang=True), _case("no-source")
    )
    assert _said(sync_session, scan_id) == ("succeeded", "unverified", "timed_out")
    assert [r.spec.network for r in backend.runs_of("stage2")] == ["egress", "none"]
    # The progress a person sees does not start over, and the log says why.
    assert len(backend.runs_of("stage1")) == 2
    assert stages == ["prep", "cdxgen", "scancode"]
    assert lines == [
        "Source match left out: it would not have finished in the time the scan has."
    ]
    assert _failures(generation) == 1


def test_a_service_that_never_answers_is_paused_with_the_default_limits(
    monkeypatch: pytest.MonkeyPatch,
    _engine_env: Path,
    sync_session: Session,
    generation: int,
    checks: list[str],
) -> None:
    """The check passes, and then every match uses up its time."""
    for name in ("SCAN_SOFT_TIME_LIMIT_SECONDS", "SCAN_BOMLENS_STAGE2_TIMEOUT_SECONDS"):
        monkeypatch.delenv(name, raising=False)
    said = []
    slow = Behaviour(hang=True)
    # The fourth runs once, without the match.
    for runs in ([slow], [slow], [slow], []):
        scan_id, _ = _scan(monkeypatch, _engine_env, generation, *runs, _case("no-source"))
        said.append(_said(sync_session, scan_id)[2])
    assert said == ["timed_out"] * 3 + ["paused_after_failures"]
    assert len(checks) == 3


def test_a_slow_match_with_less_than_its_time_is_not_the_services_failure(
    monkeypatch: pytest.MonkeyPatch,
    _engine_env: Path,
    sync_session: Session,
    generation: int,
    checks: list[str],
) -> None:
    # Leaves less than ten minutes, with nothing known of the project.
    monkeypatch.setenv("SCAN_SOFT_TIME_LIMIT_SECONDS", "2600")
    scan_id, backend = _scan(
        monkeypatch, _engine_env, generation, Behaviour(hang=True), _case("no-source")
    )
    assert _said(sync_session, scan_id) == ("succeeded", "unverified", "timed_out")
    assert [r.spec.network for r in backend.runs_of("stage2")] == ["egress", "none"]
    assert _failures(generation) == 0


@pytest.mark.parametrize(
    ("seconds", "matched", "before"),
    [
        (400, None, 400),
        # With a match: the one before it says more.
        (400, {"attempted": True, "reason": None}, 5),
        # That time is of the run without a match.
        (400, {"attempted": True, "reason": "timed_out"}, 400),
        (400, {"attempted": False, "reason": "precheck_failed"}, 400),
        (None, None, None),
    ],
)
def test_the_last_scan_without_a_match_says_what_stage_2_takes(
    sync_session: Session,
    seconds: int | None,
    matched: dict[str, Any] | None,
    before: int | None,
) -> None:
    project_id = _project_id(_seed_running_source_scan())

    def add(minute: int, status: str, seconds: int | None, match: Any = None) -> None:
        run = {"stage2_seconds": seconds, **({"source_match": match} if match else {})}
        sync_session.add(
            Scan(
                project_id=project_id,
                kind="source",
                status=status,
                progress_percent=100,
                scan_metadata={"scan_engine_run": run},
                created_at=datetime.now(UTC) + timedelta(minutes=minute),
            )
        )

    if seconds is not None:
        add(1, "succeeded", 5)
    add(2, "succeeded", seconds, matched)
    add(3, "failed", 1700)
    sync_session.commit()
    assert source_match_run._expected_seconds(project_id) == before


def test_a_match_that_would_not_finish_is_not_started(
    monkeypatch: pytest.MonkeyPatch,
    _engine_env: Path,
    sync_session: Session,
    generation: int,
    checks: list[str],
) -> None:
    """What the first scan took is what the second is given time by."""
    first, _ = _scan(monkeypatch, _engine_env, generation, _case("matched"))
    assert _metadata(sync_session, first)["scan_engine_run"]["stage2_seconds"] == 0
    monkeypatch.setattr(source_match_run, "_expected_seconds", lambda _project: 1801.0)
    scan_id, backend = _scan(monkeypatch, _engine_env, generation, _case("no-source"))
    assert _said(sync_session, scan_id) == ("succeeded", "unverified", "timed_out")
    assert [r.spec.network for r in backend.runs_of("stage2")] == ["none"]
    assert _failures(generation) == 0


@pytest.mark.parametrize(
    ("target", "network", "host", "why"),
    [
        (
            {"url": "https://user:pw@match.internal.example"},
            "bomlens-egress",
            "",
            "the match service address must not hold a login",
        ),
        (
            {"read_key": None, "secret_name": "match-service"},
            "bomlens-egress",
            "match.internal.example",
            "the match service is registered for another container platform than the engine's",
        ),
        (
            {},
            "",
            "match.internal.example",
            "SCAN_BOMLENS_NETWORK names no network to reach it on",
        ),
    ],
)
def test_a_match_set_up_wrongly_does_not_fail_the_scan(
    monkeypatch: pytest.MonkeyPatch,
    _engine_env: Path,
    sync_session: Session,
    generation: int,
    checks: list[str],
    target: dict[str, Any],
    network: str,
    host: str,
    why: str,
) -> None:
    lines: list[str] = []
    monkeypatch.setattr(
        source_match_run, "publish_log", lambda _scan, *, line, **_: lines.append(line)
    )
    monkeypatch.setenv("SCAN_BOMLENS_NETWORK", network)
    scan_id, backend = _scan(
        monkeypatch,
        _engine_env,
        generation,
        _case("no-source"),
        # Stage 1 needs the network too, so this is about projects without one.
        plan="node-ok" if network else "android-unsupported",
        **target,
    )
    assert _said(sync_session, scan_id, host) == ("succeeded", "unverified", "precheck_failed")
    assert [r.spec.network for r in backend.runs_of("stage2")] == ["none"]
    assert lines == [f"Source match left out: {why}."]
    assert checks == [] and _failures(generation) == 0


def test_no_time_left_is_not_the_services_failure(
    monkeypatch: pytest.MonkeyPatch,
    _engine_env: Path,
    sync_session: Session,
    generation: int,
    checks: list[str],
) -> None:
    monkeypatch.setenv("SCAN_SOFT_TIME_LIMIT_SECONDS", "2000")
    scan_id, backend = _scan(monkeypatch, _engine_env, generation, _case("no-source"))
    assert _said(sync_session, scan_id) == ("succeeded", "unverified", "timed_out")
    assert [r.spec.network for r in backend.runs_of("stage2")] == ["none"]
    assert _failures(generation) == 0


def test_the_time_counts_from_the_start_of_the_scan(sync_session: Session) -> None:
    scan_id = _seed_running_source_scan()
    scan = sync_session.get(Scan, scan_id)
    assert scan is not None
    scan.started_at = datetime.now(UTC) - timedelta(seconds=1000)
    sync_session.commit()
    assert 2590 < source_match_run._seconds_left(scan_id)() <= 2600


@pytest.mark.parametrize("reason", ["project_disabled", "registration_deleted"])
def test_a_match_turned_off_meanwhile_is_not_made(
    monkeypatch: pytest.MonkeyPatch,
    _engine_env: Path,
    sync_session: Session,
    generation: int,
    checks: list[str],
    reason: str,
) -> None:
    scan_id, backend = _scan(
        monkeypatch, _engine_env, generation, _case("no-source"), withdrawn=lambda: reason
    )
    assert _said(sync_session, scan_id) == ("succeeded", "withdrawn", reason)
    assert [r.spec.network for r in backend.runs_of("stage2")] == ["none"]
    assert checks == [] and _failures(generation) == 0


def test_failed_checks_in_three_projects_pause_the_match(
    monkeypatch: pytest.MonkeyPatch,
    _engine_env: Path,
    sync_session: Session,
    generation: int,
) -> None:
    asked: list[str] = []

    def down(url: str, _proxies: Any) -> None:
        asked.append(url)
        raise MatchServiceUnreachable("no answer")

    monkeypatch.setattr(source_match_run, "check_service", down)
    def scan(project_id: uuid.UUID | None = None) -> tuple[uuid.UUID, str | None]:
        scan_id, _ = _scan(
            monkeypatch, _engine_env, generation, _case("no-source"), project_id=project_id
        )
        return _project_id(scan_id), _said(sync_session, scan_id)[2]

    one, reason = scan()
    said = [reason, *(scan(project)[1] for project in (one, one, None, None, None))]
    assert said == ["precheck_failed"] * 5 + ["paused_after_failures"]
    assert len(asked) == 5


# -- the pause itself -------------------------------------------------------------


def test_the_pause_is_for_one_generation_and_ends(generation: int) -> None:
    projects = [uuid.uuid4() for _ in range(3)]
    # One project that keeps failing is one, however often it does.
    for project in (projects[0], projects[1], *[projects[1]] * 5):
        source_match_pause.record_failure(generation, project)
    assert not source_match_pause.is_paused(generation)
    source_match_pause.record_failure(generation, projects[2])
    assert source_match_pause.is_paused(generation)
    assert not source_match_pause.is_paused(generation + 1)

    paused = f"source_match:{generation}:paused"
    with source_match_pause._client() as client:
        assert 1790 < int(client.ttl(paused)) <= 1800
        assert int(client.ttl(f"source_match:{generation}:failures")) > 3600
        # One more failure of a scan already under way does not extend it.
        client.expire(paused, 100)
        source_match_pause.record_failure(generation, uuid.uuid4())
        assert int(client.ttl(paused)) <= 100
        # When it is over, one failure is enough to pause again.
        client.delete(paused)
    source_match_pause.record_failure(generation, projects[0])
    assert source_match_pause.is_paused(generation)
    source_match_pause.record_success(generation)
    assert not source_match_pause.is_paused(generation)


def test_a_redis_that_does_not_answer_pauses_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    def closed() -> Any:
        return redis.Redis(host="127.0.0.1", port=1, socket_connect_timeout=0.2)

    monkeypatch.setattr(source_match_pause, "_client", closed)
    source_match_pause.record_failure(1, uuid.uuid4())
    source_match_pause.record_success(1)
    assert source_match_pause.is_paused(1) is False
