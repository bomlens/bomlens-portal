# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A scan with a match service, from the pipeline to the stored result.

Nothing registers such a service yet, so the target is handed in. The containers
and the service are played; the database and Redis are real.
"""

from __future__ import annotations

import gzip
import hashlib
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import redis
from sqlalchemy import select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from integrations.bomlens.source_match import MatchServiceUnreachable, MatchTarget
from models import Project, Scan, ScanArtifact
from models.source_match import SourceMatchResult, SourceMatchReview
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
    ref: str | None = None,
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
    asked = {"ref": ref} if ref else None
    moved = {"project_id": project_id, "ref": ref, "scan_metadata": asked}
    if values := {name: value for name, value in moved.items() if value is not None}:
        with sync_session_scope() as session:
            session.execute(update(Scan).where(Scan.id == scan_id).values(**values))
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
        git_url="https://x:secret@git.example.com/a/b",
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
    _fail(generation, uuid.uuid4(), uuid.uuid4())
    scan_id, _ = _scan(monkeypatch, _engine_env, generation, _case("matched"))
    assert _said(sync_session, scan_id) == ("succeeded", "verified", None)
    assert checks == [URL]
    assert _failures(generation) == 0
    record = str(_metadata(sync_session, scan_id))
    assert "source_match" in record
    assert KEY not in record and "match.internal.example" not in record
    kept = sync_session.scalars(
        select(SourceMatchReview.repository_sha256).where(SourceMatchReview.scan_id == scan_id)
    ).one()
    assert kept == hashlib.sha256(b"https://git.example.com/a/b").hexdigest()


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
    _fail(generation, uuid.uuid4(), uuid.uuid4())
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
        "Source match left out: it did not finish in its time."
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


@pytest.mark.parametrize("out_of", ["time", "memory"])
def test_a_project_whose_matches_run_out_goes_on_without_for_a_day(
    monkeypatch: pytest.MonkeyPatch,
    _engine_env: Path,
    sync_session: Session,
    generation: int,
    checks: list[str],
    out_of: str,
) -> None:
    """However little time they had, and without a word about the service. Out of
    memory says nothing about it either, with all the time there is."""
    if out_of == "time":
        monkeypatch.setenv("SCAN_SOFT_TIME_LIMIT_SECONDS", "2600")
    lines: list[str] = []
    monkeypatch.setattr(
        source_match_run, "publish_log", lambda _scan, *, line, **_: lines.append(line)
    )
    ended = Behaviour(hang=True) if out_of == "time" else Behaviour(exit_code=137, oom=True)
    project_id, said = None, []
    for runs in ([ended], [ended], [ended], []):
        scan_id, _ = _scan(
            monkeypatch, _engine_env, generation, *runs, _case("no-source"), project_id=project_id
        )
        project_id = _project_id(scan_id)
        said.append(_said(sync_session, scan_id)[2])
    reason = "no_time_left" if out_of == "time" else "no_result"
    assert said == [reason] * 3 + ["paused_after_failures"]
    assert _failures(generation) == 0 and len(checks) == 3
    why = {
        "time": "the scan does not have the time for it",
        "memory": "the engine ran out of memory with it",
    }[out_of]
    paused = (
        "the last matches of this branch or change request, or of several others of the "
        "project, ran out of time or memory, and it is left out for up to a day"
    )
    assert lines == [f"Source match left out: {text}." for text in (why, why, why, paused)]
    # Another project is matched, and another branch of this one.
    scan_id, _ = _scan(monkeypatch, _engine_env, generation, _case("matched"))
    assert _said(sync_session, scan_id)[1] == "verified"
    scan_id, _ = _scan(
        monkeypatch,
        _engine_env,
        generation,
        _case("matched"),
        project_id=project_id,
        ref="refs/pull/7/head",
    )
    assert _said(sync_session, scan_id)[1] == "verified"


@pytest.mark.parametrize("case", ["matched", "refused", "merge-failed"])
def test_a_match_that_ends_in_time_starts_the_count_of_its_place_again(
    monkeypatch: pytest.MonkeyPatch,
    _engine_env: Path,
    sync_session: Session,
    generation: int,
    checks: list[str],
    case: str,
) -> None:
    """Whatever it says. It did not cost a second run."""
    out = Behaviour(exit_code=137, oom=True)
    project_id, said = None, []
    for runs in ([out], [out], [], [out], [out], []):
        last = _case("no-source") if runs else _case(case)
        scan_id, _ = _scan(
            monkeypatch, _engine_env, generation, *runs, last, project_id=project_id
        )
        project_id = _project_id(scan_id)
        said.append(_said(sync_session, scan_id)[2])
    assert "paused_after_failures" not in said
    # What it says of the service counts as before.
    assert _failures(generation) == (case == "refused")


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
    assert _said(sync_session, scan_id) == ("succeeded", "unverified", "no_time_left")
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
    now = _seed_running_source_scan()
    project_id = _project_id(now)

    def add(minute: int, status: str, seconds: int | None, match: Any = None) -> None:
        run = {"stage2_seconds": seconds, **({"source_match": match} if match else {})}
        sync_session.add(
            Scan(
                project_id=project_id,
                kind="source",
                status=status,
                progress_percent=100,
                scan_metadata={"scan_engine_run": run},
                created_at=datetime.now(UTC) - timedelta(minutes=60 - minute),
            )
        )

    if seconds is not None:
        add(1, "succeeded", 5)
    add(2, "succeeded", seconds, matched)
    add(3, "failed", 1700)
    sync_session.commit()
    assert source_match_run._expected_seconds(now) == before


PULL = "refs/pull/7/head"
#: Archives, and refs git has no name for, which need not be the same one.
UPLOAD, UPLOAD_OF_MAIN = {"source_type": "upload"}, {"source_type": "upload", "ref": "main"}
UNREADABLE = {"ref": "a..b"}


def _asked(ref: str | dict[str, str] | None) -> tuple[str | None, dict[str, str]]:
    """``scans.ref`` and the metadata of a scan that asked for ``ref``."""
    metadata = ref if isinstance(ref, dict) else {"ref": ref} if ref else {}
    return None if metadata == UNREADABLE else metadata.get("ref"), dict(metadata)


@pytest.mark.parametrize(
    ("ref", "scans", "expected"),
    [
        # Of a change request: its own time, else that of the default branch.
        (PULL, [("main", 100), (PULL, 200), ("main", 300)], 200),
        (PULL, [("main", 100), ("refs/pull/8/head", 200), ("feature", 300)], 100),
        (PULL, [(None, 100), ("refs/pull/8/head", 200)], 100),
        # Its time says nothing for the default branch, or for another one.
        ("main", [("main", 100), (PULL, 200)], 100),
        ("main", [(PULL, 200), ("feature", 300)], None),
        (None, [("main", 100), (PULL, 200)], 100),
        ("feature", [(PULL, 200)], None),
        # Nor does an archive, whatever ref it names, or the other way round.
        ("main", [("main", 100), (UPLOAD, 200), (UPLOAD_OF_MAIN, 300)], 100),
        (PULL, [("main", 100), (UPLOAD, 200), (UPLOAD_OF_MAIN, 300)], 100),
        (UPLOAD_OF_MAIN, [(UPLOAD_OF_MAIN, 200), ("main", 100)], 200),
        (UNREADABLE, [("main", 100), (UNREADABLE, 200)], 100),
        # However many there are.
        ("main", [("main", 100), *[(PULL, 200)] * 25], 100),
        ("main", [("main", 100), *[(UNREADABLE, 200)] * 25], 100),
        (PULL, [(None, 100), *[(UNREADABLE, 200)] * 25], 100),
        # The newest of them, whether it named the branch or not.
        (PULL, [(None, 100), ("main", 200)], 200),
        (PULL, [("main", 100), (None, 200)], 200),
    ],
)
def test_only_the_same_ref_and_the_default_branch_say_what_stage_2_takes(
    sync_session: Session,
    ref: str | dict[str, str] | None,
    scans: list[tuple[str | dict[str, str] | None, int]],
    expected: int | None,
) -> None:
    now = _seed_running_source_scan()
    scan = sync_session.get_one(Scan, now)

    scan.ref, scan.scan_metadata = _asked(ref)
    for minute, (other, seconds) in enumerate(scans, start=1):
        its_ref, metadata = _asked(other)
        sync_session.add(
            Scan(
                project_id=scan.project_id,
                kind="source",
                status="succeeded",
                progress_percent=100,
                ref=its_ref,
                scan_metadata={**metadata, "scan_engine_run": {"stage2_seconds": seconds}},
                created_at=datetime.now(UTC) - timedelta(minutes=60 - minute),
            )
        )
    sync_session.commit()
    assert source_match_run._expected_seconds(now) == expected


@pytest.mark.parametrize("tip", ["b", None])
def test_a_commit_that_is_not_the_tip_does_not_say_what_stage_2_takes(
    sync_session: Session, tip: str | None
) -> None:
    now = _seed_running_source_scan()
    scan = sync_session.get_one(Scan, now)
    scan.ref, scan.scan_metadata = _asked("main")
    # The scan of a tip, then many of other commits, more than are looked at.
    for minute, (its_tip, seconds) in enumerate([("a", 100), *[(tip, 200)] * 25], start=1):
        sync_session.add(
            Scan(
                project_id=scan.project_id,
                kind="source",
                status="succeeded",
                progress_percent=100,
                ref="main",
                requested_sha="a" * 40,
                scanned_sha="a" * 40,
                ref_tip_sha=its_tip and its_tip * 40,
                scan_metadata={"ref": "main", "scan_engine_run": {"stage2_seconds": seconds}},
                created_at=datetime.now(UTC) - timedelta(minutes=60 - minute),
            )
        )
    sync_session.commit()
    assert source_match_run._expected_seconds(now) == 100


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
    monkeypatch.setattr(source_match_run, "_expected_seconds", lambda _scan: 1801.0)
    scan_id, backend = _scan(monkeypatch, _engine_env, generation, _case("no-source"))
    assert _said(sync_session, scan_id) == ("succeeded", "unverified", "no_time_left")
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
    assert _said(sync_session, scan_id) == ("succeeded", "unverified", "no_time_left")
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


@pytest.mark.parametrize("when", ["before the check", "after the check"])
@pytest.mark.parametrize("off", [True, False])
def test_the_switch_is_read_on_both_sides_of_the_check(
    monkeypatch: pytest.MonkeyPatch,
    _engine_env: Path,
    sync_session: Session,
    generation: int,
    checks: list[str],
    when: str,
    off: bool,
) -> None:
    """Turned off or not to be read, nothing is sent and the scan succeeds."""
    calls: list[int] = []

    def withdrawn() -> str | None:
        calls.append(1)
        if when == "after the check" and len(calls) == 1:
            return None
        if off:
            return "project_disabled"
        raise OperationalError("select", {}, Exception("closed"))

    scan_id, backend = _scan(
        monkeypatch, _engine_env, generation, _case("no-source"), withdrawn=withdrawn
    )
    said = ("withdrawn", "project_disabled") if off else ("unverified", "precheck_failed")
    assert _said(sync_session, scan_id) == ("succeeded", *said)
    assert [r.spec.network for r in backend.runs_of("stage2")] == ["none"]
    assert checks == ([URL] if when == "after the check" else [])
    assert _failures(generation) == 0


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


def _fail(generation: int, project: uuid.UUID, group: uuid.UUID, *, several: bool = True) -> None:
    source_match_pause.record_failure(
        generation, project, group, several_groups=lambda: several
    )


def test_the_pause_is_for_one_generation_and_ends(generation: int) -> None:
    projects, groups = [uuid.uuid4() for _ in range(3)], [uuid.uuid4() for _ in range(2)]

    def three() -> None:
        # One project that keeps failing is one, however often it does.
        for n in (0, 1, 1, 1, 1, 1):
            _fail(generation, projects[n], groups[0])
        assert not source_match_pause.is_paused(generation)
        _fail(generation, projects[2], groups[1])
        assert source_match_pause.is_paused(generation)

    three()
    assert not source_match_pause.is_paused(generation + 1)
    paused = f"source_match:{generation}:paused"
    with source_match_pause._client() as client:
        assert 1790 < int(client.ttl(paused)) <= 1800
        # Failures of scans already under way neither extend it nor count.
        client.expire(paused, 100)
        for _ in range(3):
            _fail(generation, uuid.uuid4(), uuid.uuid4())
        assert int(client.ttl(paused)) <= 100
        assert _failures(generation) == 0
        client.delete(paused)
    # When it is over, it takes as many failures again.
    three()
    source_match_pause.record_success(generation)
    assert not source_match_pause.is_paused(generation)


def test_one_group_does_not_turn_the_match_off_for_the_others(generation: int) -> None:
    group = uuid.uuid4()
    for _ in range(4):
        _fail(generation, uuid.uuid4(), group)
    assert not source_match_pause.is_paused(generation)
    with source_match_pause._client() as client:
        assert int(client.ttl(f"source_match:{generation}:failures")) > 3600
    _fail(generation, uuid.uuid4(), group, several=False)
    assert source_match_pause.is_paused(generation)


def _paused(generation: int, place: str, other_ref_of: uuid.UUID | None = None) -> bool:
    return source_match_pause.is_place_paused(generation, place, other_ref_of=other_ref_of)


def test_many_other_refs_of_a_project_pause_together(generation: int) -> None:
    project = uuid.uuid4()

    def exhaust(times: int) -> None:
        for _ in range(times):
            place = source_match_pause.place_of(project, f"refs/pull/{uuid.uuid4()}", "other_ref")
            source_match_pause.record_exhausted(generation, place, other_ref_of=project)
            # One that ends in between does not start the count again.
            source_match_pause.record_ended(generation, place)
            source_match_pause.record_success(generation)

    main = source_match_pause.place_of(project, "main", "branch")
    for _ in range(2):
        source_match_pause.record_exhausted(generation, main, other_ref_of=None)
    base = f"source_match:{generation}:other_refs:{project}"
    with source_match_pause._client() as client:
        exhaust(1)
        assert 86_000 < int(client.ttl(f"{base}:exhausted")) <= 86_400
        # The day ends when it does, however many there are.
        client.expire(f"{base}:exhausted", 100)
        exhaust(9)
        assert 0 < int(client.ttl(f"{base}:exhausted")) <= 100
        assert not _paused(generation, "new", project)
        exhaust(1)
        assert _paused(generation, "new", project)
        assert 86_000 < int(client.ttl(f"{base}:paused")) <= 86_400
        # Neither the default branch, nor another project, nor a new registration.
        assert not _paused(generation, main)
        assert not _paused(generation, "new", uuid.uuid4())
        assert not _paused(generation + 1, "new", project)
        # Those of scans already under way neither extend it nor count.
        client.expire(f"{base}:paused", 100)
        exhaust(11)
        assert 0 < int(client.ttl(f"{base}:paused")) <= 100
        client.delete(f"{base}:paused")
        exhaust(10)
        assert not _paused(generation, "new", project)


@pytest.mark.parametrize(
    ("ref", "default", "other"),
    [
        (None, None, False),
        ("main", None, False),
        ("trunk", "trunk", False),
        ("main", "trunk", True),
        ("feature", None, True),
        (PULL, None, True),
        ("refs/tags/v1", None, True),
        (UPLOAD_OF_MAIN, None, True),
        (UNREADABLE, None, True),
    ],
)
def test_all_but_the_default_branch_share_the_count_of_the_day(
    sync_session: Session, ref: str | dict[str, str] | None, default: str | None, other: bool
) -> None:
    scan_id = _seed_running_source_scan()
    scan = sync_session.get_one(Scan, scan_id)
    scan.ref, scan.scan_metadata = _asked(ref)
    sync_session.get_one(Project, scan.project_id).default_branch = default
    sync_session.commit()
    place, other_ref_of = source_match_run._place(scan_id)
    assert place is not None
    assert other_ref_of == (scan.project_id if other else None)


@pytest.mark.parametrize("ref", ["main", "feature", None])
@pytest.mark.parametrize(
    ("scanned", "tip", "of_the_ref"),
    [("a", "a", True), ("a", "b", False), ("a", None, False), (None, None, False)],
)
def test_a_commit_that_is_not_the_tip_has_a_place_of_its_own(
    sync_session: Session, ref: str | None, scanned: str | None, tip: str | None, of_the_ref: bool
) -> None:
    scan_id = _seed_running_source_scan()
    scan = sync_session.get_one(Scan, scan_id)
    scan.ref, scan.scan_metadata = _asked(ref)
    sync_session.commit()
    place, other_ref_of = source_match_run._place(scan_id)
    assert (other_ref_of is None) == (ref != "feature")
    scan.requested_sha = "a" * 40
    scan.scanned_sha = scanned and scanned * 40
    scan.ref_tip_sha = tip and tip * 40
    sync_session.commit()
    pinned = source_match_run._place(scan_id)
    if of_the_ref:
        assert pinned == (place, other_ref_of)
    else:
        assert pinned[0] not in (None, place) and pinned[1] == scan.project_id


def test_the_count_of_the_day_leaves_the_match_out_but_on_the_default_branch(
    monkeypatch: pytest.MonkeyPatch,
    _engine_env: Path,
    sync_session: Session,
    generation: int,
    checks: list[str],
) -> None:
    def scan(outcome: Behaviour | None, **values: Any) -> tuple[uuid.UUID, str | None]:
        runs = [outcome] if outcome else []
        scan_id, _ = _scan(
            monkeypatch, _engine_env, generation, *runs, _case("no-source"), **values
        )
        return _project_id(scan_id), _said(sync_session, scan_id)[2]

    out_of_memory = Behaviour(exit_code=137, oom=True)
    monkeypatch.setattr(source_match_pause, "OTHER_REFS_A_DAY", 1)
    project_id, reason = scan(out_of_memory, ref="refs/pull/1/head")
    assert reason == "no_result"
    assert scan(out_of_memory, ref="refs/pull/2/head", project_id=project_id)[1] == "no_result"
    paused = scan(None, ref="refs/pull/3/head", project_id=project_id)[1]
    assert paused == "paused_after_failures"
    for _ in range(2):
        assert scan(out_of_memory, ref="main", project_id=project_id)[1] == "no_result"


def test_a_place_pauses_by_itself(generation: int) -> None:
    project = uuid.uuid4()
    place = source_match_pause.place_of(project, "main", "branch")
    others = [
        source_match_pause.place_of(*key)
        for key in (
            (project, PULL, "other_ref"),
            (project, "main", "upload"),
            (project, None, "branch"),
            (uuid.uuid4(), "main", "branch"),
        )
    ]

    def exhaust(times: int) -> bool:
        for _ in range(times):
            source_match_pause.record_exhausted(generation, place, other_ref_of=None)
        return _paused(generation, place)

    assert not exhaust(2)
    # A match in between starts the count again, of its own place only.
    source_match_pause.record_ended(generation, place)
    assert not exhaust(2)
    for other in others:
        source_match_pause.record_ended(generation, other)
    source_match_pause.record_success(generation)
    assert exhaust(1)
    assert not any(_paused(generation, other) for other in others)
    assert not _paused(generation + 1, place)
    assert not source_match_pause.is_paused(generation)
    base = f"source_match:{generation}:place:{place}"
    with source_match_pause._client() as client:
        assert 86_000 < int(client.ttl(f"{base}:paused")) <= 86_400
        # Those of scans already under way neither extend it nor count.
        client.expire(f"{base}:paused", 100)
        assert exhaust(3)
        source_match_pause.record_ended(generation, place)
        assert 0 < int(client.ttl(f"{base}:paused")) <= 100
        client.delete(f"{base}:paused")
        assert not exhaust(2)
        assert int(client.ttl(f"{base}:exhausted")) > 7 * 86_400


@pytest.mark.parametrize("other_group", [False, True])
def test_which_groups_use_matching_is_read_from_the_results(
    sync_session: Session, generation: int, other_group: bool
) -> None:
    def result(
        scan_id: uuid.UUID, number: int, days: int = 0, status: str = "verified"
    ) -> None:
        sync_session.add(
            SourceMatchResult(
                scan_id=scan_id,
                status=status,
                reason="project_disabled" if status == "withdrawn" else None,
                generation=number,
                host="h.example",
                created_at=datetime.now(UTC) - timedelta(days=days),
            )
        )

    first = _seed_running_source_scan()
    result(first, generation)
    # Neither an older registration nor a match of long ago.
    result(_seed_running_source_scan(), generation + 1)
    result(_seed_running_source_scan(), generation, days=8)
    # Nor a scan that was not matched because matching was turned off.
    result(_seed_running_source_scan(), generation, status="withdrawn")
    if other_group:
        result(_seed_running_source_scan(), generation, days=6)
    scan = sync_session.get_one(Scan, first)
    group_id = sync_session.get_one(Project, scan.project_id).group_id
    projects = [scan.project_id]
    for n in range(2):
        project = Project(group_id=group_id, name=f"p{n}", slug=f"p{n}-{uuid.uuid4().hex[:8]}")
        sync_session.add(project)
        sync_session.flush()
        projects.append(project.id)
    sync_session.commit()
    for project_id in projects:
        source_match_run._record_failure(generation, project_id)
    assert source_match_pause.is_paused(generation) is not other_group


def test_a_database_that_does_not_answer_does_not_fail_the_scan(
    monkeypatch: pytest.MonkeyPatch, generation: int
) -> None:
    def closed() -> Any:
        raise OperationalError("select", {}, Exception("closed"))

    monkeypatch.setattr(source_match_run, "sync_session_scope", closed)
    source_match_run._record_failure(generation, uuid.uuid4())
    assert source_match_run._expected_seconds(uuid.uuid4()) is None
    # Without knowing the time that is left, no match is started.
    assert source_match_run._seconds_left(uuid.uuid4())() == 0
    assert source_match_run._place(uuid.uuid4()) == (None, None)


@pytest.mark.parametrize("value", ["soon", "12", True, -1, None, [1], {"a": 1}, 604_801, 10**400])
def test_a_time_that_is_none_is_not_gone_by(sync_session: Session, value: Any) -> None:
    now = _seed_running_source_scan()
    project_id = _project_id(now)
    sync_session.add(
        Scan(
            project_id=project_id,
            kind="source",
            status="succeeded",
            progress_percent=100,
            scan_metadata={"scan_engine_run": {"stage2_seconds": value}},
        )
    )
    sync_session.commit()
    assert source_match_run._expected_seconds(now) is None


def test_a_redis_that_does_not_answer_pauses_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    def closed() -> Any:
        return redis.Redis(host="127.0.0.1", port=1, socket_connect_timeout=0.2)

    monkeypatch.setattr(source_match_pause, "_client", closed)
    _fail(1, uuid.uuid4(), uuid.uuid4())
    source_match_pause.record_exhausted(1, "place", other_ref_of=uuid.uuid4())
    source_match_pause.record_ended(1, "place")
    source_match_pause.record_success(1)
    assert source_match_pause.is_paused(1) is False
    assert _paused(1, "place", uuid.uuid4()) is False
