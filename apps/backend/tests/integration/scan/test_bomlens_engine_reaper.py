"""The engine-container reaper against real scan rows (security review on #522, M1, N-M1).

The container list is a test double; which scans exist and run comes from the
real database, so the reaper's query is what decides.
"""

from __future__ import annotations

import os
import subprocess
import time
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import structlog
from sqlalchemy.orm import Session

from integrations.bomlens import engine, registry_files
from integrations.bomlens.engine import EngineContainer
from models import Scan
from tasks import bomlens_engine_reaper
from tasks.bomlens_engine_reaper import reap_engine_containers, reclaim_registry_copies
from tests._bomlens_engine import Behaviour, FakeBackend, RootsFolder
from tests.integration.scan.test_bomlens_result import _seed_running_source_scan

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    from tests._db_required import migrate_to_head

    migrate_to_head()


@pytest.fixture(autouse=True)
def _instance(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BOMLENS_PORTAL_INSTANCE_ID", "this-one")


def _set_status(session: Session, scan_id: uuid.UUID, status: str) -> None:
    scan = session.get(Scan, scan_id)
    assert scan is not None
    scan.status = status
    session.commit()


def _c(name: str, scan_id: str | None, deadline: int | None, running: bool = True) -> Any:
    return EngineContainer(
        name=name, scan_id=scan_id, component="engine-stage1", deadline=deadline, running=running
    )


def test_containers_no_running_scan_needs_are_removed(sync_session: Session) -> None:
    now = time.time()
    soon, past = int(now) + 600, int(now) - 1
    running = _seed_running_source_scan()
    cancelled = _seed_running_source_scan()
    _set_status(sync_session, cancelled, "cancelled")
    unknown = uuid.uuid4()
    backend = FakeBackend()
    backend.engine_list = [
        _c("keep", running.hex, soon),
        _c("late", running.hex, past),
        _c("cancelled", cancelled.hex, soon),
        # A scan this database does not know: kept until its deadline ...
        _c("unknown-scan", unknown.hex, soon),
        # ... and removed after it.
        _c("unknown-scan-late", unknown.hex, past),
        _c("no-labels", None, None),
        _c("no-deadline", running.hex, None),
        _c("bad-scan-label", "not-a-uuid", past),
    ]

    counts = reap_engine_containers(backend, now=now)

    assert sorted(backend.removed_engine) == sorted(
        ["late", "cancelled", "unknown-scan-late", "no-labels", "no-deadline", "bad-scan-label"]
    )
    assert counts == {"seen": 8, "removed": 6}


def test_a_container_the_backend_will_not_remove_is_not_counted(
    sync_session: Session,
) -> None:
    """The backend refuses a name outside its scope and says so."""
    cancelled = _seed_running_source_scan()
    _set_status(sync_session, cancelled, "cancelled")
    backend = FakeBackend()
    backend.engine_list = [_c("cancelled", cancelled.hex, int(time.time()) + 600)]
    backend.remove_engine_container = lambda name: False  # type: ignore[method-assign]

    assert reap_engine_containers(backend) == {"seen": 1, "removed": 0}


def test_the_listing_is_narrowed_to_this_installation() -> None:
    """The backend's own scope is the instance label too; asking for it by
    name keeps the reaper from ever seeing another installation's containers."""
    backend = FakeBackend()

    assert reap_engine_containers(backend) == {"seen": 0, "removed": 0}
    assert backend.listed_labels == [{"bomlens_portal.instance": "this-one"}]


def test_containers_of_the_release_before_the_rename_are_reaped_in_their_own_scope(
    sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """0.26 labelled engine containers ``trusca.instance``. After the upgrade the
    reaper builds one backend per label (on Docker the backend's own options are
    its scope) and lists each with its own label, so a container the stopped
    0.26 worker left behind is still removed."""
    cancelled = _seed_running_source_scan()
    _set_status(sync_session, cancelled, "cancelled")
    soon = int(time.time()) + 600
    built: dict[str, FakeBackend] = {}

    def backend_for(label: str = "bomlens_portal.instance") -> FakeBackend:
        built[label] = FakeBackend()
        if label == "trusca.instance":
            built[label].engine_list = [_c("left-by-0.26", cancelled.hex, soon)]
        else:
            built[label].engine_list = [_c("current", cancelled.hex, soon)]
        return built[label]

    monkeypatch.setattr(engine, "engine_backend", backend_for)

    assert reap_engine_containers() == {"seen": 2, "removed": 2}
    assert set(built) == {"bomlens_portal.instance", "trusca.instance"}
    assert built["bomlens_portal.instance"].listed_labels == [
        {"bomlens_portal.instance": "this-one"}
    ]
    assert built["trusca.instance"].listed_labels == [{"trusca.instance": "this-one"}]
    assert built["bomlens_portal.instance"].removed_engine == ["current"]
    assert built["trusca.instance"].removed_engine == ["left-by-0.26"]


def test_a_container_in_both_scopes_is_handled_once(sync_session: Session) -> None:
    cancelled = _seed_running_source_scan()
    _set_status(sync_session, cancelled, "cancelled")
    both = [_c("both", cancelled.hex, int(time.time()) + 600)]
    current, legacy = FakeBackend(), FakeBackend()
    current.engine_list = list(both)
    legacy.engine_list = list(both)

    assert reap_engine_containers(current, legacy_backend=legacy) == {"seen": 1, "removed": 1}
    assert legacy.listed_labels == [{"trusca.instance": "this-one"}]
    assert legacy.removed_engine == []


def test_a_legacy_listing_failure_does_not_stop_the_current_scope(
    sync_session: Session,
) -> None:
    class Broken(FakeBackend):
        def list_engine_containers(self, labels: Any = None) -> list[Any]:
            raise RuntimeError("cannot list")

    cancelled = _seed_running_source_scan()
    _set_status(sync_session, cancelled, "cancelled")
    current = FakeBackend()
    current.engine_list = [_c("current", cancelled.hex, int(time.time()) + 600)]

    assert reap_engine_containers(current, legacy_backend=Broken()) == {
        "seen": 1,
        "removed": 1,
    }


def test_a_listing_failure_removes_nothing() -> None:
    class Broken(FakeBackend):
        def list_engine_containers(self, labels: Any = None) -> list[Any]:
            raise RuntimeError("cannot list")

    backend = Broken()
    assert reap_engine_containers(backend) == {"seen": 0, "removed": 0}
    assert backend.removed_engine == []


def test_containers_of_the_runner_before_the_package_are_removed_by_label(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []

    def fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        out = "abc\ndef\n" if argv[1] == "ps" else ""
        return subprocess.CompletedProcess(argv, 0, out, "")

    monkeypatch.setattr("tasks.bomlens_engine_reaper.subprocess.run", fake_run)

    assert bomlens_engine_reaper.remove_legacy_containers() == 2

    listing, *removals = calls
    assert "label=trusca.role=bomlens-engine" in listing
    assert "label=trusca.instance=this-one" in listing
    assert [r[-1] for r in removals] == ["abc", "def"]
    assert all(r[:3] == ["docker", "rm", "--force"] for r in removals)


def test_a_daemon_that_cannot_be_asked_leaves_the_legacy_containers_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refused(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 1, "", "cannot connect")

    monkeypatch.setattr("tasks.bomlens_engine_reaper.subprocess.run", refused)
    assert bomlens_engine_reaper.remove_legacy_containers() == 0

    def missing(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("docker")

    monkeypatch.setattr("tasks.bomlens_engine_reaper.subprocess.run", missing)
    assert bomlens_engine_reaper.remove_legacy_containers() == 0


def test_a_container_that_will_not_go_does_not_stop_the_others(sync_session: Session) -> None:
    cancelled = _seed_running_source_scan()
    _set_status(sync_session, cancelled, "cancelled")
    soon = int(time.time()) + 600

    class Stuck(FakeBackend):
        def remove_engine_container(self, name: str) -> bool:
            if name == "stuck":
                raise RuntimeError("still running")
            return super().remove_engine_container(name)

    backend = Stuck()
    backend.engine_list = [_c("stuck", cancelled.hex, soon), _c("next", cancelled.hex, soon)]
    with structlog.testing.capture_logs() as logs:
        assert reap_engine_containers(backend) == {"seen": 2, "removed": 1}
    assert backend.removed_engine == ["next"]
    warned = [e for e in logs if e["event"] == "bomlens_reaper_remove_failed"]
    assert [(e["log_level"], e["container"]) for e in warned] == [("warning", "stuck")]


# ---------------------------------------------------------------------------
# Registry file copies a killed worker left
# ---------------------------------------------------------------------------


@pytest.fixture
def workspace(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    return tmp_path


def _copies(workspace: Path, scan_id: uuid.UUID) -> Path:
    folder = workspace / str(scan_id) / registry_files.COPY_DIR_NAME
    folder.mkdir(parents=True)
    (folder / "settings.xml").write_text("x")
    (folder.parent / "bomlens" / "tmp-1-stage1").mkdir(parents=True)
    return folder


def _end(session: Session, scan_id: uuid.UUID, status: str, ago: timedelta) -> None:
    scan = session.get(Scan, scan_id)
    assert scan is not None
    scan.status = status
    scan.completed_at = datetime.now(UTC) - ago
    session.commit()


_LONG_AGO = timedelta(hours=1)


@pytest.mark.parametrize("status", ["succeeded", "failed", "cancelled"])
def test_the_copies_of_an_ended_scan_are_removed(
    workspace: Path, sync_session: Session, status: str
) -> None:
    scan_id = _seed_running_source_scan()
    _end(sync_session, scan_id, status, _LONG_AGO)
    folder = _copies(workspace, scan_id)
    assert reclaim_registry_copies(FakeBackend()) == 1
    assert not folder.exists()
    assert not (folder.parent / "bomlens" / "tmp-1-stage1").exists()
    assert folder.parent.is_dir()


@pytest.mark.parametrize("status", ["queued", "running"])
def test_the_copies_of_a_scan_that_has_not_ended_stay_however_old(
    workspace: Path, sync_session: Session, status: str
) -> None:
    scan_id = _seed_running_source_scan()
    # An end time without a final state decides nothing.
    _end(sync_session, scan_id, status, timedelta(days=30))
    folder = _copies(workspace, scan_id)
    assert reclaim_registry_copies(FakeBackend()) == 0
    assert folder.is_dir()


def test_a_scan_that_just_ended_may_still_start_its_restore_run(
    workspace: Path, sync_session: Session
) -> None:
    scan_id = _seed_running_source_scan()
    _end(sync_session, scan_id, "cancelled", timedelta(seconds=30))
    folder = _copies(workspace, scan_id)
    assert reclaim_registry_copies(FakeBackend()) == 0
    assert folder.is_dir()


def test_a_scan_with_a_container_left_keeps_its_copies(
    workspace: Path, sync_session: Session
) -> None:
    mine, other = _seed_running_source_scan(), _seed_running_source_scan()
    kept, removed = _copies(workspace, mine), _copies(workspace, other)
    for scan_id in (mine, other):
        _end(sync_session, scan_id, "cancelled", _LONG_AGO)
    backend = FakeBackend()
    # An exited container counts: the restore run comes after it.
    backend.engine_list = [_c("restore", mine.hex, int(time.time()) + 600, running=False)]
    assert reclaim_registry_copies(backend) == 1
    assert kept.is_dir() and not removed.exists()


def test_nothing_is_removed_when_what_runs_is_not_known(
    workspace: Path, sync_session: Session
) -> None:
    class Broken(FakeBackend):
        def list_engine_containers(self, labels: Any = None) -> list[Any]:
            raise RuntimeError("cannot list")

    scan_id = _seed_running_source_scan()
    _end(sync_session, scan_id, "failed", _LONG_AGO)
    folder = _copies(workspace, scan_id)
    with structlog.testing.capture_logs() as logs:
        assert reclaim_registry_copies(Broken()) == 0
    assert [e["event"] for e in logs] == ["bomlens_registry_copies_not_checked"]

    unlabelled = FakeBackend()
    unlabelled.engine_list = [_c("whose", None, None)]
    assert reclaim_registry_copies(unlabelled) == 0
    assert folder.is_dir()


@pytest.fixture
def docker_settings(monkeypatch: pytest.MonkeyPatch, workspace: Path) -> None:
    monkeypatch.setenv("SCAN_ENGINE_BACKEND", "docker")
    monkeypatch.setenv("SCAN_DOCKER_VOLUME_STRATEGY", "named")
    monkeypatch.setenv("SCAN_WORKSPACE_VOLUME", "trustedoss_workspace")
    monkeypatch.setenv("SCAN_WORKSPACE_MOUNT", str(workspace))
    monkeypatch.setenv("SCAN_TRIVY_CACHE_VOLUME", "trustedoss_trivy")


def _killed_stage1(monkeypatch: pytest.MonkeyPatch, folder: Path) -> RootsFolder:
    """A login in a folder of root's, which the worker cannot empty."""
    home = folder.parent / "bomlens" / "tmp-1-stage1" / "sbomhome"
    home.mkdir()
    (home / "gradle.properties").write_text("x")
    # Copied when the scan started, so before it ended.
    os.utime(folder, (time.time() - 2 * 3600,) * 2)
    return RootsFolder(monkeypatch, home)


not_as_root = pytest.mark.skipif(os.geteuid() == 0, reason="root can remove everything")


@not_as_root
def test_what_a_killed_container_left_is_handed_over_and_removed(
    workspace: Path,
    sync_session: Session,
    docker_settings: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan_id = _seed_running_source_scan()
    _end(sync_session, scan_id, "failed", _LONG_AGO)
    folder = _copies(workspace, scan_id)
    home = _killed_stage1(monkeypatch, folder)
    backend = FakeBackend(workspace=workspace)

    def chown(run: Any) -> None:
        assert run.host("/w/engine") == folder.parent / "bomlens"
        home.hand_over()

    backend.behave("chown", Behaviour(effect=chown))
    assert reclaim_registry_copies(backend) == 1
    assert len(backend.runs) == 1
    assert not folder.exists() and not home.folder.exists()


@not_as_root
@pytest.mark.parametrize("how", ["exit", "stuck"])
def test_a_scan_that_cannot_be_cleaned_is_found_again_and_does_not_stop_the_others(
    workspace: Path,
    sync_session: Session,
    docker_settings: None,
    monkeypatch: pytest.MonkeyPatch,
    how: str,
) -> None:
    # The one that fails is looked at first.
    bad, good = sorted((_seed_running_source_scan(), _seed_running_source_scan()))
    folders = {scan_id: _copies(workspace, scan_id) for scan_id in (bad, good)}
    for scan_id in folders:
        _end(sync_session, scan_id, "failed", _LONG_AGO)
    home = _killed_stage1(monkeypatch, folders[bad])
    backend = FakeBackend(workspace=workspace)
    backend.behave("chown", Behaviour(exit_code=1, stuck=how == "stuck"))
    with structlog.testing.capture_logs() as logs:
        assert reclaim_registry_copies(backend) == 1
    assert folders[bad].is_dir() and not folders[good].exists()
    events = [e["event"] for e in logs]
    assert events.count("bomlens_registry_copies_reclaimed") == 1
    assert ("bomlens_registry_copies_not_handed_over" in events) is (how == "stuck")

    backend.behave("chown", Behaviour(effect=lambda _run: home.hand_over()))
    later = datetime.now(UTC) + timedelta(days=1)
    assert reclaim_registry_copies(backend, now=later) == 1
    assert not folders[bad].exists() and not home.folder.exists()


@not_as_root
def test_a_folder_its_owner_cannot_write_to_needs_no_container(
    workspace: Path, sync_session: Session, docker_settings: None
) -> None:
    scan_id = _seed_running_source_scan()
    _end(sync_session, scan_id, "failed", _LONG_AGO)
    folder = _copies(workspace, scan_id)
    module = folder.parent / "bomlens" / "tmp-1-stage1" / "mod"
    module.mkdir()
    (module / "go.mod").write_text("x")
    module.chmod(0o555)
    backend = FakeBackend(workspace=workspace)
    assert reclaim_registry_copies(backend) == 1
    assert backend.runs == [] and not folder.exists()


@not_as_root
@pytest.mark.parametrize("known", [True, False])
def test_a_scan_that_stays_gets_containers_ever_further_apart(
    workspace: Path,
    sync_session: Session,
    docker_settings: None,
    monkeypatch: pytest.MonkeyPatch,
    known: bool,
) -> None:
    start = datetime.now(UTC)
    if known:
        scan_id = _seed_running_source_scan()
        _end(sync_session, scan_id, "failed", timedelta(0))
    else:
        scan_id = uuid.uuid4()
    folder = _copies(workspace, scan_id)
    _killed_stage1(monkeypatch, folder)
    backend = FakeBackend(workspace=workspace)
    backend.behave("chown", Behaviour(exit_code=1))
    started: list[int] = []
    with structlog.testing.capture_logs() as logs:
        for minute in range(0, 5 * 24 * 60, 5):
            before = len(backend.runs)
            reclaim_registry_copies(backend, now=start + timedelta(minutes=minute))
            started += [minute] * (len(backend.runs) - before)
    waits = [b - a for a, b in zip(started, started[1:], strict=False)]
    assert 6 <= len(started) <= 14
    assert waits == sorted(waits) and waits[0] < 60
    # Never further apart than a day, so it is not given up.
    assert waits[-1] == 24 * 60
    # Each look says so all the same.
    said = [e for e in logs if e["event"] == "bomlens_registry_files_left_behind"]
    assert len(said) > 5 * len(started)


@not_as_root
def test_an_attempt_in_the_future_does_not_stop_the_next(
    workspace: Path,
    sync_session: Session,
    docker_settings: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan_id = _seed_running_source_scan()
    _end(sync_session, scan_id, "failed", _LONG_AGO)
    folder = _copies(workspace, scan_id)
    home = _killed_stage1(monkeypatch, folder)
    os.utime(folder, (time.time() + 10**7,) * 2)
    backend = FakeBackend(workspace=workspace)
    backend.behave("chown", Behaviour(effect=lambda _run: home.hand_over()))
    assert reclaim_registry_copies(backend) == 1


def test_a_container_that_hands_files_over_is_kept_until_its_deadline(
    sync_session: Session,
) -> None:
    ended = _seed_running_source_scan()
    _set_status(sync_session, ended, "failed")
    now = int(time.time())
    backend = FakeBackend()
    backend.engine_list = [
        replace(_c("working", ended.hex, now + 300), component="engine-chown"),
        replace(_c("late", ended.hex, now - 1), component="engine-chown"),
        _c("stage1", ended.hex, now + 300),
    ]
    reap_engine_containers(backend)
    assert sorted(backend.removed_engine) == ["late", "stage1"]


@not_as_root
def test_nothing_is_handed_over_while_a_container_of_the_scan_is_left(
    workspace: Path,
    sync_session: Session,
    docker_settings: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan_id = _seed_running_source_scan()
    _end(sync_session, scan_id, "failed", _LONG_AGO)
    home = _killed_stage1(monkeypatch, _copies(workspace, scan_id))
    backend = FakeBackend(workspace=workspace)
    backend.engine_list = [_c("stage1", scan_id.hex, int(time.time()) + 600)]
    assert reclaim_registry_copies(backend) == 0
    assert backend.runs == [] and home.folder.is_dir()


def test_an_old_copy_of_a_scan_this_database_does_not_know_is_removed(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("WORKSPACE_ORPHAN_MAX_AGE_SECONDS", "900")
    young, old = (_copies(workspace, uuid.uuid4()) for _ in range(2))
    for folder, age in ((young, 1700), (old, 1900)):
        os.utime(folder, (time.time() - age,) * 2)
    assert reclaim_registry_copies(FakeBackend()) == 1
    assert young.is_dir() and not old.exists()


def test_a_scan_this_database_does_not_know_and_other_folders_are_left(workspace: Path) -> None:
    unknown = _copies(workspace, uuid.uuid4())
    named = workspace / "not-a-scan" / registry_files.COPY_DIR_NAME
    named.mkdir(parents=True)
    assert reclaim_registry_copies(FakeBackend()) == 0
    assert unknown.is_dir() and named.is_dir()


def test_the_reaper_task_reclaims_the_copies(
    workspace: Path, sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_id = _seed_running_source_scan()
    _end(sync_session, scan_id, "failed", _LONG_AGO)
    folder = _copies(workspace, scan_id)
    monkeypatch.setattr(engine, "engine_backend", lambda *_a, **_k: FakeBackend())
    monkeypatch.setattr(bomlens_engine_reaper, "remove_legacy_containers", lambda: 0)
    result = bomlens_engine_reaper.bomlens_engine_reaper_task.run()
    assert result["registry_copies_removed"] == 1
    assert not folder.exists()
