"""
Unit tests for ``tasks.scan_source_cleaner`` — G3.1.

The task's value is its *filesystem* retention decision: which preserved
``<scan_id>.tar.gz`` files survive (latest-succeeded-per-project) and which are
swept. We isolate that from DB plumbing by patching the three DB-reading helpers
(``_project_exists`` / ``_latest_scan_id`` / ``_active_scan_ids``) — the same
isolation style ``test_source_archive_cleaner`` uses.

Cases:
  - the project's ``latest_scan_id`` tarball is KEPT; older ones are swept;
  - a tarball referenced by a non-terminal (queued/running) scan is protected
    even if it is not the latest;
  - when ``latest_scan_id`` has no tarball on disk (latest scan failed/running),
    the newest-mtime tarball is kept as a fallback (no data loss);
  - an orphaned project (no longer exists) has every tarball reclaimed;
  - a non-UUID project dir / non-.tar.gz file is left strictly alone;
  - an emptied project dir is removed.
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import structlog

from services.source_preservation_service import (
    scan_source_tarball_path,
    scan_sources_dir_for_project,
)


@pytest.fixture(autouse=True)
def _workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    return tmp_path


def _write_tarball(
    project_id: uuid.UUID, scan_id: uuid.UUID, *, age_seconds: float = 0.0
) -> Path:
    path = scan_source_tarball_path(project_id, scan_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\x1f\x8b" + b"\x00" * 64)  # gzip magic + filler
    if age_seconds:
        old = time.time() - age_seconds
        os.utime(path, (old, old))
    return path


def _run(
    monkeypatch: pytest.MonkeyPatch,
    *,
    exists: bool,
    latest: str | None,
    active: set[str],
    default_branch: str | None = None,
) -> dict[str, Any]:
    """Invoke the task with the three DB helpers stubbed."""
    from tasks import scan_source_cleaner as mod

    monkeypatch.setattr(mod, "_project_exists", lambda _s, _p: exists)
    monkeypatch.setattr(mod, "_latest_scan_id", lambda _s, _p: latest)
    monkeypatch.setattr(mod, "_active_scan_ids", lambda _s, _p: set(active))
    monkeypatch.setattr(mod, "_default_branch_scan_id", lambda _s, _p: default_branch)

    @contextmanager
    def _fake_scope():  # type: ignore[no-untyped-def]
        yield object()

    monkeypatch.setattr(mod, "sync_session_scope", _fake_scope)
    result: dict[str, Any] = mod.scan_source_cleaner_task()
    return result


def test_latest_kept_others_swept(
    _workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid = uuid.uuid4()
    latest = uuid.uuid4()
    old = uuid.uuid4()
    latest_path = _write_tarball(pid, latest, age_seconds=10)
    old_path = _write_tarball(pid, old, age_seconds=99999)

    result = _run(monkeypatch, exists=True, latest=str(latest), active=set())

    assert latest_path.exists()
    assert not old_path.exists()
    assert result["deleted"] == 1
    assert result["reclaimed_bytes"] > 0


@pytest.mark.parametrize("latest_on_disk", [True, False])
@pytest.mark.parametrize("fits", [True, False])
def test_the_default_branch_archive_is_kept_while_both_fit(
    _workspace: Path, monkeypatch: pytest.MonkeyPatch, fits: bool, latest_on_disk: bool
) -> None:
    """Over the ceiling a third archive could not be written, so the second one
    goes and the project is where it was before."""
    pid = uuid.uuid4()
    latest, main, branch, old = (uuid.uuid4() for _ in range(4))
    kept = _write_tarball(pid, latest if latest_on_disk else branch, age_seconds=10)
    main_path = _write_tarball(pid, main, age_seconds=5000)
    old_path = _write_tarball(pid, old, age_seconds=9000)
    both = kept.stat().st_size + main_path.stat().st_size
    monkeypatch.setenv("SCAN_SOURCE_PROJECT_QUOTA_BYTES", str(both + 1 if fits else both))

    _run(
        monkeypatch, exists=True, latest=str(latest), active=set(), default_branch=str(main)
    )

    assert (kept.exists(), main_path.exists(), old_path.exists()) == (True, fits, False)


def test_active_scan_tarball_protected_even_if_not_latest(
    _workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid = uuid.uuid4()
    latest = uuid.uuid4()
    running = uuid.uuid4()  # a queued/running scan's tarball, not the latest
    latest_path = _write_tarball(pid, latest, age_seconds=10)
    running_path = _write_tarball(pid, running, age_seconds=99999)

    result = _run(
        monkeypatch, exists=True, latest=str(latest), active={str(running)}
    )

    assert latest_path.exists()
    assert running_path.exists()  # protected by the active-scan reference
    assert result["deleted"] == 0


def test_latest_without_tarball_keeps_newest_fallback(
    _workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """latest_scan_id (a failed/running scan) has no file → keep newest tarball."""
    pid = uuid.uuid4()
    failed_latest = uuid.uuid4()  # no tarball was ever written for this one
    newer_good = uuid.uuid4()
    older_good = uuid.uuid4()
    newer_path = _write_tarball(pid, newer_good, age_seconds=100)
    older_path = _write_tarball(pid, older_good, age_seconds=99999)

    result = _run(
        monkeypatch, exists=True, latest=str(failed_latest), active=set()
    )

    assert newer_path.exists()  # newest preserved tarball is the fallback keep
    assert not older_path.exists()
    assert result["deleted"] == 1


def test_orphaned_project_all_reclaimed(
    _workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid = uuid.uuid4()
    a = _write_tarball(pid, uuid.uuid4(), age_seconds=10)
    b = _write_tarball(pid, uuid.uuid4(), age_seconds=20)

    result = _run(monkeypatch, exists=False, latest=None, active=set())

    assert not a.exists()
    assert not b.exists()
    assert result["deleted"] == 2
    # The emptied project dir is removed too.
    assert not scan_sources_dir_for_project(pid).exists()


def test_non_tarball_file_is_never_touched(
    _workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid = uuid.uuid4()
    sources_dir = scan_sources_dir_for_project(pid)
    sources_dir.mkdir(parents=True, exist_ok=True)
    note = sources_dir / "README.txt"
    note.write_bytes(b"keep me")

    result = _run(monkeypatch, exists=True, latest=None, active=set())

    assert note.exists()  # not a *.tar.gz — out of scope
    assert result["scanned"] == 0


def test_non_uuid_tarball_stem_is_kept(
    _workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A *.tar.gz whose stem is not a UUID is not ours — never deleted."""
    pid = uuid.uuid4()
    sources_dir = scan_sources_dir_for_project(pid)
    sources_dir.mkdir(parents=True, exist_ok=True)
    rogue = sources_dir / "not-a-uuid.tar.gz"
    rogue.write_bytes(b"\x1f\x8b\x00")

    result = _run(monkeypatch, exists=True, latest=None, active=set())

    assert rogue.exists()
    assert result["deleted"] == 0


@pytest.mark.parametrize("bad_name", ["not-a-uuid", "..", "etc", "0xdeadbeef", "  "])
def test_non_uuid_project_dir_is_ignored(
    _workspace: Path, monkeypatch: pytest.MonkeyPatch, bad_name: str
) -> None:
    from tasks import scan_source_cleaner as mod

    sources_root = Path(_workspace) / "scan-sources"
    rogue = sources_root / bad_name
    rogue.mkdir(parents=True, exist_ok=True)
    (rogue / "x.tar.gz").write_bytes(b"\x1f\x8b\x00")

    def _boom(*_a, **_k):  # type: ignore[no-untyped-def]
        raise AssertionError("DB helper called for a non-UUID project dir")

    monkeypatch.setattr(mod, "_project_exists", _boom)
    monkeypatch.setattr(mod, "_latest_scan_id", _boom)
    monkeypatch.setattr(mod, "_active_scan_ids", _boom)

    @contextmanager
    def _fake_scope():  # type: ignore[no-untyped-def]
        yield object()

    monkeypatch.setattr(mod, "sync_session_scope", _fake_scope)

    result = mod.scan_source_cleaner_task()
    assert (rogue / "x.tar.gz").exists()
    assert result["scanned"] == 0


def test_no_sources_root_is_a_noop(
    _workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _run(monkeypatch, exists=True, latest=None, active=set())
    assert result == {"scanned": 0, "deleted": 0, "reclaimed_bytes": 0}


# ---------------------------------------------------------------------------
# SCAN_SOURCE_RETENTION=none. This sweep is the only thing that reclaims what
# an earlier policy wrote. Preservation stops on the next scan, but a corpus
# already on disk stays there until something deletes it, and the reason to
# turn the policy off is usually that the volume is full.
# ---------------------------------------------------------------------------


def test_retention_none_reclaims_even_the_latest(
    _workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The tarball ``latest`` would protect is swept too."""
    monkeypatch.setenv("SCAN_SOURCE_RETENTION", "none")
    pid = uuid.uuid4()
    latest = uuid.uuid4()
    older = uuid.uuid4()
    latest_path = _write_tarball(pid, latest, age_seconds=10)
    older_path = _write_tarball(pid, older, age_seconds=99999)

    result = _run(monkeypatch, exists=True, latest=str(latest), active=set())

    assert not latest_path.exists()
    assert not older_path.exists()
    assert result["deleted"] == 2


def test_retention_none_still_protects_a_running_scan(
    _workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A queued or running scan's tarball survives the switch.

    Its preservation stage may have published under the previous setting and
    the scan may still be reading it. These drain within one scan, so the next
    sweep takes them; deleting under a live scan buys six hours of disk at the
    cost of a failure that looks like corruption.
    """
    monkeypatch.setenv("SCAN_SOURCE_RETENTION", "none")
    pid = uuid.uuid4()
    running = uuid.uuid4()
    finished = uuid.uuid4()
    running_path = _write_tarball(pid, running)
    finished_path = _write_tarball(pid, finished)

    result = _run(
        monkeypatch, exists=True, latest=str(finished), active={str(running)}
    )

    assert running_path.exists()
    assert not finished_path.exists()
    assert result["deleted"] == 1


def test_sbom_only_keeps_the_same_one_per_project_shape(
    _workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``sbom-only`` changes what a tarball holds, not how many are kept.

    Pinned because the sweep reads the policy and could plausibly be written to
    treat every non-default value the same way.
    """
    monkeypatch.setenv("SCAN_SOURCE_RETENTION", "sbom-only")
    pid = uuid.uuid4()
    latest = uuid.uuid4()
    old = uuid.uuid4()
    latest_path = _write_tarball(pid, latest, age_seconds=10)
    old_path = _write_tarball(pid, old, age_seconds=99999)

    result = _run(monkeypatch, exists=True, latest=str(latest), active=set())

    assert latest_path.exists()
    assert not old_path.exists()
    assert result["deleted"] == 1


def test_a_cut_short_copy_goes_even_when_its_scan_is_served(
    _workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A re-run of the scan succeeded; the first run's half copy stayed."""
    from tasks import scan_source_cleaner as mod

    pid, served, active = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()

    class _Session:
        def scalars(self, _stmt: object) -> SimpleNamespace:
            return SimpleNamespace(first=lambda: SimpleNamespace(id=served))

    @contextmanager
    def scope() -> Iterator[_Session]:
        yield _Session()

    monkeypatch.setattr(mod, "sync_session_scope", scope)
    monkeypatch.setattr(mod, "_active_scan_ids", lambda _s, _p: {str(active)})
    project_dir = _workspace / "sbom-signatures" / str(pid)
    for name in (f"{served}", f"{served}.abc.tmp", f"{active}.def.tmp"):
        (project_dir / name).mkdir(parents=True)
    mod._sweep_signing_files()
    assert {p.name for p in project_dir.iterdir()} == {f"{served}", f"{active}.def.tmp"}


def test_an_unreadable_project_loses_nothing_and_does_not_stop_the_others(
    _workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tasks import scan_source_cleaner as mod

    if os.geteuid() == 0:
        pytest.skip("root reads any directory")

    class _Session:
        """No scan is served, so a sweep that went on would remove everything."""

        def scalars(self, _stmt: object) -> SimpleNamespace:
            return SimpleNamespace(first=lambda: None)

    @contextmanager
    def scope() -> Iterator[_Session]:
        yield _Session()

    monkeypatch.setattr(mod, "sync_session_scope", scope)
    monkeypatch.setattr(mod, "_active_scan_ids", lambda _s, _p: set())
    root = _workspace / "sbom-signatures"
    broken, other = root / str(uuid.uuid4()), root / str(uuid.uuid4())
    good, locked, stale = (d / str(uuid.uuid4()) for d in (broken, broken, other))
    for directory in (good, locked, stale):
        directory.mkdir(parents=True)
    # The broken one first, so the other is swept only if the loop goes on.
    monkeypatch.setattr(mod, "_iter_project_dirs", lambda _root: [broken, other])
    locked.chmod(0)
    try:
        with structlog.testing.capture_logs() as logs:
            mod._sweep_signing_files()
    finally:
        locked.chmod(0o700)
    assert good.is_dir() and locked.is_dir()
    assert not stale.exists()
    (event,) = [e for e in logs if e["event"] == "signing_files_sweep_failed"]
    assert event["project_id"] == broken.name
