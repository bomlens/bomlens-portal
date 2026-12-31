# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The clean-up of source match data, through the scheduled task that runs it."""

from __future__ import annotations

import os
import shutil
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import delete, func, select, true, update
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import Project, Scan
from models.source_match import (
    BUNDLE_STATES,
    SourceMatchBundle,
    SourceMatchEvidence,
    SourceMatchItem,
    SourceMatchReview,
)
from services import source_match_retention as retention
from services.source_match_files import remove_folder, review_dir, reviews_root
from tasks import scan_source_cleaner
from tasks.scan_source_cleaner import scan_source_cleaner_task
from tests._db_required import migrate_to_head
from tests._source_match_world import MatchWorld, purls, remove_worlds, unverified, verified

pytestmark = pytest.mark.integration

OPENSSL = "pkg:github/openssl/openssl@1.1.1"
ZLIB = "pkg:github/madler/zlib@1.2.11"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def world(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sync_session: Session
) -> Iterator[MatchWorld]:
    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    # The limit is over every project, those of other tests too.
    sync_session.execute(delete(SourceMatchReview))
    sync_session.commit()
    yield MatchWorld(sync_session, tmp_path)
    sync_session.rollback()
    remove_worlds()


def _folder(world: MatchWorld, scan_id: uuid.UUID) -> Path:
    review = world.review(scan_id)
    assert review is not None
    return review_dir(world.project_id, review.id)


def _set(scan_id: uuid.UUID, **values: Any) -> None:
    with sync_session_scope() as session:
        session.execute(
            update(SourceMatchReview).where(SourceMatchReview.scan_id == scan_id).values(**values)
        )
        session.commit()


def _delete(model: Any, row_id: uuid.UUID) -> None:
    with sync_session_scope() as session:
        session.execute(delete(model).where(model.id == row_id))
        session.commit()


def _make_old(path: Path, hours: float = 25) -> None:
    then = time.time() - hours * 3600
    os.utime(path, (then, then))


def _expired() -> datetime:
    return datetime.now(UTC) - timedelta(minutes=1)


def test_scan_then_delete_then_scan_again_then_delete_the_project(world: MatchWorld) -> None:
    first = world.scan(verified(OPENSSL), "feature/x")
    first_review = world.review(first)
    assert first_review is not None
    folder = review_dir(world.project_id, first_review.id)
    _delete(Scan, first)
    with sync_session_scope() as session:
        kept = session.get(SourceMatchReview, first_review.id)
        assert kept is not None and kept.scan_id is None
    # The evidence outlives its scan until the clean-up sees the ref is gone.
    assert purls(world.evidence()["feature/x"]) == [OPENSSL]

    second = world.scan(unverified(), "feature/x", hour=1)
    result = world.result(second)
    assert result is not None and result.evidence is not None
    scan_source_cleaner_task()
    assert list(world.evidence()) == ["feature/x"]
    assert folder.is_dir()

    _delete(Scan, second)
    scan_source_cleaner_task()
    assert world.evidence() == {}
    assert folder.is_dir()

    _delete(Project, world.project_id)
    with sync_session_scope() as session:
        assert session.get(SourceMatchReview, first_review.id) is None
    scan_source_cleaner_task()
    assert folder.is_dir(), "a folder younger than a day may be one whose row is on its way"
    _make_old(folder)
    scan_source_cleaner_task()
    assert not folder.parent.exists()


@pytest.mark.parametrize("ref", ["main", "develop", None])
def test_the_default_branch_keeps_its_evidence_without_scans(
    world: MatchWorld, ref: str | None
) -> None:
    if ref == "develop":
        world.rename_default_branch("develop")
    scan_id = world.scan(verified(OPENSSL), ref)
    _delete(Scan, scan_id)
    scan_source_cleaner_task()
    # "develop" is set, so its evidence is also the default branch's.
    assert set(world.evidence()) == ({ref, None} if ref == "develop" else {ref})


@pytest.mark.parametrize("asked", ["기능/결제", "refs/heads/기능/결제", "fix#1"])
def test_evidence_stays_while_a_scan_of_its_unreadable_ref_is_left(
    world: MatchWorld, asked: str
) -> None:
    world.scan(verified(OPENSSL), "main")
    first = world.scan(verified(ZLIB), asked, hour=1)
    prefix = "refs/heads/"
    full = asked if asked.startswith(prefix) else prefix + asked
    second = world.scan(unverified(), asked.removeprefix(prefix) if asked == full else full, hour=2)
    other = world.scan(verified(ZLIB), "다른#브랜치", hour=3)
    for scan_id, left in ((first, 3), (second, 2), (other, 1)):
        _delete(Scan, scan_id)
        scan_source_cleaner_task()
        assert len(world.evidence()) == left


def test_the_named_row_of_a_scan_without_a_ref_goes_and_the_other_stays(
    world: MatchWorld,
) -> None:
    first = world.scan(verified(OPENSSL), None, got="master")
    world.rename_default_branch("main")
    scan_source_cleaner_task()
    assert set(world.evidence()) == {"master", None}
    _delete(Scan, first)
    scan_source_cleaner_task()
    assert set(world.evidence()) == {None}
    # Deleting the scans does not let a new branch through.
    assert world.judged_on(world.scan(unverified(), "new-branch", hour=1)) == [OPENSSL]


def test_the_latest_review_of_an_unset_default_branch_stays(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    default = world.scan(verified(OPENSSL), None, got="master")
    feature = world.scan(verified(OPENSSL), "feature/x", hour=1)
    _limit_to(monkeypatch, 1)
    scan_source_cleaner_task()
    assert _folder(world, default).is_dir()
    assert not _folder(world, feature).exists()


def test_a_replaced_review_goes_after_its_time_and_the_latest_stays(world: MatchWorld) -> None:
    first = world.scan(verified(OPENSSL))
    second = world.scan(verified(OPENSSL), hour=1)
    old, latest = _folder(world, first), _folder(world, second)
    scan_source_cleaner_task()
    assert (old.is_dir(), latest.is_dir()) == (True, True)

    _set(first, expires_at=_expired())
    scan_source_cleaner_task()
    assert (old.exists(), latest.is_dir()) == (False, True)
    review, kept = world.review(first), world.review(second)
    assert review is not None and review.files_deleted_at is not None
    assert review.files, "what the files were stays on the row"
    assert kept is not None and kept.files_deleted_at is None


def test_the_files_of_a_running_scan_are_left(world: MatchWorld) -> None:
    scan_id = world.start_scan()
    world.save(scan_id, verified(OPENSSL))
    _set(scan_id, expires_at=_expired())
    scan_source_cleaner_task()
    assert _folder(world, scan_id).is_dir()


def test_a_run_that_stopped_after_the_files_is_finished_by_the_next(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_id = world.scan(verified(OPENSSL))
    folder = _folder(world, scan_id)
    _set(scan_id, expires_at=_expired())

    def _killed_after_the_files(path: Path) -> bool:
        remove_folder(path)
        raise SoftTimeLimitExceeded

    monkeypatch.setattr(retention, "remove_folder", _killed_after_the_files)
    with pytest.raises(SoftTimeLimitExceeded):
        scan_source_cleaner_task()
    review = world.review(scan_id)
    assert not folder.exists()
    assert review is not None and review.files_deleted_at is None

    monkeypatch.setattr(retention, "remove_folder", remove_folder)
    scan_source_cleaner_task()
    review = world.review(scan_id)
    assert review is not None and review.files_deleted_at is not None


def test_a_row_does_not_say_deleted_while_its_files_are_there(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_id = world.scan(verified(OPENSSL))
    _set(scan_id, expires_at=_expired())
    monkeypatch.setattr(retention, "remove_folder", lambda _path: False)
    scan_source_cleaner_task()
    review = world.review(scan_id)
    assert review is not None and review.files_deleted_at is None


def _limit_to(monkeypatch: pytest.MonkeyPatch, sets: int) -> None:
    """Room for ``sets`` reviews; they are all the same size."""
    with sync_session_scope() as session:
        size = session.scalar(select(func.max(SourceMatchReview.total_bytes)))
    assert size
    monkeypatch.setattr(retention, "MAX_TOTAL_BYTES", size * sets)


def test_over_the_limit_the_order_is_replaced_then_other_refs_then_nothing(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    # "y" is the oldest of them, and the latest of its ref.
    names = ["y", "main old", "main", "x old", "x", "none"]
    refs = ["feature/y", "main", "main", "feature/x", "feature/x", None]
    scans = dict(zip(names, (world.scan(verified(OPENSSL), r, hour=h) for h, r in enumerate(refs))))
    folders = {name: _folder(world, scan_id) for name, scan_id in scans.items()}

    left_at: dict[int, list[str]] = {}
    warned: dict[int, bool] = {}
    for room in (6, 5, 4, 3, 2, 1):
        _limit_to(monkeypatch, room)
        with structlog.testing.capture_logs() as logs:
            scan_source_cleaner_task()
        left_at[room] = [name for name in names if folders[name].is_dir()]
        warned[room] = any(e["event"] == "source_match_reviews_over_limit" for e in logs)
    assert left_at == {
        6: names,
        5: ["y", "main", "x old", "x", "none"],
        4: ["y", "main", "x", "none"],
        3: ["main", "x", "none"],
        2: ["main", "none"],
        # The default branch's latest are never deleted for space.
        1: ["main", "none"],
    }
    assert warned == {6: False, 5: False, 4: False, 3: False, 2: False, 1: True}


def test_files_a_pending_approval_needs_are_left(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = world.scan(verified(OPENSSL), "feature/x")
    second = world.scan(verified(OPENSSL), "feature/x", hour=1)
    _set(first, expires_at=_expired())
    _limit_to(monkeypatch, 0)
    monkeypatch.setattr(retention, "held_for_approval", true)
    with structlog.testing.capture_logs() as logs:
        scan_source_cleaner_task()
    assert _folder(world, first).is_dir() and _folder(world, second).is_dir()
    assert any(entry["event"] == "source_match_reviews_over_limit" for entry in logs)


def _bundle(
    world: MatchWorld, review_id: uuid.UUID | None, state: str, ref: str | None = "feature/x"
) -> uuid.UUID:
    with sync_session_scope() as session:
        row = SourceMatchBundle(
            project_id=world.project_id,
            ref=ref,
            origin="branch",
            generation=1,
            last_sequence=1,
            review_id=review_id,
            input_sha256={},
            document=[],
            premises={},
            pinned_sha256="a" * 64,
            before_libraries=[],
            base_libraries=[],
            after_libraries=[],
            allowed=[],
            newly_blocking=[],
            recheck=[],
            approval_settings={},
            state=state,
            expires_at=datetime.now(UTC) + timedelta(days=7),
        )
        session.add(row)
        session.commit()
        return row.id


def _state(bundle_id: uuid.UUID) -> str:
    with sync_session_scope() as session:
        return session.scalars(
            select(SourceMatchBundle.state).where(SourceMatchBundle.id == bundle_id)
        ).one()


@pytest.mark.parametrize("state", BUNDLE_STATES)
def test_a_bundle_that_can_still_be_confirmed_or_approved_keeps_its_files(
    world: MatchWorld, state: str
) -> None:
    scans = [world.scan(verified(OPENSSL), "feature/x", hour=hour) for hour in range(2)]
    folder, review = _folder(world, scans[0]), world.review(scans[0])
    assert review is not None
    _bundle(world, review.id, state)
    _set(scans[0], expires_at=_expired())
    scan_source_cleaner_task()
    kept = state in ("queued", "computing", "ready", "pending_approval")
    assert folder.is_dir() == kept
    assert (world.review(scans[0]).files_deleted_at is None) == kept  # type: ignore[union-attr]


def test_a_preview_nobody_confirmed_expires_and_lets_go_of_its_files(world: MatchWorld) -> None:
    scans = [world.scan(verified(OPENSSL), "feature/x", hour=hour) for hour in range(2)]
    folder, review = _folder(world, scans[0]), world.review(scans[0])
    assert review is not None
    ready = _bundle(world, review.id, "ready")
    waiting = _bundle(world, None, "pending_approval")
    _set(scans[0], expires_at=_expired())
    with sync_session_scope() as session:
        session.execute(
            update(SourceMatchBundle)
            .where(SourceMatchBundle.project_id == world.project_id)
            .values(expires_at=_expired())
        )
        session.commit()
    scan_source_cleaner_task()
    assert (_state(ready), _state(waiting)) == ("expired", "pending_approval")
    assert not folder.exists()


def test_items_go_with_the_files_of_their_review(world: MatchWorld) -> None:
    scans = [world.scan(verified(OPENSSL), "feature/x", hour=hour) for hour in range(2)]
    reviews = [world.review(scan_id) for scan_id in scans]
    with sync_session_scope() as session:
        for review in reviews:
            assert review is not None
            session.add(
                SourceMatchItem(
                    review_id=review.id,
                    item_number="a",
                    kind="group",
                    key="a",
                    name="a",
                    tier="decide",
                    reasons=[],
                    licenses=[],
                    versions={},
                    candidates=[],
                    file_count=0,
                    files=[],
                )
            )
        session.commit()
    _set(scans[0], expires_at=_expired())
    scan_source_cleaner_task()
    with sync_session_scope() as session:
        left = session.scalars(
            select(SourceMatchItem.review_id).where(
                SourceMatchItem.review_id.in_([review.id for review in reviews if review])
            )
        ).all()
    assert [reviews[1].id] == left  # type: ignore[union-attr]


def test_the_bundles_of_a_ref_without_scans_are_superseded(world: MatchWorld) -> None:
    """A branch that is made again with the name is another one."""
    gone = world.scan(verified(OPENSSL), "feature/x")
    world.scan(verified(OPENSSL), "feature/y", hour=1)
    of_default = world.scan(verified(OPENSSL), "main", hour=2)
    states = ("ready", "pending_approval", "effective")
    bundles = {
        (ref, state): _bundle(world, None, state, ref)
        for ref in ("feature/x", "feature/y", "main")
        for state in states
    }
    done = _bundle(world, None, "rejected")
    scan_source_cleaner_task()
    assert {_state(row) for row in bundles.values()} == set(states), "every ref has a scan"
    _delete(Scan, gone)
    _delete(Scan, of_default)
    scan_source_cleaner_task()
    for (ref, state), row in bundles.items():
        assert _state(row) == ("superseded" if ref == "feature/x" else state), (ref, state)
    assert _state(done) == "rejected"


def test_folders_no_row_accounts_for_go_after_a_day(world: MatchWorld, tmp_path: Path) -> None:
    recorded = _folder(world, world.scan(verified(OPENSSL)))
    said_deleted = world.scan(verified(OPENSSL), "feature/x")
    _set(said_deleted, files_deleted_at=datetime.now(UTC))
    project_dir = recorded.parent
    unfinished, unknown, young = (
        project_dir / f".tmp-{uuid.uuid4()}",
        project_dir / str(uuid.uuid4()),
        project_dir / str(uuid.uuid4()),
    )
    not_ours = project_dir / "notes"
    for path in (unfinished, unknown, young, not_ours):
        path.mkdir()
        (path / "file").write_bytes(b"x")
    outside = tmp_path / "outside" / str(uuid.uuid4())
    outside.mkdir(parents=True)
    _make_old(outside)
    (reviews_root() / str(uuid.uuid4())).symlink_to(outside.parent)
    old = (recorded, _folder(world, said_deleted), unfinished, unknown, not_ours)
    for path in old:
        _make_old(path)

    scan_source_cleaner_task()
    assert {path for path in (*old, young) if path.exists()} == {recorded, young, not_ours}
    assert outside.exists()


@pytest.mark.parametrize("ref", ["main", None])
def test_an_uploads_evidence_goes_with_its_scans(world: MatchWorld, ref: str | None) -> None:
    """The default branch's stays, under the same ref too."""
    world.scan(verified(OPENSSL), ref)
    upload = world.scan(verified(OPENSSL), ref, hour=1, source_type="upload")
    scan_source_cleaner_task()
    assert set(world.evidence_rows()) == {(ref, "branch"), (ref, "upload")}
    with sync_session_scope() as session:
        session.execute(delete(Scan).where(Scan.project_id == world.project_id))
        session.commit()
    assert world.result(upload) is None
    scan_source_cleaner_task()
    assert set(world.evidence_rows()) == {(ref, "branch")}


def test_an_uploads_latest_review_goes_before_the_default_branchs(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    branch = world.scan(verified(OPENSSL), None)
    upload = world.scan(verified(OPENSSL), None, hour=1, source_type="upload")
    _limit_to(monkeypatch, 1)
    scan_source_cleaner_task()
    assert (_folder(world, branch).exists(), _folder(world, upload).exists()) == (True, False)


@pytest.mark.parametrize("where", ["the project", "a link", "an entry"])
def test_a_folder_that_cannot_be_read_does_not_keep_the_others(
    world: MatchWorld, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    root = reviews_root()
    bad, good = root / str(uuid.UUID(int=1)), root / str(uuid.UUID(int=2))
    bad_review, good_review = (parent / str(uuid.uuid4()) for parent in (bad, good))
    # Next to the bad entry, and after it.
    sibling = bad / str(uuid.UUID(int=2**128 - 1))
    for path in (bad_review, good_review, sibling):
        path.mkdir(parents=True)
        _make_old(path)
    if where == "a link":
        bad_review.rmdir()
        bad_review.symlink_to(tmp_path)
        os.utime(bad_review, (0, 0), follow_symlinks=False)
    method, target = {
        "the project": ("iterdir", bad),
        "a link": ("unlink", bad_review),
        "an entry": ("lstat", bad_review),
    }[where]
    real = getattr(Path, method)
    failed: list[Path] = []

    def _fail(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self == target:
            failed.append(self)
            raise PermissionError(13, "no")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, method, _fail)
    # The bad one first, whatever order the disk gives them in.
    listing = Path.iterdir
    monkeypatch.setattr(Path, "iterdir", lambda self: iter(sorted(listing(self))))
    scan_source_cleaner_task()
    assert failed
    assert not good.exists() and os.path.lexists(bad_review)
    # Only a project that cannot be listed has its other entries left as well.
    assert sibling.exists() is (where == "the project")


def test_the_clean_up_logs_name_the_task(world: MatchWorld) -> None:
    _set(world.scan(verified(OPENSSL)), expires_at=_expired())
    seen: list[dict[str, Any]] = []

    def _capture(_logger: Any, _method: str, entry: Any) -> Any:
        seen.append(dict(entry))
        raise structlog.DropEvent

    before = structlog.get_config()["processors"]
    # In place: the loggers already made keep this list.
    saved = list(before)
    before[:] = [structlog.contextvars.merge_contextvars, _capture]
    try:
        scan_source_cleaner_task()
    finally:
        before[:] = saved
    (done,) = [entry for entry in seen if entry["event"] == "source_match_cleanup_done"]
    assert done["task_name"] == "scan_source_cleaner"
    assert "task_name" not in structlog.contextvars.get_contextvars()


@pytest.mark.parametrize("broken", ["_sweep_signing_files", "_sweep_preserved_files"])
def test_a_failure_of_the_source_sweep_leaves_this_one_running(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch, broken: str
) -> None:
    scan_id = world.scan(verified(OPENSSL))
    _set(scan_id, expires_at=_expired())

    def _fail() -> None:
        raise RuntimeError("the source sweep")

    monkeypatch.setattr(scan_source_cleaner, broken, _fail)
    with pytest.raises(RuntimeError, match="the source sweep"):
        scan_source_cleaner_task()
    assert not _folder(world, scan_id).exists()


@pytest.mark.parametrize("sources", [True, False])
def test_a_failure_here_leaves_the_source_sweep_its_result(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch, sources: bool
) -> None:
    archive = reviews_root().parent / "scan-sources" / str(uuid.uuid4()) / f"{uuid.uuid4()}.tar.gz"
    if sources:
        archive.parent.mkdir(parents=True)
        archive.write_bytes(b"x")

    def _fail(_now: datetime) -> dict[str, int]:
        raise RuntimeError("the match clean-up")

    monkeypatch.setattr(scan_source_cleaner, "sweep_source_matches", _fail)
    assert scan_source_cleaner_task()["deleted"] == int(sources)
    assert not archive.exists()


def test_one_step_that_fails_leaves_the_others_running(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    gone = world.scan(verified(OPENSSL), "feature/x")
    _delete(Scan, gone)

    def _fail(_now: datetime) -> int:
        raise RuntimeError("the disk")

    monkeypatch.setattr(retention, "_delete_expired_files", _fail)
    with structlog.testing.capture_logs() as logs:
        scan_source_cleaner_task()
    assert world.evidence() == {}
    assert [e["step"] for e in logs if e["event"] == "source_match_cleanup_step_failed"] == [
        "expired"
    ]


def test_deleting_a_project_takes_its_rows(world: MatchWorld) -> None:
    scan_id = world.scan(verified(OPENSSL))
    shutil.rmtree(_folder(world, scan_id))
    _delete(Project, world.project_id)
    with sync_session_scope() as session:
        for model in (SourceMatchEvidence, SourceMatchReview):
            assert not session.scalar(
                select(func.count()).select_from(model).where(model.project_id == world.project_id)
            )
    assert world.result(scan_id) is None
