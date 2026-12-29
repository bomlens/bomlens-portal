# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a scan stores about its source match, through the real save and success
steps and read back in a new session."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import update
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import Scan, ScanArtifact
from services import source_match
from services.source_match_files import review_dir, reviews_root
from tasks._scan_pipeline import mark_failed, mark_succeeded
from tasks.scan_source import _reset_scan_for_rerun
from tasks.scan_source_cleaner import _default_branch_scan_id
from tests._db_required import migrate_to_head
from tests._source_match_world import (
    LODASH,
    REVIEW_FILES,
    MatchWorld,
    purls,
    unverified,
    verified,
)

pytestmark = pytest.mark.integration

OPENSSL = "pkg:github/openssl/openssl@1.1.1"
ZLIB = "pkg:github/madler/zlib@1.2.11"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sync_session: Session) -> MatchWorld:
    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    return MatchWorld(sync_session, tmp_path)


def test_a_scan_nobody_asked_to_match_stores_nothing(world: MatchWorld) -> None:
    """The engine's review files are in the folder, and still nothing is kept."""
    scan_id = world.scan(None)

    with sync_session_scope() as session:
        assert session.get(Scan, scan_id).status == "succeeded"  # type: ignore[union-attr]
    assert world.result(scan_id) is None
    assert world.review(scan_id) is None
    assert world.evidence() == {}
    assert not reviews_root().exists()


def test_a_confirmed_match_becomes_the_evidence_of_its_ref(world: MatchWorld) -> None:
    scan_id = world.start_scan()
    world.save(scan_id, verified(OPENSSL, LODASH))
    # Nothing is evidence before the scan has succeeded.
    assert world.evidence() == {}
    cve = world.critical_cve(scan_id)
    mark_succeeded(scan_id)

    result = world.result(scan_id)
    assert result is not None
    assert (result.status, result.reason) == ("verified", None)
    assert (result.included_count, result.review_count) == (2, 2)
    assert (result.host, result.generation, result.evidence) == ("match.example.com", 1, None)
    (evidence,) = world.evidence().values()
    assert (evidence.ref, evidence.scan_id, evidence.state) == ("main", scan_id, "active")
    assert evidence.components == [
        {
            "purl": OPENSSL,
            "name": "openssl",
            "version": "1.1.1",
            "licenses": ["GPL-2.0-only"],
            "critical_cves": [],
        },
        {
            "purl": LODASH,
            "name": "lodash",
            "version": "4.17.21",
            "licenses": ["GPL-2.0-only"],
            "critical_cves": [cve],
        },
    ]


def test_the_review_files_are_kept_byte_for_byte_without_the_source_texts(
    world: MatchWorld,
) -> None:
    scan_id = world.start_scan()
    output = world.save(scan_id, verified(OPENSSL))
    mark_succeeded(scan_id)

    review = world.review(scan_id)
    assert review is not None
    assert (review.ref, review.commit_sha) == ("main", "c" * 40)
    assert (review.expires_at, review.files_deleted_at) == (None, None)
    folder = review_dir(world.project_id, review.id)
    kept = {path.name: path.read_bytes() for path in folder.iterdir()}
    assert {entry["role"] for entry in review.files.values()} == {
        "sbom.cyclonedx",
        "vendored.raw",
        "match-review.queue",
        "manifest",
    }
    assert REVIEW_FILES["match-review.texts"][0] not in kept
    assert kept == {name: (output / name).read_bytes() for name in review.files}
    assert review.total_bytes == sum(map(len, kept.values()))
    assert [path.name for path in folder.parent.iterdir()] == [str(review.id)]
    # They are not among what the scan offers for download.
    with sync_session_scope() as session:
        paths = [row.storage_path for row in session.query(ScanArtifact).filter_by(scan_id=scan_id)]
    assert paths and not [path for path in paths if "match-reviews" in str(path)]


def _other_bytes(folder: Path, _manifest: dict[str, Any]) -> None:
    (folder / REVIEW_FILES["vendored.raw"][0]).write_bytes(b"something else")


def _a_link(folder: Path, _manifest: dict[str, Any]) -> None:
    path = folder / REVIEW_FILES["vendored.raw"][0]
    path.rename(folder / "elsewhere")
    path.symlink_to(folder / "elsewhere")


@pytest.mark.parametrize(
    "folder",
    [
        {"without": ("match-review.queue",)},
        {"without": ("vendored.raw",)},
        {"change": _other_bytes},
        {"change": _a_link},
    ],
    ids=["no queue", "no answer", "other bytes", "a link"],
)
def test_without_the_review_files_the_match_still_counts(
    world: MatchWorld, folder: dict[str, Any]
) -> None:
    scan_id = world.start_scan()
    world.save(scan_id, verified(OPENSSL), **folder)
    mark_succeeded(scan_id)

    result = world.result(scan_id)
    assert result is not None
    assert (result.status, result.included_count, result.review_count) == ("verified", 1, None)
    assert purls(world.evidence()["main"]) == [OPENSSL]
    assert world.review(scan_id) is None
    assert not [path for path in reviews_root().rglob("*") if not path.is_dir()]


def test_a_workspace_that_cannot_be_written_does_not_fail_the_scan(
    world: MatchWorld,
) -> None:
    reviews_root().parent.mkdir()
    reviews_root().write_text("in the way", encoding="utf-8")
    scan_id = world.scan(verified(OPENSSL))

    assert world.review(scan_id) is None
    assert purls(world.evidence()["main"]) == [OPENSSL]


def test_two_unconfirmed_scans_in_a_row_leave_the_evidence_as_it_was(world: MatchWorld) -> None:
    first = world.scan(verified(OPENSSL))
    before = world.evidence()["main"]
    review = world.review(first)

    for hour, outcome in ((1, unverified()), (2, unverified("project_disabled", "withdrawn"))):
        scan_id = world.scan(outcome, hour=hour)
        after = world.evidence()["main"]
        assert (after.components, after.scan_id, after.updated_at) == (
            before.components,
            first,
            before.updated_at,
        )
        result = world.result(scan_id)
        assert result is not None
        assert (result.status, result.reason) == (outcome.status, outcome.reason)
        assert (result.included_count, result.review_count) == (None, None)
        # The copy it is judged on.
        assert result.evidence is not None
        assert result.evidence["components"] == before.components
        assert (result.evidence["ref"], result.evidence["scan_id"]) == ("main", str(first))
        assert world.review(scan_id) is None
    still = world.review(first)
    assert review is not None and still is not None and still.expires_at is None


def test_a_scan_with_no_evidence_to_fall_back_on_has_none(world: MatchWorld) -> None:
    result = world.result(world.scan(unverified()))
    assert result is not None and result.evidence is None
    assert world.evidence() == {}


@pytest.mark.parametrize("end", ["failed", "cancelled"])
def test_a_scan_that_does_not_succeed_changes_no_evidence(world: MatchWorld, end: str) -> None:
    first = world.scan(verified(OPENSSL))
    scan_id = world.start_scan(hour=1)
    world.save(scan_id, verified(ZLIB))
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        if end == "failed":
            mark_failed(session, scan, "no")
        else:
            scan.status = "cancelled"
        session.commit()
    mark_succeeded(scan_id)

    evidence = world.evidence()["main"]
    assert (purls(evidence), evidence.scan_id) == ([OPENSSL], first)
    latest, other = world.review(first), world.review(scan_id)
    assert latest is not None and latest.expires_at is None
    assert other is not None and other.expires_at is not None


def test_an_older_scan_that_ends_later_changes_nothing(world: MatchWorld) -> None:
    """A ref has one scan in progress, so the older one was given up and then
    picked up again after the newer one."""

    def _set_status(scan_id: uuid.UUID, status: str) -> None:
        with sync_session_scope() as session:
            session.execute(update(Scan).where(Scan.id == scan_id).values(status=status))
            session.commit()

    older = world.start_scan(hour=0)
    world.save(older, verified(ZLIB))
    _set_status(older, "failed")
    newer = world.scan(verified(OPENSSL), hour=1)
    _set_status(older, "running")
    mark_succeeded(older)

    evidence = world.evidence()["main"]
    assert (purls(evidence), evidence.scan_id) == ([OPENSSL], newer)
    latest, replaced = world.review(newer), world.review(older)
    assert latest is not None and latest.expires_at is None
    assert replaced is not None and replaced.expires_at is not None
    # It keeps its own result all the same.
    result = world.result(older)
    assert result is not None and result.status == "verified"


def test_a_rescan_of_an_older_commit_changes_nothing(world: MatchWorld) -> None:
    """It is created last, so its time alone would let it through."""
    tip = world.scan(verified(OPENSSL))
    old_commit = world.start_scan(hour=1, pin=("a" * 40, "b" * 40))
    world.save(old_commit, verified(ZLIB))
    mark_succeeded(old_commit)

    evidence = world.evidence()["main"]
    assert (purls(evidence), evidence.scan_id) == ([OPENSSL], tip)
    latest = world.review(tip)
    assert latest is not None and latest.expires_at is None
    result = world.result(old_commit)
    assert result is not None and result.status == "verified"


def test_a_newer_confirmed_scan_replaces_everything(world: MatchWorld) -> None:
    first = world.scan(verified(OPENSSL, ZLIB))
    second = world.scan(verified(LODASH, generation=2), hour=1)

    evidence = world.evidence()["main"]
    assert (purls(evidence), evidence.scan_id, evidence.generation) == ([LODASH], second, 2)
    replaced, latest = world.review(first), world.review(second)
    assert latest is not None and latest.expires_at is None
    assert replaced is not None and replaced.expires_at is not None
    left = replaced.expires_at - datetime.now(UTC)
    assert timedelta(days=29, hours=23) < left <= timedelta(days=30)


def test_refs_and_scans_without_one_have_evidence_of_their_own(world: MatchWorld) -> None:
    for hour, (ref, purl) in enumerate(
        (("main", OPENSSL), ("feature/x", ZLIB), (None, LODASH), (None, ZLIB))
    ):
        world.scan(verified(purl), ref, hour=hour)
    assert {ref: purls(row) for ref, row in world.evidence().items()} == {
        "main": [OPENSSL],
        "feature/x": [ZLIB],
        None: [ZLIB],
    }


@pytest.mark.parametrize("limit", ["components", "bytes", "cves"])
def test_evidence_over_a_limit_leaves_the_match_unconfirmed(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch, limit: str
) -> None:
    world.scan(verified(OPENSSL))
    scan_id = world.start_scan(hour=1)
    outcome = verified(LODASH)
    if limit == "components":
        outcome = verified(*(f"pkg:github/a/b{n}@1" for n in range(5_001)))
    elif limit == "bytes":
        outcome = verified(f"pkg:github/a/{'b' * 2 * 1024 * 1024}@1")
    world.save(scan_id, outcome)
    if limit == "cves":
        # It fits when it is saved, and not with its CVEs.
        saved = world.result(scan_id)
        assert saved is not None and saved.status == "verified"
        world.critical_cve(scan_id)
        monkeypatch.setattr(source_match, "MAX_EVIDENCE_BYTES", 130)
    mark_succeeded(scan_id)

    result = world.result(scan_id)
    assert result is not None
    assert (result.status, result.reason) == ("unverified", "evidence_too_large")
    assert (result.included_count, result.review_count) == (None, None)
    assert result.evidence is not None
    assert [item["purl"] for item in result.evidence["components"]] == [OPENSSL]
    assert purls(world.evidence()["main"]) == [OPENSSL]


def test_exactly_the_limit_is_evidence(world: MatchWorld) -> None:
    world.scan(verified(*(f"pkg:github/a/b{n}@1" for n in range(5_000))))
    assert len(world.evidence()["main"].components) == 5_000


def test_a_scan_that_runs_again_inherits_nothing(world: MatchWorld) -> None:
    scan_id = world.start_scan()
    world.save(scan_id, verified(OPENSSL))
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        _reset_scan_for_rerun(session, scan)
        session.commit()
    assert (world.result(scan_id), world.review(scan_id)) == (None, None)

    # Matching was turned off in between.
    world.save(scan_id, None)
    mark_succeeded(scan_id)
    assert world.result(scan_id) is None
    assert world.evidence() == {}


@pytest.mark.parametrize(
    ("refs", "default_branch", "renamed_to"),
    [
        (["main", "feature/x"], None, None),
        (["main", None], None, None),
        ([None, "main"], None, None),
        (["main", "develop"], "develop", "develop"),
        # The branch is renamed after the scans.
        (["main", "develop"], "main", "develop"),
        (["develop", "main"], "develop", "main"),
        (["main"], "main", "trunk"),
        (["feature/x"], None, None),
    ],
)
def test_the_evidence_fallen_back_on_is_that_of_the_baseline_scan(
    tmp_path: Path,
    world: MatchWorld,
    sync_session: Session,
    refs: list[str | None],
    default_branch: str | None,
    renamed_to: str | None,
) -> None:
    """The same scan the archive clean-up keeps for the default branch, which
    asks ``services.baseline_scan`` in SQL."""
    here = MatchWorld(sync_session, tmp_path, default_branch)
    for hour, ref in enumerate(refs):
        here.scan(verified(OPENSSL), ref, hour=hour)
    here.rename_default_branch(renamed_to)

    result = here.result(here.scan(unverified(), "new-branch", hour=8))
    assert result is not None
    with sync_session_scope() as session:
        expected = _default_branch_scan_id(session, here.project_id)
    assert (result.evidence or {}).get("scan_id") == expected
    # Both ways: a scan is found when the default branch has one.
    assert (expected is None) == (refs == ["feature/x"] or renamed_to == "trunk")


def test_an_uploaded_archive_is_no_evidence_for_another_ref(world: MatchWorld) -> None:
    scan_id = world.start_scan(None)
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        scan.scan_metadata = {"source_type": "upload"}
        session.commit()
    world.save(scan_id, verified(OPENSSL))
    mark_succeeded(scan_id)

    result = world.result(world.scan(unverified(), "feature/x", hour=1))
    assert result is not None and result.evidence is None
    # The next upload is judged on it: that is its own.
    own = world.result(world.scan(unverified(), None, hour=2))
    assert own is not None and own.evidence is not None


@pytest.mark.parametrize(
    "values",
    [
        {"status": "verified", "reason": "timed_out"},
        {"status": "unverified"},
        {"status": "unverified", "reason": "project_disabled"},
        {"status": "withdrawn", "reason": "timed_out"},
        {"status": "unverified", "reason": "timed_out", "review_count": 1},
        {"status": "other"},
    ],
)
def test_an_outcome_that_makes_no_sense_is_refused(values: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        source_match.SourceMatchOutcome(generation=1, host="match.example.com", **values)


def test_settling_a_scan_without_a_match_reads_no_evidence(world: MatchWorld) -> None:
    world.scan(verified(OPENSSL))
    scan_id = world.scan(None, hour=1)
    assert world.result(scan_id) is None
    assert purls(world.evidence()["main"]) == [OPENSSL]


def test_recording_for_a_scan_that_is_gone_does_nothing(world: MatchWorld) -> None:
    gone = uuid.uuid4()
    with sync_session_scope() as session:
        source_match.record_result(
            session,
            scan_id=gone,
            outcome=unverified(),
            result=None,  # type: ignore[arg-type]
            kept=None,
        )
        session.commit()
    assert world.result(gone) is None
