# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a scan stores about its source match, through the real save and success
steps and read back in a new session."""

from __future__ import annotations

import errno
import os
import stat
import time
import unicodedata
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from queue import Queue
from threading import Thread
from typing import Any

import pytest
from sqlalchemy import delete, event, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import Scan, ScanArtifact
from models.source_match import SCAN_ORIGINS, SourceMatchEvidence
from services import source_match, source_match_files
from services.baseline_scan import is_baseline_scan
from services.scan_service import normalize_ref
from services.source_match_files import (
    PORTAL_BEFORE_NAME,
    PORTAL_BEFORE_ROLE,
    review_dir,
    reviews_root,
)
from services.source_match_retention import _delete_evidence_of_gone_refs
from tasks._scan_pipeline import mark_failed, mark_succeeded
from tasks.scan_source import _reset_scan_for_rerun
from tasks.scan_source_cleaner import _default_branch_scan_id
from tests._db_required import migrate_to_head
from tests._source_match_world import (
    LODASH,
    REVIEW_FILES,
    MatchWorld,
    purls,
    remove_worlds,
    unverified,
    verified,
)
from tests.integration.test_baseline_scan_sql import CASES as BASELINE_CASES
from tests.integration.test_baseline_scan_sql import Case as BaselineCase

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
    yield MatchWorld(sync_session, tmp_path)
    sync_session.rollback()
    remove_worlds()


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
    # Nothing is registered in these tests, so it waits to be released.
    assert (evidence.ref, evidence.scan_id, evidence.state) == ("main", scan_id, "release_pending")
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
        "vendored.cyclonedx",
        "match-review.queue",
        "manifest",
        PORTAL_BEFORE_ROLE,
    }
    assert REVIEW_FILES["match-review.texts"][0] not in kept
    assert set(kept) == set(review.files)
    engine = {name: data for name, data in kept.items() if name != PORTAL_BEFORE_NAME}
    assert engine == {name: (output / name).read_bytes() for name in engine}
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
        {"without": ("vendored.cyclonedx",)},
        {"change": _other_bytes},
        {"change": _a_link},
    ],
    ids=["no queue", "no answer", "no components", "other bytes", "a link"],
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
    asks ``services.baseline_scan`` in SQL. Renamed to a branch nobody scanned,
    it has none, and what the former one left is used."""
    here = MatchWorld(sync_session, tmp_path, default_branch)
    for hour, ref in enumerate(refs):
        last = here.scan(verified(OPENSSL), ref, hour=hour)
    here.rename_default_branch(renamed_to)

    result = here.result(here.scan(unverified(), "new-branch", hour=8))
    assert result is not None
    with sync_session_scope() as session:
        expected = _default_branch_scan_id(session, here.project_id)
    judged_on = str(last) if renamed_to == "trunk" else expected
    assert (result.evidence or {}).get("scan_id") == judged_on
    # Both ways: a scan is found when the default branch has one.
    assert (expected is None) == (refs == ["feature/x"] or renamed_to == "trunk")


UPLOAD = {"source_type": "upload"}
FELL_BACK = {"ref_fallback": {"requested_ref": "main", "reason": "gone"}}


@pytest.mark.parametrize(
    ("other", "judged"),
    [
        # What came second and its match found nothing, then the scan that could
        # not be confirmed.
        ((None, UPLOAD), (None, {})),
        (("main", UPLOAD), ("main", {})),
        (("main", UPLOAD), ("new-branch", {})),
        (("fix#1", {}), (None, {})),
        (("fix#1", {}), ("main", {})),
        (("refs/tags/main", {}), ("main", {})),
        (("refs/tags/main", {}), ("new-branch", {})),
        (("main", FELL_BACK), ("main", {})),
        # And a source that has left nothing yet itself.
        ((None, UPLOAD), ("fix#2", {})),
        (("fix#1", {}), ("fix#2", {})),
        (("fix#1", {}), (None, UPLOAD)),
        (("fix#1", UPLOAD), (None, UPLOAD)),
    ],
)
@pytest.mark.parametrize("asked_for", ["main", None])
def test_what_another_source_leaves_does_not_stand_in_for_the_default_branch(
    world: MatchWorld,
    asked_for: str | None,
    other: tuple[str | None, dict[str, Any]],
    judged: tuple[str | None, dict[str, Any]],
) -> None:
    first = world.scan(verified(OPENSSL), asked_for)
    world.scan(verified(), other[0], hour=1, **other[1])
    assert world.judged_on(world.scan(unverified(), judged[0], hour=2, **judged[1])) == [OPENSSL]
    # Nor does its review take the place of the default branch's.
    review = world.review(first)
    assert review is not None and review.expires_at is None


def test_a_source_is_judged_on_its_own_evidence_first(world: MatchWorld) -> None:
    sources: list[tuple[str | None, dict[str, Any], str]] = [
        ("main", {}, OPENSSL),
        (None, UPLOAD, ZLIB),
        ("main", UPLOAD, LODASH),
        ("refs/tags/main", {}, ZLIB),
        ("feature/x", {}, LODASH),
        ("feature/x", FELL_BACK, ZLIB),
        ("refs/pull/7/merge", {}, LODASH),
        ("fix#1", {}, ZLIB),
        ("fix#1", UPLOAD, LODASH),
    ]
    for hour, (ref, metadata, purl) in enumerate(sources):
        world.scan(verified(purl), ref, hour=hour, **metadata)
    assert world.evidence_rows() == {
        ("main", "branch"): [OPENSSL],
        (None, "upload"): [ZLIB],
        ("main", "upload"): [LODASH],
        ("main", "other_ref"): [ZLIB],
        ("feature/x", "branch"): [LODASH],
        ("feature/x", "fallback"): [ZLIB],
        ("pr-7", "other_ref"): [LODASH],
        ("fix#1", "unreadable"): [ZLIB],
        ("fix#1", "upload"): [LODASH],
    }
    for hour, (ref, metadata, purl) in enumerate(sources, len(sources)):
        assert world.judged_on(world.scan(unverified(), ref, hour=hour, **metadata)) == [purl]


@pytest.mark.parametrize("judged", ["main", None, "refs/heads/main"])
@pytest.mark.parametrize("newest", ["main", None])
def test_a_default_branch_scan_is_judged_on_the_newest_of_them(
    world: MatchWorld, newest: str | None, judged: str | None
) -> None:
    """The default branch is scanned by name and without one, and both rows hold
    something else."""
    older = None if newest == "main" else "main"
    world.scan(verified(ZLIB), older)
    world.scan(verified(OPENSSL), newest, hour=1)
    world.scan(verified(LODASH), "feature/x", hour=2)
    assert world.judged_on(world.scan(unverified(), judged, hour=3)) == [OPENSSL]


def test_an_upload_only_project_has_only_its_own_evidence(world: MatchWorld) -> None:
    world.scan(verified(OPENSSL), None, **UPLOAD)
    assert world.judged_on(world.scan(unverified(), None, hour=1, **UPLOAD)) == [OPENSSL]
    # What an upload held says nothing about a branch.
    assert world.judged_on(world.scan(unverified(), "feature/x", hour=2)) is None
    assert world.judged_on(world.scan(unverified(), "main", hour=3)) is None


@pytest.mark.parametrize("case", BASELINE_CASES, ids=[repr(c) for c in BASELINE_CASES])
def test_the_stored_origin_answers_as_the_baseline_rule(case: BaselineCase) -> None:
    """The scan's origin and ref say the same as ``is_baseline_scan`` on the scan,
    whatever the default branch is when it is asked."""
    kind, metadata, ref, own_default = case
    if case == ("source", {"ref": "main"}, None, None):
        pytest.skip("normalize_ref gives this scan a ref")
    scan = Scan(kind=kind, scan_metadata=metadata, ref=ref)
    kept_ref, origin = source_match.evidence_key(scan)
    assert origin in SCAN_ORIGINS
    for default_branch in (own_default, None, "main", "master", ref):
        expected = is_baseline_scan(
            kind=kind,
            metadata=metadata,
            scan_ref=ref,
            default_branch=default_branch,
            requested_sha=None,
            scanned_sha=None,
            ref_tip_sha=None,
        )
        name = source_match.default_branch_name(default_branch, None)
        assert source_match.on_default_branch(origin, kept_ref, name) is expected


@pytest.mark.parametrize("name", ["v1.2.0", "main"])
def test_a_tag_asked_for_by_its_bare_name(world: MatchWorld, name: str) -> None:
    """Its evidence is the tag's. How its scans take each other's place is by the name
    alone, as before."""
    fetched = {"fetched_ref": f"refs/tags/{name}"}
    branch = world.scan(verified(LODASH), name, fetched_ref=f"refs/heads/{name}")
    bare = world.scan(verified(OPENSSL), name, hour=1, **fetched)
    rows = world.evidence_rows()
    assert (rows[name, "branch"], rows[name, "other_ref"]) == ([LODASH], [OPENSSL])

    full = world.scan(verified(ZLIB), f"refs/tags/{name}", hour=2, **fetched)
    assert world.evidence_rows()[name, "other_ref"] == [ZLIB]
    with sync_session_scope() as session:
        scans = [session.get(Scan, scan_id) for scan_id in (branch, bare, full)]
        assert [scan.ref for scan in scans if scan] == [name] * 3
        assert [scan.superseded_at is not None for scan in scans if scan] == [True, True, False]
    # One scan of a name at a time.
    world.start_scan(name, hour=3, **fetched)
    with pytest.raises(IntegrityError, match="ix_scans_project_active"):
        world.start_scan(f"refs/tags/{name}", hour=4)
    world.s.rollback()


@pytest.mark.parametrize("named", ["pr-12", "refs/tags/pr-12"])
def test_a_tag_called_like_a_change_request_has_its_own_evidence(
    world: MatchWorld, named: str
) -> None:
    asked = {"fetched_ref": "refs/pull/12/merge"}
    world.scan(verified(LODASH), "refs/pull/12/merge", **asked)
    tag = world.scan(verified(OPENSSL), named, hour=1, fetched_ref="refs/tags/pr-12")
    rows = world.evidence_rows()
    assert rows["pr-12", "other_ref"] == [LODASH]
    assert rows["refs/tags/pr-12", "other_ref"] == [OPENSSL]
    # How its scans are kept is by the name, as before.
    with sync_session_scope() as session:
        scan = session.get(Scan, tag)
        assert scan is not None and scan.ref == "pr-12"
    assert world.judged_on(world.scan(unverified(), "refs/tags/pr-12", hour=2)) == [OPENSSL]
    # It is there as long as a scan of the tag is.
    _delete_evidence_of_gone_refs(datetime.now(UTC))
    assert "refs/tags/pr-12" in {ref for ref, _origin in world.evidence_rows()}


#: One name, composed and decomposed: two branches to git.
COMPOSED = unicodedata.normalize("NFC", "기능/결제")
DECOMPOSED = unicodedata.normalize("NFD", "기능/결제")


@pytest.mark.parametrize(
    ("one", "other"),
    [
        ("기능/결제", "기능/로그인"),
        ("fix#1", "fix#2"),
        (COMPOSED, DECOMPOSED),
        ("한글", "refs/tags/한글"),
    ],
    ids=["korean", "hash", "nfc-nfd", "branch-tag"],
)
def test_two_refs_the_scan_row_cannot_hold_keep_their_own_evidence(
    world: MatchWorld, one: str, other: str
) -> None:
    world.scan(verified(LODASH), "main")
    first = world.scan(verified(OPENSSL), one, hour=1)
    second = world.scan(verified(), other, hour=2)
    assert world.judged_on(world.scan(unverified(), one, hour=3)) == [OPENSSL]
    assert world.judged_on(world.scan(unverified(), other, hour=4)) == []
    for scan_id in (first, second):
        review = world.review(scan_id)
        assert review is not None and review.expires_at is None


def test_the_full_and_the_short_name_of_a_branch_are_one(world: MatchWorld) -> None:
    world.scan(verified(OPENSSL), "refs/heads/기능/결제")
    assert world.evidence_rows() == {("기능/결제", "unreadable"): [OPENSSL]}
    assert world.judged_on(world.scan(unverified(), "기능/결제", hour=1)) == [OPENSSL]


@pytest.mark.parametrize(
    "ref",
    ["한" * 256, "두 단어", "\u00a0한글", "한\u007f글", "a..한", "-한", " ", 7],
)
def test_a_ref_git_cannot_fetch_has_no_evidence_of_its_own(world: MatchWorld, ref: Any) -> None:
    world.scan(verified(OPENSSL), "main")
    scan = Scan(kind="source", scan_metadata={"ref": ref}, ref=normalize_ref(ref))
    assert source_match.evidence_key(scan) == (None, "unreadable")
    assert world.judged_on(world.scan(unverified(), "한" * 256, hour=2)) == [OPENSSL]


def test_a_ref_of_the_greatest_length_is_kept(world: MatchWorld) -> None:
    ref = "한" * 255
    world.scan(verified(OPENSSL), ref)
    assert world.judged_on(world.scan(unverified(), ref, hour=1)) == [OPENSSL]


def test_a_default_branch_the_scan_row_cannot_hold(world: MatchWorld) -> None:
    world.rename_default_branch("한글")
    world.scan(verified(ZLIB), None)
    world.scan(verified(OPENSSL), "한글", hour=1)
    for hour, ref in enumerate((None, "한글", "new-branch"), 2):
        assert world.judged_on(world.scan(unverified(), ref, hour=hour)) == [OPENSSL]


@pytest.mark.parametrize("own_is_newer", [True, False])
def test_a_scan_that_fell_back_takes_the_newer_of_the_two(
    world: MatchWorld, own_is_newer: bool
) -> None:
    """Both rows are of the default branch's code."""
    own, main = (2, 1) if own_is_newer else (1, 2)
    world.scan(verified(OPENSSL), "gone", hour=own, **FELL_BACK)
    world.scan(verified(ZLIB), "main", hour=main)
    expected = [OPENSSL] if own_is_newer else [ZLIB]
    assert world.judged_on(world.scan(unverified(), "gone", hour=3, **FELL_BACK)) == expected


@pytest.mark.parametrize(
    ("ref", "sha_source"),
    # The note of the fallback was lost; or the worker refused the ref.
    [("main", "ref_fallback"), ("한글", "ref_fallback"), ("-x", "default_branch")],
)
def test_the_commits_record_tells_a_fallback_too(
    world: MatchWorld, ref: str, sha_source: str
) -> None:
    world.scan(verified(OPENSSL), ref)
    before = world.evidence_rows()
    world.scan(verified(), ref, hour=1, sha_source=sha_source)
    after = world.evidence_rows()
    assert after == {**before, (ref, "fallback"): []}


def test_a_scan_without_a_ref_leaves_evidence_of_the_branch_it_got(world: MatchWorld) -> None:
    world.scan(verified(OPENSSL), None, got="master")
    assert world.evidence_rows() == {("master", "branch"): [OPENSSL], (None, "branch"): [OPENSSL]}
    # By name, without one, and a branch nobody has scanned.
    for hour, ref in enumerate(("master", None, "new-branch"), 1):
        got = None if ref else "master"
        assert world.judged_on(world.scan(unverified(), ref, hour=hour, got=got)) == [OPENSSL]


@pytest.mark.parametrize("ref", ["master", "한글"])
@pytest.mark.parametrize("configured", [True, False])
def test_a_scan_of_the_default_branch_by_name_outlives_the_name(
    world: MatchWorld, ref: str, configured: bool
) -> None:
    """The scan that knew the name goes, and what the later one found stays."""
    got = "master" if ref == "master" else None
    if got is None and not configured:
        pytest.skip("git gives no such name to the scan row")
    first = world.scan(verified(ZLIB), None, got=got)
    world.rename_default_branch(ref if configured else None)
    world.scan(verified(OPENSSL), ref, hour=1)
    assert world.evidence_rows()[(None, "branch")] == [OPENSSL]
    with sync_session_scope() as session:
        session.execute(delete(Scan).where(Scan.id == first))
        session.commit()
    world.rename_default_branch(None)
    assert world.judged_on(world.scan(unverified(), "new-branch", hour=2)) == [OPENSSL]


def test_what_git_gave_counts_though_another_branch_is_set_as_default(world: MatchWorld) -> None:
    """The one set has never been matched."""
    world.rename_default_branch("develop")
    world.scan(verified(OPENSSL), None, got="master")
    assert world.evidence_rows() == {("master", "branch"): [OPENSSL], (None, "branch"): [OPENSSL]}
    assert world.judged_on(world.scan(unverified(), "new-branch", hour=1)) == [OPENSSL]


def test_the_branch_a_scan_was_of() -> None:
    branch = source_match._branch_scanned
    assert branch(None, "master", None) == "master"
    assert branch("main", None, None) == "main"
    assert branch(None, None, "refs/heads/한글") == "한글"
    assert branch(None, None, None) is None


def test_a_branch_that_is_only_guessed_to_be_the_default_is_not_kept_as_it(
    world: MatchWorld,
) -> None:
    """Git could not name the default branch, and ``main`` need not be it."""
    world.rename_default_branch(None)
    world.scan(verified(OPENSSL), None)
    world.scan(verified(), "main", hour=1)
    world.scan(verified(), "feature", hour=2)
    assert world.evidence_rows()[(None, "branch")] == [OPENSSL]


@pytest.mark.parametrize("former", ["main", "한글"])
def test_a_former_default_branch_scanned_by_name_does_not_speak_for_the_new_one(
    world: MatchWorld, former: str
) -> None:
    world.scan(verified(OPENSSL), "develop")
    world.rename_default_branch(former)
    world.scan(verified(), former, hour=1)
    assert world.evidence_rows()[(None, "branch")] == []
    world.rename_default_branch("develop")
    for hour, ref in enumerate(("develop", "new-branch"), 2):
        assert world.judged_on(world.scan(unverified(), ref, hour=hour)) == [OPENSSL]


@pytest.mark.parametrize("sha_source", ["ref_head", "pinned"])
def test_the_note_of_an_earlier_run_does_not_make_a_fallback(
    world: MatchWorld, sha_source: str
) -> None:
    world.scan(verified(OPENSSL), "feature", sha_source=sha_source, **FELL_BACK)
    assert world.evidence_rows() == {("feature", "branch"): [OPENSSL]}


def test_the_note_counts_when_the_run_recorded_no_commit(world: MatchWorld) -> None:
    world.scan(verified(OPENSSL), "feature", **FELL_BACK)
    assert world.evidence_rows() == {("feature", "fallback"): [OPENSSL]}


def test_a_rematch_updates_both_rows_of_a_scan(world: MatchWorld) -> None:
    scan_id = world.scan(verified(LODASH), None, got="master")
    cve = world.critical_cve(scan_id)
    with sync_session_scope() as session:
        source_match.refresh_critical_cves(session, scan_id)
        session.commit()
    rows = world.evidence()
    assert set(rows) == {"master", None}
    assert all(row.components[0]["critical_cves"] == [cve] for row in rows.values())


def test_an_unset_default_branch_is_the_one_git_gives(world: MatchWorld) -> None:
    """Long ago without a ref, since then by name."""
    world.scan(verified(ZLIB), None, got="master")
    world.scan(verified(OPENSSL), "master", hour=1)
    assert world.judged_on(world.scan(unverified(), "new-branch", hour=2)) == [OPENSSL]
    assert world.judged_on(world.scan(unverified(), None, hour=3, got="master")) == [OPENSSL]


def test_the_branch_set_as_default_wins_over_the_one_last_received(world: MatchWorld) -> None:
    world.scan(verified(OPENSSL), "develop")
    world.scan(verified(), None, hour=1, got="main", sha_source="default_branch")
    world.rename_default_branch("develop")
    assert world.judged_on(world.scan(unverified(), "new-branch", hour=2)) == [OPENSSL]


def test_a_scan_that_asked_for_no_ref_is_not_a_fallback(world: MatchWorld) -> None:
    world.scan(verified(OPENSSL), None, got="main", sha_source="default_branch")
    assert world.evidence_rows() == {("main", "branch"): [OPENSSL], (None, "branch"): [OPENSSL]}


def test_two_refs_git_cannot_fetch_do_not_speak_for_each_other(world: MatchWorld) -> None:
    world.scan(verified(OPENSSL), "main")
    world.scan(verified(), "두 단어", hour=1)
    assert world.judged_on(world.scan(unverified(), "a..한", hour=2)) == [OPENSSL]


def test_a_deleted_scan_of_the_former_default_branch_does_not_speak_either(
    world: MatchWorld,
) -> None:
    world.scan(verified(OPENSSL), "develop")
    former = world.scan(verified(), None, hour=1, got="main")
    world.rename_default_branch("develop")
    with sync_session_scope() as session:
        session.execute(delete(Scan).where(Scan.id == former))
        session.commit()
    for hour, ref in enumerate(("develop", "new-branch"), 2):
        assert world.judged_on(world.scan(unverified(), ref, hour=hour)) == [OPENSSL]


@pytest.mark.parametrize("configured", [None, "develop"], ids=["unset", "set"])
def test_the_former_default_branch_does_not_speak_for_the_new_one(
    world: MatchWorld, configured: str | None
) -> None:
    world.scan(verified(OPENSSL), "develop")
    world.scan(verified(ZLIB), None, hour=1, got="main")
    world.rename_default_branch(configured)
    # Git gives the new one from here on.
    fresh = world.scan(unverified(), None, hour=2, got="develop")
    assert world.judged_on(fresh) == [OPENSSL]
    assert world.judged_on(world.scan(unverified(), "new-branch", hour=3)) == [OPENSSL]
    # The former one keeps what it left.
    assert world.judged_on(world.scan(unverified(), "main", hour=4)) == [ZLIB]


def test_a_new_default_branch_without_evidence_uses_the_former_ones(world: MatchWorld) -> None:
    world.scan(verified(OPENSSL), None, got="main")
    world.rename_default_branch("develop")
    for hour, ref in enumerate(("develop", "new-branch"), 1):
        assert world.judged_on(world.scan(unverified(), ref, hour=hour)) == [OPENSSL]


def test_only_the_components_of_the_chosen_evidence_are_read(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    for hour, ref in enumerate(("main", "a", "b", "c")):
        world.scan(verified(OPENSSL), ref, hour=hour)
    scan_id = world.start_scan("main", hour=5)
    loaded: list[str | None] = []

    def _loaded(row: SourceMatchEvidence, _context: Any) -> None:
        loaded.append(row.ref)

    statements: list[str] = []
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        event.listen(SourceMatchEvidence, "load", _loaded)
        event.listen(
            session.get_bind(),
            "before_cursor_execute",
            watch := (lambda _c, _cur, statement, *_rest: statements.append(statement)),
        )
        try:
            evidence = source_match.evidence_for(session, scan)
        finally:
            event.remove(SourceMatchEvidence, "load", _loaded)
            event.remove(session.get_bind(), "before_cursor_execute", watch)
    assert evidence is not None and loaded == ["main"]
    reading = [text for text in statements if "source_match_evidence.components" in text]
    assert len(reading) == 1 and "source_match_evidence.id = " in reading[0]


def test_the_older_of_two_scans_ending_at_once_changes_nothing(world: MatchWorld) -> None:
    """The newer one has written and not committed when the older one gets there,
    so what is there to compare with is decided only by waiting."""
    scans: list[uuid.UUID] = []
    for hour, purl in enumerate((ZLIB, OPENSSL)):
        scan_id = world.start_scan(hour=hour)
        world.save(scan_id, verified(purl))
        # A ref has one scan in progress; these two only need what they saved.
        with sync_session_scope() as session:
            session.execute(update(Scan).where(Scan.id == scan_id).values(status="failed"))
            session.commit()
        scans.append(scan_id)
    older, newer = scans
    failures: list[BaseException] = []
    backend = Queue[int]()

    def _settle_older() -> None:
        try:
            with sync_session_scope() as session:
                backend.put(session.scalar(text("SELECT pg_backend_pid()")) or 0)
                scan = session.get(Scan, older)
                assert scan is not None
                source_match.settle_on_success(session, scan, current=lambda: True)
                session.commit()
        except BaseException as exc:  # noqa: BLE001 - raised again below
            failures.append(exc)

    thread = Thread(target=_settle_older, daemon=True)
    with sync_session_scope() as session:
        scan = session.get(Scan, newer)
        assert scan is not None
        source_match.settle_on_success(session, scan, current=lambda: True)
        thread.start()
        _wait_until_blocked(backend.get(timeout=20))
        session.commit()
    thread.join(timeout=20)
    assert not thread.is_alive() and failures == []

    evidence = world.evidence()["main"]
    assert (purls(evidence), evidence.scan_id) == ([OPENSSL], newer)
    latest, replaced = world.review(newer), world.review(older)
    assert latest is not None and latest.expires_at is None
    assert replaced is not None and replaced.expires_at is not None


def _wait_until_blocked(backend: int) -> None:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        with sync_session_scope() as session:
            if session.scalar(
                text("SELECT cardinality(pg_blocking_pids(:pid))"), {"pid": backend}
            ):
                return
        time.sleep(0.05)
    raise AssertionError("the second session never waited for the first")


def test_a_rematch_does_not_wait_for_the_scan_replacing_its_evidence(world: MatchWorld) -> None:
    scan_id = world.scan(verified(LODASH))
    cve = world.critical_cve(scan_id)
    with sync_session_scope() as replacing, sync_session_scope() as rematch:
        replacing.scalars(select(SourceMatchEvidence).with_for_update()).all()
        rematch.execute(text("SET LOCAL lock_timeout = '2s'"))
        source_match.refresh_critical_cves(rematch, scan_id)
        rematch.commit()
        assert world.evidence()["main"].components[0]["critical_cves"] == []
        replacing.rollback()
    # With nobody in the way it does refresh.
    with sync_session_scope() as session:
        source_match.refresh_critical_cves(session, scan_id)
        session.commit()
    assert world.evidence()["main"].components[0]["critical_cves"] == [cve]


def test_a_success_whose_match_cannot_be_settled_is_not_recorded(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = world.scan(verified(OPENSSL))
    scan_id = world.start_scan(hour=1)
    world.save(scan_id, verified(ZLIB))

    def _fail(*_args: Any) -> None:
        raise RuntimeError("the database")

    monkeypatch.setattr(source_match, "_make_latest_review", _fail)
    with pytest.raises(RuntimeError, match="the database"):
        mark_succeeded(scan_id)
    with sync_session_scope() as session:
        assert session.get(Scan, scan_id).status == "running"  # type: ignore[union-attr]
    evidence = world.evidence()["main"]
    assert (purls(evidence), evidence.scan_id) == ([OPENSSL], first)


def test_the_kept_files_and_their_folders_are_written_through(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    synced: list[str] = []
    real = os.fsync

    def _fsync(descriptor: int) -> None:
        synced.append(os.readlink(f"/proc/self/fd/{descriptor}"))
        real(descriptor)

    monkeypatch.setattr(os, "fsync", _fsync)
    scan_id = world.start_scan()
    world.save(scan_id, verified(OPENSSL))
    review = world.review(scan_id)
    assert review is not None
    project = str(reviews_root() / str(world.project_id))
    temporary = f"{project}/.tmp-{review.id}"
    # What a folder lists is synced after the change to it.
    ours = [path for path in synced if path.startswith(str(reviews_root().parent))]
    assert sorted(ours[:6]) == sorted(f"{temporary}/{name}" for name in review.files)
    assert ours[6:] == [temporary, project, str(reviews_root()), str(reviews_root().parent)]


@pytest.mark.parametrize("code", [errno.EINVAL, errno.ENOTSUP, errno.EIO])
def test_a_file_system_without_folder_sync_keeps_the_files(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    real = os.fsync

    def _fsync(descriptor: int) -> None:
        if stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise OSError(code, os.strerror(code))
        real(descriptor)

    monkeypatch.setattr(os, "fsync", _fsync)
    kept = world.review(world.scan(verified(OPENSSL)))
    assert (kept is None) == (code == errno.EIO)


def test_files_whose_folder_cannot_be_synced_are_not_kept(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _fail(path: Path) -> None:
        if path == reviews_root():
            raise OSError("no")

    monkeypatch.setattr(source_match_files, "_sync_folder", _fail)
    scan_id = world.scan(verified(OPENSSL))
    assert world.review(scan_id) is None
    assert not [path for path in reviews_root().rglob("*") if not path.is_dir()]
    assert purls(world.evidence()["main"]) == [OPENSSL]


@pytest.mark.parametrize(
    "values",
    [
        {"status": "verified", "reason": "timed_out"},
        {"status": "unverified"},
        {"status": "unverified", "reason": "project_disabled"},
        {"status": "withdrawn", "reason": "timed_out"},
        {"status": "unverified", "reason": "timed_out", "review_count": 1},
        {
            "status": "unverified",
            "reason": "timed_out",
            "left_out": (source_match.LeftOut("lodash"),),
        },
        {
            "status": "unverified",
            "reason": "timed_out",
            "also_declared": (
                source_match.AlsoDeclared("pkg:npm/b@1", "b", (), "pkg:npm/b@1"),
            ),
        },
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
