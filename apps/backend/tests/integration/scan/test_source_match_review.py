# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a scan keeps for a review, through the real save step on the engine
output in ``fixtures/bomlens-match``: the items, and files from which the scan's
libraries can be worked out again."""

from __future__ import annotations

import json
import shutil
import uuid
from collections.abc import Iterator
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from integrations.bomlens.contract import load_manifest, read_output
from integrations.bomlens.stage1_names import ComponentNames, LicenseEntryNames
from models import ComponentVersion, License, LicenseFinding, ScanComponent
from models.source_match import SourceMatchItem, SourceMatchReview
from services import source_match_files, source_match_items
from services.source_match_files import PORTAL_BEFORE_ROLE, read_kept, review_dir
from tasks import source_match_before
from tasks._scan_pipeline import mark_succeeded
from tasks.bomlens_result import apply_bomlens_result
from tasks.source_match_before import read_before
from tasks.source_match_result import (
    MatchedLibrary,
    declared_names,
    judge_source_match,
    read_matched,
    split_matched,
)
from tasks.stage1_license_names import restore_listed_names
from tests._db_required import migrate_to_head
from tests._source_match_world import MatchWorld, remove_worlds

pytestmark = pytest.mark.integration

MATCH = Path(__file__).resolve().parents[2] / "fixtures" / "bomlens-match"
JUDGE = partial(judge_source_match, generation=1, host="match.example.com")
WITH_ITEMS = [
    "matched",
    "no-match",
    "same-purl",
    "same-name",
    "joined-name",
    "contest",
    "contest-copies",
    "contest-uneven",
    "large-file",
    "unread-file",
]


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
    remove_worlds()


def _scan(world: MatchWorld, case: str, *, hour: int = 0, **more: Any) -> uuid.UUID:
    folder = world.folder / uuid.uuid4().hex
    shutil.copytree(MATCH / case, folder)
    scan_id = world.start_scan("main", hour=hour)
    apply_bomlens_result(scan_uuid=scan_id, output_dir=folder, judge_source_match=JUDGE, **more)
    mark_succeeded(scan_id)
    return scan_id


def _review(world: MatchWorld, scan_id: uuid.UUID) -> SourceMatchReview:
    review = world.review(scan_id)
    assert review is not None
    return review


def _items(review_id: uuid.UUID) -> dict[str, SourceMatchItem]:
    with sync_session_scope() as session:
        rows = session.scalars(
            select(SourceMatchItem).where(SourceMatchItem.review_id == review_id)
        ).all()
        session.expunge_all()
        return {row.item_number: row for row in rows}


def _again(review: SourceMatchReview, names: LicenseEntryNames) -> tuple[MatchedLibrary, ...]:
    """The scan's libraries, worked out from the review's folder alone."""
    folder = review_dir(review.project_id, review.id)
    result = load_manifest(folder)
    output = result.output("sbom.cyclonedx")
    assert output is not None
    sbom = read_output(folder, output).document
    declared, libraries = split_matched(restore_listed_names(sbom, names))
    return read_matched(result, folder, libraries, declared, declared_names(sbom)).libraries


def _stored_match(scan_id: uuid.UUID) -> dict[str, set[str]]:
    """The licences of each component only the match added, as the scan has them."""
    with sync_session_scope() as session:
        rows = session.execute(
            select(ComponentVersion.purl_with_version, License.spdx_id)
            .join(ScanComponent, ScanComponent.component_version_id == ComponentVersion.id)
            .outerjoin(
                LicenseFinding,
                (LicenseFinding.component_version_id == ComponentVersion.id)
                & (LicenseFinding.scan_id == ScanComponent.scan_id),
            )
            .outerjoin(License, License.id == LicenseFinding.license_id)
            .where(
                ScanComponent.scan_id == scan_id,
                ScanComponent.raw_data["source"].astext == "scanoss",
            )
        ).all()
    found: dict[str, set[str]] = {}
    for purl, spdx_id in rows:
        found.setdefault(purl, set()).update({spdx_id} - {None})
    return found


@pytest.mark.parametrize("case", WITH_ITEMS)
def test_the_kept_files_give_back_what_the_scan_stored(world: MatchWorld, case: str) -> None:
    scan_id = _scan(world, case)
    review = _review(world, scan_id)
    data = read_kept(review.project_id, review, PORTAL_BEFORE_ROLE)
    assert data is not None
    before = read_before(data)
    assert before.libraries == _again(review, before.stage1_names)
    assert _stored_match(scan_id) == {
        library.purl_with_version: set(library.all_licenses)
        for library in before.libraries
        if library.absent is None and library.declared_purl is None
    }
    # The engine finds its own files by the names in its manifest, whatever is beside them.
    assert set(review.files) == {
        path.name for path in review_dir(review.project_id, review.id).iterdir()
    }
    stored = _items(review.id)
    assert review.problem is None and stored
    assert {f["name_key"] for item in stored.values() for f in item.files} == {
        candidate["name_key"] for candidate in before.candidates
    }


def test_the_file_has_the_names_of_stage_one_and_the_declared_packages(
    world: MatchWorld,
) -> None:
    names: LicenseEntryNames = {
        ("pkg:npm/lodash@4.17.21", "4.17.21"): ComponentNames(("MIT and ISC",))
    }
    review = _review(world, _scan(world, "matched", stage1_names=names))
    data = read_kept(review.project_id, review, PORTAL_BEFORE_ROLE)
    assert data is not None
    before = read_before(data)
    assert before.stage1_names == names
    lodash = next(p for p in before.declared if p["name"] == "lodash")
    assert (lodash["purl"], lodash["version"]) == ("pkg:npm/lodash@4.17.21", "4.17.21")
    assert "lodash" in before.names
    assert not {"openssl", "onegpl"} & {p["name"] for p in before.declared}
    (candidate,) = (c for c in before.candidates if c["name_key"] == "onegpl")
    assert [f["licenses"] for f in candidate["files"]] == [["GPL-2.0-only"]] * 2


def test_the_items_as_they_are_stored(world: MatchWorld) -> None:
    review = _review(world, _scan(world, "contest"))
    stored = _items(review.id)
    assert {(row.kind, row.name, row.file_count) for row in stored.values()} == {
        ("group", "alpha", 2),
        ("contest", "src/shared/x.c", 1),
        ("contest", "src/shared/y.c", 1),
        ("contest", "src/shared/z.c", 1),
    }
    group = stored["pkg:github/example/alpha"]
    assert (group.tier, group.reasons, group.licenses, group.versions, group.blocked) == (
        "decide",
        ["copyleft"],
        ["GPL-3.0-only"],
        {"1.0.0": 2},
        None,
    )
    assert set(group.files[0]) == {"path", "lines", "rkey", "akey", "url", "name_key"}


@pytest.mark.parametrize(
    ("bytes_", "blocked"), [(16_000_000, None), (16_038_695, "file_too_large")]
)
def test_the_size_is_that_of_the_scanned_file(
    world: MatchWorld, tmp_path: Path, bytes_: int, blocked: str | None
) -> None:
    source = tmp_path / "source" / "src" / "big"
    source.mkdir(parents=True)
    with open(source / "a.c", "wb") as file:
        file.truncate(bytes_)
    (source / "b.c").write_bytes(b"x")
    review = _review(world, _scan(world, "large-file", source_dir=tmp_path / "source"))
    (item,) = _items(review.id).values()
    assert item.blocked == blocked


def test_evidence_has_the_digest_of_its_files_and_carries_it_on(world: MatchWorld) -> None:
    _scan(world, "same-purl")
    (item,) = world.evidence()["main"].components
    (other,) = item["also"]
    assert len({item["files_sha256"], other["files_sha256"]}) == 2
    # No file of it can be compared, so nothing says that it can.
    _scan(world, "unread-file", hour=1)
    (item,) = world.evidence()["main"].components
    assert "files_sha256" not in item


def test_a_file_over_the_limit_leaves_the_match_and_nothing_to_decide(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(source_match_before, "MAX_OUTPUT_BYTES", 10)
    scan_id = _scan(world, "contest")
    result, review = world.result(scan_id), _review(world, scan_id)
    assert result is not None and (result.status, result.review_count) == ("verified", 4)
    assert review.problem == "too_large" and _items(review.id) == {}
    assert PORTAL_BEFORE_ROLE not in {entry["role"] for entry in review.files.values()}


def test_too_many_items_leave_the_match_and_nothing_to_decide(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(source_match_items, "MAX_ITEMS", 3)
    scan_id = _scan(world, "contest")
    result, review = world.result(scan_id), _review(world, scan_id)
    assert result is not None and result.status == "verified"
    assert review.problem == "too_large" and _items(review.id) == {}


def test_a_scan_that_runs_again_replaces_its_items(world: MatchWorld) -> None:
    scan_id = world.start_scan("main")
    reviews = []
    for case in ("contest", "large-file"):
        folder = world.folder / uuid.uuid4().hex
        shutil.copytree(MATCH / case, folder)
        apply_bomlens_result(scan_uuid=scan_id, output_dir=folder, judge_source_match=JUDGE)
        reviews.append(_review(world, scan_id))
    assert _items(reviews[0].id) == {}
    assert set(_items(reviews[1].id)) == {"pkg:github/example/big"}


def test_a_changed_file_is_not_read_back(world: MatchWorld) -> None:
    """Even when somebody changes the manifest beside it too."""
    review = _review(world, _scan(world, "contest"))
    path = review_dir(review.project_id, review.id) / source_match_files.PORTAL_BEFORE_NAME
    assert read_kept(review.project_id, review, PORTAL_BEFORE_ROLE) == path.read_bytes()
    document = json.loads(path.read_bytes())
    path.write_text(json.dumps({**document, "declared": []}), encoding="utf-8")
    assert read_kept(review.project_id, review, PORTAL_BEFORE_ROLE) is None
    outside = world.folder / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    path.unlink()
    path.symlink_to(outside)
    assert read_kept(review.project_id, review, PORTAL_BEFORE_ROLE) is None
