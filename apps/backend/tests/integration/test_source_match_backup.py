# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A backup holds the review files, and a restore gives the same bytes back."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from services.source_match_files import review_dir, reviews_root
from tasks.backup import _create_workspace_archive, _extract_workspace_archive
from tests._db_required import migrate_to_head
from tests._source_match_world import MatchWorld, remove_worlds, verified

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def test_restored_review_files_match_their_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sync_session: Session
) -> None:
    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    world = MatchWorld(sync_session, tmp_path)
    review = world.review(world.scan(verified("pkg:github/openssl/openssl@1.1.1")))
    assert review is not None and len(review.files) == 6

    archive = tmp_path / "workspace.tar.gz"
    assert _create_workspace_archive(archive)
    shutil.rmtree(reviews_root())
    _extract_workspace_archive(archive)

    folder = review_dir(world.project_id, review.id)
    restored = {
        path.name: (hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_size)
        for path in folder.iterdir()
    }
    assert restored == {
        name: (entry["sha256"], entry["bytes"]) for name, entry in review.files.items()
    }
    remove_worlds()
