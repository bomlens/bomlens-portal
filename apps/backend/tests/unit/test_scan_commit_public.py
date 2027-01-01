# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``commit_sha`` of a scan as clients read it: a CI run compares it with its own."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest

from models import Scan
from schemas.scan import ScanPublic

ASKED, READ = "a" * 40, "b" * 40


@pytest.mark.parametrize(
    ("requested", "scanned", "commit"),
    [(None, None, None), (ASKED, None, ASKED), (None, READ, READ), (ASKED, ASKED, ASKED)],
)
def test_the_commit_of_a_scan(
    requested: str | None, scanned: str | None, commit: str | None
) -> None:
    now = datetime.now(UTC)
    scan = Scan(
        id=uuid.uuid4(),
        project_id=uuid.uuid4(),
        kind="source",
        status="running",
        progress_percent=0,
        scan_metadata={},
        requested_sha=requested,
        scanned_sha=scanned,
        created_at=now,
        updated_at=now,
    )
    assert ScanPublic.from_scan(scan).model_dump()["commit_sha"] == commit
