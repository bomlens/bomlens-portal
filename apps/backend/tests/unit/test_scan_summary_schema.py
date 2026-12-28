# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``ScanSummary`` answers every field it declares from the scan row."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from models import Scan
from schemas.project_detail import ScanSummary


def test_every_field_comes_from_the_scan() -> None:
    at = datetime(2026, 12, 1, tzinfo=UTC)
    expected = {
        "id": uuid.uuid4(),
        "kind": "source",
        "status": "running",
        "progress_percent": 40,
        "started_at": at,
        "completed_at": at,
        "created_at": at,
        "ref": "main",
    }
    scan = Scan(**expected, scan_metadata={"release": " v1.2 "})
    # A new field needs a value here, or this says nothing about it.
    assert set(ScanSummary.model_fields) == {*expected, "release"}
    assert ScanSummary.model_validate(scan).model_dump() == {**expected, "release": "v1.2"}
