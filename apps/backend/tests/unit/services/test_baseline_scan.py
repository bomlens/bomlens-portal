# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which scans are baseline scans (2b-09a security review, M1). The judgment
built on it runs on Postgres in
``tests/integration/scan/test_sca_portal_judgment_db.py``."""

from __future__ import annotations

from typing import Any

import pytest

from services.baseline_scan import is_baseline_scan, main_line_ref
from services.scan_service import normalize_ref


def _baseline(
    kind: str = "source",
    raw: str | None = None,
    *,
    default_branch: str | None = None,
    scan_ref: Any = "stored",
    pins: tuple[str | None, str | None, str | None] = (None, None, None),
    **metadata: Any,
) -> bool:
    if raw is not None:
        metadata["ref"] = raw
    return is_baseline_scan(
        kind=kind,
        metadata=metadata,
        scan_ref=normalize_ref(raw) if scan_ref == "stored" else scan_ref,
        default_branch=default_branch,
        requested_sha=pins[0],
        scanned_sha=pins[1],
        ref_tip_sha=pins[2],
    )


@pytest.mark.parametrize("kind", ["source", "sbom", "container"])
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, True),
        ("main", True),
        ("refs/heads/main", True),
        ("refs/heads/feature/x", False),
        ("feature/x", False),
        ("refs/tags/main", False),
        ("refs/pull/12/merge", False),
        ("refs/merge-requests/7/head", False),
        ("refs/remotes/origin/main", False),
        ("fix#1", False),
        ("", False),
    ],
)
def test_the_ref_rule(kind: str, raw: str | None, expected: bool) -> None:
    assert _baseline(kind, raw) is expected


def test_an_uploaded_archive_is_never_baseline() -> None:
    assert not _baseline("source", None, source_type="upload")
    assert not _baseline("source", "main", source_type=" UPLOAD ")
    assert _baseline("source", "main", source_type="git")


def test_a_requested_ref_the_row_does_not_carry_is_not_baseline() -> None:
    assert not _baseline("source", "main", scan_ref=None)
    assert not _baseline("source", None, scan_ref="main")
    assert not _baseline("source", 7)  # type: ignore[arg-type]


def test_a_fetch_that_fell_back_is_not_baseline() -> None:
    assert not _baseline("source", None, ref_fallback={"requested_ref": "x", "reason": "gone"})


def test_the_main_line_is_the_default_branch() -> None:
    assert main_line_ref(None) == main_line_ref("  ") == "main"
    assert _baseline("source", "refs/heads/master", default_branch="master")
    assert not _baseline("source", "main", default_branch="master")


def test_a_refs_path_other_than_a_branch_is_never_the_main_line() -> None:
    """Only ``refs/heads/`` names a branch. A ``refs/`` path the retention key
    keeps as written never counts, even when the default branch is spelled the
    same way (the one case the ref comparison alone would let through)."""
    path = "refs/remotes/origin/main"
    assert normalize_ref(path) == path
    assert not _baseline("source", path, default_branch=path)


@pytest.mark.parametrize("raw", [None, "main"])
@pytest.mark.parametrize(
    ("pins", "expected"),
    [
        ((None, "a" * 40, None), True),
        (("a" * 40, "a" * 40, "a" * 40), True),
        (("a" * 40, "a" * 40, "b" * 40), False),
        (("a" * 40, "a" * 40, None), False),
        (("a" * 40, None, "a" * 40), False),
        (("a" * 40, None, None), False),
    ],
)
def test_a_pinned_scan_speaks_for_the_branch_only_from_its_tip(
    raw: str | None, pins: tuple[str | None, str | None, str | None], expected: bool
) -> None:
    assert _baseline("source", raw, pins=pins) is expected
