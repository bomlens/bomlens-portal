# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Component change set when a scan carries several versions of one package."""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

import pytest

from services import project_diff_service
from services.project_diff_service import _components_by_package, _diff_components

_PACKAGE = uuid.uuid5(uuid.NAMESPACE_URL, "pkg:npm/lib")


class _Session:
    def __init__(self, rows: list[SimpleNamespace]) -> None:
        self._rows = rows

    async def execute(self, _stmt: Any) -> SimpleNamespace:
        return SimpleNamespace(all=lambda: self._rows)


def _row(artifact: str) -> SimpleNamespace:
    """``"1"`` or ``"1?classifier=native"``: a version and its purl qualifiers."""
    version = artifact.partition("?")[0]
    purl = f"pkg:npm/lib@{artifact}"
    return SimpleNamespace(
        component_id=_PACKAGE,
        name="lib",
        namespace=None,
        purl_no_version="pkg:npm/lib",
        cv_id=uuid.uuid5(uuid.NAMESPACE_URL, purl),
        version=version,
        purl_with_version=purl,
    )


async def _diff(
    base: list[str], target: list[str]
) -> tuple[list[str], list[str], list[tuple[str, str]]]:
    sides = [
        await _components_by_package(
            _Session([_row(v) for v in versions]),  # type: ignore[arg-type]
            scan_id=uuid.uuid4(),
        )
        for versions in (base, target)
    ]
    added, removed, changed, truncated = _diff_components(*sides)
    assert truncated is False
    return (
        [c["version"] for c in added],
        [c["version"] for c in removed],
        [(c["base_version"], c["target_version"]) for c in changed],
    )


@pytest.mark.parametrize(
    ("base", "target", "added", "removed", "changed"),
    [
        pytest.param(["1", "2"], ["1", "2"], [], [], [], id="two-kept"),
        pytest.param(["1"], ["1", "2"], ["2"], [], [], id="one-added"),
        pytest.param(["1", "2"], ["2"], [], ["1"], [], id="two-to-one"),
        pytest.param(["1", "2"], ["1"], [], ["2"], [], id="one-removed"),
        pytest.param(["1", "2"], ["1", "3"], [], [], [("2", "3")], id="one-replaced"),
        pytest.param(["1", "2"], ["3", "4"], ["3", "4"], ["1", "2"], [], id="all-replaced"),
        pytest.param(["1", "2"], ["3"], ["3"], ["1", "2"], [], id="two-replaced-by-one"),
        pytest.param(["1"], ["2"], [], [], [("1", "2")], id="single-bump"),
        pytest.param(["1"], ["1"], [], [], [], id="single-kept"),
        pytest.param([], ["1"], ["1"], [], [], id="new-package"),
        pytest.param(["1"], [], [], ["1"], [], id="dropped-package"),
        # A plain and a native jar bumped together are two changes.
        pytest.param(
            ["1", "1?classifier=native"],
            ["2", "2?classifier=native"],
            [],
            [],
            [("1", "2"), ("1", "2")],
            id="each-artifact-bumped",
        ),
        # A new artifact of a new version stays visible as an addition.
        pytest.param(
            ["1"],
            ["2", "2?classifier=native"],
            ["2"],
            [],
            [("1", "2")],
            id="bump-plus-new-artifact",
        ),
        pytest.param(
            ["1", "1?classifier=native"],
            ["1", "2?classifier=native"],
            [],
            [],
            [("1", "2")],
            id="one-artifact-bumped",
        ),
        pytest.param(
            ["1?arch=x86"], ["2?arch=arm"], [], [], [("1", "2")], id="only-row-each-side"
        ),
        pytest.param(
            ["1?classifier=a", "1?classifier=b"],
            ["2?classifier=c", "2?classifier=d"],
            ["2", "2"],
            ["1", "1"],
            [],
            id="nothing-to-pair",
        ),
        # One row left on each side pairs although the qualifiers differ.
        pytest.param(
            ["1", "1?classifier=sources"],
            ["2", "2?classifier=native"],
            [],
            [],
            [("1", "2"), ("1", "2")],
            id="last-one-each-side",
        ),
    ],
)
async def test_versions_are_compared_as_sets(
    base: list[str],
    target: list[str],
    added: list[str],
    removed: list[str],
    changed: list[tuple[str, str]],
) -> None:
    expected = (added, removed, changed)

    assert await _diff(base, target) == expected
    # The database returns the rows in no particular order.
    assert await _diff(base[::-1], target[::-1]) == expected
    assert await _diff(base, target[::-1]) == expected
    assert await _diff(base[::-1], target) == expected


async def test_pairing_is_linear_in_the_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = 20_000
    sides = [
        await _components_by_package(
            _Session([_row(f"{version}?classifier=c{i}") for i in range(rows)]),  # type: ignore[arg-type]
            scan_id=uuid.uuid4(),
        )
        for version in ("1", "2")
    ]
    calls = 0
    qualifiers = project_diff_service._qualifiers

    def counted(row: Any) -> str:
        nonlocal calls
        calls += 1
        # Stop here: a quadratic pairing would otherwise run for hours.
        assert calls <= 2 * rows, "qualifiers are computed more than once per row"
        return qualifiers(row)

    monkeypatch.setattr(project_diff_service, "_qualifiers", counted)
    added, removed, changed, truncated = _diff_components(*sides)

    assert (added, removed) == ([], [])
    assert len(changed) == project_diff_service._MAX_LIST
    assert truncated is True
    assert calls == 2 * rows
