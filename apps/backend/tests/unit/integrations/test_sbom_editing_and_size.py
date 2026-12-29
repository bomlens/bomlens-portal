# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Reading and editing a large SBOM or lockfile without a second copy of it."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from integrations import cdxgen, cocoapods_lockfile, json_size, npm_lockfile
from integrations.build_worker import client, protocol
from integrations.npm_lockfile import NpmLockfileData, read_lockfile
from integrations.sbom_scope_filter import editable_copy, filter_sbom_to_runtime_scope
from services.sbom_document_metadata import stamp_document_metadata

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
SBOMS = sorted((FIXTURES / "sbom").glob("real_cyclonedx_*.json")) + [
    FIXTURES / "sbom_ingest" / "real_cyclonedx_large_js_2544.cdx.json"
]


def _drop_some(sbom: dict[str, Any]) -> None:
    npm = [
        c["purl"] for c in sbom.get("components", []) if c.get("purl", "").startswith("pkg:npm/")
    ]
    lock = NpmLockfileData(scope_by_purl=dict.fromkeys(npm[::2], "dev"))
    filter_sbom_to_runtime_scope(sbom, npm_lock=lock)


def _add_pods(sbom: dict[str, Any]) -> None:
    pods = cocoapods_lockfile.read_podfile_lock(FIXTURES / "cocoapods")
    assert pods is not None
    assert cocoapods_lockfile.merge_into_sbom(sbom, pods) > 0


def _stamp(sbom: dict[str, Any]) -> None:
    stamp_document_metadata(sbom, scan_kind="source")


@pytest.mark.parametrize("edit", [_drop_some, _add_pods, _stamp])
@pytest.mark.parametrize("path", SBOMS, ids=lambda p: p.name)
def test_an_edit_of_the_copy_is_complete_and_leaves_the_original(
    path: Path, edit: Callable[[dict[str, Any]], None]
) -> None:
    sbom = json.loads(path.read_text(encoding="utf-8"))
    before, expected = copy.deepcopy(sbom), copy.deepcopy(sbom)
    edit(expected)
    working = editable_copy(sbom)
    edit(working)
    assert working == expected
    assert sbom == before


def test_the_edits_change_the_samples() -> None:
    """Or the test above would hold for a copy that nothing was done to."""
    sbom = json.loads(SBOMS[-1].read_text(encoding="utf-8"))
    for edit in (_drop_some, _add_pods, _stamp):
        working = editable_copy(sbom)
        edit(working)
        assert working != sbom


def test_the_copy_shares_the_components() -> None:
    sbom = json.loads(SBOMS[-1].read_text(encoding="utf-8"))
    pairs = zip(editable_copy(sbom)["components"], sbom["components"], strict=True)
    assert all(ours is theirs for ours, theirs in pairs)


@pytest.mark.parametrize("sbom", [{}, {"components": None, "dependencies": "x", "metadata": []}])
def test_a_document_of_another_shape_is_copied_as_it_is(sbom: dict[str, Any]) -> None:
    assert editable_copy(sbom) == sbom


def _nested(levels: int) -> str:
    """``levels`` lists and objects inside each other."""
    return '{"a":' * (levels - 1) + "[]" + "}" * (levels - 1)


@pytest.mark.parametrize("value", ["1", '"[[["'])
def test_a_value_that_holds_nothing_has_no_depth(value: str) -> None:
    assert not json_size.deeper_than(json.loads(value), 0)


def test_depth_is_counted_in_lists_and_objects() -> None:
    value = json.loads(_nested(5))
    assert json_size.deeper_than(value, 4)
    assert not json_size.deeper_than(value, 5)


def test_an_sbom_nested_too_deep_is_refused(tmp_path: Path) -> None:
    sent = tmp_path / "sbom.json"
    sent.write_text(_nested(protocol.MAX_SBOM_DEPTH))
    assert client.load_sbom(sent)
    for levels in (protocol.MAX_SBOM_DEPTH + 1, 1_000_000):
        sent.write_text(_nested(levels))
        with pytest.raises(cdxgen.CdxgenFailed, match="nested more than 64|cannot be read"):
            client.load_sbom(sent)


@pytest.mark.parametrize("path", SBOMS, ids=lambda p: p.name)
def test_real_sboms_are_read(path: Path) -> None:
    sbom = client.load_sbom(path)
    # Far from the limit, so another cdxgen release does not reach it.
    assert not json_size.deeper_than(sbom, protocol.MAX_SBOM_DEPTH // 4)


_LOCK = '{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0"}}}'


@pytest.mark.parametrize("name", ["package-lock.json", "package.json"])
def test_a_lockfile_nested_too_deep_is_left_out(name: str, tmp_path: Path) -> None:
    (tmp_path / name).write_text(_nested(1_000_000))
    assert read_lockfile(tmp_path) is None
    assert npm_lockfile._read_manifest(tmp_path) is None


def test_a_lockfile_is_measured_before_it_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "package-lock.json").write_text(_LOCK)
    marks = json_size.marks([_LOCK.encode()])
    monkeypatch.setattr(npm_lockfile, "MAX_LOCKFILE_MARKS", marks)
    assert read_lockfile(tmp_path) is not None
    monkeypatch.setattr(npm_lockfile, "MAX_LOCKFILE_MARKS", marks - 1)

    def never(*_a: Any, **_k: Any) -> None:
        raise AssertionError("parsed")

    monkeypatch.setattr("json.loads", never)
    assert read_lockfile(tmp_path) is None


def test_the_lockfile_limit_leaves_room_for_the_largest_real_ones() -> None:
    root = Path(__file__).resolve().parents[5]
    for path in (root / "apps/frontend/package-lock.json", root / "docs-site/package-lock.json"):
        data = path.read_bytes()
        at_the_size_limit = json_size.marks([data]) / len(data) * npm_lockfile.MAX_LOCKFILE_BYTES
        assert at_the_size_limit * 1.5 < npm_lockfile.MAX_LOCKFILE_MARKS


def test_only_the_texts_of_a_mixed_dependency_map_are_kept() -> None:
    assert npm_lockfile._as_str_str_map({"a": "^1", "b": 2}) == {"a": "^1"}
    whole = {"a": "^1"}
    assert npm_lockfile._as_str_str_map(whole) is whole
