# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""License names of stage 1, read and put back (engine 1.19.2 output)."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest

from integrations.bomlens import stage1_names
from integrations.bomlens.stage1_names import read_names
from tasks.scan_source import _extract_spdx_ids
from tasks.stage1_license_names import restore_listed_names

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
STAGE1 = FIXTURES / "bomlens-stage1" / "joined-names_bom.json"
FINAL = FIXTURES / "bomlens" / "source-joined-names" / "demo_1.0.0_bom.json"
LISTED = "GPL-2.0-only, Apache-2.0"


def _stored(sbom: dict[str, Any]) -> dict[str, list[str]]:
    return {c["name"]: [i for i, _ in _extract_spdx_ids(c)] for c in sbom["components"]}


def _one(*licenses: dict[str, Any], version: str = "1", **more: Any) -> dict[str, Any]:
    purl = f"pkg:npm/a@{version}"
    return {"name": "a", "version": version, "purl": purl, "licenses": list(licenses), **more}


def _name(name: str) -> dict[str, Any]:
    return {"license": {"name": name}}


def _id(spdx_id: str) -> dict[str, Any]:
    return {"license": {"id": spdx_id}}


def _bom(*components: Any) -> dict[str, Any]:
    return {"bomFormat": "CycloneDX", "components": list(components)}


def _names(tmp_path: Path, document: Any) -> stage1_names.LicenseEntryNames:
    (tmp_path / "app_1_bom.json").write_text(json.dumps(document))
    return read_names(tmp_path)


def test_each_license_of_a_captured_name_is_back(tmp_path: Path) -> None:
    shutil.copy(STAGE1, tmp_path / "demo_1.0.0_bom.json")
    final = json.loads(FINAL.read_text())
    before = json.dumps(final)
    assert _stored(final)["eng1192-gpl-apache"] == ["Apache-2.0"]

    stored = _stored(restore_listed_names(final, read_names(tmp_path)))

    assert stored["eng1192-gpl-apache"] == ["GPL-2.0-only", "Apache-2.0"]
    assert stored["eng1192-agpl-apache"] == ["AGPL-3.0-only", "Apache-2.0"]
    assert stored["eng1192-gpl3-mit"] == ["GPL-3.0-only", "MIT"]
    assert stored["eng1192-gpl-bsd"] == ["GPL-2.0-only", "BSD-3-Clause"]
    # The engine left these as they were.
    assert stored["eng1192-gpl-mit"] == ["GPL-2.0-only", "MIT"]
    # What the engine wrote is not changed.
    assert json.dumps(final) == before


@pytest.mark.parametrize(
    ("stage1", "final", "restored"),
    [
        ([_name(LISTED)], [_id("Apache-2.0")], True),
        ([_name(LISTED)], [_name("Apache-2.0")], True),
        ([_name("GPL-2.0-only, Some licence of ours")], [_id("GPL-2.0-only")], True),
        # In the entry it was in, beside others.
        ([_id("MIT"), _name(LISTED)], [_id("MIT"), _id("Apache-2.0")], True),
        # A name of one license is read by the engine.
        ([_name("Apache License, Version 2.0")], [_id("Apache-2.0")], False),
        # What the engine has is none of those listed, or in another entry.
        ([_name(LISTED)], [_id("ISC")], False),
        ([_name(LISTED), _id("MIT")], [_id("MIT"), _id("Apache-2.0")], False),
        ([_name(LISTED)], [_id("Apache-2.0"), _id("MIT")], False),
        ([_name(LISTED)], [{"expression": "Apache-2.0"}], False),
        ([_name(LISTED)], [], False),
        ([_id("GPL-2.0-only")], [_id("Apache-2.0")], False),
    ],
)
def test_only_a_name_that_lists_several_is_put_back(
    tmp_path: Path, stage1: list[Any], final: list[Any], restored: bool
) -> None:
    names = _names(tmp_path, _bom(_one(*stage1)))
    sbom = _bom(_one(*final))
    found = restore_listed_names(sbom, names)
    assert (found != sbom) is restored
    if restored:
        listed = [(e["license"].get("name")) for e in stage1]
        now = [e["license"].get("name") for e in found["components"][0]["licenses"]]
        assert now == listed


def test_the_rest_of_an_entry_stays(tmp_path: Path) -> None:
    names = _names(tmp_path, _bom(_one(_name(LISTED))))
    entry = {"license": {"id": "Apache-2.0", "url": "https://a.example"}, "x": 1}
    (component,) = restore_listed_names(_bom(_one(entry)), names)["components"]
    assert component["licenses"] == [
        {"license": {"name": LISTED, "url": "https://a.example"}, "x": 1}
    ]


def test_a_component_never_becomes_less_strict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    names = _names(tmp_path, _bom(_one(_name(LISTED))))
    sbom = _bom(_one(_id("Apache-2.0")))
    monkeypatch.setattr(
        "tasks.stage1_license_names._rank",
        lambda c: 1 if "name" in c["licenses"][0]["license"] else 3,
    )
    assert restore_listed_names(sbom, names) is sbom


def test_the_component_is_the_same_by_package_url_and_version(tmp_path: Path) -> None:
    listed, kept = _one(_name(LISTED)), _one(_id("Apache-2.0"))

    def unchanged(stage1: dict[str, Any], final: dict[str, Any]) -> bool:
        return restore_listed_names(final, _names(tmp_path, stage1)) is final

    assert not unchanged(_bom(listed), _bom(kept))
    assert unchanged(_bom(listed), _bom({**kept, "version": "2"}))
    assert unchanged(_bom(listed), _bom({**kept, "purl": "pkg:npm/b@1"}))
    # There twice: which of them it is cannot be told.
    assert unchanged(_bom(listed), _bom(kept, dict(kept)))
    assert unchanged(_bom(listed, _one(_name("GPL-3.0-only, MIT"))), _bom(kept))
    assert not unchanged(_bom(listed, listed), _bom(kept))


def test_a_component_inside_another_is_found(tmp_path: Path) -> None:
    def outer(inner: dict[str, Any]) -> dict[str, Any]:
        return {"name": "o", "version": "1", "purl": "pkg:npm/o@1", "components": [inner]}

    names = _names(tmp_path, _bom(outer(_one(_name(LISTED)))))
    (found,) = restore_listed_names(_bom(outer(_one(_id("Apache-2.0")))), names)["components"]
    assert found["components"][0]["licenses"] == [_name(LISTED)]


@pytest.mark.parametrize(
    "document",
    [
        "text",
        [],
        {},
        _bom("x", 3, None),
        _bom({"purl": 5, "licenses": [_name(LISTED)]}),
        _bom({"purl": "p" * 3000, "licenses": [_name(LISTED)]}),
        _bom(_one(_name("GPL-2.0-only, " * 400))),
        _bom(_one(*[_name(LISTED)] * 65)),
        _bom({**_one(), "licenses": {"a": 1}}),
        _bom({**_one(), "licenses": ["x", {"license": 5}, {"license": {"name": 5}}]}),
    ],
)
def test_what_is_odd_or_too_long_gives_no_name(tmp_path: Path, document: Any) -> None:
    assert _names(tmp_path, document) == {}


def test_what_cannot_be_read_gives_no_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "app_1_bom.json"
    assert read_names(tmp_path / "gone") == {}
    assert read_names(tmp_path) == {}
    path.write_text("{")
    assert read_names(tmp_path) == {}
    path.write_text('{"a":' * 100_000)
    assert read_names(tmp_path) == {}

    good = json.dumps(_bom(_one(_name(LISTED))))
    path.write_text(good)
    assert len(read_names(tmp_path)) == 1
    with monkeypatch.context() as patch:
        patch.setattr(stage1_names, "MAX_BYTES", len(good) - 1)
        assert read_names(tmp_path) == {}
        patch.setattr(stage1_names, "MAX_BYTES", len(good))
        patch.setattr(stage1_names, "MAX_COMPONENTS", 0)
        assert read_names(tmp_path) == {}
    (tmp_path / "other_1_bom.json").write_text(good)
    assert read_names(tmp_path) == {}


@pytest.mark.parametrize("kind", ["link", "pipe", "folder"])
def test_only_a_file_is_read(tmp_path: Path, kind: str) -> None:
    good = json.dumps(_bom(_one(_name(LISTED))))
    out = tmp_path / "out"
    out.mkdir()
    path = out / "app_1_bom.json"
    writer = None
    if kind == "link":
        (tmp_path / "elsewhere").write_text(good)
        path.symlink_to(tmp_path / "elsewhere")
    elif kind == "pipe":
        os.mkfifo(path)
        writer = os.open(path, os.O_RDWR)
        os.write(writer, good.encode())
    else:
        path.mkdir()
    assert read_names(out) == {}
    if writer is not None:
        os.close(writer)
        # Nor is one that nothing writes to waited for.
        assert read_names(out) == {}
