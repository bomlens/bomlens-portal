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
import structlog

from integrations.bomlens import stage1_names
from integrations.bomlens.stage1_names import read_names
from services.license_normalize import LicenseNames
from tasks import stage1_license_names
from tasks.scan_source import _extract_spdx_ids, _read_license_name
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
    assert stored["eng1192-slash"] == _stored(final)["eng1192-slash"]
    assert stored["eng1192-slash"] == ["LGPL-2.1-or-later", "MIT"]
    # What the engine wrote is not changed.
    assert json.dumps(final) == before


@pytest.mark.parametrize(
    ("stage1", "final", "restored"),
    [
        ([_name(LISTED)], [_id("Apache-2.0")], True),
        ([_name(LISTED)], [_name("Apache-2.0")], True),
        ([_name("GPL-2.0-only, Some licence of ours")], [_id("GPL-2.0-only")], True),
        # The engine read the name as one license that it does not list.
        ([_name("BSD, GPLv3")], [_id("BSD-3-Clause")], True),
        ([_name("BSD, GPL-2.0")], [_id("BSD-2-Clause")], True),
        ([_name("BSD, GPLv3")], [_id("BSD-2-Clause")], False),
        # An allowed license beside one that nobody can read.
        ([_name("Apache-2.0, Foo License")], [_id("Apache-2.0")], True),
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


@pytest.mark.parametrize(
    ("name", "kept", "stored"),
    [
        ("BSD, GPLv3", "BSD-3-Clause", ["GPL-3.0-only"]),
        ("BSD, GPL-2.0", "BSD-2-Clause", ["GPL-2.0-only"]),
        # Rules in another order: the first one here reads Zlib.
        ("Zlib, BSD, GPLv2", "BSD-2-Clause", ["Zlib", "GPL-2.0-only"]),
        # Unknown, as a scan without the engine stores it.
        ("Apache-2.0, Foo License", "Apache-2.0", []),
    ],
)
def test_what_is_stored_for_a_name_the_engine_read_as_one(
    tmp_path: Path, name: str, kept: str, stored: list[str]
) -> None:
    names = _names(tmp_path, _bom(_one(_name(name))))
    final = _bom(_one(_id(kept)))
    assert _stored(final) == {"a": [kept]}
    assert _stored(restore_listed_names(final, names)) == {"a": stored}


def test_a_version_2_of_the_lgpl_kept_from_a_list_with_a_forbidden_license(tmp_path: Path) -> None:
    """The rules here read that version only where nothing else is forbidden."""
    name = (
        "SSPL-1.0 / GNU Library General Public License"
        " & Lesser General Public License Version 2.0"
    )
    names = _names(tmp_path, _bom(_one(_name(name))))
    for kept in ("LGPL-2.0-only", "LGPL-2.1-only", "LGPL-2.0-or-later", "LGPL-2.1-or-later"):
        stored = _stored(restore_listed_names(_bom(_one(_id(kept))), names))["a"]
        assert "SSPL-1.0" in stored or "GPL-2.0-only" in stored, kept


@pytest.mark.parametrize(
    "name",
    [
        "GNU Lesser General Public License v2+; CDDL",
        "GNU Lesser General Public License v2, Acme EULA",
    ],
)
def test_the_one_lgpl_of_a_name_stays_what_the_engine_read(tmp_path: Path, name: str) -> None:
    """The rules here would read the GPL in it, which it does not name."""
    names = _names(tmp_path, _bom(_one(_name(name))))
    stored = _stored(restore_listed_names(_bom(_one(_id("LGPL-2.1-only"))), names))
    assert stored == {"a": ["LGPL-2.1-only"]}


@pytest.mark.parametrize(
    ("before", "after", "restored"),
    [(3, 2, False), (3, 0, False), (2, 1, False), (2, 0, False), (1, 0, True), (2, 2, True)],
)
def test_a_restricted_license_never_becomes_less_strict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, before: int, after: int, restored: bool
) -> None:
    names = _names(tmp_path, _bom(_one(_name(LISTED))))
    sbom = _bom(_one(_id("Apache-2.0")))
    monkeypatch.setattr(
        "tasks.stage1_license_names._rank",
        lambda c: after if "name" in c["licenses"][0]["license"] else before,
    )
    assert (restore_listed_names(sbom, names) is not sbom) is restored


def test_what_the_project_declared_stays(tmp_path: Path) -> None:
    names = _names(tmp_path, _bom(_one(_name(LISTED))))
    found = _one(_id("Apache-2.0"))
    mark = {"name": "bomlens:declared", "value": "true"}
    declared = {**found, "properties": [{"name": "bomlens:origin", "value": "x"}, mark]}
    other = {**found, "properties": [{**mark, "value": "false"}]}
    now = restore_listed_names(_bom(found, declared, other), names)["components"]
    assert [c["licenses"] for c in now] == [[_name(LISTED)], [_id("Apache-2.0")], [_name(LISTED)]]


def test_a_mark_that_stage_1_already_had_is_not_a_declaration(tmp_path: Path) -> None:
    mark = {"properties": [{"name": "bomlens:declared", "value": "true"}]}
    final = _bom(_one(_id("Apache-2.0"), **mark))
    # Also when only one of two entries of the component had it.
    for others in ([], [_one(_name(LISTED))]):
        names = _names(tmp_path, _bom(_one(_name(LISTED), **mark), *others))
        assert _stored(restore_listed_names(final, names)) == {"a": ["GPL-2.0-only", "Apache-2.0"]}
    names = _names(tmp_path, _bom(_one(_name(LISTED))))
    assert restore_listed_names(final, names) is final


def test_the_component_is_the_same_by_package_url_and_version(tmp_path: Path) -> None:
    listed, kept = _one(_name(LISTED)), _one(_id("Apache-2.0"))

    def unchanged(stage1: dict[str, Any], final: dict[str, Any]) -> bool:
        return restore_listed_names(final, _names(tmp_path, stage1)) is final

    assert not unchanged(_bom(listed), _bom(kept))
    assert unchanged(_bom(listed), _bom({**kept, "version": "2"}))
    assert unchanged(_bom(listed), _bom({**kept, "purl": "pkg:npm/b@1"}))
    assert unchanged(_bom(listed, _one(_name("GPL-3.0-only, MIT"))), _bom(kept))
    assert not unchanged(_bom(listed, listed), _bom(kept))


def test_each_of_two_entries_of_a_component_is_judged_by_itself(tmp_path: Path) -> None:
    names = _names(tmp_path, _bom(_one(_name(LISTED))))
    final = _bom(*(_one(_id(spdx_id)) for spdx_id in ("Apache-2.0", "ISC", "GPL-2.0-only")))
    now = restore_listed_names(final, names)["components"]
    assert [c["licenses"] for c in now] == [[_name(LISTED)], [_id("ISC")], [_name(LISTED)]]


def test_the_names_put_back_are_bounded_and_read_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    names = _names(tmp_path, _bom(_one(_name(LISTED))))
    sbom = _bom(*(_one(_id("Apache-2.0")) for _ in range(3)))
    read: list[str] = []

    def reading(name: str, purl: object) -> LicenseNames:
        read.append(name)
        return _read_license_name(name, purl)

    monkeypatch.setattr(stage1_license_names, "_read_license_name", reading)
    monkeypatch.setattr(stage1_license_names, "MAX_KEPT_CHARS", 3 * len(LISTED))
    assert restore_listed_names(sbom, names) != sbom
    assert read == [LISTED]
    monkeypatch.setattr(stage1_license_names, "MAX_KEPT_CHARS", 3 * len(LISTED) - 1)
    assert restore_listed_names(sbom, names) is sbom


def test_a_name_is_read_as_the_ecosystem_means_it(tmp_path: Path) -> None:
    """In Cargo a slash is a choice, elsewhere it makes a list."""

    def one(kind: str) -> dict[str, Any]:
        return {**_one(_name("GPL-2.0-only/Apache-2.0")), "purl": f"pkg:{kind}/a@1"}

    names = _names(tmp_path, _bom(one("npm"), one("cargo")))
    final = [{**one(kind), "licenses": [_id("Apache-2.0")]} for kind in ("npm", "cargo")]
    now = restore_listed_names(_bom(*final), names)["components"]
    assert [c == before for c, before in zip(now, final, strict=True)] == [False, True]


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


def test_what_cannot_be_read_gives_no_name_and_says_why(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "app_1_bom.json"

    def why(folder: Path = tmp_path, **bounds: int) -> list[tuple[str, str]]:
        with monkeypatch.context() as patch, structlog.testing.capture_logs() as logs:
            for bound, value in bounds.items():
                patch.setattr(stage1_names, bound, value)
            assert bool(read_names(folder)) is not bool(logs)
        return [(entry["log_level"], entry["reason"]) for entry in logs]

    # Nothing is wrong when stage 1 made none.
    assert why(tmp_path / "gone") == [("info", "missing")]
    assert why() == [("info", "missing")]
    for text in ("{", '{"a":' * 100_000):
        path.write_text(text)
        assert why() == [("warning", "invalid")]

    good = json.dumps(_bom(_one(_name(LISTED))))
    path.write_text(good)
    values = good.count("{") + good.count("[")
    enough = {
        "MAX_BYTES": len(good),
        "MAX_VALUES": values,
        "MAX_COMPONENTS": 1,
        "MAX_KEPT_CHARS": len(LISTED),
        "_MAX_FILES": 1,
    }
    assert why(**enough) == []
    for bound, value in enough.items():
        assert why(**{**enough, bound: value - 1}) == [("warning", "too_large")], bound
    (tmp_path / "other_1_bom.json").write_text(good)
    assert why() == [("warning", "invalid")]


def test_too_many_values_are_not_parsed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "app_1_bom.json").write_text("[" * (stage1_names.MAX_VALUES + 1))
    monkeypatch.setattr(json, "loads", lambda data: pytest.fail("parsed"))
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
