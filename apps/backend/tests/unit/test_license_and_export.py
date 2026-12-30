# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Licenses that all apply leave as one ``AND`` expression, and come back so."""

from __future__ import annotations

import itertools
import xml.etree.ElementTree as ET
from typing import Any

import pytest

from services.license_expression import and_operands, join_all_apply
from services.sbom_export import (
    LicenseEntry,
    _cyclonedx_license_entries,
    _spdx_license_expr,
)
from tasks.scan_source import (
    _classify_license_category,
    _extract_spdx_ids,
    _forbidden_single_license,
)

RANK = {"unknown": 0, "allowed": 1, "conditional": 2, "forbidden": 3}


def _entry(spdx_id: str | None, name: str | None = None) -> LicenseEntry:
    return {"spdx_id": spdx_id, "name": name or spdx_id or ""}


def _tier(ids: Any) -> str:
    tiers = [_classify_license_category(i) for i in ids]
    return max(tiers, key=RANK.__getitem__, default="unknown")


@pytest.mark.parametrize(
    ("entries", "expected"),
    [
        ([], []),
        ([_entry("MIT")], [{"license": {"id": "MIT"}}]),
        ([_entry("GPL-2.0+")], [{"license": {"id": "GPL-2.0+"}}]),
        ([_entry("MIT OR GPL-2.0-only")], [{"expression": "MIT OR GPL-2.0-only"}]),
        ([_entry("Vendor/EULA")], [{"license": {"name": "Vendor/EULA"}}]),
        ([_entry("Some License 1")], [{"license": {"name": "Some License 1"}}]),
        ([_entry(None, "House rules")], [{"license": {"name": "House rules"}}]),
        ([_entry("MIT"), _entry("GPL-3.0-only")], [{"expression": "GPL-3.0-only AND MIT"}]),
        (
            [_entry("Apache-2.0 OR MIT"), _entry("GPL-2.0-only WITH Classpath-exception-2.0")],
            [
                {
                    "expression": "(Apache-2.0 OR MIT) AND "
                    "GPL-2.0-only WITH Classpath-exception-2.0"
                }
            ],
        ),
        ([_entry("ISC AND MIT"), _entry("MIT")], [{"expression": "ISC AND MIT"}]),
        (
            [_entry("MIT"), _entry(None, "LicenseRef-House")],
            [{"expression": "LicenseRef-House AND MIT"}],
        ),
    ],
)
def test_the_licenses_of_a_component(entries: list[LicenseEntry], expected: list[Any]) -> None:
    assert _cyclonedx_license_entries(entries) == expected


def test_a_name_that_is_no_expression_becomes_a_reference() -> None:
    for held in (
        _entry(None, "MIT OR else (see file)"),
        _entry("Vendor / EULA\x0b"),
        _entry(None, "MIT"),
    ):
        (out,) = _cyclonedx_license_entries([held, _entry("GPL-3.0-only")])
        first, second = and_operands(out["expression"])
        assert first == "GPL-3.0-only"
        assert second.startswith("LicenseRef-") and " " not in second
    # Two names that differ only in what a reference cannot hold stay apart.
    (out,) = _cyclonedx_license_entries([_entry(None, "a b"), _entry(None, "a/b")])
    assert len(and_operands(out["expression"])) == 2


IDS = [
    "MIT",
    "GPL-3.0-only",
    "AGPL-3.0-only",
    "LGPL-2.1-or-later",
    "MIT OR GPL-2.0-only",
    "GPL-2.0-only WITH Classpath-exception-2.0",
    "Apache-2.0",
]


@pytest.mark.parametrize("count", [1, 2, 3, 4])
def test_an_exported_component_uploaded_again_keeps_its_tier(count: int) -> None:
    for ids in itertools.combinations(IDS, count):
        entries = _cyclonedx_license_entries([_entry(i) for i in ids])
        back = [i for i, _url in _extract_spdx_ids({"licenses": entries})]
        assert _tier(back) == _tier(ids), (ids, entries, back)
        assert all(len(i) <= 64 for i in back)


def test_a_long_expression_is_split_where_all_apply() -> None:
    text = "(Apache-2.0 OR MIT) AND AGPL-3.0-only AND BSD-3-Clause AND LGPL-2.1-or-later"
    assert [i for i, _url in _extract_spdx_ids({"licenses": [{"expression": text}]})] == [
        "Apache-2.0 OR MIT",
        "AGPL-3.0-only",
        "BSD-3-Clause",
        "LGPL-2.1-or-later",
    ]


def test_a_part_that_does_not_fit_does_not_leave_an_allowed_answer() -> None:
    long = "GPL-2.0-only OR GPL-3.0-only OR AGPL-3.0-only OR GPL-2.0-or-later OR SSPL-1.0"
    assert len(long) > 64
    assert _extract_spdx_ids({"licenses": [{"expression": f"MIT AND ({long})"}]}) == []
    kept = _extract_spdx_ids({"licenses": [{"expression": f"LGPL-2.1-only AND ({long})"}]})
    assert kept == [("LGPL-2.1-only", None)]
    # A choice as a whole is not taken apart.
    assert _extract_spdx_ids({"licenses": [{"expression": long}]}) == []


@pytest.mark.parametrize("purl", ["pkg:deb/debian/a@1", "pkg:rpm/a@1", "pkg:apk/alpine/a@1"])
def test_an_os_package_does_not_lose_a_part_of_a_long_expression(purl: str) -> None:
    long = "GPL-2.0-only OR GPL-3.0-only OR AGPL-3.0-only OR GPL-2.0-or-later OR SSPL-1.0"

    def read(*entries: dict[str, Any]) -> list[str]:
        return [i for i, _url in _extract_spdx_ids({"purl": purl, "licenses": list(entries)})]

    split = {"expression": f"MIT AND ({long})"}
    assert read(split) == []
    assert read({"license": {"id": "ISC"}}, split) == []
    assert read({"license": {"id": "LGPL-2.1-only"}}, split) == ["LGPL-2.1-only", "MIT"]


def test_a_short_expression_and_an_os_package_are_read_as_before() -> None:
    assert _extract_spdx_ids({"licenses": [{"expression": "GPL-3.0-only AND MIT"}]}) == [
        ("GPL-3.0-only AND MIT", None)
    ]
    choice = "GPL-2.0-only OR GPL-3.0-only OR AGPL-3.0-only OR GPL-2.0-or-later OR SSPL-1.0"
    package = {
        "purl": "pkg:deb/debian/a@1",
        "licenses": [{"license": {"id": "MIT"}}, {"expression": choice}],
    }
    assert _extract_spdx_ids(package) == [("MIT", None)]


def test_an_spdx_export_keeps_a_choice_together() -> None:
    entries = [_entry("MIT OR GPL-2.0-only"), _entry("ISC"), _entry(None, "House rules")]
    assert _spdx_license_expr(entries) == "ISC AND (MIT OR GPL-2.0-only)"


def test_the_registry_is_not_asked_about_several_licenses() -> None:
    assert _forbidden_single_license([("GPL-3.0-only", None)])
    assert not _forbidden_single_license([("GPL-3.0-only AND MIT", None)])


def test_join_all_apply_keeps_a_choice_together() -> None:
    joined = join_all_apply(["MIT or GPL-2.0-only", "ISC"])
    assert joined == "ISC AND (MIT OR GPL-2.0-only)"
    assert _classify_license_category(joined) == "allowed"
    assert join_all_apply(["MIT", "MIT"]) == "MIT"


def test_the_xml_holds_the_expression_too() -> None:
    from services.sbom_export import _CDX_NS, _license_elements

    parent = ET.Element("component")
    _license_elements(parent, _cyclonedx_license_entries([_entry("MIT"), _entry("ISC")]))
    (licenses,) = parent
    assert [(e.tag, e.text) for e in licenses] == [(f"{{{_CDX_NS}}}expression", "ISC AND MIT")]
