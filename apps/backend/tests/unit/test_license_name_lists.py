# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A free-text license name that holds several licenses gives each of them.

The names marked "real" were read from engine output and package metadata; the
commas, slashes and line breaks that are part of ONE name come from there too.
"""

from __future__ import annotations

from typing import Any

import pytest

from services.license_normalize import normalize_license_name, normalize_license_names
from tasks.scan_source import _LICENSE_CATEGORY_DEFAULTS as CATALOG
from tasks.scan_source import _classify_license_category, _extract_spdx_ids

LISTS = [
    ("GPL-2.0-only, Apache-2.0", ["GPL-2.0-only", "Apache-2.0"]),
    ("Apache-2.0,GPL-2.0-only", ["Apache-2.0", "GPL-2.0-only"]),
    ("GPL-2.0-only; MIT License", ["GPL-2.0-only", "MIT"]),
    ("MPL-2.0/MIT License", ["MPL-2.0", "MIT"]),
    ("Apache-2.0 / GPL-3.0-or-later", ["Apache-2.0", "GPL-3.0-or-later"]),
    ("LGPL-2.1\nApache 2", ["LGPL-2.1-only", "Apache-2.0"]),
    ("Apache-2.0,\r\n  BSD-3-Clause", ["Apache-2.0", "BSD-3-Clause"]),
    ("GPLv2 + Apache 2.0", ["GPL-2.0-only", "Apache-2.0"]),
    ("AGPLv3, MIT", ["AGPL-3.0-only", "MIT"]),
    ("GPLv3+, MIT", ["GPL-3.0-or-later", "MIT"]),
    ("Mozilla Public License 2.0, MIT", ["MPL-2.0", "MIT"]),
    ("CC BY-NC 4.0, Apache-2.0", ["CC-BY-NC-4.0", "Apache-2.0"]),
    ("SSPL-1.0, Apache-2.0", ["SSPL-1.0", "Apache-2.0"]),
    ("MIT/X11, GPL-2.0", ["MIT", "GPL-2.0-only"]),
    ("MIT, BSD-3-Clause, and GPL-2.0-only", ["MIT", "BSD-3-Clause", "GPL-2.0-only"]),
    ("Apache-2.0, Apache License 2.0, MIT", ["Apache-2.0", "MIT"]),
    (
        "Apache License, Version 2.0; Eclipse Public License, Version 1.0",
        ["Apache-2.0", "EPL-1.0"],
    ),
    ("Creative Commons Attribution, NoDerivatives, 4.0; MIT", ["CC-BY-ND-4.0", "MIT"]),
    ("LGPL-2.1, see COPYING", ["LGPL-2.1-only"]),
    # real
    ("LGPL/MIT", ["LGPL-2.1-or-later", "MIT"]),
    ("MIT, 2-clause BSD", ["MIT", "BSD-2-Clause"]),
]

ONE_LICENSE = [
    # real
    ("Apache License, Version 2.0", "Apache-2.0"),
    ("MIT/X11", "MIT"),
    ("Expat (MIT/X11)", "MIT"),
    ("Public Domain, per Creative Commons CC0", "CC0-1.0"),
    ("The GNU General Public License, v2 with Universal FOSS Exception, v1.0", "GPL-2.0-only"),
    ("BSD 3-Clause License or Apache License, Version 2.0", None),
    ("Dual BSD/GPL", None),
    ("Permission to use, copy, modify, and distribute this software and its", None),
    ("BSD 3-Clause License\n        Copyright (c) 2026, Authors.", "BSD-3-Clause"),
    # other spellings
    ("Apache License, Version 2.0, January 2004", "Apache-2.0"),
    ("GNU Lesser General Public License, version 2.1 or later", "LGPL-2.1-or-later"),
    ("Creative Commons Attribution, NoDerivatives, 4.0", "CC-BY-ND-4.0"),
    ("zlib/libpng License", "Zlib"),
    ("https://www.apache.org/licenses/LICENSE-2.0", "Apache-2.0"),
    ("apache/2.0", "Apache-2.0"),
    ("MIT License, see LICENSE", "MIT"),
    ("MIT License, Copyright (c) 2026 Acme Public Licensing", "MIT"),
    ("Dual GPL-2.0/Apache-2.0", "Apache-2.0"),
    ("MIT, BSD-3-Clause, or GPL-2.0-only", None),
]


@pytest.mark.parametrize("raw,expected", LISTS)
def test_each_license_of_a_list_is_returned(raw: str, expected: list[str]) -> None:
    assert normalize_license_names(raw, CATALOG) == expected


@pytest.mark.parametrize("raw,expected", ONE_LICENSE)
def test_a_name_of_one_license_is_read_as_before(raw: str, expected: str | None) -> None:
    assert normalize_license_name(raw) == expected
    assert normalize_license_names(raw, CATALOG) == ([expected] if expected else [])


def test_an_allowed_license_does_not_hide_one_nobody_could_read() -> None:
    assert normalize_license_names("Apache-2.0, Acme EULA", CATALOG) == []
    assert normalize_license_names("MIT, Apache-2.0, Acme EULA", CATALOG) == []
    # A category the catalog does not have is as good as unread.
    assert normalize_license_names("MIT, Public Domain", CATALOG) == []
    assert normalize_license_names("GPL-2.0-only, Acme EULA", CATALOG) == ["GPL-2.0-only"]


@pytest.mark.parametrize("raw", [None, "", " , ; / ", ",", 7])
def test_nothing_to_read(raw: Any) -> None:
    assert normalize_license_names(raw, CATALOG) == []


def test_a_long_list_is_bounded() -> None:
    assert normalize_license_names("GPL-2.0-only, " + "MIT, " * 50_000, CATALOG) == [
        "GPL-2.0-only",
        "MIT",
    ]
    assert normalize_license_names("/" * 100_000, CATALOG) == []
    # An allowed license does not stand for a tail that was not read.
    assert normalize_license_names("Apache-2.0, " * 41 + "GPL-2.0-only", CATALOG) == []
    assert normalize_license_names("Apache-2.0, " + "x " * 600 + ", GPL-2.0-only", CATALOG) == []
    assert normalize_license_names("MIT, " + " \n" * 9000 + "GPL-2.0-only", CATALOG) == [
        "MIT",
        "GPL-2.0-only",
    ]


def _entries(*names: str) -> list[dict[str, Any]]:
    return [{"license": {"name": name, "url": "https://example.com"}} for name in names]


def _ids(purl: str, licenses: list[dict[str, Any]]) -> list[str]:
    return [i for i, _url in _extract_spdx_ids({"purl": purl, "licenses": licenses})]


def test_a_list_is_stored_as_licenses_that_all_apply() -> None:
    found = _extract_spdx_ids(
        {"purl": "pkg:pypi/x@1", "licenses": _entries("GPL-2.0-only, Apache-2.0")}
    )
    assert found == [
        ("GPL-2.0-only", "https://example.com"),
        ("Apache-2.0", "https://example.com"),
    ]
    assert _classify_license_category(found[0][0]) == "forbidden"


def test_a_list_beside_another_entry_is_one_side_of_the_choice() -> None:
    entries = [*_entries("GPL-2.0-only, BSD-2-Clause"), {"license": {"id": "MIT"}}]
    (combined,) = _ids("pkg:pypi/x@1", entries)
    assert combined == "(GPL-2.0-only AND BSD-2-Clause) OR MIT"
    assert _classify_license_category(combined) == "allowed"
    # Too long for the column: each on its own, none lost.
    long = _entries("GPL-2.0-or-later, LGPL-2.1-or-later, Apache-2.0", "MPL-2.0")
    assert _ids("pkg:pypi/x@1", long) == [
        "GPL-2.0-or-later",
        "LGPL-2.1-or-later",
        "Apache-2.0",
        "MPL-2.0",
    ]


def test_an_os_package_keeps_each_license_too() -> None:
    assert _ids("pkg:deb/debian/x@1", _entries("GPL-2.0-only, Apache-2.0", "MIT")) == [
        "GPL-2.0-only",
        "Apache-2.0",
        "MIT",
    ]


def test_a_slash_in_a_cargo_manifest_is_a_choice() -> None:
    assert _ids("pkg:cargo/x@1", _entries("GPL-2.0-only/Apache-2.0")) == ["Apache-2.0"]
    assert _ids("pkg:cargo/x@1", _entries("GPL-2.0-only, Apache-2.0")) == [
        "GPL-2.0-only",
        "Apache-2.0",
    ]
