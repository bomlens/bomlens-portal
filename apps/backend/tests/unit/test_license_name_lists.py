# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A free-text license name that holds several licenses gives each of them.

The names marked "real" were read from engine output and package metadata; the
commas, slashes and line breaks that are part of ONE name come from there too.
"""

from __future__ import annotations

import random
import time
from typing import Any

import pytest

from services.license_normalize import _unwrap, normalize_license_name, read_license_names
from tasks.scan_container import _license_ids
from tasks.scan_source import _LICENSE_CATEGORY_DEFAULTS as CATALOG
from tasks.scan_source import _classify_license_category, _extract_spdx_ids

TRIPLE = "MPL-1.1 OR GPL-2.0-only OR LGPL-2.1-only"
RANK = {"conditional": 1, "forbidden": 2}


def _read(raw: Any, categories: Any) -> list[str]:
    return read_license_names(raw, categories).ids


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
    # A notice or a choice in one part leaves the others.
    ("GPL-2.0-only, MIT, Copyright 2020 A", ["GPL-2.0-only", "MIT"]),
    ("GPL-2.0 (Copyright 2020 A), MIT", ["GPL-2.0-only", "MIT"]),
    ("GPL-2.0-only, MIT or Apache-2.0", ["GPL-2.0-only"]),
    ("GNU General Public License, version 2, June 1991", ["GPL-2.0-only"]),
    # Brackets and quotes.
    ("(GPL-2.0-only, MIT)", ["GPL-2.0-only", "MIT"]),
    ('"GPL-2.0-only", "MIT"', ["GPL-2.0-only", "MIT"]),
    ("[MIT, GPL-3.0]", ["MIT", "GPL-3.0-only"]),
    ("[GPL-3.0/MIT], BSD-3-Clause", ["GPL-3.0-only", "MIT", "BSD-3-Clause"]),
    ("MIT, Licensed without warranty", ["MIT"]),
    ("BSD-2-Clause, Dual GPL-3.0/Apache-2.0", ["BSD-2-Clause", "Apache-2.0"]),
    ("(MIT), (GPL-3.0)", ["MIT", "GPL-3.0-only"]),
    # The GNU names without a version, and with their short form.
    ("GNU General Public License, Apache License 2.0", ["GPL-2.0-or-later", "Apache-2.0"]),
    ("GNU General Public License; BSD-3-Clause", ["GPL-2.0-or-later", "BSD-3-Clause"]),
    ("GNU Affero General Public License, BSD-3-Clause", ["AGPL-3.0-or-later", "BSD-3-Clause"]),
    ("GNU General Public License/MPL-2.0", ["GPL-2.0-or-later", "MPL-2.0"]),
    ("GNU Lesser General Public License, BSD 3-Clause", ["LGPL-2.1-or-later", "BSD-3-Clause"]),
    ("GNU General Public License (GPL), MIT", ["GPL-2.0-or-later", "MIT"]),
    ("GNU General Public License v3 (GPLv3), MIT", ["GPL-3.0-only", "MIT"]),
    # Nothing says that one can be chosen.
    ("MIT/GPL", ["MIT", "GPL-2.0-or-later"]),
    ("Artistic/GPL", ["GPL-2.0-or-later"]),
    ("MPL 1.1, GPL 2.0, LGPL 2.1", ["MPL-1.1", "GPL-2.0-only", "LGPL-2.1-only"]),
    ("MPL 1.1/GPL 2.0/LGPL 2.1/MIT", ["MPL-1.1", "GPL-2.0-only", "LGPL-2.1-only", "MIT"]),
    # Mozilla's choice of three.
    ("MPL 1.1/GPL 2.0/LGPL 2.1", [TRIPLE]),
    (
        "GPL-2.0+/LGPL-2.1+/MPL-1.1",
        ["GPL-2.0-or-later OR LGPL-2.1-or-later OR MPL-1.1"],
    ),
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
    ("GPL-2.0-only, MIT, or BSD-3-Clause", None),
    ("Dual GPL-2.0-only, Apache-2.0", "Apache-2.0"),
]


@pytest.mark.parametrize("raw,expected", LISTS)
def test_each_license_of_a_list_is_returned(raw: str, expected: list[str]) -> None:
    assert _read(raw, CATALOG) == expected


@pytest.mark.parametrize("raw,expected", ONE_LICENSE)
def test_a_name_of_one_license_is_read_as_before(raw: str, expected: str | None) -> None:
    assert normalize_license_name(raw) == expected
    assert _read(raw, CATALOG) == ([expected] if expected else [])


def test_an_allowed_license_does_not_hide_one_nobody_could_read() -> None:
    for name in ("Apache-2.0, EUPL-1.2", "MIT, CeCILL 2.1", "Apache-2.0, Acme EULA"):
        assert read_license_names(name, CATALOG) == ([], True)
    assert read_license_names("GPL-2.0-only, Acme EULA", CATALOG) == (["GPL-2.0-only"], True)
    assert read_license_names("GPL-2.0-only, MIT", CATALOG) == (["GPL-2.0-only", "MIT"], False)
    assert _read("Apache-2.0, Acme EULA", CATALOG) == []
    assert _read("MIT, Apache-2.0, Acme EULA", CATALOG) == []
    # A category the catalog does not have is as good as unread.
    assert _read("MIT, Public Domain", CATALOG) == []
    assert _read("GPL-2.0-only, Acme EULA", CATALOG) == ["GPL-2.0-only"]


@pytest.mark.parametrize("raw", [None, "", " , ; / ", ",", 7])
def test_nothing_to_read(raw: Any) -> None:
    assert _read(raw, CATALOG) == []


def test_a_long_list_is_bounded() -> None:
    assert _read("GPL-2.0-only, " + "MIT, " * 50_000, CATALOG) == [
        "GPL-2.0-only",
        "MIT",
    ]
    assert _read("/" * 100_000, CATALOG) == []
    # An allowed license does not stand for a tail that was not read.
    assert _read("Apache-2.0, " * 81 + "GPL-2.0-only", CATALOG) == []
    assert _read("Apache-2.0, " + "x " * 2100 + ", GPL-2.0-only", CATALOG) == []
    assert _read("MIT, " + " \n" * 9000 + "GPL-2.0-only", CATALOG) == [
        "MIT",
        "GPL-2.0-only",
    ]


@pytest.mark.parametrize(
    "raw",
    [
        "(" * 50_000 + "MIT, GPL-2.0-only" + ")" * 50_000,
        "[(" * 25_000 + "MIT, GPL-2.0-only" + ")]" * 25_000,
        "\"'" * 25_000 + "MIT, GPL-2.0-only" + "'\"" * 25_000,
        "(" * 100_000,
        ", ".join(["(" * 40 + "MIT" + ")" * 40] * 2_000),
    ],
    ids=["brackets", "mixed", "quotes", "open", "parts"],
)
def test_wrapping_does_not_take_long(raw: str) -> None:
    start = time.process_time()
    read = read_license_names(raw, CATALOG)
    assert time.process_time() - start < 1
    # Nothing allowed is made of what was cut off.
    assert read.ids == [] and (read.unread or normalize_license_name(raw) is None)


def test_a_few_brackets_and_quotes_are_taken_off() -> None:
    assert _read("([\"('MIT, GPL-2.0-only')\"])", CATALOG) == ["MIT", "GPL-2.0-only"]
    # No more than that: each layer reads the whole text again.
    assert _unwrap("(" * 9 + "MIT" + ")" * 9) == "((((MIT))))"


MIT_TEXT = """MIT License

Copyright (c) 2026 Authors

Permission is hereby granted, free of charge, to any person obtaining a copy of this
software and associated documentation files (the "Software"), to deal in the Software
without restriction, including without limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons
to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or
substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY.
"""


def test_the_text_of_a_license_is_no_list() -> None:
    # As before: the text as a whole has no name, so the registry is asked.
    assert normalize_license_name(MIT_TEXT) is None
    assert read_license_names(MIT_TEXT, CATALOG) == ([], False)
    assert _read(MIT_TEXT + "\nGPL-3.0-only", CATALOG) == ["MIT", "GPL-3.0-only"]


def _rank(ids: list[str]) -> int:
    return max((RANK.get(_classify_license_category(i), 0) for i in ids), default=0)


def test_no_name_becomes_less_strict_than_it_was() -> None:
    """Random lists against the single reading that was stored before."""
    pieces = [
        "GNU General Public License", "GNU Lesser General Public License",
        "GNU Affero General Public License", "GNU Library General Public License",
        "General Public License (GPL)", "GNU GPL", "GPLv2+", "GPL-3.0", "LGPL", "AGPLv3",
        "GNU General Public License v2 or later", "Apache License, Version 2.0", "Apache 2",
        "MIT License", "MIT", "BSD 3-Clause", "2-clause BSD", "MPL 1.1", "MPL-2.0", "GPL 2.0",
        "LGPL 2.1", "Eclipse Public License 1.0", "CC BY-NC 4.0", "SSPL-1.0", "EUPL-1.2",
        "Creative Commons Attribution, NonCommercial 4.0", "Acme EULA", "Version 2", "3",
        "Copyright (c) 2020 A", "All rights reserved", "without warranty", "see LICENSE",
        "Dual", "either", "Public Domain", "zlib/libpng", "MIT/X11", "2001", "Artistic 2.0",
        "with Classpath exception", "or later",
    ]  # fmt: skip
    joints = [", ", ",", "; ", "/", " / ", "\n", " + ", " & ", " and ", " or ", " ", ", or "]
    pick = random.Random(1041)
    strict = 0
    for _ in range(30_000):
        name = pick.choice(pieces)
        for _ in range(pick.randint(1, 4)):
            name += pick.choice(joints) + pick.choice(pieces)
        if pick.random() < 0.1:
            name = f"({name})"
        before = normalize_license_name(name)
        old = _rank([before] if before else [])
        strict += old > 0
        for cargo in (False, True):
            read = read_license_names(name, CATALOG, slash_is_choice=cargo)
            assert _rank(read.ids) >= old, (name, before, read)
    assert strict > 5_000


@pytest.mark.parametrize(
    ("names", "others", "expected"),
    [
        # Nobody could read the name before, and the other entry decided alone.
        (["MIT, 2-clause BSD"], ["GPL-3.0-only"], ["MIT", "BSD-2-Clause", "GPL-3.0-only"]),
        (["LGPL/MIT"], ["GPL-3.0-only"], ["LGPL-2.1-or-later", "MIT", "GPL-3.0-only"]),
        (["MIT, 2-clause BSD"], ["MPL-2.0"], ["MIT", "BSD-2-Clause", "MPL-2.0"]),
        # The longer expression does not fit the column.
        (
            ["GPL-3.0-only, 2-clause BSD"],
            ["GPL-2.0-only OR AGPL-3.0-only", "SSPL-1.0"],
            ["GPL-3.0-only", "BSD-2-Clause", "GPL-2.0-only OR AGPL-3.0-only", "SSPL-1.0"],
        ),
        (
            ["MPL 1.1/GPL 2.0/LGPL 2.1"],
            ["GPL-3.0-only"],
            ["MPL-1.1 OR GPL-2.0-only OR LGPL-2.1-only", "GPL-3.0-only"],
        ),
        (
            ["GPL, GPLv2+"],
            ["AGPL-3.0-only AND SSPL-1.0 AND GPL-2.0-or-later"],
            ["GPL-2.0-or-later", "AGPL-3.0-only AND SSPL-1.0 AND GPL-2.0-or-later"],
        ),
    ],
)
def test_reading_a_name_does_not_lift_another_entry(
    names: list[str], others: list[str], expected: list[str]
) -> None:
    entries = _entries(*names)
    for other in others:
        entries.append({"expression": other} if " AND " in other else {"license": {"id": other}})
    assert _ids("pkg:pypi/x@1", entries) == expected


def test_a_name_read_as_before_is_not_lifted_by_one_read_newly() -> None:
    entries = _entries("GNU General Public License v3.0", "MIT, 2-clause BSD")
    assert _ids("pkg:pypi/x@1", entries) == ["GPL-3.0-only", "MIT", "BSD-2-Clause"]


def test_a_stricter_reading_stays_a_choice() -> None:
    """Of one license the name said Apache-2.0, and the component was allowed."""
    entries = [*_entries("GPL-2.0-only, Apache-2.0"), {"license": {"id": "MPL-2.0"}}]
    assert normalize_license_name("GPL-2.0-only, Apache-2.0") == "Apache-2.0"
    assert _ids("pkg:pypi/x@1", entries) == ["(GPL-2.0-only AND Apache-2.0) OR MPL-2.0"]


def test_no_component_becomes_less_strict_than_it_was() -> None:
    """Random entries against the ``OR`` of one license per name, as before."""
    names = [
        "MIT, 2-clause BSD", "LGPL/MIT", "GPL-2.0-only, Apache-2.0", "GPL", "MIT License",
        "GNU General Public License; MIT", "MPL 1.1/GPL 2.0/LGPL 2.1", "Apache-2.0, EUPL-1.2",
        "CDDL + GPLv2 with classpath exception", "Acme EULA", "MIT", "(BSD; ISC)",
        "GNU General Public License v3.0",
    ]  # fmt: skip
    ids = ["GPL-3.0-only", "MIT", "MPL-2.0", "AGPL-3.0-only OR MIT", "LGPL-2.1-only", "X-1"]
    pick = random.Random(1041)
    lifted = 0
    for _ in range(20_000):
        entries: list[dict[str, Any]] = []
        single: list[str] = []
        joined: list[str] = []
        for _ in range(pick.randint(1, 4)):
            if pick.random() < 0.6:
                name = pick.choice(names)
                entries += _entries(name)
                one = normalize_license_name(name)
                single += [one] if one else []
                read = read_license_names(name, CATALOG).ids
                joined += [f"({' AND '.join(read)})"] if read else []
            else:
                spdx_id = pick.choice(ids)
                kind = pick.choice(["id", "expression"])
                entries.append(
                    {"license": {"id": spdx_id}} if kind == "id" else {"expression": spdx_id}
                )
                single.append(spdx_id)
                joined.append(spdx_id)
        before = " OR ".join(single)
        old = _rank([before] if len(before) <= 64 else [])
        assert _rank(_ids("pkg:pypi/x@1", entries)) >= old, entries
        lifted += _rank([" OR ".join(joined)]) < old
    # The rule was needed.
    assert lifted > 200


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


def test_a_container_package_is_read_as_its_ecosystem_means_it() -> None:
    held = {"Licenses": ["GPL-2.0-only/Apache-2.0"]}
    assert _license_ids(held, "pkg:cargo/x@1") == ["Apache-2.0"]
    assert _license_ids(held, "pkg:deb/debian/x@1") == ["GPL-2.0-only", "Apache-2.0"]
    assert _license_ids(held) == ["GPL-2.0-only", "Apache-2.0"]


def test_a_slash_in_a_cargo_manifest_is_a_choice() -> None:
    assert _ids("pkg:cargo/x@1", _entries("GPL-2.0-only/Apache-2.0")) == ["Apache-2.0"]
    assert _ids("pkg:cargo/x@1", _entries("GPL-2.0-only, Apache-2.0")) == [
        "GPL-2.0-only",
        "Apache-2.0",
    ]


@pytest.mark.parametrize(
    ("name", "ids"),
    [
        (
            "GNU Lesser General Public License v2 or later (LGPLv2+), MIT",
            ["LGPL-2.1-or-later", "MIT"],
        ),
        ("GNU Library General Public License v2 or, MIT", ["LGPL-2.0-only", "MIT"]),
        ("MIT; GNU Library General Public License v2", ["MIT", "LGPL-2.0-only"]),
        ("LGPLv2, MIT", ["LGPL-2.0-only", "MIT"]),
    ],
)
def test_the_lesser_gpl_version_2_in_a_list(name: str, ids: list[str]) -> None:
    assert read_license_names(name, CATALOG) == (ids, False)


@pytest.mark.parametrize(
    "name",
    [
        "GNU Lesser General Public License v2.1/AGPL, GNU Library General Public License v2 or",
        # Only the start of a long name is matched, which ends here after a whole word.
        "The GNU Lesser General Public License v2, " + "MIT, " * 50 + "Commercial",
    ],
)
def test_a_list_with_more_than_the_lesser_gpl_stays_forbidden(name: str) -> None:
    assert "GPL-2.0-only" in read_license_names(name, CATALOG).ids


@pytest.mark.parametrize(
    ("name", "ids"),
    [
        (
            "CDDL-1.0 + GNU General Public License v2 with the Classpath exception",
            ["CDDL-1.0", "GPL-2.0-only"],
        ),
        (
            "EPL 2.0 / GNU General Public License, version 2 with the GNU Classpath Exception",
            ["EPL-2.0"],
        ),
    ],
)
def test_the_classpath_exception_is_not_read_in_a_list(name: str, ids: list[str]) -> None:
    """A list with it is often a choice, so it blocks nothing it did not before."""
    assert read_license_names(name, CATALOG).ids == ids
