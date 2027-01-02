# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a source match review changes for the controls, on made-up lists. Against
the gate and the database: ``tests/integration/test_source_match_effect.py``."""

from __future__ import annotations

import uuid
from dataclasses import replace
from typing import Any

import pytest

from services.source_match_effect import (
    RULES,
    Facts,
    Finding,
    Hit,
    LicenseRow,
    Rules,
    approval_needed,
    differences,
    entries,
    hits_of,
    let_go,
    split_unchecked,
    unchecked,
)
from services.source_match_gate import LibraryFacts, MatchRecord

PROJECT = uuid.uuid4()
RECORD = MatchRecord(PROJECT, None, True, True, None)


def _purl(name: str) -> str:
    return f"pkg:github/example/{name}@1.0"


def _library(name: str, *licenses: str, **more: Any) -> dict[str, Any]:
    return {
        "purl": _purl(name),
        "name": name,
        "version": "1.0",
        "licenses": list(licenses),
        "also": [],
        "absent": None,
        "declared": False,
        "counts": True,
        "excluded_scope": False,
        **more,
    }


def _carried(name: str, *licenses: str, cves: tuple[str, ...] = ()) -> dict[str, Any]:
    return {
        "purl": _purl(name),
        "name": name,
        "licenses": list(licenses),
        "critical_cves": list(cves),
        "carried": "name_declared",
    }


def _cve(name: str, cve: str, severity: str = "critical", **more: Any) -> Finding:
    given = Finding(_purl(name), cve, severity, None, None, False, True, None)
    return given._replace(**more)


def _facts(rules: Rules | None = None, **more: Any) -> Facts:
    more.setdefault("record", RECORD)
    return Facts(rules=rules or Rules(), **more)


def _gone(
    before: list[dict[str, Any]], after: list[dict[str, Any]], facts: Facts
) -> tuple[set[Hit], set[Hit]]:
    first, then = hits_of(before, before, facts), hits_of(after, before, facts)
    return first - then, then - first


def test_every_blocking_item_is_named_not_only_the_first_fifty() -> None:
    libraries = [_library(f"lib{n:02}", "GPL-2.0-only") for n in range(52)]
    rows = [LicenseRow(x["purl"], "GPL-2.0-only", "forbidden", True) for x in libraries]
    facts = _facts(licenses=rows, forbidden={("GPL-2.0-only", x["purl"]) for x in libraries})
    for place in (0, 50, 51):
        after = [x for n, x in enumerate(libraries) if n != place]
        assert _gone(libraries, after, facts) == (
            {Hit("forbidden_license", libraries[place]["purl"], "GPL-2.0-only")},
            set(),
        )
    # And of evidence that is only carried on.
    carried = [_carried(f"lib{n:02}", "GPL-2.0-only") for n in range(52)]
    assert _gone(carried, carried[:50] + carried[51:], facts) == (
        {Hit("forbidden_license", carried[50]["purl"], "GPL-2.0-only")},
        set(),
    )


@pytest.mark.parametrize(
    ("rules", "finding", "expected"),
    [
        (Rules(), _cve("a", "CVE-1"), {"critical_cve"}),
        (Rules(), _cve("a", "CVE-1", "high"), set()),
        (Rules(epss_threshold=0.5), _cve("a", "CVE-1", "low", epss_score=0.5), {"epss"}),
        (Rules(epss_threshold=0.5), _cve("a", "CVE-1", "low", epss_score=0.49), set()),
        (Rules(kev=True), _cve("a", "CVE-1", "low", kev=True), {"kev"}),
        (Rules(), _cve("a", "CVE-1", "low", kev=True), set()),
        (Rules(block_severity="high"), _cve("a", "CVE-1", "high"), {"check_cve"}),
        (Rules(block_severity="high"), _cve("a", "CVE-1", "medium"), set()),
        (
            Rules(block_severity="high", block_priority="high"),
            _cve("a", "CVE-1", "low", priority="urgent"),
            {"check_cve"},
        ),
        (
            Rules(block_severity="high", block_priority="high"),
            _cve("a", "CVE-1", "low", priority="medium"),
            set(),
        ),
        # A priority nobody has worked out keeps the check from passing.
        (Rules(block_severity="high", block_priority="high"), _cve("a", "C", "low"), {"check_cve"}),
        (
            Rules(block_severity="high", block_priority="high", priorities_stored=False),
            _cve("a", "CVE-1", "low", priority="medium"),
            {"check_cve"},
        ),
        (Rules(closing_needs_approval=True), _cve("a", "CVE-1", "low"), {"open_vulnerability"}),
    ],
)
def test_the_rules_a_cve_counts_by(rules: Rules, finding: Finding, expected: set[str]) -> None:
    libraries = [_library("a", "MIT")]
    allowed, newly = _gone(libraries, [], _facts(rules, findings=[finding]))
    assert {(hit.rule, hit.purl, hit.value) for hit in allowed} == {
        (rule, _purl("a"), finding.cve) for rule in expected
    }
    assert newly == set()


def test_one_cve_of_two_libraries_stays_with_the_other() -> None:
    libraries = [_library("a"), _library("b")]
    facts = _facts(findings=[_cve("a", "CVE-1"), _cve("b", "CVE-1")])
    assert _gone(libraries, libraries[1:], facts) == (
        {Hit("critical_cve", _purl("a"), "CVE-1")},
        set(),
    )


def test_the_new_decisions_answer_for_what_the_base_allowed() -> None:
    """a is out already and stays out, b goes now, c comes back."""
    before = [_library(name, "GPL-2.0-only") for name in "abc"]
    facts = _facts(
        licenses=[LicenseRow(x["purl"], "GPL-2.0-only", "forbidden", True) for x in before],
        forbidden={("GPL-2.0-only", x["purl"]) for x in before},
    )
    a, b, c = (Hit("forbidden_license", x["purl"], "GPL-2.0-only") for x in before)
    assert differences(before, [before[1]], [before[2]], facts) == ({a, b}, {c})


def test_what_only_the_base_blocks_is_allowed_too() -> None:
    """The base left the only CVE with a score out, so it blocks for having none."""
    before = [_library("a"), _library("b")]
    facts = _facts(
        Rules(epss_threshold=0.9, epss_on_missing_data="block"),
        findings=[
            _cve("a", "CVE-1", "low", epss_score=0.1),
            _cve("b", "CVE-2", "low"),
        ],
    )
    missing = Hit("epss_no_data", None, None)
    assert differences(before, before[1:], before, facts) == ({missing}, set())
    assert differences(before, before, before[1:], facts) == (set(), {missing})


@pytest.mark.parametrize("axis", ["epss", "kev"])
def test_the_only_cve_with_or_without_data(axis: str) -> None:
    """Missing data blocks only while none of the findings has any."""
    libraries = [_library("a"), _library("b")]
    known: dict[str, Any]
    unknown: dict[str, Any]
    if axis == "epss":
        rules = Rules(epss_threshold=0.9, epss_on_missing_data="block")
        known, unknown = {"epss_score": 0.1}, {"epss_score": None}
    else:
        rules = Rules(kev=True, kev_on_missing_data="block")
        known, unknown = {"kev_known": True}, {"kev_known": False}
    missing = Hit(f"{axis}_no_data", None, None)
    alone = _facts(rules, findings=[_cve("a", "CVE-1", "low", **unknown)])
    assert _gone(libraries, libraries[1:], alone) == ({missing}, set())
    # Without the only one that has data, the gate starts to block.
    both = _facts(
        rules,
        findings=[_cve("a", "CVE-1", "low", **known), _cve("b", "CVE-2", "low", **unknown)],
    )
    assert _gone(libraries, libraries[1:], both) == (set(), {missing})


def test_an_unreachable_critical_is_let_through_and_no_other() -> None:
    libraries = [_library("a"), _library("b")]
    facts = _facts(
        Rules(reachable_critical_only=True, block_severity="critical"),
        findings=[_cve("a", "CVE-1", reachable=False), _cve("b", "CVE-2")],
    )
    first = hits_of(libraries, libraries, facts)
    assert first == {
        Hit("critical_cve", _purl("b"), "CVE-2"),
        Hit("check_cve", _purl("b"), "CVE-2"),
    }
    assert hits_of(libraries[1:], libraries, facts) == first
    # Only where the gate asks for it.
    strict = replace(facts, rules=replace(facts.rules, reachable_critical_only=False))
    assert Hit("critical_cve", _purl("a"), "CVE-1") in hits_of(libraries, libraries, strict)


def test_only_a_conditional_licence_is_an_approval_that_goes() -> None:
    purl = _purl("a").rpartition("@")[0]
    rows = [
        LicenseRow(_purl("a"), "LGPL-2.1-only", "conditional", True),
        LicenseRow(_purl("a"), "MIT", "allowed", True),
        LicenseRow(_purl("b"), "MIT", "allowed", True),
        # With a forbidden one the gate blocks, and nobody is asked.
        LicenseRow(_purl("c"), "MPL-2.0", "conditional", True),
        LicenseRow(_purl("c"), "GPL-2.0-only", "forbidden", True),
    ]
    libraries = [
        _library("a", "LGPL-2.1-only", "MIT"),
        _library("b", "MIT"),
        _library("c", "MPL-2.0", "GPL-2.0-only"),
    ]
    allowed, newly = _gone(libraries, [], _facts(licenses=rows))
    assert (allowed, newly) == ({Hit("component_approval", purl, "LGPL-2.1-only\nMIT")}, set())
    # Without the forbidden licence, somebody is asked.
    after = [libraries[0], libraries[1], _library("c", "MPL-2.0")]
    allowed, newly = _gone(libraries, after, _facts(licenses=rows))
    assert allowed == set()
    assert newly == {Hit("component_approval", _purl("c").rpartition("@")[0], "MPL-2.0")}


def test_another_version_of_a_component_keeps_its_question_open() -> None:
    other = "pkg:github/example/a@2.0"
    rows = [
        LicenseRow(_purl("a"), "MPL-2.0", "conditional", True),
        LicenseRow(other, "MPL-2.0", "conditional", False),
    ]
    libraries = [_library("a", "MPL-2.0")]
    assert _gone(libraries, [], _facts(licenses=rows)) == (set(), set())


def test_of_a_declared_package_only_the_match_goes() -> None:
    """Its CVEs, its own licences and what the malicious list says stay."""
    library = _library("a", "GPL-2.0-only", declared=True)
    facts = _facts(
        licenses=[
            LicenseRow(_purl("a"), "GPL-2.0-only", "forbidden", True),
            LicenseRow(_purl("a"), "GPL-3.0-only", "forbidden", False),
        ],
        forbidden={("GPL-2.0-only", _purl("a")), ("GPL-3.0-only", _purl("a"))},
        findings=[_cve("a", "CVE-1")],
        libraries=LibraryFacts(malicious=frozenset({_purl("a")})),
    )
    licence = Hit("forbidden_license", _purl("a"), "GPL-2.0-only")
    assert _gone([library], [], facts) == ({licence}, set())


def test_a_declared_package_the_match_alone_kept_in_goes_whole() -> None:
    library = _library("a", "MIT", declared=True, excluded_scope=True)
    facts = _facts(findings=[_cve("a", "CVE-1")])
    assert _gone([library], [], facts) == (set(), set())
    left_out = replace(facts, rules=Rules(excluded_scope=True))
    assert _gone([library], [], left_out)[0] == {Hit("critical_cve", _purl("a"), "CVE-1")}


def test_licences_that_are_only_noted_or_of_an_absent_library_do_not_count() -> None:
    forbidden = {("GPL-2.0-only", _purl(name)) for name in "ab"}
    libraries = [
        _library("a", "GPL-2.0-only", declared=True, counts=False),
        _library("b", "GPL-2.0-only", absent="name_declared"),
    ]
    assert hits_of(libraries, libraries, _facts(forbidden=forbidden)) == set()


def test_two_libraries_of_one_address_and_one_of_them_goes() -> None:
    """The address keeps its CVE, and the other library its licence."""
    before = [_library("a", "GPL-2.0-only", "MIT")]
    after = [_library("a", "MIT")]
    rows = [
        LicenseRow(_purl("a"), "GPL-2.0-only", "forbidden", True),
        LicenseRow(_purl("a"), "MIT", "allowed", True),
    ]
    facts = _facts(
        licenses=rows, forbidden={("GPL-2.0-only", _purl("a"))}, findings=[_cve("a", "CVE-1")]
    )
    assert _gone(before, after, facts) == (
        {Hit("forbidden_license", _purl("a"), "GPL-2.0-only")},
        set(),
    )


def test_an_address_the_scan_did_not_have_is_named() -> None:
    before = [_library("a", "MIT")]
    after = [_library("b", "MPL-2.0")]
    facts = _facts(
        categories={"MPL-2.0": "conditional"},
        libraries=LibraryFacts(malicious=frozenset({_purl("b")})),
    )
    allowed, newly = _gone(before, after, facts)
    assert allowed == set()
    assert newly == {
        Hit("not_matched", _purl("b"), None),
        Hit("malicious", _purl("b"), None),
        Hit("component_approval", _purl("b").rpartition("@")[0], "MPL-2.0"),
    }


@pytest.mark.parametrize(
    ("rules", "waived", "counts"),
    [
        (Rules(), (), True),
        (Rules(malicious_blocks=False), (), False),
        (Rules(), (_purl("a").rpartition("@")[0],), False),
    ],
)
def test_a_malicious_library(rules: Rules, waived: tuple[str, ...], counts: bool) -> None:
    facts = _facts(
        rules, libraries=LibraryFacts(malicious=frozenset({_purl("a")})), waived=frozenset(waived)
    )
    expected = {Hit("malicious", _purl("a"), None)} if counts else set()
    for libraries in ([_library("a")], [_carried("a")]):
        assert _gone(libraries, [], facts) == (expected, set())


def test_a_carried_cve_that_was_closed_does_not_count() -> None:
    libraries = [_carried("a", cves=("CVE-1", "CVE-2"))]
    facts = _facts(
        Rules(closing_needs_approval=True),
        libraries=LibraryFacts(closed=frozenset({(PROJECT, _purl("a"), "CVE-1")})),
    )
    assert _gone(libraries, [], facts)[0] == {
        Hit("critical_cve", _purl("a"), "CVE-2"),
        Hit("open_vulnerability", _purl("a"), "CVE-2"),
    }


# ---------------------------------------------------------------------------
# Libraries the scan has only by decisions
# ---------------------------------------------------------------------------


def _moved(name: str, *licenses: str, to: str = "2.0", **more: Any) -> dict[str, Any]:
    """The library with a corrected version."""
    return _library(
        name,
        *licenses,
        **{
            "purl": _purl(name).replace("@1.0", f"@{to}"),
            "version": to,
            "reviewed": True,
            "replaces": [_purl(name)],
            **more,
        },
    )


def test_a_version_without_the_cve_lets_it_go() -> None:
    before, after = [_library("a")], [_moved("a")]
    facts = _facts(
        asked=frozenset({_purl("a"), after[0]["purl"]}), of_lists=[_cve("a", "CVE-1")]
    )
    gone = Hit("critical_cve", _purl("a"), "CVE-1")
    assert differences(before, before, after, facts) == ({gone}, set())
    assert let_go(before, after, facts) == ({gone}, set())
    # And back, as when the decision is taken back.
    assert differences(before, after, before, facts) == (set(), {gone})


def test_of_two_libraries_with_one_address_one_can_stay() -> None:
    """The CVE of the one that stays says nothing about the one that moves."""
    before = [_library("a")]
    after = [_library("a"), _moved("a")]
    new = after[1]["purl"]
    facts = _facts(
        asked=frozenset({_purl("a"), new}),
        of_lists=[_cve("a", "CVE-1"), _cve("a", "CVE-1", purl=new)],
    )
    also = Hit("critical_cve", new, "CVE-1")
    assert differences(before, before, after, facts) == (set(), {also})
    # Taken back, it is only on the address that both have.
    assert differences(before, after, before, facts) == ({also}, set())
    # Where nothing stays there, it is the same thing.
    assert differences(before, before, after[1:], facts) == (set(), set())


def test_what_only_the_scan_found_goes_and_makes_nothing_old() -> None:
    before, after = [_library("a")], [_moved("a")]
    new = after[0]["purl"]
    facts = _facts(
        asked=frozenset({_purl("a"), new}),
        of_lists=[_cve("a", "CVE-1", purl=new)],
        replaced=[_cve("a", "CVE-1"), _cve("a", "CVE-2")],
    )
    gone = Hit("critical_cve", _purl("a"), "CVE-2")
    came = Hit("critical_cve", new, "CVE-1")
    assert differences(before, before, after, facts) == ({gone}, {came})
    assert let_go(before, after, facts) == ({gone}, set())
    # It stays with its library.
    assert differences(before, [], before, facts) == (set(), set())


def test_a_library_nobody_can_check_has_to_be_allowed() -> None:
    before, there = [_library("a")], _library("b", unchecked=True)
    facts = _facts(asked=frozenset({_purl("b")}))
    hit = Hit("unchecked", _purl("b"), None)
    assert differences(before, before, [*before, there], facts) == ({hit}, set())
    # Again where it is in force already, and not when it goes.
    assert differences(before, [*before, there], [*before, there], facts) == ({hit}, set())
    assert differences(before, [*before, there], before, facts) == (set(), set())
    # The scan has it without decisions, or does not get it.
    assert unchecked([there], [there]) == set()
    assert unchecked([], [_library("b", unchecked=True, absent="name_declared")]) == set()
    assert approval_needed({hit}, "loosening_only")
    [entry] = entries({hit})
    other = {"rule": "critical_cve", "purl": "p", "value": "CVE-1"}
    assert split_unchecked([other, entry]) == ([other], [entry])


def test_what_stays_the_same_in_the_other_version() -> None:
    before, after = [_library("a", "GPL-2.0-only")], [_moved("a", "GPL-2.0-only")]
    new = after[0]["purl"]
    facts = _facts(
        asked=frozenset({_purl("a"), new}),
        of_lists=[
            _cve("a", "CVE-1"),
            _cve("a", "CVE-1", purl=new),
            _cve("a", "CVE-2", purl=new),
        ],
        forbidden={("GPL-2.0-only", _purl("a")), ("GPL-2.0-only", new)},
    )
    assert differences(before, before, after, facts) == (
        set(),
        {Hit("critical_cve", new, "CVE-2")},
    )
    assert let_go(before, after, facts) == (set(), set())
    # An exception for the old version says nothing about the new one.
    excepted = replace(facts, forbidden={("GPL-2.0-only", new)})
    assert Hit("forbidden_license", new, "GPL-2.0-only") in differences(
        before, before, after, excepted
    )[1]


def test_a_version_corrected_twice() -> None:
    """Both previews are about the version the match says."""
    before, base = [_library("a", "GPL-2.0-only")], [_moved("a", "GPL-2.0-only")]
    after = [_moved("a", "GPL-2.0-only", to="3.0")]
    purls = {x["purl"] for x in (*before, *base, *after)}
    facts = _facts(
        asked=frozenset(purls), forbidden={("GPL-2.0-only", purl) for purl in purls}
    )
    assert differences(before, base, after, facts) == (set(), set())


def test_only_a_library_nothing_is_known_of_is_named_as_such() -> None:
    before, after = [_library("a")], [_library("a"), _library("b"), _library("c")]
    facts = _facts(asked=frozenset({_purl("b")}))
    assert differences(before, before, after, facts)[1] == {Hit("not_matched", _purl("c"), None)}
    assert let_go(before, after, facts) == (set(), {_purl("c")})
    assert let_go(before, after[:2], facts) == (set(), set())


@pytest.mark.parametrize(
    ("more", "counts"),
    [
        ({"reviewed": True}, True),
        # Nobody has said that it is that library.
        ({}, False),
        # A package manager names it, so it counts without the match.
        ({"reviewed": True, "declared": True}, False),
    ],
)
def test_end_of_life_of_a_library_somebody_looked_at(more: dict[str, Any], counts: bool) -> None:
    facts = _facts(
        Rules(eol_blocks=True), libraries=LibraryFacts(end_of_life=frozenset({_purl("a")}))
    )
    after = [_library("a", **more)]
    expected = {Hit("end_of_life", _purl("a"), None)} if counts else set()
    assert hits_of(after, after, facts) == expected
    assert hits_of(after, after, replace(facts, rules=Rules())) == set()


def test_the_rules_are_listed_once() -> None:
    assert len(set(RULES)) == len(RULES)
