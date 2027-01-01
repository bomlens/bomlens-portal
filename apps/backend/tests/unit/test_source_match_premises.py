# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which decisions hold for a review, and what they make of its libraries."""

from __future__ import annotations

import copy
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest

from services.source_match import SameAddress
from services.source_match_premises import (
    Changes,
    Item,
    Now,
    changes_of,
    connected,
    declared_packages,
    to_recheck,
)
from tasks.source_match_rebuild import MatchFiles, carried_without, engine_agrees, library_key
from tasks.source_match_result import MatchedLibrary

SCOPE = {"ref": "main", "generation": 1, "engine_version": "1.19.2"}
LODASH = {"name": "lodash", "purl": "pkg:npm/lodash@4", "version": "4", "licenses": ["MIT"]}


def _candidate(name: str) -> dict[str, Any]:
    return {"name_key": name, "name": name, "purls": [f"pkg:x/{name}"], "licenses": ["MIT"]}


def _group(name: str, *files: str, blocked: str | None = None) -> Item:
    return Item(f"g:{name}", "group", [_candidate(name)], [[f, ""] for f in files], blocked)


def _contest(file: str, *names: str, blocked: str | None = None) -> Item:
    return Item(f"c:{file}", "contest", [_candidate(n) for n in names], [[file, ""]], blocked)


# a shares x with b, and b shares y with c. d stands alone, and so do e and f.
ITEMS = [
    _group("a", "1"),
    _group("d", "4"),
    _contest("x", "a", "b"),
    _contest("y", "b", "c"),
    _contest("w", "e", "f"),
]


def _now(items: list[Item] = ITEMS, **more: Any) -> Now:
    return Now(
        **{"items": {i.number: i for i in items}, "declared": [LODASH], "scope": SCOPE, **more}
    )


def _pin(number: str, declared_as: str | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """The decision and its entry of the document, as made for ``ITEMS``."""
    [item] = [i for i in ITEMS if i.number == number]
    contests = [
        {"item_number": c.number, "files": c.files, "candidates": c.candidates}
        for c in ITEMS
        if item.kind == "group" and c.kind == "contest" and item.libraries[0] in c.libraries
    ]
    decision = {
        "item_number": number,
        "item_kind": item.kind,
        "premises": {
            "candidates": item.candidates,
            "contests": contests,
            "declared": [LODASH] if declared_as else None,
            "scope": SCOPE,
        },
    }
    entry: dict[str, Any] = {"files": [{"key": k, "alt": a} for k, a in item.files]}
    if declared_as:
        entry["declared_as"] = declared_as
    return copy.deepcopy(decision), entry


def _recheck(
    now: Now, *numbers: str, refused: dict[int, str] | None = None, declared_as: str | None = None
) -> dict[int, str]:
    pinned = [_pin(number, declared_as) for number in numbers]
    return to_recheck([d for d, _ in pinned], [e for _, e in pinned], now, refused or {})


def test_nothing_changed() -> None:
    assert _recheck(_now(), "g:a", "g:d", "c:x", "c:y", declared_as="lodash") == {}
    # The order of the items and of a contest's files says nothing.
    assert _recheck(_now(list(reversed(ITEMS))), "g:a", "c:x") == {}


def _changed(number: str, **values: Any) -> list[Item]:
    return [replace(i, **values) if i.number == number else i for i in ITEMS]


@pytest.mark.parametrize(
    ("now", "number", "reason"),
    [
        (_now(scope={**SCOPE, "engine_version": "1.20.0"}), "g:d", "scope"),
        (_now([i for i in ITEMS if i.number != "g:d"]), "g:d", "gone"),
        (_now(_changed("g:d", kind="contest")), "g:d", "gone"),
        (_now(_changed("g:d", blocked="no_key")), "g:d", "blocked"),
        (_now(_changed("g:d", files=[["4", ""], ["5", ""]])), "g:d", "files"),
        (_now(_changed("g:d", files=[["4", "other"]])), "g:d", "files"),
        (_now(_changed("c:x", candidates=[_candidate("a")])), "c:x", "candidates"),
        (
            _now(_changed("g:d", candidates=[{**_candidate("d"), "licenses": ["GPL-2.0-only"]}])),
            "g:d",
            "candidates",
        ),
        (_now([*ITEMS, _contest("z", "a", "q")]), "g:a", "contests"),
        (_now([i for i in ITEMS if i.number != "c:x"]), "g:a", "contests"),
        (_now(_changed("c:x", candidates=[_candidate("a"), _candidate("q")])), "g:a", "contests"),
        (_now(_changed("c:x", files=[["x", "2"]])), "g:a", "contests"),
        (_now(_changed("c:x", blocked="no_key")), "g:a", "blocked"),
    ],
)
def test_what_a_decision_depends_on(now: Now, number: str, reason: str) -> None:
    assert _recheck(now, number) == {0: reason}


def test_copies_with_other_candidates_do_not_stop_a_group() -> None:
    now = _now(_changed("c:x", blocked="candidates_differ"))
    assert _recheck(now, "g:a") == {}
    assert _recheck(now, "c:x") == {0: "blocked"}


@pytest.mark.parametrize(
    "declared",
    [[], [{**LODASH, "version": "5"}], [{**LODASH, "licenses": []}], [LODASH, LODASH]],
)
def test_the_declared_package_has_to_be_the_same(declared: list[dict[str, Any]]) -> None:
    assert _recheck(_now(declared=declared), "g:d", declared_as="lodash") == {0: "declared"}


def test_the_engine_can_refuse_what_portal_would_take() -> None:
    assert _recheck(_now(), "g:d", "g:a", refused={0: "files_changed"}) == {
        0: "engine_files_changed"
    }
    # But not the other way round, and Portal's reason comes first.
    now = _now(_changed("g:d", files=[["5", ""]]))
    assert _recheck(now, "g:d", refused={0: "files_changed"}) == {0: "files"}


def test_what_is_connected_with_one_that_does_not_hold_is_not_used() -> None:
    """a is tied to x, x to b, b to y. d is tied to none of them."""
    now = _now(_changed("g:a", files=[["9", ""]]))
    assert _recheck(now, "g:a", "g:d", "c:y", "c:x") == {0: "files", 2: "depends", 3: "depends"}


def test_decisions_in_groups_that_depend_on_each_other() -> None:
    pinned = [_pin(number) for number in ("g:a", "g:d", "c:y", "c:x")]
    decisions, document = [d for d, _ in pinned], [e for _, e in pinned]
    items = {item.number: item for item in ITEMS}
    assert connected(decisions, document, items, range(4)) == [[0, 2, 3], [1]]
    # Without x, which is not asked about, nothing ties the first and the third.
    assert connected(decisions, document, items, [0, 1, 2]) == [[0], [1], [2]]


def test_a_new_candidate_ties_decisions_too() -> None:
    now = _now(_changed("c:y", candidates=[_candidate("e"), _candidate("c")]))
    assert _recheck(now, "c:y", "c:w") == {0: "candidates", 1: "depends"}


@pytest.mark.parametrize(
    ("decided", "gone"),
    [
        (set(), set()),
        ({"g:d"}, {"d"}),
        # x waits. The engine would leave a out.
        ({"g:a"}, set()),
        # b has no files of its own: all it has are x and y.
        ({"c:x"}, set()),
        ({"c:y"}, {"c"}),
        ({"c:x", "c:y"}, {"b", "c"}),
        ({"g:a", "c:x"}, {"a"}),
    ],
)
def test_the_libraries_that_go(decided: set[str], gone: set[str]) -> None:
    ours = {number: {"decision": "ours"} for number in decided}
    assert changes_of(ITEMS, ours) == Changes(gone=frozenset(gone))


def _origin(name: str) -> dict[str, Any]:
    return {"decision": "origin", "choice": f"pkg:x/{name}"}


@pytest.mark.parametrize(
    ("decided", "changes"),
    [
        ({"g:a": {"decision": "add"}}, Changes(accepted=frozenset({"a"}))),
        ({"g:a": {"decision": "version", "version": "2"}}, Changes(versions={"a": "2"})),
        # What the library is does not say whose the shared file is, and b may be there.
        (
            {"g:a": {"decision": "add"}, "c:x": {"decision": "ours"}},
            Changes(accepted=frozenset("a")),
        ),
        # c has nothing but y. b has x as well, which waits.
        ({"c:y": _origin("b")}, Changes(gone=frozenset("c"), accepted=frozenset("b"))),
        ({"c:y": _origin("c")}, Changes(accepted=frozenset("c"))),
        (
            {"c:x": _origin("a"), "c:y": _origin("c")},
            Changes(gone=frozenset("b"), accepted=frozenset("ac")),
        ),
        # One of its files is its own. The other files are somebody else's.
        ({"c:x": _origin("b")}, Changes(accepted=frozenset("b"))),
        # Its own files are not it, and the shared one is.
        ({"g:a": {"decision": "ours"}, "c:x": _origin("a")}, Changes(accepted=frozenset("a"))),
        (
            {"g:a": {"decision": "ours"}, "c:x": _origin("b")},
            Changes(gone=frozenset("a"), accepted=frozenset("b")),
        ),
        # The choice is none of them, which says nothing about the others either.
        ({"c:w": _origin("z")}, Changes()),
    ],
)
def test_what_the_decisions_change(decided: dict[str, Any], changes: Changes) -> None:
    assert changes_of(ITEMS, decided) == changes
    assert changes.reviewed == changes.accepted | set(changes.versions)


def test_two_candidates_of_one_address_cannot_be_told_apart() -> None:
    both = [_candidate("e"), {**_candidate("f"), "purls": ["pkg:x/e"]}]
    item = Item("c:w", "contest", both, [["w", ""]], None)
    assert changes_of([item], {"c:w": _origin("e")}) == Changes()


def test_declared_packages_come_in_one_order() -> None:
    other = {**LODASH, "version": "3"}
    assert declared_packages([LODASH, other], {"lodash"}) == declared_packages(
        [other, LODASH, {**LODASH, "name": "x"}], {"lodash"}
    )


# ---------------------------------------------------------------------------
# Evidence that is only carried on
# ---------------------------------------------------------------------------

LIBRARY = MatchedLibrary("pkg:x/a", "A", "1", ("GPL-2.0-only",))
CARRIED = {
    "purl": "pkg:x/a@1",
    "name": "A",
    "version": "1",
    "licenses": ["GPL-2.0-only"],
    "also": [],
    "files_sha256": "f1",
}


def _with(**values: Any) -> dict[str, Any]:
    return {**CARRIED, **values}


@pytest.mark.parametrize(
    ("change", "goes"),
    [
        (lambda: CARRIED, True),
        # Its files are not those the decision is about, or nobody noted which.
        (lambda: _with(files_sha256="f0"), False),
        (lambda: _with(files_sha256=None), False),
        (lambda: {k: v for k, v in CARRIED.items() if k != "files_sha256"}, False),
        (lambda: _with(purl="pkg:x/a@2"), False),
        (lambda: _with(version="2"), False),
        (lambda: {k: v for k, v in CARRIED.items() if k != "version"}, False),
        (lambda: _with(licenses=["GPL-2.0-only", "MIT"]), False),
        (lambda: _with(name="b"), False),
        # It stands for two libraries, and one of them stays.
        (lambda: _with(also=[{"name": "b", "files_sha256": "f2"}]), False),
    ],
)
def test_carried_evidence_goes_only_for_the_same_files(
    change: Callable[[], dict[str, Any]], goes: bool
) -> None:
    item = change()
    digests = {"a": "f1", "b": "f2"}
    kept = carried_without([item], {library_key("A")}, [LIBRARY], digests)
    assert kept == ([] if goes else [item])
    assert carried_without([item], set(), [LIBRARY], digests) == [item]


@pytest.mark.parametrize(
    ("waiting", "stays"),
    [
        # Nobody has decided, or the decision that put it there is one to confirm again.
        (None, True),
        ({"a"}, True),
        # It was taken back, or it is applied and the library is one of the scan.
        ((), False),
        ({"b"}, False),
    ],
)
def test_evidence_that_a_decision_put_there(waiting: Any, stays: bool) -> None:
    item = _with(put_in=["a"])
    kept = carried_without([item, CARRIED], (), [], {}, waiting)
    assert kept == ([item, CARRIED] if stays else [CARRIED])


BOTH = replace(
    LIBRARY, also=(SameAddress("b", "3", ("MIT",)),), declared_purl="pkg:npm/a@9"
)
B = {"name": "b", "version": "3", "licenses": ["MIT"], "files_sha256": "f2"}


@pytest.mark.parametrize(
    ("first", "other", "goes"),
    [
        ({}, {}, True),
        # Both are still found and both go. Only this is another.
        ({}, {"files_sha256": "f0"}, False),
        ({}, {"files_sha256": None}, False),
        ({}, {"version": "2"}, False),
        ({}, {"licenses": ["MIT", "GPL-3.0-only"]}, False),
        ({}, {"licenses": ["GPL-2.0-only"]}, False),
        ({"files_sha256": "f0"}, {}, False),
        ({"licenses": ["GPL-2.0-only", "GPL-3.0-only"]}, {}, False),
        # The address is that of the declared package, whatever the match's version is.
        ({"version": "2"}, {}, False),
    ],
)
def test_each_library_of_carried_evidence_is_compared(
    first: dict[str, Any], other: dict[str, Any], goes: bool
) -> None:
    item = _with(
        **{
            "purl": "pkg:npm/a@9",
            "licenses": ["GPL-2.0-only", "MIT"],
            "also": [{**B, **other}],
            **first,
        }
    )
    kept = carried_without([item], {"a", "b"}, [BOTH], {"a": "f1", "b": "f2"})
    assert kept == ([] if goes else [item])


def test_the_other_library_in_two_versions() -> None:
    """One name and one address, and each version with its own licence."""
    library = replace(LIBRARY, also=(SameAddress("a", "2", ("MIT",)),))
    old = {**B, "name": "a", "version": "2", "files_sha256": "f1"}
    for licenses, goes in ((["MIT"], True), (["GPL-2.0-only"], False)):
        item = _with(licenses=["GPL-2.0-only", "MIT"], also=[{**old, "licenses": licenses}])
        assert carried_without([item], {"a"}, [library], {"a": "f1"}) == ([] if goes else [item])


# ---------------------------------------------------------------------------
# The engine's SBOM after the decisions
# ---------------------------------------------------------------------------


def _component(name: str, matched: bool = True, **values: Any) -> dict[str, Any]:
    marked = [{"name": "bomlens:identifiedBy", "value": "scanoss"}] if matched else []
    return {
        "name": name,
        "version": "1",
        "purl": f"pkg:x/{name}@1",
        "properties": marked,
        **values,
    }


@pytest.mark.parametrize(
    ("kept", "agrees"),
    [
        ([_component("b"), _component("c", matched=False)], True),
        ([_component("c", matched=False), _component("b")], True),
        # The same name, and not the same library.
        ([_component("b", version="2"), _component("c", matched=False)], False),
        ([_component("b", purl="pkg:x/other@1"), _component("c", matched=False)], False),
        ([_component("b", matched=False), _component("c", matched=False)], False),
        ([_component("b"), _component("c", matched=False, version="2")], False),
        ([_component("c", matched=False)], False),
        ([_component(name) for name in "ab"] + [_component("c", matched=False)], False),
        (None, False),
    ],
)
def test_the_engine_keeps_what_was_there(kept: list[dict[str, Any]] | None, agrees: bool) -> None:
    sbom = {"components": [_component("A"), _component("b"), _component("c", matched=False)]}
    files = MatchFiles(sbom=sbom, stored=sbom, listed=(), answers=None, names=())
    reviewed = None if kept is None else {"components": kept}
    assert engine_agrees(files, reviewed, Changes(gone=frozenset("a"))) is agrees
    assert engine_agrees(files, None, Changes())


@pytest.mark.parametrize(
    ("purl", "after"),
    [
        ("pkg:x/a@1", "pkg:x/a@2%3A0"),
        ("pkg:npm/%40s/a@1?type=x#lib", "pkg:npm/%40s/a@2%3A0?type=x#lib"),
        # The engine gives a package URL no version it did not have.
        ("pkg:npm/%40s/a", "pkg:npm/%40s/a"),
        ("pkg:npm/@s/a", "pkg:npm/@s/a"),
        (None, None),
    ],
)
def test_the_engine_corrects_a_version(purl: str | None, after: str | None) -> None:
    sbom = {"components": [_component("A", purl=purl), _component("a", matched=False)]}
    files = MatchFiles(sbom=sbom, stored=sbom, listed=(), answers=None, names=())
    changes = Changes(versions={"a": "2:0"})
    right = [_component("A", version="2:0", purl=after), _component("a", matched=False)]
    assert engine_agrees(files, {"components": right}, changes)
    assert not engine_agrees(files, None, changes)
