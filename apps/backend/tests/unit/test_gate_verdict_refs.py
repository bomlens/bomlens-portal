# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which refs the next verdict of a commit is judged for
(``services.gate_verdict_refs``)."""

from __future__ import annotations

import uuid
from collections.abc import Sequence

import pytest

from models.gate_verdict import MAX_ASKED, MAX_ASKED_REFS
from services.gate_verdict_refs import (
    RefRecords,
    RefsToJudge,
    cleared,
    refs_left,
    refs_to_judge,
    same_states,
    with_results,
)
from services.gate_verdict_service import AskedEntry


def records(scanned: str = "", deleted: str = "") -> RefRecords:
    return RefRecords(frozenset(scanned.split()), frozenset(deleted.split()))


def kept(*refs: str | None) -> list[AskedEntry]:
    return [AskedEntry(ref) for ref in refs]


def once(ref: str | None) -> AskedEntry:
    return AskedEntry(ref, kept=False)


@pytest.mark.parametrize(
    ("before", "ref", "found", "expected"),
    [
        ([], "a", records("a"), kept("a")),
        (kept("a"), None, records("a"), kept("a", None)),
        (kept("a", None), "b", records("a b"), kept("a", None, "b")),
        # The order is that of their first request.
        (kept("a", None, "b"), "a", records("a b"), kept("a", None, "b")),
        (kept("a", None, "b"), None, records("a b"), kept("a", None, "b")),
        # Without a scan of the commit: for the request that names it alone.
        ([], "x", records(), [once("x")]),
        (kept("a"), "x", records("a"), [*kept("a"), once("x")]),
        ([*kept("a"), once("x")], "a", records("a"), kept("a")),
        ([*kept("a"), once("x")], "x", records("a"), [*kept("a"), once("x")]),
        ([*kept("a"), once("x")], "y", records("a"), [*kept("a"), once("y")]),
        # It has one by now.
        ([once("x"), *kept("a")], "a", records("a x"), kept("x", "a")),
        ([once("x")], "x", records("x"), kept("x")),
        # Its scan was removed since, which is no deletion of the ref.
        (kept("a", "b"), "b", records("b"), kept("a", "b")),
        # The list was cleared.
        ([once(None)], "a", records("a"), kept("a")),
        ([once(None)], None, records(), kept(None)),
    ],
)
def test_the_refs_of_the_next_verdict(
    before: list[AskedEntry], ref: str | None, found: RefRecords, expected: list[AskedEntry]
) -> None:
    assert refs_to_judge(before, False, ref, found) == RefsToJudge(tuple(expected), ref)
    assert refs_to_judge(before, True, ref, found).more


def test_a_deleted_ref_is_left_out() -> None:
    before = [*kept("a", "b"), once("x")]
    found = records("a", deleted="b x")
    # Only what was kept is told.
    assert refs_to_judge(before, False, "a", found) == RefsToJudge(
        tuple(kept("a")), "a", deleted=("b",)
    )
    # One that asks all the same counts for that request.
    assert refs_to_judge(before, False, "b", found) == RefsToJudge(
        (*kept("a"), once("b")), "b", deleted=("b",)
    )


def test_more_refs_than_are_kept() -> None:
    full = [str(at) for at in range(MAX_ASKED_REFS)]
    found = records(" ".join([*full, "x"]))

    def asked(before: Sequence[AskedEntry], ref: str | None) -> tuple[list[AskedEntry], bool]:
        judge = refs_to_judge(before, False, ref, found)
        assert judge.ref == (ref if ref in full else None)
        assert len(judge.entries) <= MAX_ASKED
        return [*judge.entries], judge.more

    assert refs_to_judge(kept(*full[:-1]), False, "x", found) == RefsToJudge(
        tuple(kept(*full[:-1], "x")), "x"
    )
    assert asked(kept(*full), "x") == (kept(*full, None), True)
    assert asked(kept(None, *full), "x") == (kept(None, *full), True)
    assert asked(kept(*full), "0") == (kept(*full), False)
    assert asked(kept(*full), None) == (kept(*full, None), False)
    # One without a scan takes no place, and the commit is not one of too many refs.
    assert asked(kept(*full), "unknown") == ([*kept(*full), once(None)], False)
    assert asked([*kept(*full), once(None)], "0") == (kept(*full), False)
    assert asked(kept(None, *full), "unknown") == (kept(None, *full), False)


def test_any_number_of_refs_without_a_scan_takes_no_place() -> None:
    before = kept("a")
    for at in range(MAX_ASKED + 5):
        judge = refs_to_judge(before, False, f"x{at}", records("a"))
        before = [*judge.entries]
        assert (before, judge.more) == ([*kept("a"), once(f"x{at}")], False)
    assert refs_to_judge(before, False, "a", records("a")) == RefsToJudge(tuple(kept("a")), "a")


def test_the_refs_a_verdict_is_judged_again_for() -> None:
    before = [*kept("a", "b", None), once("x")]
    assert refs_left(before, records()) == (before, ())
    assert refs_left(before, records(deleted="b x")) == (kept("a", None), ("b",))
    # Nothing would be left to judge.
    assert refs_left(kept("a"), records(deleted="a")) == (kept("a"), ())


def test_a_cleared_list() -> None:
    assert cleared() == RefsToJudge((once(None),), None)


def test_the_result_of_each_ref() -> None:
    scan, other = uuid.uuid4(), uuid.uuid4()
    entries = [AskedEntry("a", scan), once(None)]
    states: dict[str | None, str] = {"a": "success", None: "failure"}
    judged = with_results(entries, states)
    assert judged == [
        AskedEntry("a", scan, "success"),
        AskedEntry(None, None, "failure", kept=False),
    ]
    assert with_results(entries, states, {"a": other, None: None})[0].scan_id == other
    assert same_states(judged, judged)
    # A verdict of before they were stored has none to compare.
    assert same_states(entries, judged)
    assert not same_states(judged, with_results(entries, {**states, "a": "failure"}))
