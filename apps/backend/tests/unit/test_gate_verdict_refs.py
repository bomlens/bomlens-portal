# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which refs the next verdict of a commit is judged for
(``services.gate_verdict_refs``)."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime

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


def records(scanned: str = "", deleted: str = "", pending: str = "") -> RefRecords:
    return RefRecords(*(frozenset(refs.split()) for refs in (scanned, deleted, pending)))


def kept(*refs: str | None) -> list[AskedEntry]:
    return [AskedEntry(ref) for ref in refs]


def once(ref: str | None, *waiting: str) -> AskedEntry:
    return AskedEntry(ref, kept=False, waiting=tuple(once(name) for name in waiting))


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
        # One is queued or running.
        ([*kept("a"), once("x")], "a", records("a", pending="x"), [*kept("a"), once("x")]),
        ([once("x")], "y", records(pending="x y"), [once("x"), once("y")]),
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


def test_a_ref_without_a_scan_when_there_is_no_room() -> None:
    """The entry without a ref is judged for it, and has its name."""
    full = [str(at) for at in range(MAX_ASKED_REFS)]
    scanned = " ".join(full)

    def asked(
        before: Sequence[AskedEntry], ref: str | None, found: RefRecords
    ) -> tuple[list[AskedEntry], bool]:
        judge = refs_to_judge(before, False, ref, found)
        assert len(judge.entries) <= MAX_ASKED
        return [*judge.entries], judge.more

    found = records(scanned)
    waits = [*kept(*full), once(None, "x")]
    assert asked(kept(*full), "x", found) == (waits, False)
    assert refs_to_judge(kept(*full), False, "x", found).ref is None
    nameless = AskedEntry(None, waiting=(once("x"),))
    assert asked(kept(None, *full), "x", found) == ([nameless, *kept(*full)], False)
    # The next request finds it by that name.
    assert asked(waits, "0", found) == (kept(*full), False)
    assert asked(waits, "0", records(scanned, pending="x")) == (waits, False)
    assert asked(waits, "x", found) == (waits, False)
    assert asked(waits, "0", records(scanned, deleted="x")) == (kept(*full), False)
    assert asked(waits, "0", records(f"{scanned} x")) == (kept(*full, None), True)
    # Another of them was deleted, so there is room.
    found = records(f"{' '.join(full[1:])} x", deleted="0")
    assert asked(waits, "1", found) == (kept(*full[1:], "x"), False)
    # One of the commit takes the place of one without a scan.
    before = [once("x"), *kept(*full[1:])]
    assert asked(before, "0", records(scanned, pending="x")) == (
        [*kept(*full[1:], "0"), once(None, "x")],
        False,
    )
    # As many as wait are too many.
    names = [f"x{at}" for at in range(MAX_ASKED_REFS)]
    found = records(scanned, pending=" ".join([*names, "y"]))
    before = [*kept(*full), once(None, *names)]
    assert asked(before, "0", found) == (before, False)
    assert asked(before, "y", found) == (
        [*kept(*full), AskedEntry(None, waiting=before[-1].waiting)],
        True,
    )


def test_when_a_ref_last_asked() -> None:
    first, last = datetime(2027, 1, 1, tzinfo=UTC), datetime(2027, 1, 2, tzinfo=UTC)
    before = [AskedEntry(ref, asked_at=first) for ref in ("a", "b", None)]
    for ref in ("b", "c", None):
        entries = refs_to_judge(before, False, ref, records("a b c"), last).entries
        assert {one.ref: one.asked_at for one in entries} == {
            **dict.fromkeys(("a", "b", None), first),
            ref: last,
        }
    assert [one.asked_at for one in refs_left(before, False, records())[0]] == [first] * 3


def test_any_number_of_refs_without_a_scan_takes_no_place() -> None:
    before = kept("a")
    for at in range(MAX_ASKED + 5):
        judge = refs_to_judge(before, False, f"x{at}", records("a"))
        before = [*judge.entries]
        assert (before, judge.more) == ([*kept("a"), once(f"x{at}")], False)
    assert refs_to_judge(before, False, "a", records("a")) == RefsToJudge(tuple(kept("a")), "a")


def test_the_refs_a_verdict_is_judged_again_for() -> None:
    before = [*kept("a", "b", None), once("x")]
    assert refs_left(before, False, records()) == (before, False, ())
    assert refs_left(before, True, records("x")) == ([*before[:-1], *kept("x")], True, ())
    assert refs_left(before, False, records(deleted="b x")) == (
        kept("a", None),
        False,
        ("b", "x"),
    )
    # Nothing would be left to judge.
    assert refs_left(kept("a"), False, records(deleted="a")) == (kept("a"), False, ())


def test_the_refs_without_room_when_a_verdict_is_judged_again() -> None:
    full = [str(at) for at in range(MAX_ASKED_REFS)]
    before = [*kept(*full), once(None, "x", "y")]
    assert refs_left(before, False, records()) == (before, False, ())
    assert refs_left(before, False, records("x")) == (before, True, ())
    assert refs_left(before, False, records("x", deleted="0")) == (before[1:], False, ("0",))
    assert refs_left(before, False, records(deleted="x")) == (
        [*kept(*full), once(None, "y")],
        False,
        ("x",),
    )
    assert refs_left(before, False, records(deleted="x y")) == (kept(*full), False, ("x", "y"))
    assert refs_left([once(None)], False, records()) == ([once(None)], False, ())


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
