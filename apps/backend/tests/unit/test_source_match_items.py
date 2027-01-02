# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The items of a review queue, on output of the published engine
(``fixtures/bomlens-match``, see its PROVENANCE.md)."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

from models.source_match import (
    BUNDLE_STATES,
    ITEM_BLOCKS,
    ITEM_KINDS,
    ITEM_TIERS,
    REVIEW_PROBLEMS,
    SOURCE_MATCH_DECISIONS,
)
from services import source_match_items as items_module
from services.source_match_decisions import (
    MAX_CHOICE,
    MAX_DECLARED_AS,
    MAX_REASON,
    MAX_VERSION,
)
from services.source_match_items import (
    MAX_HASHED_BYTES,
    MAX_ITEM_FILES,
    ReviewItem,
    file_size_in,
    item_number,
    library_digests,
    pins,
    pins_digest,
    read_items,
)

MATCH = Path(__file__).resolve().parents[1] / "fixtures" / "bomlens-match"
STATES = MATCH / "capture" / "state"
SMALL = 100


def queue(case: str) -> dict[str, Any]:
    text = (MATCH / case / "demo_1.0.0_vendored_review.json").read_text(encoding="utf-8")
    document: dict[str, Any] = json.loads(text)
    return document


def small(_path: str) -> int:
    return SMALL


def by_number(document: Any, size: Callable[[str], int | None] = small) -> dict[str, ReviewItem]:
    found = read_items(document, size)
    assert found.problem is None
    return {item.number: item for item in found.items}


@pytest.mark.parametrize("case", sorted(path.stem for path in STATES.glob("*.json")))
def test_the_numbers_are_the_engines(case: str) -> None:
    state = json.loads((STATES / f"{case}.json").read_text(encoding="utf-8"))
    engine = {(entry["id"], entry["kind"]) for entry in state["items"]}
    assert engine
    assert {(i.number, i.kind) for i in read_items(queue(case), small).items} == engine


def test_two_names_with_one_package_url_are_two_items() -> None:
    """Without this the case above would hold for a rule that ignores ``shared``."""
    assert set(by_number(queue("same-purl"))) == {
        "pkg:github/example/onename|onename",
        "pkg:github/example/onename|othername",
    }


def test_a_shared_number_goes_by_the_key_of_the_name() -> None:
    """The engine's order: the name's key, the name, the first file with a key."""
    item = {"key": "k", "shared": True, "files": [{"rkey": ""}, {"rkey": "r"}]}
    assert item_number({**item, "name": "One Name", "name_key": "onename"}) == "k|onename"
    assert item_number({**item, "name": "One Name", "name_key": ""}) == "k|One Name"
    assert item_number(item) == "k|r"
    assert item_number({**item, "shared": False, "name_key": "onename"}) == "k"


def test_a_contest_has_every_library_and_counts_its_file_once() -> None:
    contests = [i for i in by_number(queue("contest")).values() if i.kind == "contest"]
    (first,) = (item for item in contests if item.name == "src/shared/x.c")
    assert [
        (c["name"], c["purls"], c["versions"], c["licenses"]) for c in first.candidates
    ] == [
        ("alpha", ["pkg:github/example/alpha"], ["1.0.0"], ["GPL-3.0-only"]),
        ("beta", ["pkg:github/example/beta"], ["1.0.0"], ["MIT"]),
    ]
    assert first.blocked is None
    assert len(first.files) == 2 and len(pins(first.files)) == 1


def test_one_content_in_two_places_is_one_contest_with_both_files() -> None:
    document = queue("contest-copies")
    assert len(document["items"]) == 2
    (item,) = by_number(document).values()
    assert {file["path"] for file in item.files} == {"src/one/x.c", "src/two/x.c"}
    keys = pins(item.files)
    assert len(keys) == 2 and keys[0] == keys[1], "a copy more or less has to show"
    assert item.blocked is None


def test_places_with_other_libraries_cannot_be_decided_together() -> None:
    (item,) = by_number(queue("contest-uneven")).values()
    assert item.blocked == "candidates_differ"
    assert {c["name"] for c in item.candidates} == {"alpha", "beta", "gamma"}


def _contest(place: str, *libraries: tuple[str, str]) -> dict[str, Any]:
    """One content at ``place``, claimed by libraries of those names and licences."""
    contest = next(i for i in queue("contest-copies")["items"] if i["kind"] == "contest")
    file = contest["files"][0]
    return {
        **contest,
        "files": [
            {**file, "path": place, "component": name, "name_key": name, "licenses": [licence]}
            for name, licence in libraries
        ],
    }


@pytest.mark.parametrize("copies", [2, 3, 4])
def test_copies_with_the_same_libraries_can_be_decided_however_many(copies: int) -> None:
    """Their licences sort the other way round than their names."""
    pair = (("alpha", "Zlib"), ("beta", "Apache-2.0"))
    document = {"items": [_contest(f"src/{n}/x.c", *pair) for n in range(copies)]}
    (item,) = by_number(document).values()
    assert (item.blocked, len(pins(item.files))) == (None, copies)
    assert [c["name"] for c in item.candidates] == ["alpha", "beta"]
    document["items"].append(_contest("src/last/x.c", pair[0], ("gamma", "MIT")))
    (item,) = by_number(document).values()
    assert item.blocked == "candidates_differ"
    assert [c["name"] for c in item.candidates] == ["alpha", "beta", "gamma"]


def test_many_places_of_one_content_are_joined_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """The work grows with the places, not with their square."""
    seen = 0
    real = json.dumps

    def dumps(*args: Any, **more: Any) -> str:
        nonlocal seen
        seen += 1
        return real(*args, **more)

    count = 300
    document = {
        "items": [
            _contest(f"src/{n}/x.c", ("alpha", "MIT"), (f"b{n}", "MIT")) for n in range(count)
        ]
    }
    monkeypatch.setattr(json, "dumps", dumps)
    (item,) = by_number(document).values()
    assert len(item.candidates) == count + 1
    assert seen == 2 * count


def test_a_group_of_two_libraries_is_unreadable() -> None:
    document = queue("large-file")
    document["items"][0]["files"][1]["name_key"] = "other"
    assert read_items(document, small).problem == "unreadable"


def test_a_file_the_engine_could_not_read_blocks_its_item() -> None:
    (item,) = by_number(queue("unread-file"), lambda _path: None).values()
    assert ":all" in {file["rkey"] for file in item.files}
    assert item.blocked == "no_key"


@pytest.mark.parametrize("key", ["", ":all", "0123456789abcdef0123456789abcdef:all", "E" * 64])
def test_a_key_that_is_no_digest_blocks_the_item(key: str) -> None:
    document = queue("large-file")
    document["items"][0]["files"][1]["rkey"] = key
    (item,) = by_number(document).values()
    assert item.blocked == "no_key"


@pytest.mark.parametrize(
    ("size", "blocked"),
    [(MAX_HASHED_BYTES, None), (MAX_HASHED_BYTES + 1, "file_too_large"), (None, "file_too_large")],
)
def test_a_file_the_engine_hashed_in_part_blocks_its_item(
    size: int | None, blocked: str | None
) -> None:
    """``None``: the source is gone. The engine kept no text of the file for its size."""
    (item,) = by_number(
        queue("large-file"), lambda path: size if path.endswith("a.c") else SMALL
    ).values()
    assert item.blocked == blocked


@pytest.mark.parametrize(
    ("omitted", "blocked"),
    [
        (None, None),
        ("total_limit", None),
        ("file_too_large", "file_too_large"),
        ("no_source", "file_too_large"),
        ("unreadable", "file_too_large"),
        (["other"], "file_too_large"),
    ],
)
def test_without_a_size_the_engines_reason_decides(omitted: Any, blocked: str | None) -> None:
    document = queue("large-file")
    for file in document["items"][0]["files"]:
        file["textOmitted"] = omitted
    (item,) = by_number(document, lambda _path: None).values()
    assert item.blocked == blocked


def test_a_partial_match_blocks_its_item() -> None:
    document = queue("large-file")
    document["items"][0]["files"][0]["lines"] = "1-60"
    (item,) = by_number(document).values()
    assert item.blocked == "partial"


def test_a_size_is_read_inside_the_source_only(tmp_path: Path) -> None:
    root = tmp_path / "source"
    (root / "sub").mkdir(parents=True)
    (tmp_path / "outside.c").write_bytes(b"x" * 7)
    (root / "a.c").write_bytes(b"x" * 5)
    (root / "sub" / "inner.c").symlink_to("../a.c")
    (root / "out.c").symlink_to(tmp_path / "outside.c")
    (root / "outdir").symlink_to(tmp_path)
    (root / "loop.c").symlink_to("loop.c")
    os.mkfifo(root / "pipe.c")
    size = file_size_in(root)
    assert (size("a.c"), size("sub/inner.c")) == (5, 5)
    for path in (
        "out.c",
        "outdir/outside.c",
        "../outside.c",
        str(tmp_path / "outside.c"),
        "loop.c",
        "pipe.c",
        "sub",
        "gone.c",
        "a\0b",
    ):
        assert size(path) is None, path
    assert file_size_in(None)("a.c") is None


def _two_groups_of_one_number(document: dict[str, Any]) -> None:
    document["items"].append(deepcopy(document["items"][0]))


def _group_with_a_contests_number(document: dict[str, Any]) -> None:
    contest = deepcopy(queue("contest")["items"][0])
    document["items"].append({**contest, "key": document["items"][0]["key"]})


@pytest.mark.parametrize("change", [_two_groups_of_one_number, _group_with_a_contests_number])
def test_other_items_of_one_number_leave_nothing_to_decide(
    change: Callable[[dict[str, Any]], None],
) -> None:
    document = queue("large-file")
    change(document)
    found = read_items(document, small)
    assert (found.items, found.problem) == ((), "ambiguous")


def test_nothing_is_cut_to_fit_a_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    document = queue("contest")
    count = len(document["items"])
    monkeypatch.setattr(items_module, "MAX_ITEMS", count)
    assert len(read_items(document, small).items) == count
    monkeypatch.setattr(items_module, "MAX_ITEMS", count - 1)
    assert read_items(document, small).problem == "too_large"


def test_files_and_numbers_have_limits_too() -> None:
    document = queue("large-file")
    (item,) = document["items"]
    file = item["files"][1]
    item["files"] = [{**file, "path": f"{n}.c"} for n in range(MAX_ITEM_FILES)]
    assert read_items(document, small).problem is None
    item["files"].append(file)
    assert read_items(document, small).problem == "too_large"
    item["files"] = [file]
    # Three bytes a letter: what an index can hold is counted in bytes.
    item["key"] = "가" * 333
    assert read_items(document, small).problem is None
    item["key"] = "가" * 334
    assert read_items(document, small).problem == "too_large"


def _set(name: str, value: Any) -> Callable[[dict[str, Any]], None]:
    return lambda document: document["items"][0].update({name: value})


@pytest.mark.parametrize(
    "change",
    [
        lambda document: document.pop("items"),
        lambda document: document["items"].append("x"),
        _set("kind", "other"),
        _set("tier", "other"),
        _set("tier", ["decide"]),
        _set("key", None),
        _set("key", "a\u202eb"),
        _set("name", 1),
        _set("files", []),
        _set("files", [1]),
        _set("files", [{"path": "a", "lines": "all", "rkey": None, "akey": ""}]),
    ],
)
def test_a_queue_of_another_shape_is_said_to_be_unreadable(
    change: Callable[[dict[str, Any]], Any],
) -> None:
    document = queue("large-file")
    change(document)
    assert read_items(document, small).problem == "unreadable"


def test_a_librarys_digest_covers_the_files_it_shares() -> None:
    document = queue("contest")
    found = read_items(document, small)
    digests = library_digests(found)
    assert set(digests) == {"alpha", "beta", "gamma", "delta"}
    alpha = [f for item in found.items for f in item.files if f["name_key"] == "alpha"]
    assert {f["path"] for f in alpha} == {"src/alpha/a.c", "src/alpha/b.c", "src/shared/x.c"}
    assert digests["alpha"] == pins_digest(pins(alpha))
    assert digests["gamma"] == digests["delta"]
    # A key of nobody's in the shared file leaves both of its libraries without one.
    for item in document["items"]:
        for file in item["files"]:
            if file["path"] == "src/shared/x.c":
                file["rkey"] = ":all"
    assert set(library_digests(read_items(document, small))) == {"gamma", "delta"}


def test_the_words_are_the_engines() -> None:
    decisions = json.loads((MATCH / "capture" / "match-decisions-1.json").read_text("utf-8"))
    entry = decisions["$defs"]["decision"]["properties"]
    assert set(SOURCE_MATCH_DECISIONS) == set(entry["decision"]["enum"])
    for limit, of in (
        (MAX_REASON, "reason"),
        (MAX_DECLARED_AS, "declared_as"),
        (MAX_VERSION, "version"),
        (MAX_CHOICE, "choice"),
    ):
        assert limit == entry[of]["maxLength"], of
    assert entry["files"]["maxItems"] == MAX_ITEM_FILES
    review = json.loads((MATCH / "capture" / "match-review-1.json").read_text("utf-8"))
    item = review["$defs"]["queue_item"]["properties"]
    assert set(ITEM_KINDS) == set(item["kind"]["enum"])
    assert set(ITEM_TIERS) == set(item["tier"]["enum"])


def test_the_words_of_our_own_fit_their_columns() -> None:
    assert max(map(len, (*BUNDLE_STATES, *REVIEW_PROBLEMS, *SOURCE_MATCH_DECISIONS))) <= 16
    assert max(map(len, ITEM_BLOCKS)) <= 32
