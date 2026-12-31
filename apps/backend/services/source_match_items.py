# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What there is to decide in a source match review, from the engine's queue.

An item is one library's files (``group``) or a file that several libraries claim
(``contest``). The queue does not number them, so :func:`item_number` repeats the
rule of the engine's ``snippet-review.py``; ``tests/unit/test_source_match_items.py``
compares it with numbers the engine wrote.

Nobody can decide about an item with a file that cannot be told from another
(``blocked``, :data:`models.source_match.ITEM_BLOCKS`). Nothing is cut to fit a
limit: a review over one has no items and says why (``problem``). Whatever goes
wrong here leaves a review without items and never fails the scan.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from itertools import chain
from pathlib import Path
from typing import Any, Final

from integrations.bomlens.contract import storable_text
from models.source_match import (
    BLOCKED_CANDIDATES_DIFFER,
    BLOCKED_FILE_TOO_LARGE,
    BLOCKED_NO_KEY,
    BLOCKED_PARTIAL,
    ITEM_CONTEST,
    ITEM_GROUP,
    ITEM_KINDS,
    ITEM_TIERS,
    REVIEW_AMBIGUOUS,
    REVIEW_TOO_LARGE,
    REVIEW_UNREADABLE,
    SourceMatchItem,
)

MAX_ITEMS: Final = 5_000
#: The engine refuses a decision that pins more.
MAX_ITEM_FILES: Final = 20_000
#: The engine's limit for a key, and what a unique index can hold. In bytes.
MAX_NUMBER_BYTES: Final = 1_000
#: The engine hashes this much of a file. What comes after it can differ unseen.
MAX_HASHED_BYTES: Final = 16_000_000
_WHOLE_FILE: Final = "all"
#: The queue has no size. The engine asks for the size (4 MiB) before the room that
#: is left, so a file whose text it kept, or left out for the room, is a small one.
_KNOWN_SMALL: Final = (None, "total_limit")
#: Of a file the engine could not read, the key is not a digest (``:all``).
_DIGEST: Final = re.compile(r"[0-9a-f]{64}")

FileSize = Callable[[str], int | None]


@dataclass(frozen=True)
class ReviewItem:
    number: str
    kind: str
    key: str
    name: str
    tier: str
    reasons: tuple[str, ...]
    licenses: tuple[str, ...]
    versions: dict[str, int]
    candidates: tuple[dict[str, Any], ...]
    files: tuple[dict[str, Any], ...]
    blocked: str | None = None


@dataclass(frozen=True)
class ReviewItems:
    items: tuple[ReviewItem, ...] = ()
    #: One of :data:`models.source_match.REVIEW_PROBLEMS`.
    problem: str | None = None


class _Problem(Exception):
    pass


def item_number(item: dict[str, Any]) -> str:
    """The engine's ``item_id``."""
    key = item["key"]
    if not item.get("shared"):
        return str(key)
    own = item.get("name_key") or item.get("name")
    return f"{key}|{own or next((f['rkey'] for f in item['files'] if f.get('rkey')), '')}"


def file_size_in(root: Path | None) -> FileSize:
    """The size of a scanned file, or ``None`` when that cannot be told. A link is
    followed inside ``root`` only, as the engine does."""
    if root is None:
        return lambda _path: None
    base = os.path.realpath(root)

    def size(path: str) -> int | None:
        try:
            place = os.path.realpath(os.path.join(base, path))
            if not place.startswith(base + os.sep):
                return None
            found = os.lstat(place)
        except (OSError, ValueError):
            return None
        return found.st_size if stat.S_ISREG(found.st_mode) else None

    return size


def _texts(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _files_of(item: dict[str, Any]) -> list[dict[str, Any]]:
    files = item.get("files")
    if not isinstance(files, list) or not files:
        raise _Problem(REVIEW_UNREADABLE)
    for file in files:
        if not isinstance(file, dict) or not all(
            isinstance(file.get(name), str) for name in ("path", "lines", "rkey", "akey")
        ):
            raise _Problem(REVIEW_UNREADABLE)
    return files


def _file_problem(file: dict[str, Any], size: FileSize) -> str | None:
    if _DIGEST.fullmatch(file["rkey"]) is None:
        return BLOCKED_NO_KEY
    bytes_ = size(file["path"])
    if (
        file.get("textOmitted") not in _KNOWN_SMALL
        if bytes_ is None
        else bytes_ > MAX_HASHED_BYTES
    ):
        return BLOCKED_FILE_TOO_LARGE
    return None if file["lines"] == _WHOLE_FILE else BLOCKED_PARTIAL


def _library_key(file: dict[str, Any]) -> str:
    return storable_text(str(file.get("name_key") or file.get("component") or ""))


def _candidates(files: Iterable[dict[str, Any]]) -> tuple[dict[str, Any], ...]:
    found: dict[str, dict[str, Any]] = {}
    for file in files:
        key = _library_key(file)
        entry = found.setdefault(
            key,
            {
                "name_key": key,
                "name": storable_text(str(file.get("component") or key)),
                "purls": set(),
                "versions": set(),
                "licenses": set(),
            },
        )
        for name, value in (("purls", file.get("purl")), ("versions", file.get("version"))):
            if isinstance(value, str) and value:
                entry[name].add(storable_text(value))
        entry["licenses"].update(map(storable_text, _texts(file.get("licenses"))))
    return tuple(
        {k: sorted(v) if isinstance(v, set) else v for k, v in found[key].items()}
        for key in sorted(found)
    )


def _stored_file(file: dict[str, Any]) -> dict[str, Any]:
    url = file.get("url")
    return {
        "path": storable_text(file["path"]),
        "lines": storable_text(file["lines"]),
        "rkey": storable_text(file["rkey"]),
        "akey": storable_text(file["akey"]),
        "url": storable_text(url) if isinstance(url, str) else "",
        "name_key": _library_key(file),
    }


def _item(item: Any, size: FileSize) -> ReviewItem:
    if (
        not isinstance(item, dict)
        or not isinstance(item.get("key"), str)
        or not isinstance(item.get("name"), str)
        or item.get("kind") not in ITEM_KINDS
        or item.get("tier") not in ITEM_TIERS
    ):
        raise _Problem(REVIEW_UNREADABLE)
    files = _files_of(item)
    candidates = _candidates(files)
    # A group is one library's; the premises and the engine go by its name.
    if item["kind"] == ITEM_GROUP and len(candidates) != 1:
        raise _Problem(REVIEW_UNREADABLE)
    number = item_number(item)
    # An item is found again by its number, so a cleaned copy would be another one.
    if storable_text(number) != number:
        raise _Problem(REVIEW_UNREADABLE)
    versions = item.get("versions")
    return ReviewItem(
        number=number,
        kind=item["kind"],
        key=item["key"],
        name=storable_text(item["name"]),
        tier=item["tier"],
        reasons=tuple(map(storable_text, _texts(item.get("reasons")))),
        licenses=tuple(map(storable_text, _texts(item.get("licenses")))),
        versions={
            storable_text(version): count
            for version, count in (versions if isinstance(versions, dict) else {}).items()
            if isinstance(count, int)
        },
        candidates=candidates,
        files=tuple(map(_stored_file, files)),
        blocked=next(filter(None, (_file_problem(file, size) for file in files)), None),
    )


def _joined(parts: list[ReviewItem]) -> ReviewItem:
    """Contests of the same content in several places. The engine tells them apart
    by nothing and applies one decision to all, so they are one item.

    Where the places have other candidates it would also apply a decision to a
    library that claims only one of them.
    """
    first = parts[0]
    if len(parts) == 1:
        return first
    if any(part.kind != ITEM_CONTEST for part in parts):
        raise _Problem(REVIEW_AMBIGUOUS)
    blocked = next((part.blocked for part in parts if part.blocked), None)
    if blocked is None and any(part.candidates != first.candidates for part in parts):
        blocked = BLOCKED_CANDIDATES_DIFFER
    found = {
        (c["name_key"], json.dumps(c, sort_keys=True)): c
        for part in parts
        for c in part.candidates
    }
    return replace(
        first,
        candidates=tuple(found[key] for key in sorted(found)),
        files=tuple(chain.from_iterable(part.files for part in parts)),
        blocked=blocked,
    )


def read_items(queue: Any, size: FileSize) -> ReviewItems:
    """The items of a ``match-review.queue`` document, in its order."""
    listed = queue.get("items") if isinstance(queue, dict) else None
    if not isinstance(listed, list):
        return ReviewItems(problem=REVIEW_UNREADABLE)
    if len(listed) > MAX_ITEMS:
        return ReviewItems(problem=REVIEW_TOO_LARGE)
    found: dict[str, list[ReviewItem]] = {}
    try:
        for entry in listed:
            item = _item(entry, size)
            if len(item.number.encode()) > MAX_NUMBER_BYTES:
                raise _Problem(REVIEW_TOO_LARGE)
            found.setdefault(item.number, []).append(item)
        items = tuple(map(_joined, found.values()))
        if any(len(item.files) > MAX_ITEM_FILES for item in items):
            raise _Problem(REVIEW_TOO_LARGE)
    except _Problem as problem:
        return ReviewItems(problem=str(problem))
    return ReviewItems(items=items)


def pins(files: Iterable[dict[str, Any]]) -> list[list[str]]:
    """``[rkey, akey]`` of each file, sorted. A file counts once however many
    libraries claim it, and each of its copies counts."""
    keys = {(file["path"], file["lines"]): [file["rkey"], file["akey"]] for file in files}
    return sorted(keys.values())


def pins_digest(keys: Iterable[Iterable[str]]) -> str:
    return hashlib.sha256(json.dumps([list(key) for key in keys]).encode()).hexdigest()


def library_digests(items: ReviewItems) -> dict[str, str]:
    return digests_of(items.items)


def digests_of(items: Iterable[ReviewItem | SourceMatchItem]) -> dict[str, str]:
    """By library, the digest of the files it was recognised by, those it shares
    with others included. A library with a file that has no key of its own is left
    out: nobody can say later whether its files are the same."""
    files: dict[str, list[dict[str, Any]]] = {}
    unusable: set[str] = set()
    for item in items:
        for file in item.files:
            files.setdefault(file["name_key"], []).append(file)
            if item.blocked not in (None, BLOCKED_CANDIDATES_DIFFER):
                unusable.add(file["name_key"])
    return {
        key: pins_digest(pins(of_library))
        for key, of_library in files.items()
        if key not in unusable
    }


__all__ = [
    "ITEM_CONTEST",
    "ITEM_GROUP",
    "MAX_HASHED_BYTES",
    "MAX_ITEMS",
    "MAX_ITEM_FILES",
    "MAX_NUMBER_BYTES",
    "FileSize",
    "ReviewItem",
    "ReviewItems",
    "digests_of",
    "file_size_in",
    "item_number",
    "library_digests",
    "pins",
    "pins_digest",
    "read_items",
]
