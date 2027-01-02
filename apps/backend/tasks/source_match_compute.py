# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a scan's source match is with some decisions, for a preview and for the
scan itself (:mod:`tasks.source_match_preview`, :mod:`tasks.source_match_apply`).

Everything comes from the review's row and its kept files, so both work out the
same. Nothing is written."""

from __future__ import annotations

import json
import shutil
import uuid
from collections.abc import Collection, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.config import workspace_root
from integrations.bomlens.contract import VerifiedOutput
from integrations.bomlens.match_review import ReviewFolders, not_carried, reviewed_sbom
from models.source_match import (
    DECISION_ADD,
    DECISION_VERSION,
    ITEM_GROUP,
    SourceMatchBundle,
    SourceMatchItem,
    SourceMatchReview,
)
from services.source_match_decisions import scope_of
from services.source_match_files import PORTAL_BEFORE_ROLE, read_kept
from services.source_match_items import digests_of, pins
from services.source_match_premises import (
    Changes,
    Item,
    Now,
    accepted_library,
    changes_of,
    to_recheck,
)
from services.source_match_preview import (
    ENGINE_DIFFERS,
    INPUT_TOO_LARGE,
    MAX_INPUT_BYTES,
    RESCAN_NEEDED,
    RESULT_DIFFERS,
    decisions_size,
)
from tasks.source_match_before import Before, read_before
from tasks.source_match_rebuild import (
    MatchFiles,
    carried_without,
    engine_agrees,
    entries_of,
    libraries_with,
    library_key,
    put_in,
)
from tasks.source_match_result import MatchedLibrary


class ComputeFailed(Exception):
    """With one of ``FAILURE_REASONS``. The ``cause`` is for the log: of a reason that
    can have several, which one it was."""

    def __init__(self, reason: str, *, cause: str | None = None) -> None:
        super().__init__(reason)
        self.cause = cause


@dataclass(frozen=True)
class Decisions:
    """The pinned decisions of a bundle: what the engine reads, and beside each
    entry what it depends on."""

    document: Sequence[dict[str, Any]]
    decisions: Sequence[dict[str, Any]]
    #: ``False``: nobody has decided. Without an entry, all were taken back.
    made: bool = True

    @classmethod
    def of(cls, bundle: SourceMatchBundle | None) -> Decisions:
        if bundle is None:
            return cls((), (), made=False)
        return cls(bundle.document, bundle.premises["decisions"])


@dataclass(frozen=True)
class Inputs:
    project_id: uuid.UUID
    scan_id: uuid.UUID
    review: SourceMatchReview
    items: Mapping[str, Item]
    #: By library, as in the evidence (``services.source_match_items``).
    digests: Mapping[str, str]
    scope: dict[str, Any]
    carried: Sequence[dict[str, Any]]
    base_id: uuid.UUID | None
    base: Decisions
    new: Decisions
    generation: int


@dataclass(frozen=True)
class Applied:
    #: As a bundle keeps them (``services.source_match_effect``).
    libraries: list[dict[str, Any]]
    #: The decisions that do not hold, by their place, and why.
    recheck: list[dict[str, Any]]
    #: By library (``tasks.source_match_rebuild.library_key``).
    changes: Changes = Changes()
    #: The libraries that are there by the decisions alone.
    put_in: frozenset[str] = frozenset()
    #: What the match has with them, as the scan stores it.
    matched: tuple[MatchedLibrary, ...] = ()
    #: The engine's SBOM with them. ``None``: it is the one the scan has.
    reviewed: VerifiedOutput | None = None


def check_size(
    session: Session, review: SourceMatchReview, bundle_ids: Collection[uuid.UUID | None]
) -> None:
    """Refuse what the worker has no memory for, before any of it is read."""
    decisions = session.scalar(decisions_size(bundle_ids))
    if review.total_bytes + int(decisions or 0) > MAX_INPUT_BYTES:
        raise ComputeFailed(INPUT_TOO_LARGE)


def inputs_of(
    session: Session,
    review: SourceMatchReview,
    *,
    generation: int,
    carried: Sequence[dict[str, Any]],
    new: Decisions,
    base_id: uuid.UUID | None = None,
    base: Decisions | None = None,
    scope: Mapping[str, Any] | None = None,
) -> Inputs:
    """``scope`` is what differs when the decisions were made for another place."""
    if review.scan_id is None:
        raise ComputeFailed(RESCAN_NEEDED)
    rows = session.scalars(
        select(SourceMatchItem).where(SourceMatchItem.review_id == review.id)
    ).all()
    return Inputs(
        project_id=review.project_id,
        scan_id=review.scan_id,
        review=review,
        items={
            row.item_number: Item(
                row.item_number, row.kind, row.candidates, pins(row.files), row.blocked
            )
            for row in rows
        },
        digests=digests_of(rows),
        scope={**scope_of(review, generation), **(scope or {})},
        carried=carried,
        base_id=base_id,
        base=base or Decisions.of(None),
        new=new,
        generation=generation,
    )


@contextmanager
def workspace() -> Iterator[Path]:
    """A folder of this run alone. ``tasks.workspace_cleaner`` takes one that a
    killed worker left: its name is an id no scan has."""
    folder = Path(workspace_root()) / str(uuid.uuid4())
    folder.mkdir(parents=True, mode=0o700)
    try:
        yield folder
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def copy_files(review: SourceMatchReview, target: Path) -> Before:
    """The files as the row describes them, and Portal's own one read."""
    target.mkdir()
    before = None
    for name, entry in review.files.items():
        data = read_kept(review.project_id, review, entry["role"])
        if data is None:
            raise ComputeFailed(RESCAN_NEEDED)
        if entry["role"] == PORTAL_BEFORE_ROLE:
            before = data
        else:
            (target / name).write_bytes(data)
    if before is None:
        raise ComputeFailed(RESCAN_NEEDED)
    try:
        return read_before(before)
    except (KeyError, ValueError):
        # Written by a version that kept something else.
        raise ComputeFailed(RESCAN_NEEDED) from None


def _document(entries: Sequence[dict[str, Any]]) -> bytes:
    return json.dumps(entries, ensure_ascii=False, separators=(",", ":")).encode()


def undecided(inputs: Inputs, files: MatchFiles, before: Before) -> list[dict[str, Any]]:
    """The libraries without a decision, which have to be those the scan stored."""
    libraries = libraries_with(files, Changes())
    if libraries != before.libraries:
        raise ComputeFailed(RESULT_DIFFERS)
    return entries_of(files, libraries, inputs.carried)


def to_check(
    inputs: Inputs, given: Decisions, before: Before, folders: ReviewFolders
) -> dict[int, str]:
    """The decisions that do not hold, by their place, and why."""
    refused: dict[int, str] = {}
    if given.document:
        refused = not_carried(
            folders,
            _document(given.document),
            count=len(given.document),
            source_id=str(inputs.review.id),
        )
    now = Now(items=inputs.items, declared=before.declared, scope=inputs.scope)
    return to_recheck(given.decisions, given.document, now, refused)


def _waiting(given: Decisions, places: Collection[int]) -> set[str] | None:
    """The libraries that are there by a decision which is not applied."""
    if not given.made:
        return None
    return {
        library
        for place, (entry, decision) in enumerate(
            zip(given.document, given.decisions, strict=True)
        )
        if place not in places
        and (
            library := accepted_library(
                entry["decision"], decision["premises"]["candidates"], entry.get("choice")
            )
        )
        is not None
    }


def with_decisions(
    inputs: Inputs, given: Decisions, places: Collection[int], files: MatchFiles, before: Before
) -> Applied:
    """The libraries with the decisions at ``places``, without asking the engine."""
    changes = changes_of(
        inputs.items.values(),
        {given.decisions[place]["item_number"]: given.document[place] for place in places},
    )
    matched = libraries_with(files, changes)
    had = {
        library_key(name)
        for library in before.libraries
        for name in (library.name, *(other.name for other in library.also))
    }
    return Applied(
        libraries=entries_of(
            files,
            matched,
            carried_without(
                inputs.carried,
                changes.gone,
                before.libraries,
                inputs.digests,
                _waiting(given, places),
            ),
            changes,
            before.libraries,
        ),
        recheck=[],
        changes=changes,
        put_in=put_in(files, changes) - had,
        matched=matched,
    )


def reviewed_by_engine(
    inputs: Inputs,
    given: Decisions,
    places: Collection[int],
    changes: Changes,
    files: MatchFiles,
    folders: ReviewFolders,
) -> VerifiedOutput | None:
    """The engine's SBOM with the ``changes``, and nothing else.

    It takes out a library whose group is decided, also while files it shares with
    others wait (``services.source_match_premises.changes_of``). Such a decision
    changes nothing yet, so the engine is not told of it."""

    def counts(place: int) -> bool:
        item = inputs.items[given.decisions[place]["item_number"]]
        return (
            item.kind != ITEM_GROUP
            or given.document[place]["decision"] in (DECISION_ADD, DECISION_VERSION)
            or item.libraries[0] in changes.gone
        )

    told = [place for place in sorted(places) if counts(place)]
    if not told:
        return None
    reviewed = reviewed_sbom(folders, _document([given.document[place] for place in told]))
    if not engine_agrees(files, None if reviewed is None else reviewed.document, changes):
        raise ComputeFailed(ENGINE_DIFFERS)
    return reviewed


def apply(
    inputs: Inputs, given: Decisions, files: MatchFiles, before: Before, folders: ReviewFolders
) -> Applied:
    """The libraries with those decisions that hold, and those that do not."""
    recheck = to_check(inputs, given, before, folders)
    valid = [place for place in range(len(given.document)) if place not in recheck]
    applied = with_decisions(inputs, given, valid, files, before)
    reviewed = reviewed_by_engine(inputs, given, valid, applied.changes, files, folders)
    return replace(applied, recheck=rechecks(given, recheck), reviewed=reviewed)


def rechecks(given: Decisions, recheck: Mapping[int, str]) -> list[dict[str, Any]]:
    return [
        {
            "index": place,
            "item_number": given.decisions[place]["item_number"],
            "reason": reason,
        }
        for place, reason in recheck.items()
    ]


__all__ = [
    "Applied",
    "ComputeFailed",
    "Decisions",
    "Inputs",
    "apply",
    "check_size",
    "copy_files",
    "inputs_of",
    "rechecks",
    "reviewed_by_engine",
    "to_check",
    "undecided",
    "with_decisions",
    "workspace",
]
