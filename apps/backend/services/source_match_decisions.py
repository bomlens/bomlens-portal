# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What people decide about the items of a source match review.

A decision changes nothing by itself: decisions are applied as a bundle
(``models.source_match.SourceMatchBundle``), and nothing makes one yet. They
belong to a project, ref, origin and registration generation, and are only added
to. The last one about an item counts; ``later`` takes it back, also when a later
scan no longer has the item.

Each pins its premises, what has to be the same for it to be used again:

* the keys of the item's files, every copy counted;
* for a group, the files that other libraries claim too (``contests``). Taking
  the library out would take it off those as well;
* the name, package URLs, versions and licences of every library in the item;
* the packages ``declared`` points at;
* the project, repository address, ref, origin, generation and engine version.

The refusals come in this order, the state again under the locks: 404 for a
project, review or item the caller cannot reach, 403 below developer or for an
API key, 409 for the state, 412 for an outdated tag, 422 for the input. No name
or address of a person goes into the document the engine gets: what it holds ends
up in the SBOM, the reason included.
"""

from __future__ import annotations

import asyncio
import json
import unicodedata
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Final

from sqlalchemy import ColumnElement, Text, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import get_audit_context
from core.security import CurrentUser
from models import Project, Scan
from models.auth import AuditLog
from models.source_match import (
    BLOCKED_CANDIDATES_DIFFER,
    DECISION_ADD,
    DECISION_COINCIDENCE,
    DECISION_DECLARED,
    DECISION_LATER,
    DECISION_ORIGIN,
    DECISION_OURS,
    DECISION_VERSION,
    ITEM_CONTEST,
    ITEM_GROUP,
    ORIGIN_UNREADABLE,
    SourceMatchDecision,
    SourceMatchDeletedRef,
    SourceMatchItem,
    SourceMatchResult,
    SourceMatchReview,
)
from services import change_request_service as crs
from services.group_role import assert_may_write_project
from services.source_match_access import (
    SourceMatchConflict,
    SourceMatchForbidden,
    SourceMatchInvalid,
    SourceMatchReviewNotFound,
    SourceMatchStale,
    reachable_project,
    require_files,
    writing,
)
from services.source_match_files import PORTAL_BEFORE_ROLE, read_kept, repository_digest
from services.source_match_items import pins
from services.source_match_premises import (
    choice_of,
    chosen_candidate,
    declared_packages,
)
from services.source_match_registration import live_registration
from services.source_match_switch import lock_project, lock_registration, matching_on

#: The others change a version or add a package URL, which has to be matched for
#: vulnerabilities first.
ACCEPTED_DECISIONS: Final = (
    DECISION_OURS,
    DECISION_COINCIDENCE,
    DECISION_DECLARED,
    DECISION_LATER,
)
_NEEDS_REASON: Final = (DECISION_OURS, DECISION_COINCIDENCE, DECISION_ADD, DECISION_ORIGIN)
#: About a library, not about a file that several claim.
_OF_A_GROUP: Final = (DECISION_DECLARED, DECISION_ADD, DECISION_VERSION)
MAX_AT_ONCE: Final = 200
MAX_REASON: Final = 2_000
MAX_DECLARED_AS: Final = 500
MAX_VERSION: Final = 200
MAX_CHOICE: Final = 1_000
#: Of the decisions file, which the engine runner refuses over it.
MAX_DOCUMENT_BYTES: Final = 8 * 1024 * 1024
#: What one request may add to the database in files and premises.
MAX_PINNED_BYTES: Final = 16 * 1024 * 1024
#: Of the decisions in force on a ref, all their files and premises together.
MAX_TOTAL_BYTES: Final = 32 * 1024 * 1024
#: They can make a text read as another one.
_BIDI: Final = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


@dataclass(frozen=True)
class DecisionInput:
    item_number: str
    decision: str
    reason: str | None = None
    declared_as: str | None = None
    version: str | None = None
    #: The library a file came from, by its ``name_key`` among the candidates.
    choice: str | None = None


@dataclass(frozen=True)
class _Checked:
    """The texts of a decision, cleaned."""

    reason: str | None
    declared_as: str | None = None
    version: str | None = None
    #: As the engine names it (``services.source_match_premises.choice_of``).
    choice: str | None = None


@dataclass(frozen=True)
class DecidedBefore:
    """What taking a decision back needs of it. The premises of one can be
    megabytes."""

    item_number: str
    item_kind: str
    item_name: str
    component: str


About = SourceMatchItem | DecidedBefore


@dataclass(frozen=True)
class SavedDecisions:
    #: To send with the next change (:func:`decisions_tag`).
    etag: str
    decisions: tuple[SourceMatchDecision, ...]


def decisions_tag(generation: int, sequence: int) -> str:
    return f"{generation}.{sequence}"


def clean_text(field: str, value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    text = value.replace("\r\n", "\n")
    if any(
        ch in _BIDI or (unicodedata.category(ch) in ("Cc", "Cs") and ch not in "\n\t")
        for ch in text
    ):
        raise SourceMatchInvalid(field, "the text has control characters")
    text = text.strip()
    if len(text) > limit:
        raise SourceMatchInvalid(field, f"the text is over {limit} characters")
    return text or None


async def reach(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    review_id: uuid.UUID,
    entries: Iterable[DecisionInput],
) -> tuple[Project, SourceMatchReview, dict[str, About]]:
    """What each entry is about: an item of the review, or for a ``later`` the
    decision it takes back when the review has no such item any more."""
    project, _ = await reachable_project(
        session,
        actor,
        project_id,
        resource="source_match_review",
        resource_id=review_id,
        deny=SourceMatchReviewNotFound,
    )
    review = (
        await session.execute(
            select(SourceMatchReview)
            .where(SourceMatchReview.id == review_id, SourceMatchReview.project_id == project_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if review is None:
        raise SourceMatchReviewNotFound()
    entries = list(entries)
    wanted = {entry.item_number for entry in entries}
    items: dict[str, About] = {
        item.item_number: item
        for item in await session.scalars(
            select(SourceMatchItem)
            .where(
                SourceMatchItem.review_id == review.id, SourceMatchItem.item_number.in_(wanted)
            )
            .execution_options(populate_existing=True)
        )
    }
    if gone := wanted - set(items):
        items.update(await _decided_before(session, review, gone))
    # A review whose items are gone, or were never stored, says so below instead.
    if _has_items(review) and any(
        entry.item_number not in items
        or (
            entry.decision != DECISION_LATER
            and isinstance(items[entry.item_number], DecidedBefore)
        )
        for entry in entries
    ):
        raise SourceMatchReviewNotFound()
    if actor.via_api_key:
        raise SourceMatchForbidden("an API key cannot decide about a source match")
    await assert_may_write_project(session, actor, project.team_id, refuse=SourceMatchForbidden)
    return project, review, items


async def _decided_before(
    session: AsyncSession, review: SourceMatchReview, numbers: set[str]
) -> dict[str, DecidedBefore]:
    generation = await _matched_generation(session, review)
    if generation is None:
        return {}
    last = in_force(review.project_id, review.ref, review.origin, generation)
    row = SourceMatchDecision
    # There can be more of what they pinned than may be read: then taking some back
    # is the way out.
    rows = await session.execute(
        select(
            row.item_number, row.item_kind, row.item_name, row.premises["component"].astext
        ).where(*last, row.item_number.in_(numbers))
    )
    return {found[0]: DecidedBefore(*found) for found in rows}


async def _matched_generation(session: AsyncSession, review: SourceMatchReview) -> int | None:
    found: int | None = await session.scalar(
        select(SourceMatchResult.generation).where(SourceMatchResult.scan_id == review.scan_id)
    )
    return found


def _has_items(review: SourceMatchReview) -> bool:
    return review.files_deleted_at is None and review.problem is None and _has_before(review)


def _has_before(review: SourceMatchReview) -> bool:
    return any(entry.get("role") == PORTAL_BEFORE_ROLE for entry in review.files.values())


async def refuse_deleted_ref(session: AsyncSession, review: SourceMatchReview) -> None:
    """409 when the ref was deleted since its scan. One made again under the name has
    to be scanned first."""
    gone = SourceMatchDeletedRef
    deleted = (
        select(gone.ref)
        .join(Scan, Scan.project_id == gone.project_id)
        .where(
            Scan.id == review.scan_id,
            gone.ref == review.ref,
            gone.origin == review.origin,
            gone.deleted_at >= Scan.created_at,
        )
    )
    if await session.scalar(deleted) is not None:
        raise SourceMatchConflict("ref_deleted", "the branch was deleted after this scan")


async def deciding_generation(
    session: AsyncSession, project: Project, review: SourceMatchReview
) -> int:
    """The generation to decide in, or the state that does not allow it."""
    if project.archived_at is not None:
        raise SourceMatchConflict("project_archived", "the project is archived")
    require_files(review)
    if review.origin == ORIGIN_UNREADABLE and review.ref is None:
        raise SourceMatchConflict("ref_unreadable", "the branch of this scan is not known")
    if review.expires_at is not None:
        raise SourceMatchConflict("review_replaced", "this is not the latest review of its branch")
    await refuse_deleted_ref(session, review)
    # Before what another scan would help with. Such a review has no items, and one
    # that was too large has no ``portal-before.json`` either.
    if review.problem is not None:
        raise SourceMatchConflict(
            f"review_{review.problem}", "nobody can decide about this review"
        )
    matched = await _matched_generation(session, review)
    if matched is None or not _has_before(review):
        raise SourceMatchConflict("rescan_needed", "scan again to decide about this review")
    if review.repository_sha256 != repository_digest(project.git_url):
        raise SourceMatchConflict("rescan_needed", "the repository changed since this scan")
    registration = await live_registration(session)
    if registration is None or not await session.scalar(select(matching_on(project.id))):
        raise SourceMatchConflict("matching_off", "source matching is off for this project")
    if registration.generation != matched:
        raise SourceMatchConflict("rescan_needed", "the match service changed since this scan")
    return matched


async def _contests_of(
    session: AsyncSession, review: SourceMatchReview, items: Iterable[SourceMatchItem]
) -> dict[str, list[SourceMatchItem]]:
    """By library, the contests of the review it is a candidate in."""
    names = {c["name_key"] for item in items if item.kind == ITEM_GROUP for c in item.candidates}
    if not names:
        return {}
    contests = (
        await session.scalars(
            select(SourceMatchItem)
            .where(
                SourceMatchItem.review_id == review.id,
                SourceMatchItem.kind == ITEM_CONTEST,
                or_(
                    *(
                        SourceMatchItem.candidates.contains([{"name_key": name}])
                        for name in sorted(names)
                    )
                ),
            )
            .order_by(SourceMatchItem.item_number)
        )
    ).all()
    return {
        name: [
            contest
            for contest in contests
            if any(candidate["name_key"] == name for candidate in contest.candidates)
        ]
        for name in names
    }


def _refuse_blocked(item: SourceMatchItem, contests: Iterable[SourceMatchItem]) -> None:
    blocked = item.blocked or next(
        # The files of such a contest have keys of their own.
        (c.blocked for c in contests if c.blocked not in (None, BLOCKED_CANDIDATES_DIFFER)),
        None,
    )
    if blocked is not None:
        raise SourceMatchConflict(
            f"item_{blocked}", "a file of this item cannot be told from another"
        )


def _checked(entry: DecisionInput, about: About) -> _Checked:
    kind, _ = _named(about)
    if entry.decision not in ACCEPTED_DECISIONS:
        raise SourceMatchInvalid("decision", "this decision is not available")
    reason = clean_text("reason", entry.reason, MAX_REASON)
    declared_as = clean_text("declared_as", entry.declared_as, MAX_DECLARED_AS)
    version = clean_text("version", entry.version, MAX_VERSION)
    choice = clean_text("choice", entry.choice, MAX_CHOICE)
    if entry.decision in _NEEDS_REASON and reason is None:
        raise SourceMatchInvalid("reason", "this decision needs a reason")
    if entry.decision in _OF_A_GROUP and kind != ITEM_GROUP:
        raise SourceMatchInvalid("decision", "this decision is not for a contested file")
    if entry.decision == DECISION_ORIGIN and kind != ITEM_CONTEST:
        raise SourceMatchInvalid("decision", "this decision is for a contested file only")
    for field, value, of in (
        ("declared_as", declared_as, DECISION_DECLARED),
        ("version", version, DECISION_VERSION),
        ("choice", choice, DECISION_ORIGIN),
    ):
        if (value is None) == (entry.decision == of):
            raise SourceMatchInvalid(
                field, "this decision needs it" if value is None else "not for this decision"
            )
    if version is not None and (version.lower() == "unknown" or any(map(str.isspace, version))):
        raise SourceMatchInvalid("version", "not a version")
    if choice is not None and isinstance(about, SourceMatchItem):
        choice = _named_by_engine(about, choice)
    return _Checked(reason, declared_as, version, choice)


def _named_by_engine(item: SourceMatchItem, name_key: str) -> str:
    chosen = [c for c in item.candidates if c["name_key"] == name_key]
    if not chosen:
        raise SourceMatchInvalid("choice", "no such library claims this file")
    choice = choice_of(chosen[0])
    if chosen_candidate(item.candidates, choice) is None:
        raise SourceMatchInvalid("choice", "two libraries of this file share a package URL")
    return choice


async def _declared(
    review: SourceMatchReview, names: set[str]
) -> dict[str, list[dict[str, Any]]]:
    """The declared packages of those names in the SBOM before any decision."""
    if not names:
        return {}
    data = await asyncio.to_thread(read_kept, review.project_id, review, PORTAL_BEFORE_ROLE)
    if data is None:
        raise SourceMatchConflict("rescan_needed", "scan again to decide about this review")
    found = await asyncio.to_thread(
        lambda: declared_packages(json.loads(data)["declared"], names)
    )
    if names - set(found):
        raise SourceMatchInvalid("declared_as", "no package of that name is declared")
    return found


def _named(about: About) -> tuple[str, str]:
    if isinstance(about, DecidedBefore):
        return about.item_kind, about.item_name
    return about.kind, about.name


def _component(about: About) -> str:
    return about.key if isinstance(about, SourceMatchItem) else about.component


def scope_of(review: SourceMatchReview, generation: int) -> dict[str, Any]:
    """What a decision about the review is for."""
    return {
        "project_id": str(review.project_id),
        "repository_sha256": review.repository_sha256,
        "ref": review.ref,
        "origin": review.origin,
        "generation": generation,
        "engine_version": review.engine_version,
    }


def _premises(
    review: SourceMatchReview,
    generation: int,
    item: SourceMatchItem,
    contests: Iterable[SourceMatchItem],
    declared: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    return {
        "candidates": item.candidates,
        "contests": [
            {
                "item_number": contest.item_number,
                "files": pins(contest.files),
                "candidates": contest.candidates,
            }
            for contest in contests
        ],
        "declared": declared,
        "scope": scope_of(review, generation),
    }


def of_place(
    project_id: uuid.UUID, ref: str | None, origin: str, generation: int
) -> tuple[ColumnElement[bool], ...]:
    row = SourceMatchDecision
    return (
        row.project_id == project_id,
        # ``IS NOT DISTINCT FROM`` would not use the index.
        row.ref.is_(None) if ref is None else row.ref == ref,
        row.origin == origin,
        row.generation == generation,
    )


async def last_sequence(
    session: AsyncSession,
    project_id: uuid.UUID,
    *,
    ref: str | None,
    origin: str,
    generation: int,
) -> int:
    row = SourceMatchDecision
    found = await session.scalar(
        select(func.max(row.sequence)).where(*of_place(project_id, ref, origin, generation))
    )
    return found or 0


def in_force(
    project_id: uuid.UUID, ref: str | None, origin: str, generation: int
) -> tuple[ColumnElement[bool], ...]:
    """The last decision about each item, without those that were taken back."""
    row = SourceMatchDecision
    last = (
        select(row.id)
        .where(*of_place(project_id, ref, origin, generation))
        .distinct(row.item_number)
        .order_by(row.item_number, row.sequence.desc())
    )
    return row.id.in_(last), row.decision != DECISION_LATER


async def current_decisions(
    session: AsyncSession,
    project_id: uuid.UUID,
    *,
    ref: str | None,
    origin: str,
    generation: int,
) -> list[SourceMatchDecision]:
    """The decisions :func:`in_force`, in the order they were made. Refused before
    they are read when they are larger than :data:`MAX_TOTAL_BYTES` together."""
    row = SourceMatchDecision
    last = in_force(project_id, ref, origin, generation)
    size = await session.scalar(
        select(
            func.sum(
                func.octet_length(cast(row.files, Text))
                + func.octet_length(cast(row.premises, Text))
            )
        ).where(*last)
    )
    if (size or 0) > MAX_TOTAL_BYTES:
        raise too_many_decisions()
    return list(await session.scalars(select(row).where(*last).order_by(row.sequence)))


def too_many_decisions() -> SourceMatchConflict:
    return SourceMatchConflict(
        "too_many_decisions", "the decisions of this branch are too large together"
    )


def _others(premises: dict[str, Any], choice: str) -> list[dict[str, str]]:
    """The other libraries that claimed the file. The engine asks again about a new
    one with another kind of licence, and only then."""
    return [
        {"purl": purl, "license": ", ".join(candidate["licenses"])[:MAX_CHOICE]}
        for candidate in premises["candidates"]
        for purl in candidate["purls"] or [candidate["name_key"]]
        if purl != choice
    ]


def decision_document(decisions: Iterable[SourceMatchDecision]) -> bytes:
    """The decisions as the engine reads them (its ``match-decisions-1.json``)."""
    entries = []
    for row in decisions:
        # A group is named by its key; its files tell two of one key apart.
        target = (
            {"contest": row.item_number}
            if row.item_kind == ITEM_CONTEST
            else {"component": row.premises["component"]}
        )
        entries.append(
            {
                **target,
                "decision": row.decision,
                **({"reason": row.reason} if row.reason else {}),
                **({"declared_as": row.declared_as} if row.declared_as else {}),
                **({"version": row.version} if row.version else {}),
                **(
                    {"choice": row.choice, "others": _others(row.premises, row.choice)}
                    if row.choice
                    else {}
                ),
                "files": [{"key": key, "alt": alt} for key, alt in row.files],
            }
        )
    return json.dumps(entries, ensure_ascii=False, separators=(",", ":")).encode()


def pinned_parts(decisions: Sequence[SourceMatchDecision]) -> tuple[bytes, dict[str, Any]]:
    """The decisions as a bundle keeps them: the engine's document, and what each
    entry of it depends on, in the same order. Refused when they are too large. They
    can be megabytes: not for the event loop."""
    document = decision_document(decisions)
    premises = {
        "decisions": [
            {
                "sequence": row.sequence,
                "item_number": row.item_number,
                "item_kind": row.item_kind,
                "item_name": row.item_name,
                "premises": row.premises,
            }
            for row in decisions
        ]
    }
    size = len(json.dumps(premises, ensure_ascii=False).encode())
    if len(document) > MAX_DOCUMENT_BYTES or len(document) + size > MAX_TOTAL_BYTES:
        raise too_many_decisions()
    return document, premises


async def save_decisions(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    *,
    review_id: uuid.UUID,
    expected: str | None,
    entries: Sequence[DecisionInput],
) -> SavedDecisions:
    """Add the decisions, all or none, and commit. ``expected`` is the tag of the
    decisions the caller has read."""
    numbers = [entry.item_number for entry in entries]
    await reach(session, actor, project_id, review_id, entries)
    async with writing(session):
        await session.execute(lock_registration(exclusive=False))
        await session.execute(lock_project(project_id, exclusive=True))
        # The caller as the database has them after the wait for the locks.
        fresh = await crs.principal_of(session, actor.id)
        if fresh is None:
            raise SourceMatchReviewNotFound()
        project, review, items = await reach(session, fresh, project_id, review_id, entries)
        generation = await deciding_generation(session, project, review)
        present = {k: v for k, v in items.items() if isinstance(v, SourceMatchItem)}
        contests = await _contests_of(session, review, present.values())

        def contests_with(item: SourceMatchItem) -> list[SourceMatchItem]:
            return contests.get(item.candidates[0]["name_key"], []) if (
                item.kind == ITEM_GROUP
            ) else []

        for entry in entries:
            if entry.decision != DECISION_LATER:
                item = present[entry.item_number]
                _refuse_blocked(item, contests_with(item))
        last = await last_sequence(
            session, project.id, ref=review.ref, origin=review.origin, generation=generation
        )
        if expected != decisions_tag(generation, last):
            raise SourceMatchStale(decisions_tag(generation, last))
        if not 0 < len(entries) <= MAX_AT_ONCE:
            raise SourceMatchInvalid("decisions", f"send 1 to {MAX_AT_ONCE} decisions")
        if len(set(numbers)) != len(numbers):
            raise SourceMatchInvalid("decisions", "one decision for each item")
        checked = [_checked(entry, items[entry.item_number]) for entry in entries]
        packages = await _declared(
            review, {texts.declared_as for texts in checked if texts.declared_as is not None}
        )
        added = []
        pinned = 0
        for place, (entry, texts) in enumerate(
            zip(entries, checked, strict=True), start=1
        ):
            about = items[entry.item_number]
            kind, name = _named(about)
            if entry.decision == DECISION_LATER or not isinstance(about, SourceMatchItem):
                # It is never applied, so it depends on nothing, and no limit keeps
                # somebody from taking a decision back.
                files, premises = [], {"component": _component(about)}
            else:
                files = pins(about.files)
                premises = {
                    "component": about.key,
                    **_premises(
                        review,
                        generation,
                        about,
                        contests_with(about),
                        None if texts.declared_as is None else packages[texts.declared_as],
                    ),
                }
            pinned += sum(
                len(json.dumps(part, ensure_ascii=False).encode()) for part in (files, premises)
            )
            if pinned > MAX_PINNED_BYTES:
                raise SourceMatchInvalid("decisions", "send fewer decisions at once")
            added.append(
                SourceMatchDecision(
                    project_id=project.id,
                    ref=review.ref,
                    origin=review.origin,
                    generation=generation,
                    sequence=last + place,
                    review_id=review.id,
                    item_number=about.item_number,
                    item_kind=kind,
                    item_name=name,
                    decision=entry.decision,
                    reason=texts.reason,
                    declared_as=texts.declared_as,
                    version=texts.version,
                    choice=texts.choice,
                    files=files,
                    premises=premises,
                    decided_by_user_id=fresh.id,
                )
            )
        session.add_all(added)
        await session.flush()
        # A branch over the limit can still have decisions taken back.
        if any(entry.decision != DECISION_LATER for entry in entries):
            decisions = await current_decisions(
                session,
                project.id,
                ref=review.ref,
                origin=review.origin,
                generation=generation,
            )
            await asyncio.to_thread(pinned_parts, decisions)
        _audit(session, project, review, added)
        await session.commit()
    return SavedDecisions(decisions_tag(generation, last + len(added)), tuple(added))


def _audit(
    session: AsyncSession,
    project: Project,
    review: SourceMatchReview,
    added: Sequence[SourceMatchDecision],
) -> None:
    """The rows pin thousands of file keys, so the listener does not record them.
    The reason is on the row."""
    context = get_audit_context()
    session.add(
        AuditLog(
            actor_user_id=added[0].decided_by_user_id,
            group_id=project.team_id,
            action="source_match.decided",
            target_table=SourceMatchDecision.__tablename__,
            target_id=str(project.id),
            request_id=context.get("request_id"),
            ip=context.get("ip"),
            user_agent=context.get("user_agent"),
            diff={
                "review_id": str(review.id),
                "ref": review.ref,
                "origin": review.origin,
                "generation": added[0].generation,
                "decisions": [
                    {
                        "sequence": row.sequence,
                        "item": row.item_name[:200],
                        "decision": row.decision,
                    }
                    for row in added
                ],
            },
        )
    )


__all__ = [
    "ACCEPTED_DECISIONS",
    "MAX_AT_ONCE",
    "MAX_CHOICE",
    "MAX_DECLARED_AS",
    "MAX_DOCUMENT_BYTES",
    "MAX_PINNED_BYTES",
    "MAX_REASON",
    "MAX_TOTAL_BYTES",
    "MAX_VERSION",
    "DecisionInput",
    "SavedDecisions",
    "clean_text",
    "current_decisions",
    "decision_document",
    "deciding_generation",
    "decisions_tag",
    "last_sequence",
    "of_place",
    "pinned_parts",
    "reach",
    "save_decisions",
    "scope_of",
]
