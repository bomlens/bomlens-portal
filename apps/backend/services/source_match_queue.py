# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What there is to decide about a project's source match, and what a preview found.

For a developer of the project's group or above. A project, scan, item or preview
the caller cannot reach answers 404, then the role 403, then what the state allows:
409 ``matching_off`` while the project is not matched.

An item is ``decided`` or waits again after a decision made on the same review.
Before the first one it is as the scan left it (``source_match_items.first_state``).
"""

from __future__ import annotations

import asyncio
import base64
import json
import uuid
from collections.abc import Collection, Iterable, Mapping, Sequence
from datetime import datetime
from typing import Any, Final

from sqlalchemy import String, and_, case, cast, column, func, literal, or_, select, true
from sqlalchemy.dialects.postgresql import JSONB, JSONPATH
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from core.security import CurrentUser
from models import Organization, Project, Scan, Team
from models.source_match import (
    BUNDLE_COMPUTING,
    BUNDLE_EFFECTIVE,
    BUNDLE_EXPIRED,
    BUNDLE_QUEUED,
    BUNDLE_READY,
    DECISION_ADD,
    DECISION_LATER,
    DECISION_ORIGIN,
    DECISION_VERSION,
    OPEN_BUNDLE_STATES,
    ORIGIN_BRANCH,
    OUTCOME_FAILED,
    OUTCOME_HELD,
    STATE_DECIDED,
    STATE_RECHECK,
    SourceMatchBundle,
    SourceMatchDecision,
    SourceMatchItem,
    SourceMatchResult,
    SourceMatchReview,
)
from schemas.source_match_review import (
    MAX_BUNDLE_ENTRIES,
    SourceMatchBundleOut,
    SourceMatchFileList,
    SourceMatchItemList,
)
from services.source_match import (
    CARRIED_NAME_DECLARED,
    decision_places,
    default_branch_name,
    last_fetched_branch,
    named_default_branch,
)
from services.source_match_access import (
    REVIEW_READ_MIN_ROLE,
    SourceMatchInvalid,
    SourceMatchReviewNotFound,
    reachable_project,
    refuse_off,
    require_files,
    require_role,
)
from services.source_match_confirm import reach_bundle
from services.source_match_decisions import decisions_tag, in_force, last_sequence, of_place
from services.source_match_effect import approval_needed, hits_in, split_unchecked
from services.source_match_premises import (
    chosen_candidate,
    unranked,
    weaker_than_another,
)
from services.source_match_preview import bundles_of_place, effective_bundle

_MAX_FILE_COUNT: Final = 2**31 - 1
_MAX_REFS: Final = 50

#: One whose time is over is so before the sweep says it (``source_match_confirm``).
_BUNDLE_STATE: Final = case(
    (
        and_(
            SourceMatchBundle.state == BUNDLE_READY,
            SourceMatchBundle.expires_at <= func.clock_timestamp(),
        ),
        BUNDLE_EXPIRED,
    ),
    else_=SourceMatchBundle.state,
)


def _cursor(file_count: int, number: str) -> str:
    return base64.urlsafe_b64encode(json.dumps([file_count, number]).encode()).decode()


def _after(cursor: str) -> tuple[int, str]:
    try:
        count, number = json.loads(base64.b64decode(cursor, altchars=b"-_", validate=True))
        if (
            type(count) is not int
            or not 0 <= count <= _MAX_FILE_COUNT
            or not isinstance(number, str)
            or "\0" in number
        ):
            raise ValueError
        number.encode()
    except (ValueError, TypeError, RecursionError):
        raise SourceMatchInvalid("cursor", "this is not a cursor of an earlier page") from None
    return count, number


async def _review(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    *,
    scan_id: uuid.UUID | None = None,
    item_id: uuid.UUID | None = None,
) -> SourceMatchReview:
    """The review of the scan or the item, else the latest of the default branch."""
    project, role = await reachable_project(
        session,
        actor,
        project_id,
        resource="source_match_review",
        resource_id=item_id or scan_id or project_id,
        deny=SourceMatchReviewNotFound,
    )
    row = SourceMatchReview
    found = select(row).where(row.project_id == project_id)
    if item_id is not None:
        found = found.join(SourceMatchItem, SourceMatchItem.review_id == row.id).where(
            SourceMatchItem.id == item_id
        )
    elif scan_id is not None:
        found = found.where(row.scan_id == scan_id)
    else:
        name = default_branch_name(
            project.default_branch, await session.scalar(select(last_fetched_branch(project_id)))
        )
        found = (
            found.where(
                row.origin == ORIGIN_BRANCH,
                or_(row.ref == name, row.ref.is_(None)),
                row.expires_at.is_(None),
            )
            .order_by(row.ref.asc().nulls_last(), row.created_at.desc())
            .limit(1)
        )
    review = await session.scalar(found)
    if review is None:
        raise SourceMatchReviewNotFound()
    require_role(role, REVIEW_READ_MIN_ROLE)
    await refuse_off(session, project_id)
    return review


async def items_page(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    *,
    scan_id: uuid.UUID | None,
    state: str | None,
    cursor: str | None,
    limit: int,
    item_id: uuid.UUID | None = None,
) -> SourceMatchItemList:
    """Those with the most files first, or ``item_id`` alone with the tag it is of."""
    review = await _review(session, actor, project_id, scan_id=scan_id, item_id=item_id)
    require_files(review)
    after = None if cursor is None else _after(cursor)
    result = SourceMatchResult
    generation, outcome, detail, used_bundle = (
        await session.execute(
            select(
                result.generation,
                result.review_outcome,
                result.review_detail,
                result.bundle_id,
            ).where(result.scan_id == review.scan_id)
        )
    ).one_or_none() or (0, None, None, None)
    detail = detail or {}
    place = (project_id, review.ref, review.origin, generation or 0)
    # Before the list: a decision saved in between is in the list and not in the tag,
    # so the next change is refused. The other way round it would be overwritten unseen.
    tag = decisions_tag(
        generation or 0,
        await last_sequence(
            session,
            project_id,
            ref=review.ref,
            origin=review.origin,
            generation=generation or 0,
        ),
    )
    decided = SourceMatchDecision
    last = (
        select(
            decided.item_number,
            decided.sequence,
            decided.decision,
            decided.reason,
            decided.declared_as,
            decided.version,
            decided.choice,
            decided.created_at,
            (decided.review_id == review.id).label("on_this_scan"),
        )
        .where(*of_place(*place))
        .distinct(decided.item_number)
        .order_by(decided.item_number, decided.sequence.desc())
        .subquery()
    )
    row = SourceMatchItem
    state_now = case(
        (and_(last.c.on_this_scan, last.c.decision == DECISION_LATER), row.tier),
        (last.c.on_this_scan, STATE_DECIDED),
        else_=func.coalesce(row.first_state, row.tier),
    )
    of_review = (
        select(row.id).outerjoin(last, last.c.item_number == row.item_number)
    ).where(row.review_id == review.id)
    counts = (
        await session.execute(
            of_review.with_only_columns(state_now, func.count()).group_by(state_now)
        )
    ).all()
    page = of_review.with_only_columns(
        row.id,
        row.item_number,
        row.kind,
        row.name,
        row.tier,
        row.reasons,
        row.licenses,
        row.versions,
        row.candidates,
        row.file_count,
        row.blocked,
        state_now.label("state"),
        row.first_state,
        last.c.sequence,
        last.c.decision,
        last.c.reason,
        last.c.declared_as,
        last.c.version.label("decided_version"),
        last.c.choice,
        last.c.created_at,
        last.c.on_this_scan,
    )
    if item_id is not None:
        page = page.where(row.id == item_id)
    if state is not None:
        page = page.where(state_now == state)
    if after is not None:
        count, number = after
        page = page.where(
            or_(
                row.file_count < count, and_(row.file_count == count, row.item_number > number)
            )
        )
    rows = (
        await session.execute(
            page.order_by(row.file_count.desc(), row.item_number).limit(limit + 1)
        )
    ).all()
    shown = rows[:limit]
    recheck = {entry["item_number"]: entry["reason"] for entry in detail.get("recheck") or ()}
    proposed = set(detail.get("proposals") or ())
    proposals = await _proposals(
        session,
        project_id,
        generation or 0,
        [item.item_number for item in shown if item.item_number in proposed],
    )
    bundles = await _bundles_to_show(session, place)
    confirmed = await _confirmed_decisions(
        session,
        project_id,
        review,
        generation or 0,
        [item.item_number for item in shown],
        skip_not_own=proposed,
    )
    return SourceMatchItemList.model_validate(
        {
            "review_id": review.id,
            "scan_id": review.scan_id,
            "ref": review.ref,
            "origin": review.origin,
            "is_latest": review.expires_at is None,
            "problem": review.problem,
            "etag": tag,
            "outcome": outcome,
            "outcome_reason": detail.get("reason"),
            "bundles": bundles,
            "counts": {name: count for name, count in counts},
            "items": [
                {
                    **{
                        name: getattr(item, name)
                        for name in (
                            "id",
                            "item_number",
                            "kind",
                            "name",
                            "tier",
                            "state",
                            "reasons",
                            "licenses",
                            "versions",
                            "file_count",
                            "blocked",
                        )
                    },
                    "candidates": [
                        {
                            **{key: c[key] for key in ("name", "purls", "versions", "licenses")},
                            "library": c["name_key"],
                            "weaker": weaker_than_another(c, item.candidates),
                            "unranked": unranked(c),
                        }
                        for c in item.candidates
                    ],
                    "recheck_reason": recheck.get(item.item_number)
                    if item.state == STATE_RECHECK
                    else None,
                    "proposed": item.item_number in proposed,
                    "proposal": proposals.get(item.item_number),
                    "confirmed": _confirmed_said(
                        confirmed.get(item.item_number),
                        decided=item.first_state == STATE_DECIDED,
                        rechecked=item.first_state == STATE_RECHECK,
                        used_bundle=used_bundle,
                        outcome=outcome,
                        reviewed_at=review.created_at,
                    ),
                    "decision": None
                    if item.decision in (None, DECISION_LATER)
                    else {
                        "sequence": item.sequence,
                        "decision": item.decision,
                        "reason": item.reason,
                        "declared_as": item.declared_as,
                        "version": item.decided_version,
                        "choice": item.choice,
                        "decided_at": item.created_at,
                        "on_this_scan": bool(item.on_this_scan),
                    },
                }
                for item in shown
            ],
            "next_cursor": _cursor(shown[-1].file_count, shown[-1].item_number)
            if len(rows) > limit
            else None,
        }
    )


async def _proposals(
    session: AsyncSession, project_id: uuid.UUID, generation: int, numbers: list[str]
) -> dict[str, dict[str, Any]]:
    """What is decided about those items on the default branch."""
    if not numbers:
        return {}
    name = default_branch_name(
        await session.scalar(select(Project.default_branch).where(Project.id == project_id)),
        await session.scalar(select(last_fetched_branch(project_id))),
    )
    row = SourceMatchDecision
    rows = await session.execute(
        select(
            row.item_number, row.decision, row.reason, row.declared_as, row.version, row.choice
        ).where(
            *in_force(project_id, name, ORIGIN_BRANCH, generation), row.item_number.in_(numbers)
        )
    )
    return {found.item_number: dict(found._mapping) for found in rows}


async def _confirmed_decisions(
    session: AsyncSession,
    project_id: uuid.UUID,
    review: SourceMatchReview,
    generation: int,
    numbers: list[str],
    *,
    skip_not_own: Collection[str],
) -> dict[str, dict[str, Any]]:
    """The confirmed decision about each of those items, by the bundle the review's
    scan takes (:func:`services.source_match.decision_places`). Where that is not
    the scan's own, not of the ones shown as a suggestion."""
    if not numbers:
        return {}
    scan = None if review.scan_id is None else await session.get(Scan, review.scan_id)
    configured, fetched = (
        await session.execute(
            select(Project.default_branch, last_fetched_branch(project_id)).where(
                Project.id == project_id
            )
        )
    ).one()
    default = named_default_branch(configured, fetched)
    if scan is not None:
        places = decision_places(scan, default)
    else:
        # The scan is gone, and with it what only it could say of its commit.
        places = [((review.ref, review.origin), True)]
        if default is not None and (default, ORIGIN_BRANCH) != (review.ref, review.origin):
            places.append(((default, ORIGIN_BRANCH), False))
    taken = None
    for (ref, origin), own in places:
        bundle_id = await session.scalar(
            effective_bundle(project_id, ref, origin, generation)
        )
        if bundle_id is not None:
            taken = ref, own
            break
    if taken is None:
        return {}
    ref, own = taken
    if not own:
        numbers = [number for number in numbers if number not in skip_not_own]
    row = SourceMatchBundle
    about, entry = (
        func.jsonb_array_elements(values)
        .table_valued(column("value", JSONB), with_ordinality="n", name=name)
        .render_derived()
        for name, values in (("about", row.premises["decisions"]), ("entry", row.document))
    )
    rows = await session.execute(
        select(
            about.c.value["item_number"].astext,
            about.c.value["sequence"],
            entry.c.value["decision"],
            entry.c.value["reason"],
            entry.c.value["declared_as"],
            entry.c.value["version"],
            entry.c.value["choice"],
            row.confirmed_at,
        )
        .select_from(row)
        .join(about, true())
        .join(entry, entry.c.n == about.c.n)
        .where(row.id == bundle_id, about.c.value["item_number"].astext.in_(numbers))
    )
    names = (
        "sequence",
        "decision",
        "reason",
        "declared_as",
        "version",
        "choice",
        "confirmed_at",
    )
    return {
        values[0]: {
            **dict(zip(names, values[1:], strict=True)),
            "branch": ref,
            "from_default_branch": not own,
            "bundle_id": bundle_id,
        }
        for values in rows
    }


def _confirmed_said(
    found: dict[str, Any] | None,
    *,
    decided: bool,
    rechecked: bool,
    used_bundle: uuid.UUID | None,
    outcome: str | None,
    reviewed_at: datetime,
) -> dict[str, Any] | None:
    """``found`` with whether the scan has it and, where that is known, why not."""
    if found is None:
        return None
    said = {k: v for k, v in found.items() if k != "bundle_id"}
    of_scan = found["bundle_id"] == used_bundle
    used = of_scan and decided
    because = None
    if not used:
        if of_scan:
            if outcome in (OUTCOME_HELD, OUTCOME_FAILED):
                because = outcome
            elif rechecked:
                # Another scan of the same source ends the same way.
                because = STATE_RECHECK
        elif found["confirmed_at"] and found["confirmed_at"] > reviewed_at:
            because = "confirmed_after"
        elif used_bundle is None and outcome == OUTCOME_FAILED:
            because = OUTCOME_FAILED
    return {**said, "used": used, "unused_because": because}


async def _bundles_to_show(
    session: AsyncSession, place: tuple[uuid.UUID, str | None, str, int]
) -> list[dict[str, Any]]:
    """For a reader who comes back: the page knows no preview it did not ask for."""
    row = SourceMatchBundle
    of = bundles_of_place(*place)
    newest = select(row.id).where(*of).order_by(row.queued_at.desc(), row.id).limit(1)
    rows = await session.execute(
        select(row.id, _BUNDLE_STATE, row.queued_at)
        .where(
            *of,
            or_(
                _BUNDLE_STATE.in_((*OPEN_BUNDLE_STATES, BUNDLE_EFFECTIVE)),
                row.id == newest.scalar_subquery(),
            ),
        )
        .order_by(row.queued_at.desc(), row.id)
    )
    return [{"id": found, "state": state, "requested_at": at} for found, state, at in rows]


async def files_page(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    item_id: uuid.UUID,
    *,
    offset: int,
    limit: int,
) -> SourceMatchFileList:
    review = await _review(session, actor, project_id, item_id=item_id)
    require_files(review)
    row = SourceMatchItem
    some = literal(f"$[{offset} to {offset + limit - 1}]", JSONPATH)
    total, files = (
        await session.execute(
            select(
                func.jsonb_array_length(row.files), func.jsonb_path_query_array(row.files, some)
            ).where(row.id == item_id)
        )
    ).one()
    return SourceMatchFileList.model_validate(
        {
            "total": total,
            "files": [
                {
                    "path": file["path"],
                    "lines": file["lines"],
                    "url": file["url"] or None,
                    "library": file["name_key"],
                }
                for file in files
            ],
        }
    )


def _parts(libraries: Iterable[Mapping[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    """Each library, those that share an address too."""
    return {
        (x["purl"], part["name"]): {
            "purl": x["purl"],
            "name": part["name"],
            "version": part.get("version"),
            "licenses": part["licenses"],
        }
        for x in libraries
        for part in (x, *(x.get("also") or ()))
    }


def _compared(
    libraries: Sequence[Mapping[str, Any]], decided: Sequence[Mapping[str, Any]]
) -> dict[str, list[dict[str, Any]]]:
    """What leaves the SBOM, what joins it, and what is there in another version."""
    before, after = _parts(libraries), _parts(decided)
    gone = dict(before)
    for key in after:
        gone.pop(key, None)
    #: By the addresses the match gives them, as either list can have a corrected one.
    now_at = _places(decided)
    earlier = {place: key for key, of in _places(libraries).items() for place in of}
    added, changed = [], []
    for key in sorted(after):
        part = after[key]
        was = before.get(key)
        if was is None:
            places = sorted(now_at[key])
            of = next((earlier[x] for x in places if earlier.get(x) in gone), None)
            was = gone.pop(of) if of is not None else None
        if was is None:
            added.append(part)
        elif was["version"] != part["version"]:
            changed.append({**part, "previous_version": was["version"]})
    stays = _not_from_the_match(libraries)
    removed = [gone[key] for key in sorted(gone) if key not in stays]
    return {"removed": removed, "added": added, "changed": changed}


def _not_from_the_match(libraries: Iterable[Mapping[str, Any]]) -> set[tuple[str, str]]:
    """Those the SBOM does not have by the match, so none of them can leave it: a
    declared package it also found stays, and one a declared name hides was never in."""
    return {
        (x["purl"], part["name"])
        for x in libraries
        if x.get("declared") or x.get("absent")
        for part in (x, *(x.get("also") or ()))
    }


def _places(
    libraries: Iterable[Mapping[str, Any]],
) -> dict[tuple[str, str], set[tuple[str, str]]]:
    """Of each library its address now and those before its version was corrected."""
    return {
        (x["purl"], part["name"]): {
            (purl, part["name"]) for purl in (x["purl"], *(x.get("replaces") or ()))
        }
        for x in libraries
        for part in (x, *(x.get("also") or ()))
    }


def _all_compared(
    before: Sequence[Mapping[str, Any]],
    base: Sequence[Mapping[str, Any]],
    decided: Sequence[Mapping[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    """Against the scan without any decision, and what that leaves out: against the
    decisions in force, where one that is taken back changes something too."""
    found, other = _compared(before, decided), _compared(base, decided)
    at = {**_places(decided), **_places(base)}

    def key(entry: Mapping[str, Any]) -> tuple[str, str]:
        return (entry["purl"], entry["name"])

    # Each library is named once, also one that is in another version in the two.
    out = {key(x) for x in found["removed"]}
    there = {key(x) for kind in ("added", "changed") for x in found[kind]}
    more = {
        "removed": [x for x in other["removed"] if not at[key(x)] & out],
        **{kind: [x for x in other[kind] if key(x) not in there] for kind in ("added", "changed")},
    }
    return {name: sorted([*found[name], *more[name]], key=key) for name in found}


def _already_declared(libraries: Iterable[Mapping[str, Any]]) -> set[str]:
    """The libraries that the project declares: a decision leaves those as they are."""
    return {
        str(part["name"]).lower()
        for x in libraries
        if x.get("declared") or x.get("absent") == CARRIED_NAME_DECLARED
        for part in (x, *(x.get("also") or ()))
    }


def _marked(
    entry: dict[str, Any], candidates: Sequence[dict[str, Any]], declared: Collection[str]
) -> dict[str, Any]:
    """The decision with what a person who reads it has to know about it."""
    chosen = chosen_candidate(candidates, entry["choice"])
    about = candidates[0] if entry["decision"] in (DECISION_ADD, DECISION_VERSION) else chosen
    return {
        **entry,
        "unlisted_version": entry["version"] is not None
        and about is not None
        and entry["version"] not in about["versions"],
        "weaker_choice": chosen is not None and weaker_than_another(chosen, candidates),
        "unranked_choice": chosen is not None and any(map(unranked, candidates)),
        "already_declared": about is not None and str(about["name_key"]) in declared,
    }


async def _decisions_of(
    session: AsyncSession, bundle_id: uuid.UUID
) -> tuple[int, list[dict[str, Any]]]:
    """How many it has, and the first of them without the files and libraries they
    pin: those are megabytes."""
    row = SourceMatchBundle
    about, entry = (
        func.jsonb_array_elements(values)
        .table_valued(column("value", JSONB), with_ordinality="n", name=name)
        .render_derived()
        for name, values in (("about", row.premises["decisions"]), ("entry", row.document))
    )
    found = (
        await session.execute(
            select(
                func.jsonb_array_length(row.document),
                about.c.value["sequence"],
                about.c.value["item_number"],
                about.c.value["item_kind"],
                about.c.value["item_name"],
                entry.c.value["decision"],
                entry.c.value["reason"],
                entry.c.value["declared_as"],
                entry.c.value["version"],
                entry.c.value["choice"],
                case(
                    (
                        entry.c.value["decision"].astext.in_(
                            (DECISION_ADD, DECISION_VERSION, DECISION_ORIGIN)
                        ),
                        about.c.value["premises"]["candidates"],
                    )
                ),
            )
            .select_from(row)
            .join(about, true())
            .join(entry, entry.c.n == about.c.n)
            .where(row.id == bundle_id, about.c.n <= MAX_BUNDLE_ENTRIES)
            .order_by(about.c.n)
        )
    ).all()
    names = (
        "sequence",
        "item_number",
        "kind",
        "name",
        "decision",
        "reason",
        "declared_as",
        "version",
        "choice",
        "candidates",
    )
    return found[0][0] if found else 0, [
        dict(zip(names, values[1:], strict=True)) for values in found
    ]


def _described(
    found: Any, decisions: tuple[int, list[dict[str, Any]]]
) -> dict[str, Any]:
    recheck = {entry["index"]: entry["reason"] for entry in found.recheck or ()}
    after = found.after_libraries or ()
    before = found.before_libraries or ()
    declared = _already_declared(after)
    allowed, unchecked = split_unchecked(found.allowed or ())
    lists: dict[str, Sequence[dict[str, Any]]] = {
        **_all_compared(before, found.base_libraries or before, after),
        "allowed": allowed,
        "unchecked": unchecked,
        "newly_blocking": found.newly_blocking or [],
    }
    described: dict[str, Any] = {
        "decisions_count": decisions[0],
        "decisions": [
            {
                **_marked(entry, entry.pop("candidates") or (), declared),
                "recheck_reason": recheck.get(place),
            }
            for place, entry in enumerate(decisions[1])
        ],
    }
    for name, entries in lists.items():
        described[name] = entries[:MAX_BUNDLE_ENTRIES]
        described[f"{name}_count"] = len(entries)
    return described


async def _same_commit_refs(session: AsyncSession, scan_id: uuid.UUID) -> list[str]:
    """The refs, other than its own, that were scanned at the commit of the scan."""
    of, other = aliased(Scan), aliased(Scan)
    return list(
        await session.scalars(
            select(other.ref)
            .join(of, of.project_id == other.project_id)
            .where(
                of.id == scan_id,
                other.scanned_sha == of.scanned_sha,
                other.ref.is_not(None),
                other.ref.is_distinct_from(of.ref),
                cast(other.status, String) == "succeeded",
                cast(other.kind, String) == "source",
            )
            .distinct()
            .order_by(other.ref)
            .limit(_MAX_REFS)
        )
    )


async def bundle_view(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID, bundle_id: uuid.UUID
) -> SourceMatchBundleOut:
    project, role = await reach_bundle(session, actor, project_id, bundle_id)
    require_role(role, REVIEW_READ_MIN_ROLE)
    await refuse_off(session, project_id)
    row = SourceMatchBundle
    computed = row.state.not_in((BUNDLE_QUEUED, BUNDLE_COMPUTING))
    bundle = (
        await session.execute(
            select(
                row.id,
                row.ref,
                row.origin,
                row.generation,
                _BUNDLE_STATE.label("state"),
                row.failure_reason,
                row.review_id,
                row.last_sequence,
                row.change_request_id,
                row.approved,
                row.queued_at,
                row.confirmed_at,
                row.expires_at,
                (row.input_sha256 == literal({}, JSONB)).label("details_deleted"),
                computed.label("computed"),
                # While it is asked for every few seconds, nothing large is read.
                *(
                    case((computed, part)).label(part.key)
                    for part in (
                        row.before_libraries,
                        row.base_libraries,
                        row.after_libraries,
                        row.allowed,
                        row.newly_blocking,
                        row.recheck,
                    )
                ),
            ).where(row.id == bundle_id)
        )
    ).one()
    decisions = await _decisions_of(session, bundle_id) if bundle.computed else (0, [])
    review = (
        await session.get(SourceMatchReview, bundle.review_id)
        if bundle.review_id is not None
        else None
    )
    mode = (
        await session.scalars(
            select(Organization.policy_change_approval)
            .join(Team, Team.organization_id == Organization.id)
            .join(Project, Project.team_id == Team.id)
            .where(Project.id == project.id)
        )
    ).one()
    last = await last_sequence(
        session,
        project_id,
        ref=bundle.ref,
        origin=bundle.origin,
        generation=bundle.generation,
    )
    return SourceMatchBundleOut.model_validate(
        {
            "id": bundle.id,
            "ref": bundle.ref,
            "origin": bundle.origin,
            "state": bundle.state,
            "failure_reason": bundle.failure_reason,
            "scan_id": None if review is None else review.scan_id,
            "newer_scan": review is not None and review.expires_at is not None,
            "newer_decisions": last > bundle.last_sequence,
            "same_commit_refs": []
            if review is None or review.scan_id is None
            else await _same_commit_refs(session, review.scan_id),
            "needs_approval": None
            if bundle.allowed is None
            else approval_needed(hits_in(bundle.allowed), mode),
            "change_request_id": bundle.change_request_id,
            "approved": bundle.approved,
            "requested_at": bundle.queued_at,
            "confirmed_at": bundle.confirmed_at,
            "expires_at": bundle.expires_at,
            "details_deleted": bundle.details_deleted,
            **await asyncio.to_thread(_described, bundle, decisions),
        }
    )


__all__ = ["bundle_view", "files_page", "items_page"]
