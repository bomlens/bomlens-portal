# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What there is to decide about a project's source match, and what a preview found.

For a developer of the project's group or above. A project, scan, item or preview
the caller cannot reach answers 404, then the role 403, then what the state allows.

An item is ``decided`` or waits again after a decision made on the same review.
Before the first one it is as the scan left it (``source_match_items.first_state``).
"""

from __future__ import annotations

import asyncio
import base64
import json
import uuid
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Final

from sqlalchemy import and_, case, func, literal, or_, select
from sqlalchemy.dialects.postgresql import JSONPATH
from sqlalchemy.ext.asyncio import AsyncSession

from core.security import CurrentUser
from models import Organization, Project, Team
from models.source_match import (
    DECISION_LATER,
    ORIGIN_BRANCH,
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
from services.source_match import default_branch_name, last_fetched_branch
from services.source_match_access import (
    REVIEW_READ_MIN_ROLE,
    SourceMatchInvalid,
    SourceMatchReviewNotFound,
    reachable_project,
    require_files,
    require_role,
)
from services.source_match_confirm import reach_bundle
from services.source_match_decisions import decisions_tag, last_sequence, of_place
from services.source_match_effect import approval_needed, hits_in

_MAX_FILE_COUNT: Final = 2**31 - 1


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
) -> SourceMatchItemList:
    """Those with the most files first."""
    review = await _review(session, actor, project_id, scan_id=scan_id)
    require_files(review)
    after = None if cursor is None else _after(cursor)
    result = SourceMatchResult
    generation, outcome, detail = (
        await session.execute(
            select(result.generation, result.review_outcome, result.review_detail).where(
                result.scan_id == review.scan_id
            )
        )
    ).one_or_none() or (0, None, None)
    detail = detail or {}
    place = (project_id, review.ref, review.origin, generation or 0)
    decided = SourceMatchDecision
    last = (
        select(
            decided.item_number,
            decided.sequence,
            decided.decision,
            decided.reason,
            decided.declared_as,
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
        last.c.sequence,
        last.c.decision,
        last.c.reason,
        last.c.declared_as,
        last.c.created_at,
        last.c.on_this_scan,
    )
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
                        {key: c[key] for key in ("name", "purls", "versions", "licenses")}
                        for c in item.candidates
                    ],
                    "recheck_reason": recheck.get(item.item_number)
                    if item.state == STATE_RECHECK
                    else None,
                    "proposed": item.item_number in proposed,
                    "decision": None
                    if item.decision in (None, DECISION_LATER)
                    else {
                        "sequence": item.sequence,
                        "decision": item.decision,
                        "reason": item.reason,
                        "declared_as": item.declared_as,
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


def _described(bundle: SourceMatchBundle) -> dict[str, Any]:
    recheck = {entry["index"]: entry["reason"] for entry in bundle.recheck or ()}
    decisions = [
        {
            "sequence": decision["sequence"],
            "item_number": decision["item_number"],
            "kind": decision["item_kind"],
            "name": decision["item_name"],
            "decision": entry["decision"],
            "reason": entry.get("reason"),
            "declared_as": entry.get("declared_as"),
            "recheck_reason": recheck.get(place),
        }
        for place, (decision, entry) in enumerate(
            zip(bundle.premises["decisions"], bundle.document, strict=True)
        )
    ]
    before, after = _parts(bundle.before_libraries or ()), _parts(bundle.after_libraries or ())
    lists: dict[str, Sequence[dict[str, Any]]] = {
        "decisions": decisions,
        "removed": [before[key] for key in sorted(before.keys() - after.keys())],
        "allowed": bundle.allowed or [],
        "newly_blocking": bundle.newly_blocking or [],
    }
    described: dict[str, Any] = {}
    for name, entries in lists.items():
        described[name] = entries[:MAX_BUNDLE_ENTRIES]
        described[f"{name}_count"] = len(entries)
    return described


async def bundle_view(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID, bundle_id: uuid.UUID
) -> SourceMatchBundleOut:
    project, role = await reach_bundle(session, actor, project_id, bundle_id)
    require_role(role, REVIEW_READ_MIN_ROLE)
    bundle = (
        await session.scalars(
            select(SourceMatchBundle)
            .where(SourceMatchBundle.id == bundle_id)
            .execution_options(populate_existing=True)
        )
    ).one()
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
            "needs_approval": None
            if bundle.allowed is None
            else approval_needed(hits_in(bundle.allowed), mode),
            "change_request_id": bundle.change_request_id,
            "approved": bundle.approved,
            "requested_at": bundle.queued_at,
            "confirmed_at": bundle.confirmed_at,
            "expires_at": bundle.expires_at,
            "details_deleted": not bundle.input_sha256,
            **await asyncio.to_thread(_described, bundle),
        }
    )


__all__ = ["bundle_view", "files_page", "items_page"]
