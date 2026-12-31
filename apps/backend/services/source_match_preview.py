# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Ask for a preview: what the decisions of a ref would change.

A preview is a bundle that pins the decisions made so far. It is computed by the
engine worker (:mod:`tasks.source_match_preview`) and changes nothing but its own
row: not the scan, its components, the gate, approvals or notifications.

A project has one computation at a time. A new one replaces an earlier result of
its ref that nobody confirmed; one that waits for approval stays.

Each start raises ``attempt`` and holds the row for :data:`LEASE`. Only the run
with the current number may save, so one that ends late changes nothing. A run
whose lease ended and a bundle nobody started for :data:`MAX_WAIT` have failed.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Callable, Iterable, Sequence
from datetime import timedelta
from typing import Any, Final

import structlog
from sqlalchemy import ColumnElement, Update, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from core.security import CurrentUser
from models.source_match import (
    BUNDLE_COMPUTING,
    BUNDLE_EFFECTIVE,
    BUNDLE_FAILED,
    BUNDLE_QUEUED,
    BUNDLE_READY,
    BUNDLE_SUPERSEDED,
    SourceMatchBundle,
    SourceMatchDecision,
    SourceMatchReview,
)
from services import change_request_service as crs
from services.source_match_access import (
    SourceMatchBusy,
    SourceMatchConflict,
    SourceMatchReviewNotFound,
    SourceMatchStale,
    writing,
)
from services.source_match_decisions import (
    MAX_DOCUMENT_BYTES,
    current_decisions,
    deciding_generation,
    decision_document,
    decisions_tag,
    last_sequence,
    reach,
)
from services.source_match_files import (
    MANIFEST_ROLE,
    PORTAL_BEFORE_ROLE,
    REVIEW_INPUT_ROLES,
)
from services.source_match_switch import lock_project, lock_registration

log = structlog.get_logger("source_match.preview")

#: How long a run may take. Longer than its Celery time limit, which ends it.
LEASE: Final = timedelta(minutes=30)
MAX_WAIT: Final = timedelta(hours=24)
#: How long a result can be confirmed.
READY_FOR: Final = timedelta(days=7)
#: A run that ends its worker process is begun again by the broker.
MAX_ATTEMPTS: Final = 3

NOT_STARTED: Final = "not_started"
STOPPED: Final = "stopped"
RESCAN_NEEDED: Final = "rescan_needed"
RESULT_DIFFERS: Final = "result_differs"
ENGINE_FAILED: Final = "engine_failed"
ENGINE_DIFFERS: Final = "engine_differs"
INTERNAL_ERROR: Final = "internal_error"
#: ``source_match_bundles.failure_reason``.
FAILURE_REASONS: Final = (
    # Nobody took it off the queue, or it could not be put there.
    NOT_STARTED,
    # The run ended without a word, or took too long.
    STOPPED,
    # The kept files are gone or not the ones of the scan.
    RESCAN_NEEDED,
    # Without a decision, the libraries are not those the scan stored.
    RESULT_DIFFERS,
    ENGINE_FAILED,
    # The engine left out something else than Portal expects.
    ENGINE_DIFFERS,
    INTERNAL_ERROR,
)

_INPUT_ROLES: Final = frozenset((*REVIEW_INPUT_ROLES, MANIFEST_ROLE, PORTAL_BEFORE_ROLE))
_RUNNING: Final = (BUNDLE_QUEUED, BUNDLE_COMPUTING)


def pinned_digest(document: Sequence[Any], premises: dict[str, Any]) -> str:
    """``source_match_bundles.pinned_sha256``."""
    text = json.dumps(
        {"document": document, "premises": premises}, sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(text.encode()).hexdigest()


def _premises(decisions: Iterable[SourceMatchDecision]) -> dict[str, Any]:
    """One entry for each entry of the document, in the same order. The files a
    decision pins are in the document."""
    return {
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


def fail_stale(project_id: uuid.UUID | None = None) -> tuple[Update, Update]:
    """End the runs whose lease is over and the bundles nobody started, of one
    project or of all. By the database's clock, which wrote both times."""
    row = SourceMatchBundle
    of_project: list[ColumnElement[bool]] = (
        [] if project_id is None else [row.project_id == project_id]
    )

    def failed(reason: str, *where: ColumnElement[bool]) -> Update:
        return (
            update(row)
            .where(*of_project, *where)
            .values(state=BUNDLE_FAILED, failure_reason=reason)
            .execution_options(synchronize_session=False)
        )

    return (
        failed(
            STOPPED,
            row.state == BUNDLE_COMPUTING,
            or_(row.lease_expires_at.is_(None), row.lease_expires_at <= func.now()),
        ),
        failed(
            NOT_STARTED, row.state == BUNDLE_QUEUED, row.queued_at <= func.now() - MAX_WAIT
        ),
    )


def _enqueue(bundle_id: uuid.UUID) -> None:
    from tasks.source_match_preview import enqueue_preview

    enqueue_preview(bundle_id)


async def _with_files(session: AsyncSession, review: SourceMatchReview) -> SourceMatchReview:
    """The review, held against the cleanup of its files until the bundle that
    needs them is there."""
    held = (
        await session.scalars(
            select(SourceMatchReview)
            .where(SourceMatchReview.id == review.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).one_or_none()
    if held is None:
        raise SourceMatchReviewNotFound()
    return held


def _refuse_incomplete(review: SourceMatchReview) -> None:
    roles = {entry.get("role") for entry in review.files.values()}
    if review.scan_id is None or not roles >= _INPUT_ROLES:
        raise SourceMatchConflict("rescan_needed", "scan again to preview the decisions")


async def request_preview(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    *,
    review_id: uuid.UUID,
    expected: str | None,
    enqueue: Callable[[uuid.UUID], Any] | None = None,
) -> SourceMatchBundle:
    """Pin the decisions of the review's ref and have them computed. Commits.

    ``expected`` is the tag of the decisions the caller has read. The refusals are
    those of ``services.source_match_decisions.save_decisions``, in its order."""
    await reach(session, actor, project_id, review_id, ())
    async with writing(session):
        await session.execute(lock_registration(exclusive=False))
        await session.execute(lock_project(project_id, exclusive=True))
        fresh = await crs.principal_of(session, actor.id)
        if fresh is None:
            raise SourceMatchReviewNotFound()
        project, review, _ = await reach(session, fresh, project_id, review_id, ())
        review = await _with_files(session, review)
        generation = await deciding_generation(session, project, review)
        _refuse_incomplete(review)
        ref, origin = review.ref, review.origin
        of_place = _of_place(project_id, ref, origin, generation)
        decisions = await current_decisions(
            session, project_id, ref=ref, origin=origin, generation=generation
        )
        last = await last_sequence(
            session, project_id, ref=ref, origin=origin, generation=generation
        )
        for stale in fail_stale(project_id):
            await session.execute(stale)
        row = SourceMatchBundle
        # One about the base alone would say what taking every decision back does.
        base_id = await session.scalar(
            select(row.id).where(*of_place, row.state == BUNDLE_EFFECTIVE)
        )
        if not last or (not decisions and base_id is None):
            raise SourceMatchConflict("no_decisions", "there is no decision to preview")
        if await session.scalar(
            select(row.id).where(row.project_id == project_id, row.state.in_(_RUNNING)).limit(1)
        ):
            raise SourceMatchConflict("already_computing", "a preview is being computed")
        if expected != decisions_tag(generation, last):
            raise SourceMatchStale(decisions_tag(generation, last))
        document = decision_document(decisions)
        assert len(document) <= MAX_DOCUMENT_BYTES
        entries, premises = json.loads(document), _premises(decisions)
        await session.execute(
            update(row)
            .where(*of_place, row.state == BUNDLE_READY)
            .values(state=BUNDLE_SUPERSEDED)
            .execution_options(synchronize_session=False)
        )
        bundle = SourceMatchBundle(
            project_id=project_id,
            ref=ref,
            origin=origin,
            generation=generation,
            last_sequence=last,
            review_id=review.id,
            input_sha256={name: entry["sha256"] for name, entry in review.files.items()},
            document=entries,
            premises=premises,
            pinned_sha256=pinned_digest(entries, premises),
            base_bundle_id=base_id,
            requested_by_user_id=fresh.id,
        )
        session.add(bundle)
        await session.commit()
    try:
        (enqueue or _enqueue)(bundle.id)
    except Exception as exc:  # noqa: BLE001 - whatever the broker raises
        log.error("source_match_preview_not_queued", error=type(exc).__name__)
        await session.execute(
            update(row)
            .where(row.id == bundle.id, row.state == BUNDLE_QUEUED)
            .values(state=BUNDLE_FAILED, failure_reason=NOT_STARTED)
            .execution_options(synchronize_session=False)
        )
        await session.commit()
        raise SourceMatchBusy("the preview could not be started; try again") from None
    return bundle


def _of_place(
    project_id: uuid.UUID, ref: str | None, origin: str, generation: int
) -> tuple[ColumnElement[bool], ...]:
    row = SourceMatchBundle
    return (
        row.project_id == project_id,
        row.ref.is_(None) if ref is None else row.ref == ref,
        row.origin == origin,
        row.generation == generation,
    )


__all__ = [
    "ENGINE_DIFFERS",
    "ENGINE_FAILED",
    "FAILURE_REASONS",
    "INTERNAL_ERROR",
    "LEASE",
    "MAX_ATTEMPTS",
    "MAX_WAIT",
    "NOT_STARTED",
    "READY_FOR",
    "RESCAN_NEEDED",
    "RESULT_DIFFERS",
    "STOPPED",
    "fail_stale",
    "pinned_digest",
    "request_preview",
]
