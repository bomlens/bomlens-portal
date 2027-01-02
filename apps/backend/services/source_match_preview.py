# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Ask for a preview: what the decisions of a ref would change.

A preview is a bundle that pins the decisions made so far. It is computed by the
engine worker (:mod:`tasks.source_match_preview`) and changes nothing but its own
row: not the scan, its components, the gate, approvals or notifications.

A project has one computation at a time. A new one replaces an earlier result of
its ref that nobody confirmed; one that waits for approval stays.

Each start raises ``attempt`` and holds the row for :data:`LEASE`. Only the run
with the current number may save, and only until then. A run whose lease ended and
a bundle nobody started for :data:`MAX_WAIT` have failed. One that has waited for
a while is put on the queue again, as its message can have been lost.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Final

import structlog
from sqlalchemy import (
    ColumnElement,
    DateTime,
    Integer,
    Select,
    Text,
    Update,
    and_,
    cast,
    extract,
    func,
    literal,
    or_,
    select,
    update,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID, aggregate_order_by, insert
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import get_audit_context
from core.security import CurrentUser
from models.auth import AuditLog
from models.scan import Project, Scan
from models.source_match import (
    BUNDLE_COMPUTING,
    BUNDLE_EFFECTIVE,
    BUNDLE_FAILED,
    BUNDLE_QUEUED,
    BUNDLE_READY,
    BUNDLE_SUPERSEDED,
    OPEN_BUNDLE_STATES,
    SourceMatchBundle,
    SourceMatchDecision,
    SourceMatchDeletedRef,
    SourceMatchEvidence,
    SourceMatchReview,
)
from services import change_request_service as crs
from services.scan_service import normalize_ref
from services.source_match import evidence_key, scan_of_ref
from services.source_match_access import (
    SourceMatchBusy,
    SourceMatchConflict,
    SourceMatchReviewNotFound,
    SourceMatchStale,
    writing,
)
from services.source_match_decisions import (
    current_decisions,
    deciding_generation,
    decisions_tag,
    last_sequence,
    pinned_parts,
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
#: How often the sweep runs, and at which of its runs since the request it puts a
#: bundle that still waits on the queue again: the second, and once an hour.
SWEEP_EVERY: Final = timedelta(minutes=10)
_SWEEPS_AN_HOUR: Final = timedelta(hours=1) // SWEEP_EVERY
#: How long a result can be confirmed.
READY_FOR: Final = timedelta(days=7)
#: A run that ends its worker process is begun again by the broker.
MAX_ATTEMPTS: Final = 3

NOT_STARTED: Final = "not_started"
STOPPED: Final = "stopped"
RESCAN_NEEDED: Final = "rescan_needed"
RESULT_DIFFERS: Final = "result_differs"
INPUT_TOO_LARGE: Final = "input_too_large"
ENGINE_FAILED: Final = "engine_failed"
ENGINE_DIFFERS: Final = "engine_differs"
VULNERABILITIES_FAILED: Final = "vulnerabilities_failed"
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
    # The kept files and the decisions are more than the worker has memory for.
    INPUT_TOO_LARGE,
    ENGINE_FAILED,
    # The engine changed something else than Portal expects.
    ENGINE_DIFFERS,
    # Trivy did not say what it knows of a package URL the scan did not have.
    VULNERABILITIES_FAILED,
    INTERNAL_ERROR,
)

#: What one run works on: the kept files, and the decisions as JSON. The Compose
#: file gives the engine's worker 1 GiB and two runs at a time. The worker itself and
#: each of its processes take about 110 MiB, which leaves some 340 MiB a run. A MiB of
#: files needs about 10 there and a MiB of decisions 12.5 (measured), so this needs up
#: to 250 and leaves the rest to what the scan has open.
MAX_INPUT_BYTES: Final = 20 * 1024 * 1024

_INPUT_ROLES: Final = frozenset((*REVIEW_INPUT_ROLES, MANIFEST_ROLE, PORTAL_BEFORE_ROLE))
_RUNNING: Final = (BUNDLE_QUEUED, BUNDLE_COMPUTING)


def pinned_digest(document: Sequence[Any], premises: dict[str, Any]) -> str:
    """``source_match_bundles.pinned_sha256``."""
    text = json.dumps(
        {"document": document, "premises": premises}, sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(text.encode()).hexdigest()


def decisions_size(bundle_ids: Collection[uuid.UUID | None]) -> Select[tuple[int | None]]:
    """The bytes of the decisions those bundles pin."""
    row = SourceMatchBundle
    return select(
        func.sum(
            func.octet_length(cast(row.document, Text))
            + func.octet_length(cast(row.premises, Text))
        )
    ).where(row.id.in_([x for x in bundle_ids if x is not None]))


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


def waiting_too_long() -> Select[tuple[uuid.UUID]]:
    """The bundles to put on the queue again. The queue can also just be long: then
    the run that takes the bundle second finds it taken."""
    row = SourceMatchBundle
    waited = extract("epoch", func.now() - row.queued_at) / SWEEP_EVERY.total_seconds()
    return select(row.id).where(
        row.state == BUNDLE_QUEUED,
        cast(func.floor(waited), Integer) % _SWEEPS_AN_HOUR == 1,
    )


def effective_bundle(
    project_id: uuid.UUID, ref: str | None, origin: str, generation: int
) -> Select[tuple[uuid.UUID]]:
    row = SourceMatchBundle
    return select(row.id).where(
        *bundles_of_place(project_id, ref, origin, generation), row.state == BUNDLE_EFFECTIVE
    )


async def end_bundles_of_deleted_ref(
    session: AsyncSession, project: Project, ref: str | None, *, at: datetime
) -> int:
    """The host said ``at`` that ``ref`` (as it names it) was deleted. One made again
    under the name starts without the decisions of before, and what was reviewed until
    then is not used for it
    (:func:`services.source_match_decisions.refuse_deleted_ref`). Does not commit."""
    scan = Scan(kind="source", ref=normalize_ref(ref), scan_metadata={"ref": ref})
    name, origin = evidence_key(scan)
    if ref is None or name is None:
        return 0
    row, evidence = SourceMatchBundle, SourceMatchEvidence
    await session.execute(lock_project(project.id, exclusive=True))
    gone = SourceMatchDeletedRef
    of_scans = scan_of_ref(project.id, name)
    record = insert(gone).from_select(
        ["project_id", "ref", "origin", "deleted_at"],
        select(
            literal(project.id, UUID(as_uuid=True)),
            literal(name),
            literal(origin),
            literal(at, DateTime(timezone=True)),
        ).where(of_scans),
    )
    recorded = await session.scalar(
        record.on_conflict_do_update(
            index_elements=[gone.project_id, gone.ref, gone.origin],
            set_={"deleted_at": record.excluded.deleted_at},
            # An earlier delivery can come again.
            where=gone.deleted_at < record.excluded.deleted_at,
        ).returning(gone.deleted_at)
    )
    # What its scans were allowed is not for a branch of the same name either.
    item = func.jsonb_array_elements(evidence.excluded).table_valued(
        "value", with_ordinality="n"
    )
    item = item.render_derived()
    judged = await session.scalars(
        update(evidence)
        .where(
            evidence.project_id == project.id,
            evidence.ref == name,
            evidence.origin == origin,
            evidence.scan_created_at <= at,
            func.jsonb_array_length(evidence.excluded) > 0,
        )
        .values(
            excluded=select(
                func.jsonb_agg(
                    aggregate_order_by(  # type: ignore[no-untyped-call]
                        cast(item.c.value, JSONB).op("||")(literal({"allowed": None}, JSONB)),
                        item.c.n,
                    )
                )
            )
            .select_from(item)
            .scalar_subquery()
        )
        .returning(evidence.id)
        .execution_options(synchronize_session=False)
    )
    not_allowed = len(judged.all())
    found = await session.scalars(
        update(row)
        .where(
            row.project_id == project.id,
            row.ref == name,
            row.origin == origin,
            row.queued_at <= at,
            row.state.in_((*OPEN_BUNDLE_STATES, BUNDLE_EFFECTIVE)),
        )
        .values(state=BUNDLE_SUPERSEDED)
        .returning(row.id)
        .execution_options(synchronize_session=False)
    )
    ended = sorted(str(bundle_id) for bundle_id in found)
    if recorded is not None or ended or not_allowed:
        # The listener has no rows of bundles: they hold thousands of file keys.
        context = get_audit_context()
        session.add(
            AuditLog(
                actor_user_id=None,
                group_id=project.team_id,
                action="source_match.ref_deleted",
                target_table=SourceMatchBundle.__tablename__,
                target_id=str(project.id),
                request_id=context.get("request_id"),
                ip=context.get("ip"),
                user_agent=context.get("user_agent"),
                diff={
                    "ref": name,
                    "origin": origin,
                    "deleted_at": at.isoformat(),
                    "bundles": ended,
                    "approvals_dropped": bool(not_allowed),
                },
            )
        )
    return len(ended)


@dataclass(frozen=True)
class _Pinned:
    document: list[dict[str, Any]]
    premises: dict[str, Any]
    sha256: str


def _pin(decisions: Sequence[SourceMatchDecision]) -> _Pinned:
    """What the bundle keeps of the decisions. Not for the event loop."""
    document, premises = pinned_parts(decisions)
    entries = json.loads(document)
    return _Pinned(entries, premises, pinned_digest(entries, premises))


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


async def _as_asked_before(
    session: AsyncSession, project: Project, of_same: tuple[ColumnElement[bool], ...]
) -> SourceMatchBundle | None:
    """The preview the same request made before, whose answer may have been lost: one
    that is under way, or that can still be confirmed."""
    from services.source_match_confirm import refuse_changed

    row = SourceMatchBundle
    found = (
        await session.scalars(
            select(row)
            .where(
                *of_same,
                or_(
                    row.state.in_(_RUNNING),
                    and_(row.state == BUNDLE_READY, row.expires_at > func.clock_timestamp()),
                ),
            )
            .order_by(row.queued_at.desc(), row.id)
            .limit(1)
            .execution_options(populate_existing=True)
        )
    ).one_or_none()
    if found is None or found.state != BUNDLE_READY:
        return found
    try:
        await refuse_changed(session, project, found)
    except SourceMatchConflict:
        return None
    return found


async def request_preview(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    *,
    review_id: uuid.UUID,
    expected: str | None,
    enqueue: Callable[[uuid.UUID], Any] | None = None,
) -> SourceMatchBundle:
    """Pin the decisions of the review's ref and have them computed. Commits. Asked
    for again without a change, it is the same preview.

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
        of_place = bundles_of_place(project_id, ref, origin, generation)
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
        base_id = await session.scalar(effective_bundle(project_id, ref, origin, generation))
        if not last or (not decisions and base_id is None):
            raise SourceMatchConflict("no_decisions", "there is no decision to preview")
        tag = decisions_tag(generation, last)
        if expected == tag:
            same = await _as_asked_before(
                session,
                project,
                (
                    *of_place,
                    row.review_id == review.id,
                    row.last_sequence == last,
                    row.base_bundle_id.is_not_distinct_from(base_id),
                ),
            )
            if same is not None:
                await session.commit()
                return same
        if await session.scalar(
            select(row.id).where(row.project_id == project_id, row.state.in_(_RUNNING)).limit(1)
        ):
            raise SourceMatchConflict("already_computing", "a preview is being computed")
        if expected != tag:
            raise SourceMatchStale(tag)
        pinned = await asyncio.to_thread(_pin, decisions)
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
            document=pinned.document,
            premises=pinned.premises,
            pinned_sha256=pinned.sha256,
            base_bundle_id=base_id,
            requested_by_user_id=fresh.id,
        )
        session.add(bundle)
        await session.flush()
        size = await session.scalar(decisions_size((bundle.id, base_id)))
        if review.total_bytes + int(size or 0) > MAX_INPUT_BYTES:
            raise SourceMatchConflict(
                INPUT_TOO_LARGE, "the match and its decisions are too large to preview"
            )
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


def bundles_of_place(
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
    "INPUT_TOO_LARGE",
    "INTERNAL_ERROR",
    "LEASE",
    "MAX_ATTEMPTS",
    "MAX_INPUT_BYTES",
    "MAX_WAIT",
    "NOT_STARTED",
    "READY_FOR",
    "RESCAN_NEEDED",
    "RESULT_DIFFERS",
    "STOPPED",
    "VULNERABILITIES_FAILED",
    "SWEEP_EVERY",
    "bundles_of_place",
    "decisions_size",
    "effective_bundle",
    "end_bundles_of_deleted_ref",
    "fail_stale",
    "pinned_digest",
    "request_preview",
    "waiting_too_long",
]
