# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Run one scan's source match and say what came of it.

:func:`plan` when the scan starts. A target goes through :func:`prepare`,
:func:`judge` and :func:`tell`; a scan of a project whose match was turned off
only stores that (:func:`left_out`).
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import structlog
from sqlalchemy import and_, func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from core.config import scan_soft_time_limit_seconds
from core.db import sync_session_scope
from integrations.bomlens.contract import EngineResult
from integrations.bomlens.source_match import (
    NO_RESULT,
    NO_TIME_LEFT,
    PRECHECK_FAILED,
    SWITCH_UNREADABLE,
    TIMED_OUT,
    MatchAddressRefused,
    MatchServiceUnreachable,
    MatchTarget,
    SourceMatchRun,
    check_service,
)
from models import Project, Scan
from models.scan import current_result_candidate
from models.source_match import (
    MATCH_UNVERIFIED,
    MATCH_WITHDRAWN,
    ORIGIN_UNREADABLE,
    WITHDRAWN_REASONS,
    SourceMatchResult,
)
from services import source_match_pause
from services.source_match import (
    ENGINE_RUN,
    SourceMatchOutcome,
    default_branch_name,
    evidence_key,
    last_fetched_branch,
    on_default_branch,
)
from services.source_match_plan import KEY_CHANGED, QUERY_SECONDS, MatchLeftOut, plan_match
from tasks._progress import publish_log
from tasks._scan_pipeline import is_cancelled
from tasks.bomlens_result import SourceMatchJudge
from tasks.source_match_result import MatchedLibraries, judge_source_match

log = structlog.get_logger("tasks.source_match_run")

_PAUSED: Final = "paused_after_failures"
_SERVICE_UNAVAILABLE: Final = "service_unavailable"

#: What the scan log says when a scan goes on without its match.
_LOG_LINES: Final[dict[str, str]] = {
    PRECHECK_FAILED: "the match service could not be reached",
    _PAUSED: "the match service failed for several projects and is left out for a while",
    NO_TIME_LEFT: "the scan does not have the time for it",
    TIMED_OUT: "it did not finish in its time",
    NO_RESULT: "the engine could not be started with it",
}


_OUT_OF_MEMORY: Final = "the engine ran out of memory with it"
_KEY_CHANGED: Final = "its key or Secret was changed after the scan started"
_PLACE_PAUSED: Final = (
    "the last matches of this branch or change request, or of several others of the "
    "project, ran out of time or memory, and it is left out for up to a day"
)

#: A group uses matching when a scan of it was matched in this many days.
_USED_WITHIN: Final = timedelta(days=7)
#: No stage 2 takes longer. The metadata is not only written by the engine's scans.
_MAX_STAGE2_SECONDS: Final = 7 * 24 * 3600
#: How many of the last scans of a ref are looked at for the time of stage 2.
_LAST_SCANS: Final = 20


def _seconds_left(scan_uuid: uuid.UUID) -> Callable[[], float]:
    """Counts down to the task's soft time limit, which started with the scan."""
    try:
        with sync_session_scope() as session:
            scan = session.get(Scan, scan_uuid)
            started = scan.started_at if scan is not None else None
    except SQLAlchemyError:
        log.warning("source_match_scan_start_unreadable", exc_info=True)
        return lambda: 0.0
    spent = (datetime.now(UTC) - started).total_seconds() if started is not None else 0.0
    end = time.monotonic() + scan_soft_time_limit_seconds() - max(spent, 0.0)
    return lambda: end - time.monotonic()


def _place(scan_uuid: uuid.UUID) -> tuple[str | None, uuid.UUID | None]:
    """``place`` and ``other_ref_of`` of the scan's :class:`SourceMatchRun`."""
    try:
        with sync_session_scope() as session:
            scan = session.get(Scan, scan_uuid)
            if scan is not None:
                ref, origin = evidence_key(scan)
                default = on_default_branch(origin, ref, _default_branch(session, scan.project_id))
                if scan.requested_sha is not None and (
                    scan.scanned_sha is None or scan.scanned_sha != scan.ref_tip_sha
                ):
                    # Of a commit that is not what the ref holds now, whatever its name.
                    origin, default = f"{origin}@commit", False
                return (
                    source_match_pause.place_of(scan.project_id, ref, origin),
                    None if default else scan.project_id,
                )
    except SQLAlchemyError:
        log.warning("source_match_place_unreadable", exc_info=True)
    return None, None


def _default_branch(session: Session, project_id: uuid.UUID) -> str:
    return default_branch_name(
        session.scalar(select(Project.default_branch).where(Project.id == project_id)),
        session.scalar(select(last_fetched_branch(project_id))),
    )


def _expected_seconds(scan_uuid: uuid.UUID) -> float | None:
    """What stage 2 takes without a match: the time of the last scan of the same
    ref and origin that had none, or that ended without the one it had. Without
    such a scan, that of the default branch. No other ref speaks for them: a
    change request can hold anything."""
    try:
        with sync_session_scope() as session:
            scan = session.get(Scan, scan_uuid)
            if scan is None:
                return None
            ref, origin = evidence_key(scan)
            if ref is not None or origin != ORIGIN_UNREADABLE:
                for key, seconds in _last_times(session, scan.project_id, ref):
                    if key == (ref, origin):
                        return seconds
            name = _default_branch(session, scan.project_id)
            for (other, its_origin), seconds in _last_times(session, scan.project_id, name):
                if on_default_branch(its_origin, other, name):
                    return seconds
    except SQLAlchemyError:
        log.warning("source_match_last_run_unreadable", exc_info=True)
    return None


def _last_times(
    session: Session, project_id: uuid.UUID, ref: str | None
) -> Iterator[tuple[tuple[str | None, str], float]]:
    """The evidence key and the time of stage 2 of the last scans that can be of
    ``ref``, the newest first. A scan that asked for no ref can be of any branch,
    and so can one whose ref could not be stored. Each kind is looked for by
    itself: many of one do not hide the others."""
    record = Scan.scan_metadata[ENGINE_RUN]
    asked = Scan.scan_metadata["ref"].astext
    query = (
        select(Scan)
        .where(
            Scan.project_id == project_id,
            Scan.kind == "source",
            Scan.status == "succeeded",
            # One of another commit than the tip says nothing about the ref.
            current_result_candidate(),
            func.jsonb_typeof(record["stage2_seconds"]) == "number",
            or_(
                record["source_match"].astext.is_(None),
                record["source_match"]["reason"].astext.is_not(None),
            ),
        )
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(_LAST_SCANS)
    )
    no_ref = Scan.ref.is_(None)
    kinds = [and_(no_ref, asked.is_(None)), and_(no_ref, asked.is_not(None))]
    if ref is not None:
        kinds.append(Scan.ref == ref)
    scans = [scan for kind in kinds for scan in session.scalars(query.where(kind))]
    for scan in sorted(scans, key=lambda scan: (scan.created_at, scan.id), reverse=True):
        seconds = scan.scan_metadata[ENGINE_RUN]["stage2_seconds"]
        if 0 <= seconds <= _MAX_STAGE2_SECONDS:
            yield evidence_key(scan), float(seconds)


def _record_failure(generation: int, project_id: uuid.UUID) -> None:
    """Count a failure of the service. What cannot be looked up is not counted."""

    def several_groups() -> bool:
        with sync_session_scope() as session:
            groups = session.scalars(
                select(Project.group_id)
                .join(Scan, Scan.project_id == Project.id)
                .join(SourceMatchResult, SourceMatchResult.scan_id == Scan.id)
                .where(
                    SourceMatchResult.generation == generation,
                    SourceMatchResult.status != MATCH_WITHDRAWN,
                    SourceMatchResult.created_at > datetime.now(UTC) - _USED_WITHIN,
                )
                .distinct()
                .limit(2)
            ).all()
        return len(groups) > 1

    try:
        with sync_session_scope() as session:
            group_id = session.scalar(select(Project.group_id).where(Project.id == project_id))
        if group_id is not None:
            source_match_pause.record_failure(
                generation, project_id, group_id, several_groups=several_groups
            )
    except SQLAlchemyError:
        log.warning("source_match_failure_not_counted", exc_info=True)


def plan(scan_uuid: uuid.UUID) -> MatchTarget | MatchLeftOut | None:
    """:func:`services.source_match_plan.plan_match` in a session of its own."""
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_uuid)
        return None if scan is None else plan_match(session, scan)


def left_out(left: MatchLeftOut) -> SourceMatchJudge:
    """What to store for a scan that was never to be matched, and whose project
    has evidence left."""
    outcome = SourceMatchOutcome(
        status=MATCH_WITHDRAWN, reason=left.reason, generation=left.generation, host=left.host
    )
    return lambda _result, _output_dir, _libraries: outcome


def prepare(
    scan_uuid: uuid.UUID,
    project_id: uuid.UUID,
    target: MatchTarget,
    withdrawn: Callable[[], str | None],
) -> SourceMatchRun:
    """The match of ``scan_uuid`` under ``target``.

    ``withdrawn`` reads the registration and the project again, and returns one
    of ``WITHDRAWN_REASONS`` or ``KEY_CHANGED`` when they no longer say what they
    did when the scan started.
    """

    def turned_off() -> str | None:
        """``withdrawn`` as a reason to store. Nothing is sent when it cannot be
        read, and that is no failure of the service."""
        try:
            reason = withdrawn()
        except SQLAlchemyError:
            log.warning("source_match_switch_unreadable", exc_info=True)
            run.problem = SWITCH_UNREADABLE
            return PRECHECK_FAILED
        if reason == KEY_CHANGED:
            run.problem = _KEY_CHANGED
            return PRECHECK_FAILED
        return reason

    def refusal(proxies: Mapping[str, str]) -> str | None:
        reason = turned_off()
        if reason is not None:
            return reason
        if source_match_pause.is_paused(target.generation):
            return _PAUSED
        if run.place is not None and source_match_pause.is_place_paused(
            target.generation, run.place, other_ref_of=run.other_ref_of
        ):
            run.problem = _PLACE_PAUSED
            return _PAUSED
        try:
            check_service(target.url, proxies)
        except (MatchAddressRefused, MatchServiceUnreachable) as exc:
            log.warning("source_match_precheck_failed", problem=str(exc))
            _record_failure(target.generation, project_id)
            return PRECHECK_FAILED
        # The check can take ten seconds.
        return turned_off()

    place, other_ref_of = _place(scan_uuid)
    run = SourceMatchRun(
        target=target,
        refusal=refusal,
        seconds_left=_seconds_left(scan_uuid),
        withdrawn=turned_off,
        scan_ended=lambda: is_cancelled(scan_uuid, seconds=QUERY_SECONDS),
        expected_seconds=_expected_seconds(scan_uuid),
        place=place,
        other_ref_of=other_ref_of,
    )
    return run


def tell(scan_uuid: uuid.UUID, run: SourceMatchRun) -> None:
    """Say in the scan log that the scan went on without its match, if it did."""
    if run.reason is None:
        return
    why = run.problem
    if why is None and run.ran_out_of == "memory":
        why = _OUT_OF_MEMORY
    if why is None:
        why = _LOG_LINES.get(run.reason, "it was turned off after the scan started")
    publish_log(
        scan_uuid, stage="scancode", stream="stderr", line=f"Source match left out: {why}."
    )


def judge(run: SourceMatchRun, project_id: uuid.UUID) -> SourceMatchJudge:
    """What to store about the match, once the run has ended."""
    target = run.target

    def decide(
        result: EngineResult, output_dir: Path, libraries: MatchedLibraries
    ) -> SourceMatchOutcome:
        if run.reason is not None:
            if run.ran_out_of is not None and run.place is not None:
                source_match_pause.record_exhausted(
                    target.generation, run.place, other_ref_of=run.other_ref_of
                )
            # One that had too little time says nothing about the service.
            if run.ran_out_of == "time" and run.fair_time:
                _record_failure(target.generation, project_id)
            return SourceMatchOutcome(
                status=MATCH_WITHDRAWN if run.reason in WITHDRAWN_REASONS else MATCH_UNVERIFIED,
                reason=run.reason,
                generation=target.generation,
                host=target.host,
            )
        if run.place is not None:
            source_match_pause.record_ended(target.generation, run.place)
        outcome = judge_source_match(
            result, output_dir, libraries, generation=target.generation, host=target.host
        )
        # A result that says nothing about the service is neither.
        if outcome.reason is None:
            source_match_pause.record_success(target.generation)
        elif outcome.reason == _SERVICE_UNAVAILABLE:
            _record_failure(target.generation, project_id)
        return outcome

    return decide


__all__ = ["judge", "left_out", "plan", "prepare", "tell"]
