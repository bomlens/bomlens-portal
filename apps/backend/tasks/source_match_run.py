# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Run one scan's source match and say what came of it.

:func:`plan` when the scan starts. A target goes through :func:`prepare`,
:func:`judge` and :func:`tell`; a scan of a project whose match was turned off
only stores that (:func:`left_out`).
"""

from __future__ import annotations

import math
import time
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import structlog
from sqlalchemy import func, or_, select
from sqlalchemy.exc import SQLAlchemyError

from core.config import scan_soft_time_limit_seconds
from core.db import sync_session_scope
from integrations.bomlens.contract import EngineResult
from integrations.bomlens.source_match import (
    NO_RESULT,
    NO_TIME_LEFT,
    PRECHECK_FAILED,
    TIMED_OUT,
    MatchAddressRefused,
    MatchServiceUnreachable,
    MatchTarget,
    SourceMatchRun,
    check_service,
)
from models import Project, Scan
from models.source_match import (
    MATCH_UNVERIFIED,
    MATCH_WITHDRAWN,
    WITHDRAWN_REASONS,
    SourceMatchResult,
)
from services import source_match_pause
from services.source_match import SourceMatchOutcome
from services.source_match_plan import MatchLeftOut, plan_match
from tasks._progress import publish_log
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
_PROJECT_PAUSED: Final = (
    "the last matches of this project ran out of time or memory, and it is left out for a day"
)

#: A group uses matching when a scan of it asked for one in this many days.
_USED_WITHIN: Final = timedelta(days=30)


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


def _expected_seconds(project_id: uuid.UUID) -> float | None:
    """What stage 2 takes without a match: the time of the project's last scan
    that had none, or that ended without the one it had."""
    record = Scan.scan_metadata["scan_engine_run"]
    query = (
        select(record["stage2_seconds"])
        .where(
            Scan.project_id == project_id,
            Scan.kind == "source",
            Scan.status == "succeeded",
            func.jsonb_typeof(record["stage2_seconds"]) == "number",
            or_(
                record["source_match"].astext.is_(None),
                record["source_match"]["reason"].astext.is_not(None),
            ),
        )
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(1)
    )
    try:
        with sync_session_scope() as session:
            seconds = session.scalar(query)
    except SQLAlchemyError:
        log.warning("source_match_last_run_unreadable", exc_info=True)
        return None
    if not isinstance(seconds, int | float) or not 0 <= seconds < math.inf:
        return None
    return float(seconds)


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
    of ``WITHDRAWN_REASONS`` when they no longer say what they did when the scan
    started.
    """

    def refusal(proxies: Mapping[str, str]) -> str | None:
        reason = withdrawn()
        if reason is not None:
            return reason
        if source_match_pause.is_paused(target.generation):
            return _PAUSED
        if source_match_pause.is_project_paused(target.generation, project_id):
            run.problem = _PROJECT_PAUSED
            return _PAUSED
        try:
            check_service(target.url, proxies)
        except (MatchAddressRefused, MatchServiceUnreachable) as exc:
            log.warning("source_match_precheck_failed", problem=str(exc))
            _record_failure(target.generation, project_id)
            return PRECHECK_FAILED
        return None

    run = SourceMatchRun(
        target=target,
        refusal=refusal,
        seconds_left=_seconds_left(scan_uuid),
        expected_seconds=_expected_seconds(project_id),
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
            if run.ran_out_of is not None:
                source_match_pause.record_exhausted(target.generation, project_id)
            # One that had too little time says nothing about the service.
            if run.ran_out_of == "time" and run.fair_time:
                _record_failure(target.generation, project_id)
            return SourceMatchOutcome(
                status=MATCH_WITHDRAWN if run.reason in WITHDRAWN_REASONS else MATCH_UNVERIFIED,
                reason=run.reason,
                generation=target.generation,
                host=target.host,
            )
        outcome = judge_source_match(
            result, output_dir, libraries, generation=target.generation, host=target.host
        )
        # A result that says nothing about the service is neither.
        if outcome.reason is None:
            source_match_pause.record_success(target.generation, project_id)
        elif outcome.reason == _SERVICE_UNAVAILABLE:
            _record_failure(target.generation, project_id)
        return outcome

    return decide


__all__ = ["judge", "left_out", "plan", "prepare", "tell"]
