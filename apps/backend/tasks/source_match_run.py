# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Run one scan's source match and say what came of it.

Nothing registers a match service yet, so nothing calls this with a target.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import structlog

from core.config import scan_soft_time_limit_seconds
from core.db import sync_session_scope
from integrations.bomlens.contract import EngineResult
from integrations.bomlens.source_match import (
    NO_RESULT,
    PRECHECK_FAILED,
    TIMED_OUT,
    MatchAddressRefused,
    MatchServiceUnreachable,
    MatchTarget,
    SourceMatchRun,
    check_service,
)
from models import Scan
from models.source_match import MATCH_UNVERIFIED, MATCH_WITHDRAWN, WITHDRAWN_REASONS
from services import source_match_pause
from services.source_match import SourceMatchOutcome
from tasks._progress import publish_log
from tasks.bomlens_result import SourceMatchJudge
from tasks.source_match_result import MatchedLibrary, judge_source_match

log = structlog.get_logger("tasks.source_match_run")

_PAUSED: Final = "paused_after_failures"
_SERVICE_UNAVAILABLE: Final = "service_unavailable"

#: What the scan log says when a scan goes on without its match.
_LOG_LINES: Final[dict[str, str]] = {
    PRECHECK_FAILED: "the match service could not be reached",
    _PAUSED: "the match service failed several times in a row and is left out for a while",
    TIMED_OUT: "it would not have finished in the time the scan has",
    NO_RESULT: "the engine could not be started with it",
}


def _seconds_left(scan_uuid: uuid.UUID) -> Callable[[], float]:
    """Counts down to the task's soft time limit, which started with the scan."""
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_uuid)
        started = scan.started_at if scan is not None else None
    spent = (datetime.now(UTC) - started).total_seconds() if started is not None else 0.0
    end = time.monotonic() + scan_soft_time_limit_seconds() - max(spent, 0.0)
    return lambda: end - time.monotonic()


def prepare(
    scan_uuid: uuid.UUID, target: MatchTarget, withdrawn: Callable[[], str | None]
) -> SourceMatchRun:
    """The match of ``scan_uuid`` under ``target``.

    ``withdrawn`` reads the registration and the project again, and returns one
    of ``WITHDRAWN_REASONS`` when they no longer say what they did when the scan
    started.
    """

    def refusal() -> str | None:
        reason = withdrawn()
        if reason is not None:
            return reason
        if source_match_pause.is_paused(target.generation):
            return _PAUSED
        try:
            check_service(target.url)
        except (MatchAddressRefused, MatchServiceUnreachable) as exc:
            log.warning("source_match_precheck_failed", problem=str(exc))
            source_match_pause.record_failure(target.generation)
            return PRECHECK_FAILED
        return None

    return SourceMatchRun(target=target, refusal=refusal, seconds_left=_seconds_left(scan_uuid))


def tell(scan_uuid: uuid.UUID, reason: str) -> None:
    """Say in the scan log that the scan goes on without its match."""
    why = _LOG_LINES.get(reason, "it was turned off after the scan started")
    publish_log(
        scan_uuid, stage="scancode", stream="stderr", line=f"Source match left out: {why}."
    )


def judge(run: SourceMatchRun) -> SourceMatchJudge:
    """What to store about the match, once the run has ended."""
    target = run.target

    def decide(
        result: EngineResult, output_dir: Path, libraries: tuple[MatchedLibrary, ...]
    ) -> SourceMatchOutcome:
        if run.reason is not None:
            if run.reason == TIMED_OUT and run.attempted:
                source_match_pause.record_failure(target.generation)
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
            source_match_pause.record_success(target.generation)
        elif outcome.reason == _SERVICE_UNAVAILABLE:
            source_match_pause.record_failure(target.generation)
        return outcome

    return decide


__all__ = ["judge", "prepare", "tell"]
