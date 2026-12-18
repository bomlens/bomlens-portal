# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.sca_verdict_cutover``: the cutover beat of the SCA verdict
(stage 2b, unit 2b-12, plan 4.4).

Every fifteen minutes, when ``SCA_VERDICT_CUTOVER_ENABLED`` is on, cuts over
the pairs ``(project, package gate)`` that can be
(:func:`services.sca_verdict_cutover.run_cutover`): one transaction per pair
under its judgment lock, a pair whose lock is busy left to the next pass, a
pass that starts no pair after :data:`BUDGET_SECONDS`. A cut-over pair is
not touched again, so a pass once everything is moved is one SELECT.

With the flag off (on by default since unit 2b-13) the task does nothing and
returns ``skipped_reason="disabled"``, which the task run recorder stores as a
``skipped`` run (``bomlens_portal_task_runs_24h{outcome="skipped"}``). With
the flag on, it also does nothing until an operator has previewed the
cutover over every project once on this installation
(``python -m scripts.sca_verdict_cutover --dry-run --arm``, which arms it,
:mod:`services.sca_verdict_cutover_arming`): it returns
``skipped_reason="not_armed"``, also a skipped run (stage 2b-12b); a
marker recorded while ``SECURITY_FINDING_STATES_ENABLED`` had another value
counts as none. Arming is once per installation: pairs that become movable
later are moved without a preview of their own. The
flag is read at every run (CLAUDE.md rule 11), so turning it on takes effect
at the next tick without restarting the beat. The pairs a pass leaves and
why (no baseline scan, the finding workflow off, unlinked rows) are the
``bomlens_portal_sca_verdict_pairs`` metric, read from the database at every
scrape; the pass's own summary has the pairs it found busy or failed.

A pair that runs past its budget is rolled back as ``time_budget``; the
pass counts those (``pairs_time_budget``), and each pair's passes in a row
that ended so are kept (:mod:`services.sca_verdict_cutover_budget`). Once a
pair reaches :data:`services.sca_verdict_cutover_budget.STREAK_LIMIT` the run
is logged at ERROR, names the pairs and is recorded as failed: such a pair
will not fit the beat's budget, and an operator moves it with
``python -m scripts.sca_verdict_cutover --project <id> --pair-seconds 0``.

Then, in the same run and budget (stage 2b-16b), the pass keeps for each
pair left the state it is left in and since when
(:func:`services.sca_verdict_cutover.record_left_states`), finalizes the
pairs left for the same finalizable reason for
``SCA_VERDICT_FINALIZE_AFTER_DAYS`` (30 days by default; ``0`` turns this
off) and, once the installation has converged, a pair with nothing on the
scan rows at once (:func:`services.sca_verdict_cutover.run_finalize`), moves
the decided two-person requests of cut-over pairs to their findings
(:func:`services.sca_verdict_cutover.run_approval_moves`), and records
convergence when no pair is left
(:func:`services.sca_verdict_cutover.mark_converged`). Why the beat
finalizes at all: a pair the cutover refuses for a reason only a person
can end (no default branch scan, uploads only) would otherwise keep the
installation from the next release's contract until someone runs
``--finalize``; the wait lets an operator fix the default branch first, so
that the pair gets a cutover with a first resolution instead.

On the security check queue, as the identity backfill: it writes the finding
layer under the judgment lock the SARIF ingest takes, and the one-at-a-time
worker of that queue never waits on itself for it.

The same work runs from a shell with ``python -m scripts.sca_verdict_cutover``,
flag or not.
"""

from __future__ import annotations

import time
from typing import Any

import structlog
from celery.exceptions import SoftTimeLimitExceeded

from core.config import sca_verdict_cutover_enabled, sca_verdict_finalize_after_days
from core.db import sync_session_scope
from models.sync_state import SYNC_SKIPPED_DISABLED, TASK_SKIPPED_NOT_ARMED
from services.sca_verdict_cutover import (
    mark_converged,
    pair_states,
    record_left_states,
    run_approval_moves,
    run_cutover,
    run_finalize,
)
from services.sca_verdict_cutover_arming import is_armed
from services.sca_verdict_cutover_budget import STREAK_LIMIT, record_pass
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.sca_verdict_cutover")

TASK_NAME = "trustedoss.sca_verdict_cutover"
#: ``invoked_by`` of the summary audit row of every pair this task moves.
INVOKED_BY = "beat"

#: Seconds after which a pass starts no new pair (a quarter-hour beat). A pair
#: may take :data:`services.sca_verdict_cutover.PAIR_SECONDS` more, so a pass
#: ends well inside the quarter hour and the default soft time limit.
BUDGET_SECONDS = 240.0


def _armed() -> bool:
    """Whether an operator's full preview armed the beat with the current
    ``SECURITY_FINDING_STATES_ENABLED`` (module docstring), read at every
    run."""
    with sync_session_scope() as session:
        return is_armed(session)


def _finalize_pass(budget_seconds: float) -> dict[str, Any]:
    """The finalize half of a run (module docstring), within what is left of
    the run's budget. Returns its counts (``finalize_*``, the approval moves,
    ``converged``) and, under ``_pairs``, the finalize's pair outcomes for
    the time budget streaks."""
    after_days = sca_verdict_finalize_after_days()
    with sync_session_scope() as session:
        states = pair_states(session)
        record_left_states(session, states)
        session.commit()
    out: dict[str, Any] = {"finalize_after_days": after_days}
    pairs: list[Any] = []
    if after_days > 0 and budget_seconds > 0:
        finalized = run_finalize(
            after_days=after_days,
            budget_seconds=budget_seconds,
            reraise=(SoftTimeLimitExceeded,),
            invoked_by=INVOKED_BY,
            states=states,
        )
        counts = finalized.as_dict()
        out.update(
            {
                "finalize_pairs_finalized": finalized.pairs_finalized,
                "finalize_pairs_busy": finalized.pairs_busy,
                "finalize_pairs_failed": finalized.pairs_failed,
                "finalize_unfinished": finalized.unfinished,
                **{
                    f"finalize_{name}": value
                    for name, value in counts.items()
                    if name.startswith("finalized_")
                },
            }
        )
        pairs = finalized.pairs
    out.update(
        run_approval_moves(reraise=(SoftTimeLimitExceeded,), invoked_by=INVOKED_BY).as_dict()
    )
    with sync_session_scope() as session:
        out["converged"] = mark_converged(session)
        session.commit()
    out["_pairs"] = pairs
    return out


@celery_app.task(name=TASK_NAME)  # type: ignore[misc]
def sca_verdict_cutover_task() -> dict[str, Any]:
    if not sca_verdict_cutover_enabled():
        log.info("sca_verdict_cutover.disabled")
        return {"skipped_reason": SYNC_SKIPPED_DISABLED}
    if not _armed():
        log.warning("sca_verdict_cutover.not_armed")
        return {"skipped_reason": TASK_SKIPPED_NOT_ARMED}
    started = time.monotonic()
    summary = run_cutover(
        budget_seconds=BUDGET_SECONDS,
        reraise=(SoftTimeLimitExceeded,),
        invoked_by=INVOKED_BY,
    )
    result = summary.as_dict()
    finalized = _finalize_pass(BUDGET_SECONDS - (time.monotonic() - started))
    outcomes = [*summary.pairs, *finalized.pop("_pairs", [])]
    result.update(finalized)
    try:
        streaks = record_pass(outcomes)
    except Exception as exc:  # noqa: BLE001 - the pass itself is done
        log.warning("sca_verdict_cutover.streaks_unavailable", error_type=type(exc).__name__)
        streaks = {}
    stuck = sorted(
        (str(project_id), gate, count)
        for (project_id, gate), count in streaks.items()
        if count >= STREAK_LIMIT
    )
    result["pairs_time_budget_repeated"] = len(stuck)
    log.info("sca_verdict_cutover.done", **result)
    if stuck:
        log.error(
            "sca_verdict_cutover.time_budget_repeated",
            streak_limit=STREAK_LIMIT,
            pairs=[{"project_id": p, "check_type": g, "passes": c} for p, g, c in stuck],
        )
    failed = summary.pairs_failed + int(result.get("finalize_pairs_failed", 0))
    failed += int(result.get("approval_move_failed", 0))
    if failed:
        # A failed pair rolled back and is tried again next pass; the run is
        # recorded as failed so the metric and the admin task list show it.
        raise RuntimeError(f"SCA verdict cutover failed for {failed} pairs")
    if stuck:
        raise RuntimeError(
            f"{len(stuck)} pairs ran out of their cutover time budget {STREAK_LIMIT} or more "
            "passes in a row; move them with scripts.sca_verdict_cutover --project "
            "<id> --pair-seconds 0"
        )
    return result


__all__ = ["BUDGET_SECONDS", "INVOKED_BY", "TASK_NAME", "sca_verdict_cutover_task"]
