# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Cut SCA and container verdicts over to the finding layer (stage 2b, units
2b-10a to 2b-10c).

Moves each project and gate whose finding workflow is on and which has a
baseline scan (:mod:`services.sca_verdict_cutover`): a person's verdict, the
assignment and ticket and the first detection go from the scans' finding rows
to the one finding each of them belongs to, the waiting two-person requests
follow, and the pair gets its first resolution from the current scan of each
of its default branch verdict units: what that scan shows is open (a person's
``fixed`` it still shows is reopened), what it no longer shows is resolved
(``initial_calc``, left out of mean time to remediate). Safe to run again: a
pair already moved is left as it is.

``--dry-run`` does the whole move for each pair and rolls it back, printing
what a run would write: verdicts moved, conflicts between scans, and the
first resolution's counts (``first_resolution_*``, and ``fixed_reopened`` for
the persons' ``fixed`` verdicts it reopens), and one ``unit`` line per verdict
unit: what its current scan shows, what it would resolve, and whether a
sudden drop holds it (``held=empty_scan`` or ``held=drop``: the unit is left
as it is and the next scan of the unit is judged live).

The preview also counts what the build gate will read differently on scans
that are not default branch scans (``gate_read_changes``, and
``gate_fixed_read_new`` for a person's ``fixed`` that reads ``new`` there).

``--dry-run --arm`` over every project (no ``--project``) arms the cutover
beat (stage 2b-12b, made explicit in 2b-13): it records when it ran, who ran
it (``--operator``, by default the OS account) and what it counted, with an
audit entry, and the beat moves nothing until such a marker exists on the
installation. It does not arm, and exits 1, while any pair failed, was busy
or ran out of its time budget, or while ``SECURITY_FINDING_STATES_ENABLED``
is off. A ``--dry-run`` without ``--arm`` never arms, so an operator reads
the counts first and arms deliberately; ``--arm`` with ``--project`` or
without ``--dry-run`` is a usage error. Arming is once per installation
(:mod:`services.sca_verdict_cutover_arming`). The only thing a dry run
writes besides the marker is the refusals it finds (``no_unit_target``,
``units_held``), on each pair's state row.

A pair the last attempt refused because none of its default branch scans has
a verdict unit target (``no_unit_target``) or because every unit was held for
a sudden drop (``units_held``) keeps that state until a scan of the pair
finishes or the project changes; the beat does not try it again before
that, the script always does. ``--check`` changes nothing: it
prints the pairs not moved yet and why, and exits 1 while any is left.
``--project`` (repeatable) narrows any of the three to projects.
``--pair-seconds`` sets each pair's time budget (default
:data:`services.sca_verdict_cutover.PAIR_SECONDS`; ``0`` for none): a pair
the beat keeps rolling back as ``time_budget`` is moved with
``--project <id> --pair-seconds 0``. Without a budget the pair's scan saves
wait for it and, past their own wait, are retried later; they do not fail.

    docker-compose exec backend python -m scripts.sca_verdict_cutover --dry-run
    docker-compose exec backend python -m scripts.sca_verdict_cutover --dry-run --arm
    docker-compose exec backend python -m scripts.sca_verdict_cutover --check
    docker-compose exec backend python -m scripts.sca_verdict_cutover

``--finalize`` (stage 2b-16b) ends the pairs the cutover keeps refusing:
every pair left as ``upload_only``, ``no_baseline_scan``,
``stale_baseline_scan``, ``no_unit_target``, ``units_held``,
``states_disabled`` or ``unit_already_judged`` (an archived project's too)
gets the cutover's link and its moves of the verdict, the assignment and
ticket, the first detection and the two-person requests, and counts as cut
over from then on, with the reason it was finalized for. It does not give
the pair a first resolution or start an SLA: a finding without a lifecycle
stays without one (as a finding only a pull request scan saw), and the
pair's next default branch scan is judged live, which opens what it shows
and starts its SLA. ``--finalize --dry-run`` prints what it would finalize,
by reason (``finalized_<reason>``), and changes nothing; ``--project``
narrows either. Pairs still ``pending`` or ``unlinked_rows`` are the
cutover's and are left. The cutover beat finalizes on its own a pair left
for the same reason for ``SCA_VERDICT_FINALIZE_AFTER_DAYS`` (30 by default,
``0`` for never), once it is armed.

A run and ``--finalize`` also move the decided two-person requests that
still name a scan's finding row to the finding they belong to, in the pairs
already cut over (``approvals_decided_moved``), so no record of who agreed
goes with a scan's rows. ``--check`` exits 1 while any pair is neither cut
over nor finalized, or while any request still names a scan's finding row
(``approvals_left_finding_id``): the next release drops those columns.

    docker-compose exec backend python -m scripts.sca_verdict_cutover --finalize --dry-run
    docker-compose exec backend python -m scripts.sca_verdict_cutover --finalize

Exit codes: 0 when nothing is left (``--check``, a run) or the preview ran
(``--dry-run``); 1 when a pair is left or a pair failed; 2 on a usage error.
``--check`` exits 1 for as long as any
pair is left, a pair with no default branch scan (``no_baseline_scan``)
included, which only setting the default branch ends, and a source pair with
only uploaded archives (``upload_only``), which no default branch ends:
automation that waits for the cutover should read the
``pairs_left_<reason>`` lines, not the exit code alone.
"""

from __future__ import annotations

import argparse
import math
import sys
import uuid
from collections.abc import Sequence

from core.config import security_finding_states_enabled
from core.db import sync_session_scope
from scripts.sca_verdict_reverse_sync import default_operator
from services.sca_verdict_cutover import (
    PAIR_SECONDS,
    CutoverSummary,
    count_states,
    finalized_counts,
    mark_converged,
    old_kind_approvals,
    pair_states,
    remaining,
    run_approval_moves,
    run_cutover,
    run_finalize,
)
from services.sca_verdict_cutover_arming import OPERATOR_MAX, arm

#: Pairs listed one per line by ``--check``; the counts cover the rest.
LISTED_PAIRS = 50


def _print_summary(summary: CutoverSummary) -> None:
    for name, value in summary.as_dict().items():
        print(f"{name}: {value}")
    skipped = 0
    for pair in summary.pairs:
        if pair.outcome in ("cut_over", "finalized", "failed", "busy"):
            fields = pair.as_dict()
            line = " ".join(f"{k}={v}" for k, v in fields.items() if k not in ("dry_run",))
            print(f"pair {line}")
        elif pair.outcome == "skipped":
            skipped += 1
            if skipped <= LISTED_PAIRS:
                print(
                    f"skipped project_id={pair.project_id} check_type={pair.check_type} "
                    f"reason={pair.reason}"
                )
        for unit in pair.first_resolution.by_unit:
            detail = " ".join(f"{k}={v}" for k, v in unit.as_dict().items())
            print(f"unit project_id={pair.project_id} check_type={pair.check_type} {detail}")
    if skipped > LISTED_PAIRS:
        print(f"skipped_not_listed: {skipped - LISTED_PAIRS}")


def _print_left(project_ids: Sequence[uuid.UUID] | None) -> int:
    with sync_session_scope() as session:
        left = remaining(session, project_ids)
        rows = [r for r in pair_states(session, project_ids) if r[2] != "cut_over"]
        finalized = finalized_counts(session, project_ids)
        approvals = old_kind_approvals(session, project_ids)
    print(f"pairs_left: {sum(left.values())}")
    for state, count in sorted(left.items()):
        print(f"pairs_left_{state}: {count}")
    for project_id, check_type, state in rows[:LISTED_PAIRS]:
        print(f"left project_id={project_id} check_type={check_type} reason={state}")
    if len(rows) > LISTED_PAIRS:
        print(f"left_not_listed: {len(rows) - LISTED_PAIRS}")
    # Finalized pairs count as cut over; how many and why, for the record.
    print(f"pairs_finalized: {sum(finalized.values())}")
    for reason, count in sorted(finalized.items()):
        print(f"pairs_finalized_{reason}: {count}")
    print(f"approvals_left_finding_id: {approvals}")
    return 1 if left or approvals else 0


def _move_approvals(project_ids: Sequence[uuid.UUID] | None) -> int:
    """The decided requests of cut-over pairs to their findings; failed
    pairs counted for the exit code."""
    moves = run_approval_moves(project_ids=project_ids)
    for name, value in moves.as_dict().items():
        print(f"{name}: {value}")
    return moves.failed


def _converge(project_ids: Sequence[uuid.UUID] | None) -> None:
    """After a full run: record that every pair is cut over or finalized."""
    if project_ids is not None:
        return
    with sync_session_scope() as session:
        done = mark_converged(session)
        session.commit()
    print(f"converged: {'yes' if done else 'no'}")


def _finalize(project_ids: Sequence[uuid.UUID] | None, dry_run: bool, pair_seconds: float) -> int:
    summary = run_finalize(project_ids=project_ids, dry_run=dry_run, pair_seconds=pair_seconds)
    _print_summary(summary)
    if dry_run:
        print("finalized: no (preview only)")
        return 1 if summary.pairs_failed else 0
    failed = summary.pairs_failed + _move_approvals(project_ids)
    _converge(project_ids)
    left = _print_left(project_ids)
    return 1 if failed or left else 0


def arming_counts(
    states: Sequence[tuple[uuid.UUID, str, str]], summary: CutoverSummary
) -> dict[str, object]:
    """What the arming marker keeps of a full preview."""
    return {
        "states_enabled": security_finding_states_enabled(),
        "states": count_states(states),
        "would_cut_over": summary.pairs_cut_over,
        "busy": summary.pairs_busy,
        "failed": summary.pairs_failed,
        "skipped": dict(sorted(summary.skipped.items())),
        "fixed_reopened": summary.first_resolution.get("fixed_reopened", 0),
        "gate_read_changes": summary.gate_read_changes,
        "gate_fixed_read_new": summary.gate_fixed_read_new,
    }


#: What a full preview without ``--arm`` says about arming.
PREVIEW_ONLY = "armed: no (preview only; rerun with --arm to arm)"


def _preview_and_arm(operator: str, pair_seconds: float, *, arm_beat: bool) -> int:
    with sync_session_scope() as session:
        states = pair_states(session)
    summary = run_cutover(
        dry_run=True, pair_seconds=pair_seconds, retry_refused=True, states=states
    )
    _print_summary(summary)
    if not arm_beat:
        print(PREVIEW_ONLY)
        return 1 if summary.pairs_failed else 0
    if not security_finding_states_enabled():
        print("armed: no (SECURITY_FINDING_STATES_ENABLED is off, so no pair can move)")
        return 1
    if summary.pairs_failed:
        print(f"armed: no ({summary.pairs_failed} pairs failed in the preview)")
        return 1
    over = summary.skipped.get("time_budget", 0)
    if summary.pairs_busy or over:
        print(
            f"armed: no ({summary.pairs_busy} pairs busy, {over} over the time budget; "
            "rerun, or --pair-seconds 0)"
        )
        return 1
    with sync_session_scope() as session:
        armed = arm(session, operator=operator, pair_counts=arming_counts(states, summary))
        session.commit()
    print(f"armed: yes armed_at={armed.armed_at.isoformat()} operator={armed.operator}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.sca_verdict_cutover",
        description=(
            "Move SCA and container verdicts to the finding layer and give each moved pair "
            "its first resolution from its default branch scans. --check exits 1 while "
            "any pair is left, no_baseline_scan pairs included; automation should read "
            "the pairs_left_<reason> lines."
        ),
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check", action="store_true", help="report the pairs left and change nothing"
    )
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "show what a run would move and resolve; changes no verdict, records the "
            "refusals it finds, and arms the beat only with --arm"
        ),
    )
    parser.add_argument(
        "--finalize",
        action="store_true",
        help=(
            "finalize the pairs the cutover keeps refusing: move their verdicts without a "
            "first resolution or an SLA start (with --dry-run: count only)"
        ),
    )
    parser.add_argument(
        "--arm",
        action="store_true",
        help="with a --dry-run over every project: arm the cutover beat if the preview is clean",
    )
    parser.add_argument(
        "--project",
        action="append",
        type=uuid.UUID,
        metavar="PROJECT_ID",
        help="only this project (repeatable)",
    )
    parser.add_argument(
        "--pair-seconds",
        type=float,
        default=PAIR_SECONDS,
        metavar="SECONDS",
        help=f"each pair's time budget (default {PAIR_SECONDS:g}; 0 for none)",
    )
    parser.add_argument(
        "--operator",
        metavar="NAME",
        help="who runs the preview, recorded when it arms the beat (default: the OS user name)",
    )
    args = parser.parse_args(argv)
    if args.pair_seconds < 0:
        parser.error("--pair-seconds must be 0 or more")
    project_ids: list[uuid.UUID] | None = args.project
    if args.arm and (not args.dry_run or project_ids is not None):
        parser.error("--arm needs --dry-run over every project (no --project)")
    if args.finalize and (args.check or args.arm):
        parser.error("--finalize does not go with --check or --arm")
    if args.check:
        return _print_left(project_ids)
    pair_seconds = args.pair_seconds or math.inf
    if args.finalize:
        return _finalize(project_ids, args.dry_run, pair_seconds)
    if args.dry_run and project_ids is None:
        operator = (args.operator or default_operator()).strip()[:OPERATOR_MAX] or "unknown"
        return _preview_and_arm(operator, pair_seconds, arm_beat=args.arm)
    summary = run_cutover(
        project_ids=project_ids,
        dry_run=args.dry_run,
        pair_seconds=pair_seconds,
        retry_refused=True,
    )
    _print_summary(summary)
    if args.dry_run:
        print("armed: no (a preview narrowed by --project does not arm the beat)")
        return 1 if summary.pairs_failed else 0
    failed = summary.pairs_failed + _move_approvals(project_ids)
    _converge(project_ids)
    left = _print_left(project_ids)
    return 1 if failed or left else 0


if __name__ == "__main__":
    sys.exit(main())
