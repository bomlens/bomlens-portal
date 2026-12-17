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
as it is and the next scan of the unit is judged live). ``--check`` changes nothing: it
prints the pairs not moved yet and why, and exits 1 while any is left.
``--project`` (repeatable) narrows any of the three to projects.
``--pair-seconds`` sets each pair's time budget (default
:data:`services.sca_verdict_cutover.PAIR_SECONDS`; ``0`` for none): a pair
the beat keeps rolling back as ``time_budget`` is moved with
``--project <id> --pair-seconds 0``. Without a budget the pair's scan saves
wait for it and, past their own wait, are retried later; they do not fail.

    docker-compose exec backend python -m scripts.sca_verdict_cutover --dry-run
    docker-compose exec backend python -m scripts.sca_verdict_cutover --check
    docker-compose exec backend python -m scripts.sca_verdict_cutover

Exit codes: 0 when nothing is left (``--check``, a run) or the preview ran
(``--dry-run``); 1 when a pair is left or a pair failed; 2 on a usage error.
``--check`` exits 1 for as long as any
pair is left, a pair with no default branch scan (``no_baseline_scan``)
included, which only setting the default branch ends: automation that waits
for the cutover should read the ``pairs_left_<reason>`` lines, not the exit
code alone.
"""

from __future__ import annotations

import argparse
import math
import sys
import uuid
from collections.abc import Sequence

from core.db import sync_session_scope
from services.sca_verdict_cutover import (
    PAIR_SECONDS,
    CutoverSummary,
    pair_states,
    remaining,
    run_cutover,
)

#: Pairs listed one per line by ``--check``; the counts cover the rest.
LISTED_PAIRS = 50


def _print_summary(summary: CutoverSummary) -> None:
    for name, value in summary.as_dict().items():
        print(f"{name}: {value}")
    for pair in summary.pairs:
        if pair.outcome in ("cut_over", "failed", "busy"):
            fields = pair.as_dict()
            line = " ".join(f"{k}={v}" for k, v in fields.items() if k not in ("dry_run",))
            print(f"pair {line}")
        for unit in pair.first_resolution.by_unit:
            detail = " ".join(f"{k}={v}" for k, v in unit.as_dict().items())
            print(f"unit project_id={pair.project_id} check_type={pair.check_type} {detail}")


def _print_left(project_ids: Sequence[uuid.UUID] | None) -> int:
    with sync_session_scope() as session:
        left = remaining(session, project_ids)
        rows = [r for r in pair_states(session, project_ids) if r[2] != "cut_over"]
    print(f"pairs_left: {sum(left.values())}")
    for state, count in sorted(left.items()):
        print(f"pairs_left_{state}: {count}")
    for project_id, check_type, state in rows[:LISTED_PAIRS]:
        print(f"left project_id={project_id} check_type={check_type} reason={state}")
    if len(rows) > LISTED_PAIRS:
        print(f"left_not_listed: {len(rows) - LISTED_PAIRS}")
    return 1 if left else 0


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
        help="show what a run would move and resolve, and change nothing",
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
    args = parser.parse_args(argv)
    if args.pair_seconds < 0:
        parser.error("--pair-seconds must be 0 or more")
    project_ids: list[uuid.UUID] | None = args.project
    if args.check:
        return _print_left(project_ids)
    summary = run_cutover(
        project_ids=project_ids,
        dry_run=args.dry_run,
        pair_seconds=args.pair_seconds or math.inf,
    )
    _print_summary(summary)
    if args.dry_run:
        return 1 if summary.pairs_failed else 0
    left = _print_left(project_ids)
    return 1 if summary.pairs_failed or left else 0


if __name__ == "__main__":
    sys.exit(main())
