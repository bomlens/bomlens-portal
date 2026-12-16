# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Cut SCA and container verdicts over to the finding layer (stage 2b, 2b-10a).

Moves each project and gate whose finding workflow is on and which has a
baseline scan (:mod:`services.sca_verdict_cutover`): a person's verdict, the
assignment and ticket and the first detection go from the scans' finding rows
to the one finding each of them belongs to. Safe to run again: a pair already
moved is left as it is.

``--dry-run`` does the whole move for each pair and rolls it back, printing
what a run would write: verdicts moved, conflicts between scans, and the
persons' ``fixed`` verdicts the first resolution will reopen. ``--check``
changes nothing: it prints the pairs not moved yet and why, and exits 1 while
any is left. ``--project`` (repeatable) narrows any of the three to projects.

    docker-compose exec backend python -m scripts.sca_verdict_cutover --dry-run
    docker-compose exec backend python -m scripts.sca_verdict_cutover --check
    docker-compose exec backend python -m scripts.sca_verdict_cutover --force

A run that moves anything needs ``--force`` until unit 2b-10c lands: the
first resolution of a cut-over pair (``initial_calc``) is not written by the
cutover yet, so a pair moved now has no resolution until its next baseline
scan. ``--dry-run`` and ``--check`` need nothing.

Exit codes: 0 when nothing is left (``--check``, a run) or the preview ran
(``--dry-run``); 1 when a pair is left or a pair failed; 2 on a usage error,
and for a run without ``--force``. ``--check`` exits 1 for as long as any
pair is left, a pair with no default branch scan (``no_baseline_scan``)
included, which only setting the default branch ends: automation that waits
for the cutover should read the ``pairs_left_<reason>`` lines, not the exit
code alone.
"""

from __future__ import annotations

import argparse
import sys
import uuid
from collections.abc import Sequence

from core.db import sync_session_scope
from services.sca_verdict_cutover import CutoverSummary, pair_states, remaining, run_cutover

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
            "Move SCA and container verdicts to the finding layer. --check exits 1 while "
            "any pair is left, no_baseline_scan pairs included; automation should read "
            "the pairs_left_<reason> lines."
        ),
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check", action="store_true", help="report the pairs left and change nothing"
    )
    mode.add_argument(
        "--dry-run", action="store_true", help="show what a run would move and change nothing"
    )
    # Unit 2b-10c (the first resolution of a cut-over pair) removes this:
    # until it lands a moved pair has no resolution until its next baseline
    # scan, so moving is an explicit choice.
    parser.add_argument(
        "--force",
        action="store_true",
        help="needed to move anything until the first resolution (unit 2b-10c) ships",
    )
    parser.add_argument(
        "--project",
        action="append",
        type=uuid.UUID,
        metavar="PROJECT_ID",
        help="only this project (repeatable)",
    )
    args = parser.parse_args(argv)
    project_ids: list[uuid.UUID] | None = args.project
    if args.check:
        return _print_left(project_ids)
    if not args.dry_run and not args.force:
        parser.error(
            "moving verdicts needs --force until the first resolution of a cut-over "
            "pair (unit 2b-10c) ships; --dry-run and --check need nothing"
        )
    summary = run_cutover(project_ids=project_ids, dry_run=args.dry_run)
    _print_summary(summary)
    if args.dry_run:
        return 1 if summary.pairs_failed else 0
    left = _print_left(project_ids)
    return 1 if summary.pairs_failed or left else 0


if __name__ == "__main__":
    sys.exit(main())
