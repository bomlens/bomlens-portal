# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Move SCA and container verdicts back from the finding layer to the scan
rows (stage 2b, unit 2b-10d).

The way back from ``python -m scripts.sca_verdict_cutover`` while the old
columns are still there (until the contract release). For each cut-over
project and gate (:mod:`services.sca_verdict_reverse_sync`): each finding's
person's verdict, assignment, ticket and committed date are written to every
scan row of it, the two-person requests go back to the most recent scan row
(a request with no scan row left is reported as an orphan, and rejected if
it was waiting), the default branch judgment and the first resolution are
undone, and the pair is no longer cut over. Running the cutover again moves
it from the start.

``--dry-run`` does the whole move back for each pair and rolls it back,
printing what a run would write. ``--check`` changes nothing: it prints the
pairs still cut over and the consistency counts of the chosen projects
(``defects_<kind>``, the daily check's, :mod:`services.sca_verdict_consistency`),
and exits 1 while a chosen pair is cut over or any count is not zero.

A run needs the projects named (``--project``, repeatable) or ``--all``:
it is a rollback, not a routine pass. ``--check-type`` narrows it to one gate.
``--operator NAME`` records who ran it in the pair's summary audit row
(default: the OS user name).

    docker-compose exec backend python -m scripts.sca_verdict_reverse_sync --project ID --dry-run
    docker-compose exec backend python -m scripts.sca_verdict_reverse_sync --project ID
    docker-compose exec backend python -m scripts.sca_verdict_reverse_sync --project ID --check

Exit codes: 0 when every chosen pair moved back (a run) or nothing is left
(``--check``) or the preview ran (``--dry-run``); 1 when a pair was left
(busy, failed, refused) or ``--check`` found something; 2 on a usage error.
"""

from __future__ import annotations

import argparse
import getpass
import sys
import uuid
from collections.abc import Sequence

from core.db import sync_session_scope
from services.sca_verdict_consistency import check_consistency
from services.sca_verdict_reverse_sync import ReverseSummary, cut_over_pairs, run_reverse

#: Pairs listed one per line by ``--check``; the counts cover the rest.
LISTED_PAIRS = 50
#: The longest ``--operator`` kept (the audit row is not free text).
OPERATOR_MAX = 128


def default_operator() -> str:
    """The OS account running the script, or ``unknown``."""
    try:
        return getpass.getuser()
    except (KeyError, OSError):  # no passwd entry for the uid (containers)
        return "unknown"


def _print_summary(summary: ReverseSummary) -> None:
    for name, value in summary.as_dict().items():
        print(f"{name}: {value}")
    for pair in summary.pairs:
        fields = pair.as_dict()
        line = " ".join(f"{k}={v}" for k, v in fields.items() if k != "dry_run")
        print(f"pair {line}")
        for approval_id, identity_id in pair.orphans:
            print(
                f"orphan project_id={pair.project_id} check_type={pair.check_type} "
                f"approval_id={approval_id} security_finding_id={identity_id}"
            )


def _print_check(project_ids: Sequence[uuid.UUID] | None, check_types: Sequence[str] | None) -> int:
    with sync_session_scope() as session:
        left = cut_over_pairs(session, project_ids, check_types)
        report = check_consistency(session, project_ids)
        session.rollback()
    print(f"pairs_cut_over: {len(left)}")
    for project_id, check_type in left[:LISTED_PAIRS]:
        print(f"cut_over project_id={project_id} check_type={check_type}")
    if len(left) > LISTED_PAIRS:
        print(f"cut_over_not_listed: {len(left) - LISTED_PAIRS}")
    pairs = {
        key: counts
        for key, counts in report.pairs.items()
        if check_types is None or key[1] in check_types
    }
    totals: dict[str, int] = {}
    for counts in pairs.values():
        for kind, count in counts.items():
            totals[kind] = totals.get(kind, 0) + count
    for kind, count in sorted(totals.items()):
        print(f"defects_{kind}: {count}")
    for (project_id, check_type), counts in sorted(pairs.items(), key=lambda kv: str(kv[0]))[
        :LISTED_PAIRS
    ]:
        detail = " ".join(f"{k}={v}" for k, v in counts.items() if v)
        print(f"defect project_id={project_id} check_type={check_type} {detail}")
    return 1 if left or pairs else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.sca_verdict_reverse_sync",
        description=(
            "Move SCA and container verdicts of cut-over projects back to the scan rows "
            "(before the contract release). Name the projects with --project or pass --all."
        ),
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        help="report the pairs still cut over and the consistency counts, change nothing",
    )
    mode.add_argument(
        "--dry-run", action="store_true", help="show what a run would write, change nothing"
    )
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument(
        "--project",
        action="append",
        type=uuid.UUID,
        metavar="PROJECT_ID",
        help="this project (repeatable)",
    )
    scope.add_argument("--all", action="store_true", help="every cut-over project")
    parser.add_argument(
        "--operator",
        metavar="NAME",
        help="who runs it, recorded in the audit row (default: the OS user name)",
    )
    parser.add_argument(
        "--check-type",
        action="append",
        choices=("sca", "container"),
        help="only this gate (repeatable)",
    )
    args = parser.parse_args(argv)
    if not args.project and not args.all:
        parser.error("name the projects with --project, or pass --all")
    project_ids: list[uuid.UUID] | None = None if args.all else args.project
    check_types: list[str] | None = args.check_type
    if args.check:
        return _print_check(project_ids, check_types)
    operator = (args.operator or default_operator()).strip()[:OPERATOR_MAX] or "unknown"
    summary = run_reverse(
        project_ids=project_ids,
        check_types=check_types,
        dry_run=args.dry_run,
        operator=operator,
    )
    _print_summary(summary)
    if args.dry_run:
        return 1 if summary.pairs_failed or summary.pairs_busy else 0
    left = summary.pairs_busy + summary.pairs_failed + sum(summary.skipped.values())
    return 1 if left else 0


if __name__ == "__main__":
    sys.exit(main())
