#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The PR comment for one finished golden-nightly run.

golden-comment.yml runs this from the default branch after a dispatched
golden-nightly run completes (workflow_run). Nothing it reads is trusted:
the run's title, its jobs (from the API), its outcome records (artifacts)
and the golden folder of the commit it scanned (checked out as data, never
run). golden_summary.py validates the records and escapes every value.

The comment's second line names the run, its attempt and the commit, so the
posting step can drop a result older than the one already posted.

stdlib only. ``--dry-run`` prints the comment instead of writing it, for a
run whose artifacts were downloaded by hand.

Exit codes: 0 the comment was built, 3 the run is not a gate run (a shadow,
baseline update or database refresh run, or a title this script does not
know): nothing to post.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import golden_summary as gs  # noqa: E402

MARKER = "<!-- golden-nightly-summary -->"
TITLE = re.compile(r"golden-nightly (gate|update|shadow|refresh) engine=(bomlens|inprocess)")
NOT_A_GATE = 3
#: GitHub refuses a comment over 65536 characters.
_BODY_MAX = 60000


def parse_title(title: str) -> tuple[str, str] | None:
    """``(mode, engine)`` from the run name golden-nightly.yml sets."""
    match = TITLE.fullmatch(title.strip())
    return (match.group(1), match.group(2)) if match else None


def jobs_from_api(payload: object) -> list[dict]:
    """``{"name", "conclusion"}`` per job of ``GET .../attempts/N/jobs`` (one or more pages)."""
    pages = payload if isinstance(payload, list) else [payload]
    jobs = []
    for page in pages:
        for job in (page or {}).get("jobs", []) if isinstance(page, dict) else []:
            if isinstance(job, dict) and isinstance(job.get("name"), str):
                jobs.append({"name": job["name"], "conclusion": job.get("conclusion")})
    return jobs


def comment(*, title: str, root: Path, results: Path, jobs: list[dict], run_id: str,
            attempt: str, head_sha: str, run_url: str) -> str | None:
    parsed = parse_title(title)
    if parsed is None or parsed[0] != "gate":
        return None
    if not re.fullmatch(r"[0-9]+", run_id) or not re.fullmatch(r"[0-9]+", attempt):
        raise ValueError("run id and attempt must be numbers")
    if not re.fullmatch(r"[0-9a-f]{40}", head_sha):
        raise ValueError("head sha must be a full commit sha")
    if not re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+/actions/runs/[0-9]+", run_url):
        raise ValueError("unexpected run URL")
    engine = parsed[1]
    rows, problems = gs.build(results, engine, root, jobs)
    table = gs.markdown(rows, engine, run_id, head_sha, problems)
    body = "\n".join([
        MARKER,
        f"<!-- run_id={run_id} attempt={attempt} head={head_sha} -->",
        table[:_BODY_MAX],
        f"[Run log and artifacts]({run_url})",
        "",
    ])
    return body


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--title", required=True, help="the run's display title")
    ap.add_argument("--root", required=True, help="the scanned commit's golden folder")
    ap.add_argument("--results", required=True, help="the run's merged golden-results-*")
    ap.add_argument("--jobs-json", required=True, help="file with the run attempt's jobs")
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--attempt", required=True)
    ap.add_argument("--head-sha", required=True)
    ap.add_argument("--run-url", required=True)
    ap.add_argument("--out")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    body = comment(
        title=args.title, root=Path(args.root), results=Path(args.results),
        jobs=jobs_from_api(json.loads(Path(args.jobs_json).read_text())),
        run_id=args.run_id, attempt=args.attempt, head_sha=args.head_sha,
        run_url=args.run_url,
    )
    if body is None:
        print(f"not a gate run ({args.title!r}); nothing to post")
        return NOT_A_GATE
    if args.dry_run or not args.out:
        print(body)
    if args.out:
        Path(args.out).write_text(body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
