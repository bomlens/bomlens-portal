#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The PR comment for one finished golden-nightly run.

golden-comment.yml runs this from the default branch after a dispatched
golden-nightly run completes (workflow_run). A run executes its branch's
code, so its records say whatever that code wrote; valid escaping cannot make
them true. The comment is therefore posted only for the engine-bump branch,
and only when the scanned commit is that branch's tip and passes the check
the engine-bump publish job uses (one commit by the bump workflow, changing
only engine pins and BomLens fixtures, on default-branch history, with the
default branch's golden folder). That code
is the default branch's plus the new engine. The expected cases and baselines
come from the default branch's golden folder, which the bump cannot change.
The run's title, jobs and records are still validated and every value is
escaped (golden_summary.py), and the comment says it is not a merge gate.

The comment's second line names the run, its attempt and the commit, so the
posting step can drop a result older than the one already posted.

stdlib only. ``--dry-run`` prints the comment instead of writing it, for a
run whose artifacts were downloaded by hand.

Exit codes: 0 the comment was built, 3 nothing to post: the run is not a
gate run (a shadow, baseline update or database refresh run, or a title this
script does not know), or it is not a run of the engine-bump branch's
current, bot-made tip.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import golden_summary as gs  # noqa: E402

MARKER = "<!-- golden-nightly-summary -->"
TITLE = re.compile(r"golden-nightly (gate|update|shadow|refresh) engine=(bomlens|inprocess)")
NOT_A_GATE = 3
#: The only branch whose runs get a comment (engine-bump.yml's BUMP_BRANCH).
BUMP_BRANCH = "engine/bomlens-next"
#: The engine-bump publish job's checks, read from the default branch.
OWNER_CHECK = Path("scripts/bomlens/check-bump.py")
HEADER = (
    "Results of a golden-nightly run of `engine/bomlens-next`, the engine-bump "
    "branch. The run executed that branch's code, so this table describes the "
    "branch only and is not a merge gate: the required checks are."
)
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


def owner_problems(repo: Path, tip: str) -> list[str]:
    """The engine-bump publish job's ownership check of ``tip``, run with the
    default branch's ``check-bump.py`` in the default branch checkout
    ``repo`` (``tip`` fetched there with its parent). Any failure refuses."""
    path = repo / OWNER_CHECK
    if not path.is_file() or path.is_symlink():
        return [f"the default branch has no {OWNER_CHECK}"]
    here = Path.cwd()
    try:
        spec = importlib.util.spec_from_file_location("check_bump", path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        os.chdir(repo)
        problems = module.check_owner(tip)
    except (Exception, SystemExit) as err:  # noqa: BLE001 - any failure refuses
        return [f"the ownership check failed: {err}"]
    finally:
        os.chdir(here)
    if not isinstance(problems, list) or not all(isinstance(p, str) for p in problems):
        return ["the ownership check returned something unexpected"]
    return problems


def source_problems(
    *, branch: str, head_sha: str, live_tip: str, history: str, golden: str, owner: list[str]
) -> list[str]:
    """Why a run's records may not be posted; empty when they may.

    ``live_tip`` is the branch tip now, ``history`` the compare API status of
    the tip's parent against the default branch (``ahead`` or ``identical``
    means the parent is on default-branch history), ``golden`` whether the
    parent's golden folder (whose baselines the run compared against) is the
    default branch's (``same``), ``owner`` what ``owner_problems`` found."""
    if branch != BUMP_BRANCH:
        return [f"{branch!r} is not {BUMP_BRANCH}"]
    problems = []
    if live_tip != head_sha:
        problems.append(f"{BUMP_BRANCH} is at {live_tip or 'nothing'}, not the scanned commit")
    if history not in ("ahead", "identical"):
        problems.append(
            f"the tip's parent is not on default-branch history ({history or 'unknown'})"
        )
    if golden != "same":
        problems.append(f"the tip's baselines are not the default branch's ({golden or 'unknown'})")
    return problems + owner


def comment(
    *,
    title: str,
    root: Path,
    results: Path,
    jobs: list[dict],
    run_id: str,
    attempt: str,
    head_sha: str,
    run_url: str,
) -> str | None:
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
    body = "\n".join(
        [
            MARKER,
            f"<!-- run_id={run_id} attempt={attempt} head={head_sha} -->",
            HEADER,
            "",
            table[:_BODY_MAX],
            f"[Run log and artifacts]({run_url})",
            "",
        ]
    )
    return body


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--title", required=True, help="the run's display title")
    ap.add_argument("--root", required=True, help="the default branch's golden folder")
    ap.add_argument("--repo", help="the default branch checkout, holding the scanned commit")
    ap.add_argument("--branch", help="the branch the run scanned")
    ap.add_argument("--live-tip", default="", help="that branch's tip now")
    ap.add_argument("--history", default="", help="compare status of the tip's parent")
    ap.add_argument("--golden", default="", help="'same' when the parent's golden folder is main's")
    ap.add_argument(
        "--no-source-check",
        action="store_true",
        help="with --dry-run only: skip the branch and ownership checks",
    )
    ap.add_argument("--results", required=True, help="the run's merged golden-results-*")
    ap.add_argument("--jobs-json", required=True, help="file with the run attempt's jobs")
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--attempt", required=True)
    ap.add_argument("--head-sha", required=True)
    ap.add_argument("--run-url", required=True)
    ap.add_argument("--out")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    if args.no_source_check and not args.dry_run:
        ap.error("--no-source-check needs --dry-run")
    if not args.no_source_check:
        if not args.repo or not args.branch:
            ap.error("--repo and --branch are required")
        owner = (
            owner_problems(Path(args.repo), args.head_sha)
            if args.branch == BUMP_BRANCH and args.live_tip == args.head_sha
            else []
        )
        problems = source_problems(
            branch=args.branch,
            head_sha=args.head_sha,
            live_tip=args.live_tip,
            history=args.history,
            golden=args.golden,
            owner=owner,
        )
        if problems:
            print("not a run of the engine-bump branch's current tip; nothing to post:")
            print("\n".join(f"  {p}" for p in problems))
            return NOT_A_GATE
    body = comment(
        title=args.title,
        root=Path(args.root),
        results=Path(args.results),
        jobs=jobs_from_api(json.loads(Path(args.jobs_json).read_text())),
        run_id=args.run_id,
        attempt=args.attempt,
        head_sha=args.head_sha,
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
