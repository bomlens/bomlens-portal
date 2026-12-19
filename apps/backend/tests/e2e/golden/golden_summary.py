#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""One summary of a golden gate run, from every shard's outcome records.

Each gate case writes ``<name>.json`` (run_golden.write_result) with one of
four outcomes: same, different, missing, degraded. The expected cases do not
come from the records nor from the baselines: they are the fixture folders
and, for the BomLens engine, the images of container_images.json. A case
whose shard died, was cancelled or never started is reported as missing, a
case with no committed baseline as missing with that reason, and a gate job
that did not succeed (a scan shard, or a check after the scans such as the
Trivy database one) makes the run not clean whatever its records say. The
summary says "matched" only when every job succeeded and every expected case
ran and was the same.

The records come from the run being summarised, so they are validated (known
names, kinds and outcomes, bounded text) and every value is escaped before it
reaches Markdown. golden_comment.py builds the PR comment with this module
from the default branch.

stdlib only. Writes Markdown (job summary) and JSON.

Usage:
  python golden_summary.py --results golden-results --engine bomlens \\
      --run-id "$GITHUB_RUN_ID" --head-sha "$GITHUB_SHA" --needs-json "$NEEDS" \\
      --out-md summary/summary.md --out-json summary/summary.json
Exit code 0 when the run is clean, 1 otherwise.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

#: The four outcomes, in run_golden.OUTCOMES order (kept here so the module
#: reads a run's files without importing anything else of it).
OUTCOMES = ("same", "different", "missing", "degraded")
BASELINE_FOLDERS = {"inprocess": "baselines", "bomlens": "baselines-bomlens"}
CONTAINER_SUBDIR = "containers"
HERE = Path(__file__).resolve().parent

#: Column titles of the outcome table, in OUTCOMES order.
LABELS = {
    "same": "same",
    "different": "different",
    "missing": "missing (did not run)",
    "degraded": "degraded or failed",
}
KINDS = ("source", "container")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
DRIFT_KEY = re.compile(r"[a-z][a-z0-9_]{0,39}")

#: The longest detail text a record may carry, and a table cell keeps.
_RECORD_DETAIL_MAX = 2000
_DETAIL_MAX = 200
_DRIFT_MAX = 40


def expected_cases(engine: str, root: Path = HERE) -> dict[str, str]:
    """``{name: kind}`` of every case a gate run of ``engine`` must report.

    ``root`` is a golden folder read as data (the run's commit, for the PR
    comment). Links are not followed.
    """
    if engine not in BASELINE_FOLDERS:
        raise ValueError(f"unknown engine {engine!r}")
    cases: dict[str, str] = {}
    fixtures = root / "fixtures"
    if fixtures.is_dir() and not fixtures.is_symlink():
        for p in sorted(fixtures.iterdir()):
            if p.is_dir() and not p.is_symlink() and NAME.fullmatch(p.name):
                cases[p.name] = "source"
    images = root / "container_images.json"
    if engine == "bomlens" and images.is_file() and not images.is_symlink():
        for image in json.loads(images.read_text()).get("images", []):
            name = image.get("name") if isinstance(image, dict) else None
            if isinstance(name, str) and NAME.fullmatch(name):
                cases[name] = "container"
    return cases


def missing_baselines(engine: str, cases: dict[str, str], root: Path = HERE) -> set[str]:
    folder = root / BASELINE_FOLDERS[engine]
    found = set()
    for name, kind in cases.items():
        path = folder / CONTAINER_SUBDIR / f"{name}.json" if kind == "container" else (
            folder / f"{name}.json")
        if not path.is_file() or path.is_symlink():
            found.add(name)
    return found


def validate_record(raw: object) -> dict:
    """A record as the summary uses it, or a degraded one saying why not."""
    def bad(why: str) -> dict:
        return {"outcome": "degraded", "detail": f"invalid record: {why}", "drift": []}

    if not isinstance(raw, dict):
        return bad("not an object")
    outcome = raw.get("outcome")
    if outcome not in OUTCOMES:
        return bad("unknown outcome")
    kind = raw.get("kind")
    if kind is not None and kind not in KINDS:
        return bad("unknown kind")
    detail = raw.get("detail") or ""
    if not isinstance(detail, str) or len(detail) > _RECORD_DETAIL_MAX:
        return bad("detail is not a short text")
    drift = raw.get("drift") or []
    if (not isinstance(drift, list) or len(drift) > _DRIFT_MAX
            or not all(isinstance(k, str) and DRIFT_KEY.fullmatch(k) for k in drift)):
        return bad("drift is not a list of field names")
    if outcome == "same" and (detail or drift):
        return bad("a same case with differences")
    return {"outcome": outcome, "detail": detail, "drift": list(drift)}


def read_results(folder: Path) -> dict[str, dict]:
    """Every outcome record in ``folder``, validated; files with other names are ignored."""
    found: dict[str, dict] = {}
    if not folder.is_dir():
        return found
    for path in sorted(folder.glob("*.json")):
        if not NAME.fullmatch(path.stem) or path.is_symlink():
            continue
        try:
            raw = json.loads(path.read_text())
        except (OSError, ValueError, UnicodeDecodeError):
            raw = None
        found[path.stem] = validate_record(raw)
    return found


def job_problems(jobs: list[dict], engine: str) -> list[str]:
    """The gate jobs that did not succeed.

    ``jobs`` is a list of ``{"name", "conclusion"}``: the run's jobs from the
    API (``golden (node)``, ``golden (containers)``, ...) or this run's
    ``needs`` (``golden``, ``golden-containers``). Every scan job must have
    succeeded; for the BomLens engine the container job must have run, and
    for the in-process engine (which has no container baselines) it is not
    a gate job.
    """
    containers = {"golden-containers", "golden (containers)"}
    gate = [j for j in jobs if re.fullmatch(r"golden(-containers| \([a-z0-9-]+\))?",
                                           str(j.get("name")))
            and (engine == "bomlens" or j.get("name") not in containers)]
    problems = [f"{j['name']}: {j.get('conclusion') or 'no result'}" for j in gate
                if j.get("conclusion") != "success"]
    names = {str(j["name"]) for j in gate}
    if not gate:
        problems.append("no golden scan job ran")
    if engine == "bomlens" and not names & containers:
        problems.append("golden (containers): did not run")
    return problems


def jobs_from_needs(needs: dict) -> list[dict]:
    return [{"name": k, "conclusion": (v or {}).get("result")} for k, v in needs.items()
            if k in ("golden", "golden-containers")]


def summarise(expected: dict[str, str], results: dict[str, dict],
              no_baseline: set[str] | frozenset[str] = frozenset()) -> list[dict]:
    """One row per expected case, plus any record nobody expected (as degraded)."""
    rows = []
    for name in sorted(expected):
        record = results.get(name)
        if name in no_baseline:
            row = {"outcome": "missing", "detail": "no baseline committed for this engine",
                   "drift": []}
        elif record is None:
            row = {"outcome": "missing", "detail": "no result: the case did not run",
                   "drift": []}
        else:
            row = dict(record)
        rows.append({"name": name, "kind": expected[name], **row})
    for name in sorted(set(results) - set(expected)):
        rows.append({"name": name, "kind": "?", "outcome": "degraded",
                     "detail": "result for a case that is not a fixture or image",
                     "drift": []})
    return rows


def counts(rows: list[dict]) -> dict[str, int]:
    return {o: sum(1 for r in rows if r["outcome"] == o) for o in OUTCOMES}


def is_clean(rows: list[dict], problems: list[str]) -> bool:
    return bool(rows) and not problems and counts(rows)["same"] == len(rows)


def verdict(rows: list[dict], problems: list[str] | None = None) -> str:
    """One sentence that never reads as clean unless every job and case was."""
    problems = problems or []
    c = counts(rows)
    if not rows:
        return "Nothing was compared: no case is expected, so this run proves nothing."
    if is_clean(rows, problems):
        return f"All {len(rows)} expected cases ran and matched their baselines."
    parts = [f"{c[o]} {LABELS[o]}" for o in ("different", "missing", "degraded") if c[o]]
    if problems:
        parts.append(f"{len(problems)} gate job(s) did not succeed")
    return (f"Not a clean comparison: {', '.join(parts)} ({len(rows)} cases). "
            "A missing or degraded case, or a failed job, compared nothing.")


#: Characters a cell writes as an entity (or, for ``|``, escaped), in one
#: pass so an entity it wrote is never escaped again: no HTML, no table
#: break, no mention, link, image, emphasis, heading or autolink.
_ESCAPES = {
    "&": "&amp;", "<": "&lt;", ">": "&gt;", "|": "\\|", "`": "'", "@": "&#64;",
    "[": "&#91;", "]": "&#93;", "*": "&#42;", "_": "&#95;", "#": "&#35;",
    "!": "&#33;", "~": "&#126;", "\\": "&#92;", ":": "&#58;", ".": "&#46;",
}
_ESCAPE_RE = re.compile("|".join(re.escape(c) for c in _ESCAPES))


def _cell(text: str) -> str:
    """One table cell: no line break, and none of the markup above."""
    text = re.sub(r"\s+", " ", text)[:_DETAIL_MAX]
    return _ESCAPE_RE.sub(lambda m: _ESCAPES[m.group(0)], text)


def markdown(rows: list[dict], engine: str, run_id: str, head_sha: str,
             problems: list[str] | None = None) -> str:
    problems = problems or []
    c = counts(rows)
    lines = [
        f"### Golden comparison ({_cell(engine)} engine)",
        "",
        f"Run {_cell(run_id)} on commit {_cell(head_sha[:12])}.",
        "",
        verdict(rows, problems),
        "",
    ]
    if problems:
        lines += ["Gate jobs that did not succeed:", ""]
        lines += [f"- {_cell(p)}" for p in problems]
        lines.append("")
    lines += [
        "| " + " | ".join(LABELS[o] for o in OUTCOMES) + " |",
        "|" + "---|" * len(OUTCOMES),
        "| " + " | ".join(str(c[o]) for o in OUTCOMES) + " |",
        "",
        "| case | input | outcome | detail | differing fields |",
        "|---|---|---|---|---|",
    ]
    order = {o: i for i, o in enumerate(("different", "degraded", "missing", "same"))}
    for r in sorted(rows, key=lambda r: (order[r["outcome"]], r["name"])):
        lines.append(
            f"| {_cell(r['name'])} | {_cell(r['kind'])} | {LABELS[r['outcome']]} | "
            f"{_cell(r['detail'])} | {_cell(', '.join(r['drift']))} |"
        )
    return "\n".join(lines) + "\n"


def build(results: Path, engine: str, root: Path, jobs: list[dict]) -> tuple[list[dict], list[str]]:
    expected = expected_cases(engine, root)
    rows = summarise(expected, read_results(results), missing_baselines(engine, expected, root))
    return rows, job_problems(jobs, engine)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--engine", required=True, choices=sorted(BASELINE_FOLDERS))
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--head-sha", required=True)
    ap.add_argument("--needs-json", required=True,
                    help="this run's needs context (toJSON(needs))")
    ap.add_argument("--out-md", required=True)
    ap.add_argument("--out-json", required=True)
    args = ap.parse_args(argv)
    if not re.fullmatch(r"[0-9]+", args.run_id):
        ap.error("--run-id must be numeric")
    if not re.fullmatch(r"[0-9a-f]{40}", args.head_sha):
        ap.error("--head-sha must be a full commit sha")

    rows, problems = build(Path(args.results), args.engine, HERE,
                           jobs_from_needs(json.loads(args.needs_json)))
    md = markdown(rows, args.engine, args.run_id, args.head_sha, problems)
    for out in (Path(args.out_md), Path(args.out_json)):
        out.parent.mkdir(parents=True, exist_ok=True)
    Path(args.out_md).write_text(md)
    clean = is_clean(rows, problems)
    Path(args.out_json).write_text(json.dumps({
        "run_id": args.run_id,
        "head_sha": args.head_sha,
        "engine": args.engine,
        "counts": counts(rows),
        "jobs": problems,
        "clean": clean,
        "cases": rows,
    }, indent=2, sort_keys=True) + "\n")
    print(md)
    return 0 if clean else 1


if __name__ == "__main__":
    sys.exit(main())
