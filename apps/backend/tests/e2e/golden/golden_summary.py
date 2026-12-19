#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""One summary of a golden gate run, from every shard's outcome records.

Each gate case writes ``<name>.json`` (run_golden.write_result) with one of
four outcomes: same, different, missing, degraded. The expected cases come
from the committed baselines, not from the records, so a case whose shard
died, was cancelled or never started is reported as missing instead of
vanishing from the count. The summary says "matched" only when every
expected case ran and was the same.

stdlib only. Writes Markdown (job summary, PR comment) and JSON (the run id
and head commit the trusted comment job checks before it posts).

Usage:
  python golden_summary.py --results golden-results --engine bomlens \\
      --run-id "$GITHUB_RUN_ID" --head-sha "$GITHUB_SHA" \\
      --out-md summary/summary.md --out-json summary/summary.json
Exit code 0 when every expected case is the same, 1 otherwise.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import run_golden as rg

#: Column titles of the outcome table, in rg.OUTCOMES order.
LABELS = {
    "same": "same",
    "different": "different",
    "missing": "missing (did not run)",
    "degraded": "degraded or failed",
}

#: The longest detail text a table cell keeps.
_DETAIL_MAX = 200


def expected_cases(engine: str) -> dict[str, str]:
    """``{name: kind}`` of every case a gate run of ``engine`` must report.

    Source fixtures are the engine's baselines; container images are the
    BomLens engine's container baselines (the in-process run scans none).
    """
    cases = {p.stem: "source" for p in rg.baseline_dir(engine).glob("*.json")}
    if engine == "bomlens":
        for p in rg.container_baseline_dir(engine).glob("*.json"):
            cases[p.stem] = "container"
    return cases


def read_results(folder: Path) -> dict[str, dict]:
    """Every outcome record in ``folder``; an unreadable one is a degraded case."""
    found: dict[str, dict] = {}
    if not folder.is_dir():
        return found
    for path in sorted(folder.glob("*.json")):
        try:
            record = json.loads(path.read_text())
        except (OSError, ValueError) as exc:
            record = {"outcome": "degraded", "detail": f"unreadable record: {exc}"}
        if not isinstance(record, dict) or record.get("outcome") not in rg.OUTCOMES:
            record = {"outcome": "degraded", "detail": "record has no known outcome"}
        found[path.stem] = record
    return found


def summarise(expected: dict[str, str], results: dict[str, dict]) -> list[dict]:
    """One row per expected case, plus any record nobody expected (as degraded)."""
    rows = []
    for name in sorted(expected):
        record = results.get(name)
        if record is None:
            row = {"outcome": "missing", "detail": "no result: the case did not run",
                   "drift": []}
        else:
            row = {"outcome": record["outcome"], "detail": str(record.get("detail") or ""),
                   "drift": [str(k) for k in record.get("drift") or []]}
        rows.append({"name": name, "kind": expected[name], **row})
    for name in sorted(set(results) - set(expected)):
        rows.append({"name": name, "kind": str(results[name].get("kind") or "?"),
                     "outcome": "degraded", "detail": "result for a case with no baseline",
                     "drift": []})
    return rows


def counts(rows: list[dict]) -> dict[str, int]:
    return {o: sum(1 for r in rows if r["outcome"] == o) for o in rg.OUTCOMES}


def verdict(rows: list[dict]) -> str:
    """One sentence that never reads as clean unless every case was the same."""
    c = counts(rows)
    if not rows:
        return "Nothing was compared: no case is expected, so this run proves nothing."
    if c["same"] == len(rows):
        return f"All {len(rows)} expected cases ran and matched their baselines."
    parts = [f"{c[o]} {LABELS[o]}" for o in ("different", "missing", "degraded") if c[o]]
    return (f"Not a clean comparison: {', '.join(parts)} out of {len(rows)} cases. "
            "A missing or degraded case compared nothing.")


def _cell(text: str) -> str:
    """One table cell: no line break, no table or HTML markup, no mention."""
    text = re.sub(r"\s+", " ", text)[:_DETAIL_MAX]
    for raw, safe in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ("|", "\\|"),
                      ("`", "'"), ("@", "&#64;")):
        text = text.replace(raw, safe)
    return text


def markdown(rows: list[dict], engine: str, run_id: str, head_sha: str) -> str:
    c = counts(rows)
    lines = [
        f"### Golden comparison ({engine} engine)",
        "",
        f"Run {run_id} on commit {head_sha[:12]}.",
        "",
        verdict(rows),
        "",
        "| " + " | ".join(LABELS[o] for o in rg.OUTCOMES) + " |",
        "|" + "---|" * len(rg.OUTCOMES),
        "| " + " | ".join(str(c[o]) for o in rg.OUTCOMES) + " |",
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--engine", required=True, choices=sorted(rg.BASELINE_FOLDERS))
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--head-sha", required=True)
    ap.add_argument("--out-md", required=True)
    ap.add_argument("--out-json", required=True)
    args = ap.parse_args(argv)
    if not re.fullmatch(r"[0-9]+", args.run_id):
        ap.error("--run-id must be numeric")
    if not re.fullmatch(r"[0-9a-f]{40}", args.head_sha):
        ap.error("--head-sha must be a full commit sha")

    rows = summarise(expected_cases(args.engine), read_results(Path(args.results)))
    md = markdown(rows, args.engine, args.run_id, args.head_sha)
    for out in (Path(args.out_md), Path(args.out_json)):
        out.parent.mkdir(parents=True, exist_ok=True)
    Path(args.out_md).write_text(md)
    clean = bool(rows) and counts(rows)["same"] == len(rows)
    Path(args.out_json).write_text(json.dumps({
        "run_id": args.run_id,
        "head_sha": args.head_sha,
        "engine": args.engine,
        "counts": counts(rows),
        "clean": clean,
        "cases": rows,
    }, indent=2, sort_keys=True) + "\n")
    print(md)
    return 0 if clean else 1


if __name__ == "__main__":
    sys.exit(main())
