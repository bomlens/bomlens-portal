#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Checks the exit code table of the commit status mode guide against the CI
templates themselves.

Reads the table under "## Exit codes" in the guide, runs the GitLab template
and the scan action for every row against a local portal stub, and fails when
an exit code differs from the table, when a row names a situation this script
does not know, or when a situation is missing from the table.

Needs Python 3.10+, PyYAML, bash, dash, curl and jq. Run from the repository
root:

    python3 tools/ci-exit-codes/check.py docs-site/docs/ci-integration/gate-mode.md
"""

from __future__ import annotations

import importlib.util
import re
import sys
import tempfile
from pathlib import Path
from types import ModuleType
from typing import Any

ROOT = Path(__file__).resolve().parents[2]


def _runs() -> ModuleType:
    """The runner the backend tests use, loaded by path."""
    path = ROOT / "apps" / "backend" / "tests" / "_ci_runs.py"
    spec = importlib.util.spec_from_file_location("ci_runs", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["ci_runs"] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


#: situation -> (mode, portal answers, GitLab variables, action inputs).
#: The mode is "exit_code", "status" or "any".
def scenarios(runs: ModuleType) -> dict[str, tuple[str, list[dict[str, Any]]]]:
    fail = (200, '{"gate":"fail","reason":"1 critical CVE"}')
    pending = runs.verdict(overall="pending", target_state="pending")
    status = ({"TRUSTEDOSS_GATE_MODE": "status"}, {"gate-mode": "status"})
    return {
        "The gate passes": ("exit_code", [{"answers": {}, "gitlab": {}, "action": {}}]),
        "The gate fails": (
            "exit_code",
            [{"answers": {"gate": [fail]}, "gitlab": {}, "action": {}}],
        ),
        "The gate fails, and fail-on-gate is false": (
            "exit_code",
            [
                {
                    "answers": {"gate": [fail]},
                    "gitlab": {"TRUSTEDOSS_FAIL_ON_GATE": "false"},
                    "action": {"fail-on-gate": "false"},
                }
            ],
        ),
        "The portal answers the gate request with an error": (
            "exit_code",
            [{"answers": {"gate": [(500, "{}")]}, "gitlab": {}, "action": {}}],
        ),
        "The commit status is posted, and the verdict is pass": (
            "status",
            [{"answers": {}, "gitlab": status[0], "action": status[1]}],
        ),
        "The commit status is posted, and the verdict is fail": (
            "status",
            [
                {
                    "answers": {"verdict": [runs.verdict(overall="fail", target_state="failure")]},
                    "gitlab": status[0],
                    "action": status[1],
                }
            ],
        ),
        "The verdict is stored, but the commit status is not posted": (
            "status",
            [
                {
                    "answers": {"verdict": [runs.verdict(posted=False, reason="no_connection")]},
                    "gitlab": status[0],
                    "action": status[1],
                }
            ],
        ),
        "A gate is still running when the wait runs out": (
            "status",
            [
                {
                    "answers": {"verdict": [pending]},
                    "gitlab": {**status[0], "TRUSTEDOSS_VERDICT_TIMEOUT": "0"},
                    "action": {**status[1], "verdict-timeout-seconds": "0"},
                }
            ],
        ),
        "The portal cannot be reached": (
            "status",
            [{"answers": {"verdict": [(0, "")] * 3}, "gitlab": status[0], "action": status[1]}],
        ),
        "Gate verdicts are switched off on the portal": (
            "status",
            [{"answers": {"verdict": [(404, "{}")]}, "gitlab": status[0], "action": status[1]}],
        ),
        "The commit id is not valid": (
            "status",
            [
                {
                    "answers": {},
                    "gitlab": {**status[0], "CI_COMMIT_SHA": "abc123"},
                    "action": {**status[1], "commit-sha": "abc123"},
                },
            ],
        ),
        "The wait limit or the poll interval is not valid": (
            "status",
            [
                {
                    "answers": {},
                    "gitlab": {**status[0], "TRUSTEDOSS_VERDICT_TIMEOUT": "10m"},
                    "action": {**status[1], "verdict-timeout-seconds": "10m"},
                },
                {
                    "answers": {},
                    "gitlab": {**status[0], "TRUSTEDOSS_POLL_INTERVAL": "a[0]"},
                    "action": {**status[1], "poll-interval-seconds": "a[0]"},
                },
            ],
        ),
        "The commit id is not valid, and the pin is on": (
            "exit_code",
            [
                {
                    "answers": {},
                    "gitlab": {"TRUSTEDOSS_PIN_COMMIT": "true", "CI_COMMIT_SHA": "abc123"},
                    "action": {"pin-commit": "true", "commit-sha": "abc123"},
                },
            ],
        ),
        "The commit id is not valid, and the pin is off": (
            "exit_code",
            [
                {
                    "answers": {},
                    "gitlab": {"CI_COMMIT_SHA": "abc123"},
                    "action": {"commit-sha": "abc123"},
                },
            ],
        ),
        "The gate mode is not valid": (
            "any",
            [
                {
                    "answers": {},
                    "gitlab": {"TRUSTEDOSS_GATE_MODE": "block"},
                    "action": {"gate-mode": "block"},
                },
            ],
        ),
    }


_MODES = {"exit_code": "`exit_code`", "status": "`status`", "any": "either"}


def table_rows(text: str, heading: str) -> list[tuple[str, str, int]]:
    """``(mode cell, situation, exit code)`` rows of the table under ``heading``."""
    match = re.search(rf"^{re.escape(heading)}\b.*?$(.*?)(?=^## |\Z)", text, re.M | re.S)
    if not match:
        raise SystemExit(f"no '{heading}' section")
    rows = []
    for line in match.group(1).splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 3 and re.fullmatch(r"\d+", cells[2]):
            rows.append((cells[0], cells[1], int(cells[2])))
    if not rows:
        raise SystemExit(f"the table under '{heading}' is empty")
    return rows


def table(doc: Path) -> list[tuple[str, str, int]]:
    return table_rows(doc.read_text(encoding="utf-8"), "## Exit codes")


def run_case(runs: ModuleType, case: dict[str, Any]) -> tuple[int, int]:
    """Exit codes of the GitLab job and of the action for one case."""
    codes = []
    for ci in ("gitlab", "action"):
        with tempfile.TemporaryDirectory() as tmp, runs.running_portal() as portal:
            portal.answers = {k: list(v) for k, v in case["answers"].items()}
            # Every ask of the verdict answers the same while waiting.
            if case["answers"].get("verdict"):
                portal.defaults["verdict"] = case["answers"]["verdict"][-1]
            if ci == "gitlab":
                done = runs.run_gitlab(Path(tmp), portal, **case["gitlab"])
            else:
                done, _ = runs.run_action(Path(tmp), portal, inputs=case["action"])
            codes.append(done.code)
    return codes[0], codes[1]


def check(doc: Path) -> list[str]:
    """The problems found; empty when the table matches the templates."""
    runs = _runs()
    known = scenarios(runs)
    problems = []
    rows = table(doc)
    for mode_cell, situation, code in rows:
        if situation not in known:
            problems.append(f"unknown situation in the table: {situation!r}")
            continue
        mode, cases = known[situation]
        if mode_cell != _MODES[mode]:
            problems.append(f"{situation!r}: mode is {mode_cell}, expected {_MODES[mode]}")
        for case in cases:
            gitlab, action = run_case(runs, case)
            print(f"{code}  gitlab={gitlab} action={action}  {situation}")
            if (gitlab, action) != (code, code):
                problems.append(
                    f"{situation!r}: the table says {code}, "
                    f"GitLab exits {gitlab}, the action {action}"
                )
    for situation in sorted(set(known) - {r[1] for r in rows}):
        problems.append(f"missing from the table: {situation!r}")
    return problems


def main(argv: list[str]) -> int:
    doc = Path(argv[1]) if len(argv) > 1 else ROOT / "docs-site/docs/ci-integration/gate-mode.md"
    problems = check(doc)
    for problem in problems:
        print(f"FAIL: {problem}")
    print("exit code table matches the templates" if not problems else "exit code table is wrong")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
