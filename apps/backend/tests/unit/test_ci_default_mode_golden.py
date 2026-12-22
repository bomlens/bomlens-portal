# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A pipeline that sets nothing new runs exactly as before gate modes (4-12).

The golden file was recorded from the templates and the action as they were
released before the gate mode existed. Every run here uses only the settings
those versions knew, and its exit code, output, files, curl arguments and
the requests the portal received must match the recording byte for byte.

Regenerate only on purpose, with BOMLENS_UPDATE_CI_GOLDEN=1, and say in the
change why the default output changed.
"""

from __future__ import annotations

import json
import os
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from tests._ci_runs import (
    Portal,
    record,
    run_action,
    run_gitlab,
    run_jenkins,
    running_portal,
)

GOLDEN = Path(__file__).resolve().parents[1] / "fixtures" / "ci_golden" / "default_mode.json"

FAILING = (200, json.dumps({"gate": "fail", "reason": "1 critical CVE; 1 forbidden license"}))


def _gitlab(**values: str) -> Callable[[Path, Portal], dict[str, Any]]:
    def go(tmp: Path, portal: Portal) -> dict[str, Any]:
        return record(run_gitlab(tmp, portal, **values), portal, tmp)

    return go


def _jenkins(step: str, **values: str) -> Callable[[Path, Portal], dict[str, Any]]:
    def go(tmp: Path, portal: Portal) -> dict[str, Any]:
        return record(run_jenkins(step, tmp, portal, **values), portal, tmp)

    return go


def _action(
    inputs: dict[str, str] | None = None, github: dict[str, str] | None = None
) -> Callable[[Path, Portal], dict[str, Any]]:
    def go(tmp: Path, portal: Portal) -> dict[str, Any]:
        run, ran = run_action(tmp, portal, inputs=inputs, github=github)
        return record(run, portal, tmp, ran)

    return go


PUSH = {"event_name": "push", "ref": "refs/heads/main", "event.pull_request.number": ""}
PUSH["event.pull_request.head.sha"] = ""

#: name -> (portal answers, run)
CASES: dict[str, tuple[dict[str, list[Any]], Callable[[Path, Portal], dict[str, Any]]]] = {
    "gitlab-mr-pass": ({}, _gitlab()),
    "gitlab-mr-fail": ({"gate": [FAILING]}, _gitlab()),
    "gitlab-mr-fail-advisory": ({"gate": [FAILING]}, _gitlab(TRUSTEDOSS_FAIL_ON_GATE="false")),
    "gitlab-push-pass": ({}, _gitlab(CI_PIPELINE_SOURCE="push")),
    "gitlab-container": (
        {},
        _gitlab(TRUSTEDOSS_SCAN_KIND="container", TRUSTEDOSS_IMAGE_REF="registry.example/a:1"),
    ),
    "gitlab-attach-409": (
        {"trigger": [(409, '{"active_scan_id":"scan-0"}')]},
        _gitlab(),
    ),
    "gitlab-trigger-422": ({"trigger": [(422, '{"detail":"no"}')]}, _gitlab()),
    "jenkins-preflight": ({}, _jenkins("preflight")),
    "jenkins-trigger": ({}, _jenkins("trigger")),
    "jenkins-status": ({}, _jenkins("status")),
    "jenkins-gate-pass": ({}, _jenkins("gate")),
    "jenkins-gate-fail": ({"gate": [FAILING]}, _jenkins("gate")),
    "jenkins-comment": ({}, _jenkins("comment")),
    "action-pr-pass": ({}, _action()),
    "action-pr-fail": ({"gate": [FAILING]}, _action()),
    "action-pr-fail-advisory": ({"gate": [FAILING]}, _action({"fail-on-gate": "false"})),
    "action-push-pass": ({}, _action(github=PUSH)),
    "action-sarif": ({}, _action({"sarif-file": "out/scan.sarif"})),
    "action-trigger-422": ({"trigger": [(422, '{"detail":"no"}')]}, _action()),
}


def _have_tools() -> None:
    for tool in ("jq", "curl", "dash", "bash"):
        if not shutil.which(tool):
            pytest.skip(f"{tool} is required")


def _run(name: str, tmp: Path) -> dict[str, Any]:
    answers, go = CASES[name]
    with running_portal() as portal:
        portal.answers = {k: list(v) for k, v in answers.items()}
        return go(tmp, portal)


@pytest.mark.parametrize("name", sorted(CASES))
def test_default_mode_output_is_unchanged(name: str, tmp_path: Path) -> None:
    _have_tools()
    got = _run(name, tmp_path)

    if os.environ.get("BOMLENS_UPDATE_CI_GOLDEN") == "1":
        recorded = json.loads(GOLDEN.read_text()) if GOLDEN.exists() else {}
        recorded[name] = got
        GOLDEN.parent.mkdir(parents=True, exist_ok=True)
        GOLDEN.write_text(json.dumps(recorded, indent=1, sort_keys=True) + "\n")
        return

    expected = json.loads(GOLDEN.read_text())[name]
    assert got == expected


def test_every_recorded_case_is_still_run() -> None:
    assert sorted(json.loads(GOLDEN.read_text())) == sorted(CASES)
