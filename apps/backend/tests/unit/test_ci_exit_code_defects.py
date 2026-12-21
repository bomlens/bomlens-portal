# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Defects of the default (exit code) path fixed in unit 4-24, deferred from
4-12 because they change default output (the golden file records the new
lines, test_ci_default_mode_golden.py):

* an error body was printed as received: several lines, any of which a
  runner could read as a command, with whatever a proxy echoed back;
* the action put the API key on curl's command line (``-H``);
* a 429 without Retry-After ended the step under pipefail instead of
  waiting the default 60 seconds.

And the SARIF upload commit switch of exit code mode (behind
``TRUSTEDOSS_UPLOAD_BUILT_COMMIT``, the 0.32.0 default).
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests._ci_runs import KEY, Portal, run_action, run_gitlab, run_jenkins, running_portal
from tests.unit.test_ci_gate_mode import _sleep_shim, _slept, _upload_commit

#: A refusal whose detail carries a line a runner would read as a command,
#: a backslash-n that dash expands in echo, an escape character, and the API
#: key as a proxy that echoes request headers would send it.
EVIL = json.dumps(
    {
        "title": "Bad",
        "detail": f"line1\n::set-output name=gate::pass\r\n##[error]x\\n\x1b[0K{KEY}\n",
    }
)
SHOWN = "Bad: line1 ::set-output name=gate::pass  ##[error]x n [0K[masked]"


@pytest.fixture
def portal() -> Iterator[Portal]:
    for tool in ("jq", "curl", "dash", "bash"):
        if not shutil.which(tool):
            pytest.skip(f"{tool} is required")
    with running_portal() as stub:
        yield stub


def _output(run: Any) -> str:
    return str(run.stdout) + str(run.stderr)


def assert_shown_on_one_line(run: Any) -> None:
    text = _output(run)
    assert SHOWN in text, text
    assert KEY not in text
    for line in text.splitlines():
        assert not line.lstrip().startswith(("::set-output", "##[error]")), line


# ---------------------------------------------------------------------------
# Error bodies
# ---------------------------------------------------------------------------

#: (answers, the message the step prints before the body)
GITLAB_REFUSALS = {
    "trigger": ({"trigger": [(500, EVIL)]}, "from scan trigger: "),
    "trigger-409": ({"trigger": [(409, EVIL)]}, "did not name it: "),
    "status": ({"status": [(500, EVIL)] * 3}, "fetch failed 3x in a row: "),
    "status-203": ({"status": [(203, EVIL)]}, "HTTP 203 from scan status: "),
    "gate": ({"gate": [(500, EVIL)]}, "gate-result fetch failed: "),
    "gate-203": ({"gate": [(203, EVIL)]}, "HTTP 203 from gate-result: "),
    "comment": ({"comment": [(500, EVIL)]}, "MR-comment post failed: "),
    "comment-203": ({"comment": [(203, EVIL)]}, "HTTP 203 from post-pr-comment (continuing): "),
}


@pytest.mark.parametrize("case", sorted(GITLAB_REFUSALS))
def test_gitlab_shows_an_error_body_on_one_line(case: str, tmp_path: Path, portal: Portal) -> None:
    answers, before = GITLAB_REFUSALS[case]
    portal.answers = {k: list(v) for k, v in answers.items()}

    run = run_gitlab(tmp_path, portal)

    assert_shown_on_one_line(run)
    assert before + SHOWN + "\n" in run.stdout
    # The comment step is advisory.
    assert run.code == (0 if case.startswith("comment") else 1)


def test_gitlab_rate_limit_body_is_shown_on_one_line(tmp_path: Path, portal: Portal) -> None:
    _sleep_shim(tmp_path, real=False)
    portal.answers = {"trigger": [(429, EVIL, {"Retry-After": "0"})] * 4}

    run = run_gitlab(tmp_path, portal)

    assert run.code == 1
    assert f"still rate-limited after 4 attempts: {SHOWN}\n" in run.stdout
    assert_shown_on_one_line(run)


def test_gitlab_unknown_gate_value_shows_only_the_value(tmp_path: Path, portal: Portal) -> None:
    portal.answers = {"gate": [(200, json.dumps({"gate": "MAYBE\n::x", "detail": KEY}))]}

    run = run_gitlab(tmp_path, portal)

    assert run.code == 1
    assert "(expected pass or fail): x\n" in run.stdout
    assert KEY not in _output(run)


def test_a_body_that_is_not_a_problem_is_not_shown(tmp_path: Path, portal: Portal) -> None:
    portal.answers = {"trigger": [(502, f"<html>\n::warning::{KEY}\n</html>")]}

    run = run_gitlab(tmp_path, portal)

    assert run.code == 1
    assert "unexpected HTTP 502 from scan trigger: \n" in run.stdout
    assert KEY not in _output(run) and "::warning" not in _output(run)


ACTION_REFUSALS = {
    "trigger": ({"trigger": [(500, EVIL)]}, "from scan trigger: "),
    "trigger-409": ({"trigger": [(409, EVIL)]}, "did not name it: "),
    "status": ({"status": [(500, EVIL)] * 3}, "failed 3x in a row: "),
    "status-203": ({"status": [(203, EVIL)]}, "HTTP 203 from scan status: "),
    "gate": ({"gate": [(500, EVIL)]}, "/gate-result failed: "),
    "gate-203": ({"gate": [(203, EVIL)]}, "HTTP 203 from gate-result: "),
    "sarif": ({"sarif": [(500, EVIL)]}, "/gate-result/sarif failed: "),
    "sarif-203": ({"sarif": [(203, EVIL)]}, "HTTP 203 from gate-result/sarif: "),
    "comment": ({"comment": [(500, EVIL)]}, "post-pr-comment failed: "),
    "comment-203": ({"comment": [(203, EVIL)]}, "(advisory step, continuing): "),
}


@pytest.mark.parametrize("case", sorted(ACTION_REFUSALS))
def test_action_shows_an_error_body_on_one_line(case: str, tmp_path: Path, portal: Portal) -> None:
    answers, before = ACTION_REFUSALS[case]
    portal.answers = {k: list(v) for k, v in answers.items()}

    run, _ = run_action(tmp_path, portal, inputs={"sarif-file": "out/scan.sarif"})

    assert_shown_on_one_line(run)
    assert before + SHOWN + "\n" in run.stdout
    assert run.code == (0 if case.startswith("comment") else 1)


def test_action_does_not_print_a_body_that_is_not_sarif(tmp_path: Path, portal: Portal) -> None:
    portal.answers = {"sarif": [(200, json.dumps({"version": "1", "x": f"\n::warning::{KEY}"}))]}

    run, _ = run_action(tmp_path, portal, inputs={"sarif-file": "out/scan.sarif"})

    assert run.code == 1
    assert "is not a SARIF 2.1.0 run.\n" in run.stdout
    assert KEY not in _output(run) and "::warning::" + KEY not in run.stdout


JENKINS_REFUSALS = {
    "trigger": ("trigger", {"trigger": [(500, EVIL)]}, "from scan trigger: "),
    "status": ("status", {"status": [(203, EVIL)]}, "HTTP 203 from scan status: "),
    "gate": ("gate", {"gate": [(203, EVIL)]}, "HTTP 203 from gate-result: "),
    "comment": ("comment", {"comment": [(500, EVIL)]}, "(advisory, continuing): "),
    "comment-203": ("comment", {"comment": [(203, EVIL)]}, "post-pr-comment (continuing): "),
}


@pytest.mark.parametrize("case", sorted(JENKINS_REFUSALS))
def test_jenkins_shows_an_error_body_on_one_line(case: str, tmp_path: Path, portal: Portal) -> None:
    step, answers, before = JENKINS_REFUSALS[case]
    portal.answers = {k: list(v) for k, v in answers.items()}

    run = run_jenkins(step, tmp_path, portal)

    text = _output(run)
    assert before + SHOWN + "\n" in text, text
    assert KEY not in text
    assert run.code == (0 if case.startswith("comment") else 1)


# ---------------------------------------------------------------------------
# The key on the command line
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "inputs",
    [{}, {"sarif-file": "out/scan.sarif"}, {"gate-mode": "status"}],
    ids=["exit-code", "sarif", "status"],
)
def test_action_never_puts_the_key_on_a_command_line(
    inputs: dict[str, str], tmp_path: Path, portal: Portal
) -> None:
    run, ran = run_action(tmp_path, portal, inputs=inputs)

    assert run.code == 0, run.stdout + run.stderr
    assert "Post SCA report to PR" in ran
    assert run.calls and all(KEY not in call for call in run.calls)
    assert all(call.startswith("-q -K - ") for call in run.calls)
    # The portal still gets it, from stdin.
    assert {r.headers.get("Authorization") for r in portal.requests} == {f"Bearer {KEY}"}


def test_gitlab_never_puts_the_key_on_a_command_line(tmp_path: Path, portal: Portal) -> None:
    run = run_gitlab(tmp_path, portal)

    assert run.code == 0
    assert run.calls and all(KEY not in call for call in run.calls)


@pytest.mark.parametrize("key", ['tos_a"b', "tos_a\nurl = http://x", "tos a"])
def test_action_refuses_a_key_that_could_end_its_config_line(
    key: str, tmp_path: Path, portal: Portal
) -> None:
    run, _ = run_action(tmp_path, portal, inputs={"api-key": key})

    assert run.code == 1
    assert "api-key has unexpected characters" in run.stdout
    assert portal.requests == []


# ---------------------------------------------------------------------------
# 429 without Retry-After
# ---------------------------------------------------------------------------

NO_HEADER = (429, "{}", {"Retry-After": ""})


def test_gitlab_waits_the_default_on_a_429_without_retry_after(
    tmp_path: Path, portal: Portal
) -> None:
    log = _sleep_shim(tmp_path, real=False)
    portal.answers = {"trigger": [NO_HEADER]}

    run = run_gitlab(tmp_path, portal)

    assert run.code == 0, run.stdout + run.stderr
    assert portal.steps().count("trigger") == 2
    assert _slept(log)[0] == 60


def test_action_waits_the_default_on_a_429_without_retry_after(
    tmp_path: Path, portal: Portal
) -> None:
    log = _sleep_shim(tmp_path, real=False)
    portal.answers = {"trigger": [NO_HEADER]}

    run, _ = run_action(tmp_path, portal)

    assert run.code == 0, run.stdout + run.stderr
    assert portal.steps().count("trigger") == 2
    assert _slept(log)[0] == 60


def test_jenkins_waits_the_default_on_a_429_without_retry_after(
    tmp_path: Path, portal: Portal
) -> None:
    log = _sleep_shim(tmp_path, real=False)
    portal.answers = {"trigger": [NO_HEADER]}

    run = run_jenkins("trigger", tmp_path, portal)

    assert run.code == 0, run.stdout + run.stderr
    assert portal.steps().count("trigger") == 2
    assert _slept(log)[0] == 60


# ---------------------------------------------------------------------------
# SARIF upload commit in exit code mode
# ---------------------------------------------------------------------------


def test_gitlab_exit_code_upload_can_report_the_built_commit(tmp_path: Path) -> None:
    built = _upload_commit(tmp_path, "", TRUSTEDOSS_UPLOAD_BUILT_COMMIT="true")
    assert built == "a" * 40  # CI_COMMIT_SHA, as in status mode


@pytest.mark.parametrize("value", ["false", "", "yes", "TRUE"])
def test_gitlab_exit_code_upload_keeps_the_source_branch_commit(value: str, tmp_path: Path) -> None:
    kept = _upload_commit(tmp_path, "exit_code", TRUSTEDOSS_UPLOAD_BUILT_COMMIT=value)
    assert kept == "c" * 40
