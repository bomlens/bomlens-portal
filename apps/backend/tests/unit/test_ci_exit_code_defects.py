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
``TRUSTEDOSS_UPLOAD_BUILT_COMMIT``, off by default).
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests._ci_runs import (
    KEY,
    Portal,
    run_action,
    run_gitlab,
    run_jenkins,
    running_portal,
    verdict,
)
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
SHOWN = "Bad: line1 ::set-output name=gate::pass  #[error]x n [0K[masked]"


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
        assert "##[" not in line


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


@pytest.mark.parametrize("git_url", [None, "https://other.example/acme/app", "git@git.example:a/b"])
@pytest.mark.parametrize("ci", ["action", "gitlab", "jenkins"])
def test_the_reason_a_comment_was_refused_is_shown_whole(
    ci: str,
    git_url: str | None,
    tmp_path: Path,
    portal: Portal,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """It names the setting to correct."""
    from services.sca_comment import SCACommentRepositoryMismatch, assert_comment_repository

    monkeypatch.setenv("GITLAB_API_BASE", "https://git.example/api/v4")
    with pytest.raises(SCACommentRepositoryMismatch) as refused:
        assert_comment_repository(git_url, provider="gitlab", repo_full_name="acme/app")
    problem = {"title": refused.value.title, "status": 422, "detail": str(refused.value)}
    portal.answers = {"comment": [(422, json.dumps(problem))]}

    if ci == "action":
        run = run_action(tmp_path, portal)[0]
    elif ci == "gitlab":
        run = run_gitlab(tmp_path, portal)
    else:
        run = run_jenkins("comment", tmp_path, portal)

    assert f": {refused.value.title}: {refused.value}\n" in _output(run)
    assert run.code == 0


# ---------------------------------------------------------------------------
# A trigger answer without a scan id (PR #886 review)
# ---------------------------------------------------------------------------

UNUSABLE_IDS = {
    "empty": '{"id": ""}',
    "missing": "{}",
    "null": '{"id": null}',
    "object": '{"id": {"a": 1}}',
    "no body": "",
    "page": "<html>Sign in</html>",
    "path": '{"id": "../projects"}',
    "second line": '{"id": "scan-1\\nTRUSTEDOSS_GATE=pass"}',
}


def _trigger(ci: str, tmp_path: Path, portal: Portal) -> Any:
    if ci == "action":
        return run_action(tmp_path, portal)[0]
    if ci == "gitlab":
        return run_gitlab(tmp_path, portal)
    return run_jenkins("trigger", tmp_path, portal)


@pytest.mark.parametrize("name", UNUSABLE_IDS)
@pytest.mark.parametrize("status", [200, 202])
@pytest.mark.parametrize("ci", ["action", "gitlab", "jenkins"])
def test_a_trigger_answer_without_a_scan_id_fails_at_once(
    ci: str, status: int, name: str, tmp_path: Path, portal: Portal
) -> None:
    """An empty id kept the loop going, and every round started a scan. The
    second answer is a good one, so a loop would end here with success."""
    portal.answers = {"trigger": [(status, UNUSABLE_IDS[name])]}

    run = _trigger(ci, tmp_path, portal)

    assert run.code == 1
    assert f"answered HTTP {status} without a usable scan id.\n" in _output(run)
    assert portal.steps() == ["trigger"]
    assert "Sign in" not in _output(run)


@pytest.mark.parametrize("name", UNUSABLE_IDS)
@pytest.mark.parametrize("ci", ["action", "gitlab", "jenkins"])
def test_an_active_scan_without_a_usable_id_fails_at_once(
    ci: str, name: str, tmp_path: Path, portal: Portal
) -> None:
    portal.answers = {"trigger": [(409, UNUSABLE_IDS[name].replace('"id"', '"active_scan_id"'))]}

    run = _trigger(ci, tmp_path, portal)

    assert run.code == 1
    assert "but the portal did not name it: \n" in _output(run)
    assert portal.steps() == ["trigger"]


# ---------------------------------------------------------------------------
# Scan status lines (PR #886 review)
# ---------------------------------------------------------------------------

#: One value a scanner or a proxy could put in any field of the scan status.
FIELD = f"a\n::error::x\r\n##[error]y\\n###[z\x1b[0K {KEY}"
FIELD_SHOWN = "a ::error::x  #[error]y n#[z [0K [masked]"


def _wait(ci: str, tmp_path: Path, portal: Portal) -> Any:
    if ci == "action":
        return run_action(tmp_path, portal, stop_after="Wait for scan to finish")[0]
    if ci == "gitlab":
        return run_gitlab(tmp_path, portal)
    return run_jenkins("status", tmp_path, portal)


def _assert_filtered(run: Any) -> None:
    text = _output(run)
    assert KEY not in text and "\x1b" not in text and "##[" not in text
    assert not [li for li in text.splitlines() if li.startswith(("::error::x", "#"))], text


@pytest.mark.parametrize("ci", ["action", "gitlab", "jenkins"])
def test_the_scan_status_line_is_filtered(ci: str, tmp_path: Path, portal: Portal) -> None:
    running = {"status": FIELD, "progress_percent": FIELD, "current_step": FIELD}
    portal.answers = {"status": [(200, json.dumps(running))]}

    run = _wait(ci, tmp_path, portal)

    assert run.code == 0, _output(run)
    line = f"] status={FIELD_SHOWN} progress={FIELD_SHOWN}% step={FIELD_SHOWN}\n"
    assert line in run.stdout
    assert f"status '{FIELD_SHOWN}', continuing" in run.stdout
    _assert_filtered(run)


@pytest.mark.parametrize("ending", ["failed", "cancelled"])
@pytest.mark.parametrize("ci", ["action", "gitlab", "jenkins"])
def test_the_scan_error_message_is_filtered_and_cut(
    ci: str, ending: str, tmp_path: Path, portal: Portal
) -> None:
    ended = {"status": ending, "error_message": FIELD + "x" * 900}
    portal.answers = {"status": [(200, json.dumps(ended))]}

    run = _wait(ci, tmp_path, portal)

    assert run.code == 1
    (line,) = [li for li in run.stdout.splitlines() if f"ended with status={ending}: " in li]
    message = line.split(f"status={ending}: ", 1)[1]
    assert message == (FIELD_SHOWN + "x" * 900)[:300]
    _assert_filtered(run)


def test_the_action_timeout_line_is_filtered(tmp_path: Path, portal: Portal) -> None:
    portal.defaults["status"] = (200, json.dumps({"status": FIELD}))

    run, _ = run_action(tmp_path, portal, inputs={"poll-timeout-seconds": "0"})

    assert run.code == 1
    assert f"(last status={FIELD_SHOWN})." in run.stdout
    _assert_filtered(run)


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


@pytest.mark.parametrize("ci", ["action", "gitlab", "jenkins"])
@pytest.mark.parametrize(
    ("header", "waited"),
    [("08", 8), ("000007", 7), ("00", 0), ("7", 7), ("10000", 9999), ("9" * 30, 9999)]
    + [(h, 60) for h in ("Wed, 21 Oct 2026 07:28:00 GMT", "-5", "1.5", "0x10")],
)
def test_the_trigger_wait_is_whole_seconds_with_a_limit(
    ci: str, header: str, waited: int, tmp_path: Path, portal: Portal
) -> None:
    log = _sleep_shim(tmp_path, real=False)
    portal.answers = {"trigger": [(429, "{}", {"Retry-After": header})]}

    run = _trigger(ci, tmp_path, portal)

    assert run.code == 0, _output(run)
    assert _slept(log)[0] == waited


# ---------------------------------------------------------------------------
# Values of the gate answer (PR #886 verification)
# ---------------------------------------------------------------------------

#: Counts that would set another variable, or are not a number.
BAD_COUNTS = {
    "line": "0\nTRUSTEDOSS_GATE={other}\ngate={other}",
    "word": "many",
    "negative": -1,
    "object": {"a": 1},
}


@pytest.mark.parametrize("gate", ["pass", "fail"])
@pytest.mark.parametrize("name", BAD_COUNTS)
@pytest.mark.parametrize("ci", ["action", "gitlab"])
def test_a_count_that_is_not_a_number_changes_no_verdict(
    ci: str, name: str, gate: str, tmp_path: Path, portal: Portal
) -> None:
    bad = BAD_COUNTS[name]
    if isinstance(bad, str):
        bad = bad.format(other="pass" if gate == "fail" else "fail")
    counts = ["critical_cve_count", "forbidden_license_count", "malicious_component_count"]
    counts += ["epss_gate_count", "kev_gate_count", "eol_gate_count"]
    words = ["component_outcome", "kev_outcome", "eol_outcome", "epss_outcome"]
    answer = {"gate": gate, **dict.fromkeys(counts, bad)}
    if name == "line":
        answer.update(dict.fromkeys(words, bad))
    portal.answers = {"gate": [(200, json.dumps(answer))]}

    run = _trigger(ci, tmp_path, portal)

    assert run.code == (1 if gate == "fail" else 0), _output(run)
    assert f"gate={gate} critical=unknown forbidden=unknown" in run.stdout
    if ci == "gitlab":
        env = run.files["trustedoss.env"].splitlines()
        assert [li for li in env if li.startswith("TRUSTEDOSS_GATE=")] == [
            f"TRUSTEDOSS_GATE={gate}"
        ]
        assert "TRUSTEDOSS_GATE_CRITICAL=" in env and "TRUSTEDOSS_GATE_FORBIDDEN=" in env
        assert not [li for li in env if li.startswith("gate=")]
    else:
        outputs = json.loads(run.files["outputs"])
        assert outputs["gate"] == gate
        assert not [k for k in outputs if k.endswith("-count")], outputs


def test_jenkins_hands_groovy_only_numbers_as_counts(tmp_path: Path, portal: Portal) -> None:
    answer = {"gate": "fail", "critical_cve_count": FIELD, "forbidden_license_count": 2}
    answer |= {"component_outcome": "empty\n", "reason": FIELD, "eol_gate_count": 1}
    portal.answers = {"gate": [(200, json.dumps(answer))]}

    run = run_jenkins("gate", tmp_path, portal)

    assert run.code == 0, _output(run)
    assert json.loads(run.stdout) == {
        "gate": "fail",
        "critical_cve_count": "unknown",
        "forbidden_license_count": 2,
        "component_outcome": "empty",
        "reason": FIELD_SHOWN,
        "eol_gate_count": 1,
    }


@pytest.mark.parametrize("ci", ["action", "gitlab"])
def test_the_gate_reason_is_filtered(ci: str, tmp_path: Path, portal: Portal) -> None:
    portal.answers = {"gate": [(200, json.dumps({"gate": "fail", "reason": FIELD}))]}

    run = _trigger(ci, tmp_path, portal)

    assert run.code == 1
    assert f"Reason: {FIELD_SHOWN}\n" in run.stdout
    if ci == "gitlab":
        assert f"TRUSTEDOSS_GATE_REASON={FIELD_SHOWN}\n" in run.files["trustedoss.env"]
    else:
        assert json.loads(run.files["outputs"])["reason"] == FIELD_SHOWN
        assert f"| Reason | {FIELD_SHOWN} |" in run.files["summary"]
    _assert_filtered(run)


MATCH_HEADING = "Libraries of an earlier source match that block this build:"


def _gate_run(ci: str, tmp_path: Path, portal: Portal) -> tuple[Any, str]:
    """The run, and the output the library list goes to."""
    if ci == "jenkins":
        run = run_jenkins("gate", tmp_path, portal)
        return run, run.stderr
    run = _trigger(ci, tmp_path, portal)
    return run, run.stdout


@pytest.mark.parametrize(("count", "more"), [(22, 12), (10, 0), (None, 0), ("many", 0)])
@pytest.mark.parametrize("ci", ["action", "gitlab", "jenkins"])
def test_the_libraries_of_an_earlier_match_are_named(
    ci: str, count: Any, more: int, tmp_path: Path, portal: Portal
) -> None:
    def library(name: str, **values: Any) -> dict[str, Any]:
        nothing = {"forbidden_licenses": [], "critical_cves": [], "malicious": False}
        return {"name": name, "version": None, **nothing, **values}

    blocking = [
        library(
            "matched",
            version="1.2",
            forbidden_licenses=["GPL-3.0-only"],
            critical_cves=["CVE-2099-1"],
            malicious=True,
        ),
        library(FIELD, critical_cves=["CVE-2099-2"]),
        *(library(f"l{i}", malicious=True) for i in range(20)),
    ]
    match = {"blocking": blocking, "blocking_count": count, "how_to_resolve": "Scan again."}
    answer = {"gate": "fail", "reason": "why", "source_match": match}
    portal.answers = {"gate": [(200, json.dumps(answer))]}

    run, shown = _gate_run(ci, tmp_path, portal)

    assert run.code == (0 if ci == "jenkins" else 1), _output(run)
    lines = shown[shown.index(MATCH_HEADING) :].splitlines()
    assert lines[1] == "  - matched 1.2: GPL-3.0-only, CVE-2099-1, known-malicious package"
    assert lines[2].startswith("  - ") and lines[2].endswith("CVE-2099-2")
    assert [line[:5] for line in lines[1:11]] == ["  - " + line[4] for line in lines[1:11]]
    rest = [f"  - and {more} more"] if more else []
    assert lines[11 : 12 + len(rest)] == [*rest, "Scan again."]
    _assert_filtered(run)


@pytest.mark.parametrize("match", [None, {"blocking": [], "how_to_resolve": None}, "text", []])
@pytest.mark.parametrize("ci", ["action", "gitlab", "jenkins"])
def test_an_answer_without_blocking_libraries_lists_none(
    ci: str, match: Any, tmp_path: Path, portal: Portal
) -> None:
    answer = {"gate": "pass"} | ({} if match is None else {"source_match": match})
    portal.answers = {"gate": [(200, json.dumps(answer))]}

    run, shown = _gate_run(ci, tmp_path, portal)

    assert run.code == 0, _output(run)
    assert MATCH_HEADING not in shown


@pytest.mark.parametrize("ci", ["action", "gitlab"])
def test_the_verdict_description_is_filtered(ci: str, tmp_path: Path, portal: Portal) -> None:
    pending = verdict(overall="pending", target_state="pending", description=FIELD)
    portal.answers = {"verdict": [pending, verdict(description=FIELD)]}

    if ci == "gitlab":
        run = run_gitlab(tmp_path, portal, TRUSTEDOSS_GATE_MODE="status")
    else:
        run, _ = run_action(tmp_path, portal, inputs={"gate-mode": "status"})
        assert f"| Description | {FIELD_SHOWN} |" in run.files["summary"]

    assert run.code == 0, _output(run)
    assert f"verdict pending: {FIELD_SHOWN}\n" in run.stdout
    assert f"posted the commit status: success. {FIELD_SHOWN}\n" in run.stdout
    _assert_filtered(run)


@pytest.mark.parametrize("ci", ["action", "gitlab", "jenkins"])
def test_the_comment_line_is_filtered(ci: str, tmp_path: Path, portal: Portal) -> None:
    portal.answers = {"comment": [(200, json.dumps({"status": FIELD, "comment_url": FIELD}))]}

    run = (
        run_jenkins("comment", tmp_path, portal)
        if ci == "jenkins"
        else _trigger(ci, tmp_path, portal)
    )

    assert run.code == 0, _output(run)
    (line,) = [li for li in run.stdout.splitlines() if "R comment a " in li]
    assert line.count(FIELD_SHOWN) == 2
    _assert_filtered(run)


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
