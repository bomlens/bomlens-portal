# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Status mode and commit pinning in the GitLab template, the Jenkins example
and the scan action (stage 4, unit 4-12).

Status mode sends the commit the pipeline built to POST gate-verdicts, asks
again while the verdict is pending, and exits 0 when the commit status was
posted whatever the verdict. The default mode is covered byte for byte by
test_ci_default_mode_golden.py.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]  # PyYAML ships no stubs

from tests._ci_runs import (
    PR_HEAD_SHA,
    SHA,
    Portal,
    action_definition,
    read_outputs,
    read_template,
    run_action,
    run_gitlab,
    run_jenkins,
    running_portal,
    verdict,
)

STATUS = {"TRUSTEDOSS_GATE_MODE": "status"}


@pytest.fixture
def portal() -> Iterator[Portal]:
    for tool in ("jq", "curl", "dash", "bash"):
        if not shutil.which(tool):
            pytest.skip(f"{tool} is required")
    with running_portal() as stub:
        yield stub


def dotenv(run: Any) -> dict[str, str]:
    text = run.files["trustedoss.env"]
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def action_outputs(run: Any) -> dict[str, str]:
    loaded: dict[str, str] = json.loads(run.files["outputs"])
    return loaded


# ---------------------------------------------------------------------------
# GitLab: status mode
# ---------------------------------------------------------------------------


def test_gitlab_status_mode_sends_the_commit_and_passes_on_a_posted_failure(
    tmp_path: Path, portal: Portal
) -> None:
    portal.answers = {"verdict": [verdict(overall="fail", target_state="failure")]}

    run = run_gitlab(tmp_path, portal, **STATUS)

    assert run.code == 0, run.stdout + run.stderr
    assert portal.steps() == ["trigger", "status", "verdict", "comment"]
    assert portal.bodies("trigger")[0]["commit_sha"] == SHA
    assert portal.bodies("verdict") == [
        {"commit_sha": SHA, "scan_id": "scan-1", "pipeline_id": 11, "repository": "acme/app"}
    ]
    assert "posted the commit status: failure" in run.stdout
    found = dotenv(run)
    assert found["TRUSTEDOSS_GATE"] == "fail"
    assert found["TRUSTEDOSS_COMMIT_STATUS"] == "failure"
    assert found["TRUSTEDOSS_VERDICT_POSTED"] == "true"


def test_gitlab_status_mode_asks_again_while_pending(tmp_path: Path, portal: Portal) -> None:
    pending = verdict(overall="pending", target_state="pending", description="Waiting: sast")
    portal.answers = {"verdict": [pending, pending, verdict()]}

    run = run_gitlab(tmp_path, portal, **STATUS)

    assert run.code == 0, run.stdout + run.stderr
    assert portal.steps().count("verdict") == 3
    assert run.stdout.count("verdict pending: Waiting: sast") == 2


def test_gitlab_status_mode_stops_waiting_with_a_message(tmp_path: Path, portal: Portal) -> None:
    portal.defaults["verdict"] = verdict(overall="pending", target_state="pending")

    run = run_gitlab(tmp_path, portal, TRUSTEDOSS_VERDICT_TIMEOUT="0", **STATUS)

    assert run.code == 1
    assert "still waiting for a decided verdict after 0s (TRUSTEDOSS_VERDICT_TIMEOUT)" in run.stdout
    assert "The commit status is pending" in run.stdout
    # The MR comment still goes out before the job fails.
    assert portal.steps()[-1] == "comment"


def test_gitlab_status_mode_wait_is_bounded_in_time(tmp_path: Path, portal: Portal) -> None:
    portal.defaults["verdict"] = verdict(overall="pending", target_state="pending")

    run = run_gitlab(
        tmp_path, portal, TRUSTEDOSS_VERDICT_TIMEOUT="2", TRUSTEDOSS_POLL_INTERVAL="1", **STATUS
    )

    assert run.code == 1
    assert 1 <= portal.steps().count("verdict") <= 3


def test_gitlab_status_mode_fails_when_the_status_is_not_posted(
    tmp_path: Path, portal: Portal
) -> None:
    portal.answers = {
        "verdict": [verdict(posted=False, delivery_state="none", reason="no_connection")]
    }

    run = run_gitlab(tmp_path, portal, **STATUS)

    assert run.code == 1
    assert "did not post the commit status (reason: no_connection)" in run.stdout
    assert portal.steps()[-1] == "comment"
    assert dotenv(run)["TRUSTEDOSS_VERDICT_POSTED"] == "false"


@pytest.mark.parametrize(
    ("answers", "message"),
    [
        ([(404, "{}")], "GATE_VERDICTS_ENABLED is off"),
        (
            [(409, '{"type":"https://docs.trustedoss.io/errors/gate-verdict-project-archived"}')],
            "refused the verdict (HTTP 409)",
        ),
        ([(500, "{}")], "unexpected HTTP 500 from gate-verdicts"),
        ([(201, "<html>")], "body that is not a verdict"),
        ([verdict(target_state="queued")], "unexpected target_state"),
        ([(0, "")] * 3, "could not be reached 3x in a row"),
    ],
)
def test_gitlab_status_mode_fails_on_an_answer_it_cannot_use(
    answers: list[Any], message: str, tmp_path: Path, portal: Portal
) -> None:
    portal.answers = {"verdict": list(answers)}

    run = run_gitlab(tmp_path, portal, **STATUS)

    assert run.code == 1
    assert message in run.stdout
    assert "comment" not in portal.steps()


@pytest.mark.parametrize(
    "first",
    [
        (409, '{"type":"https://docs.trustedoss.io/errors/gate-verdict-verdict-busy"}'),
        (409, '{"type":"https://docs.trustedoss.io/errors/gate-verdict-evidence-changed"}'),
        (429, "{}", {"Retry-After": "0"}),
        (0, ""),
    ],
)
def test_gitlab_status_mode_retries_a_passing_refusal(
    first: Any, tmp_path: Path, portal: Portal
) -> None:
    portal.answers = {"verdict": [first, verdict()]}

    run = run_gitlab(tmp_path, portal, **STATUS)

    assert run.code == 0, run.stdout + run.stderr
    assert portal.steps().count("verdict") == 2


def test_gitlab_container_scan_is_not_pinned(tmp_path: Path, portal: Portal) -> None:
    run = run_gitlab(
        tmp_path,
        portal,
        TRUSTEDOSS_SCAN_KIND="container",
        TRUSTEDOSS_IMAGE_REF="registry.example/a:1",
        **STATUS,
    )

    assert run.code == 0, run.stdout + run.stderr
    assert "commit_sha" not in portal.bodies("trigger")[0]
    assert "scan_id" not in portal.bodies("verdict")[0]
    assert portal.bodies("verdict")[0]["commit_sha"] == SHA


def test_gitlab_pin_commit_in_exit_code_mode(tmp_path: Path, portal: Portal) -> None:
    run = run_gitlab(tmp_path, portal, TRUSTEDOSS_PIN_COMMIT="true")

    assert run.code == 0, run.stdout + run.stderr
    assert portal.bodies("trigger")[0]["commit_sha"] == SHA
    assert portal.steps() == ["trigger", "status", "gate", "comment"]


@pytest.mark.parametrize("pin", ["false", "", "TRUE", "1"])
def test_gitlab_only_true_pins(pin: str, tmp_path: Path, portal: Portal) -> None:
    run = run_gitlab(tmp_path, portal, TRUSTEDOSS_PIN_COMMIT=pin)

    assert run.code == 0, run.stdout + run.stderr
    assert "commit_sha" not in portal.bodies("trigger")[0]


def test_gitlab_pinned_422_names_the_switch(tmp_path: Path, portal: Portal) -> None:
    portal.answers = {"trigger": [(422, '{"detail":"Extra inputs are not permitted"}')]}

    run = run_gitlab(tmp_path, portal, **STATUS)

    assert run.code == 1
    assert "COMMIT_PINNED_SCANS_ENABLED refuses commit_sha" in run.stdout


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ({"TRUSTEDOSS_GATE_MODE": "Status"}, "TRUSTEDOSS_GATE_MODE must be exit_code or status"),
        ({"TRUSTEDOSS_GATE_MODE": "exit-code"}, "TRUSTEDOSS_GATE_MODE must be exit_code or status"),
        ({**STATUS, "CI_COMMIT_SHA": "abc123"}, "CI_COMMIT_SHA is not a full commit id"),
        ({**STATUS, "CI_COMMIT_SHA": "g" * 40}, "CI_COMMIT_SHA is not a full commit id"),
        ({**STATUS, "CI_COMMIT_SHA": ""}, "CI_COMMIT_SHA is not a full commit id"),
        ({**STATUS, "CI_COMMIT_SHA": "a" * 41}, "CI_COMMIT_SHA is not a full commit id"),
        (
            {"TRUSTEDOSS_PIN_COMMIT": "true", "CI_COMMIT_SHA": "a" * 39},
            "CI_COMMIT_SHA is not a full commit id",
        ),
        (
            {**STATUS, "TRUSTEDOSS_VERDICT_TIMEOUT": "10m"},
            "TRUSTEDOSS_VERDICT_TIMEOUT must be a number",
        ),
        (
            {**STATUS, "TRUSTEDOSS_VERDICT_TIMEOUT": "-1"},
            "TRUSTEDOSS_VERDICT_TIMEOUT must be a number",
        ),
    ],
)
def test_gitlab_refuses_a_bad_value_before_any_request(
    values: dict[str, str], message: str, tmp_path: Path, portal: Portal
) -> None:
    run = run_gitlab(tmp_path, portal, **values)

    assert run.code == 1
    assert message in run.stdout
    assert portal.requests == []


def test_gitlab_accepts_a_64_character_commit(tmp_path: Path, portal: Portal) -> None:
    long_sha = "A" * 64

    run = run_gitlab(tmp_path, portal, CI_COMMIT_SHA=long_sha, **STATUS)

    assert run.code == 0, run.stdout + run.stderr
    assert portal.bodies("verdict")[0]["commit_sha"] == long_sha


def test_gitlab_status_mode_leaves_out_a_pipeline_id_that_is_not_a_number(
    tmp_path: Path, portal: Portal
) -> None:
    run = run_gitlab(tmp_path, portal, CI_PIPELINE_ID="11; echo x", **STATUS)

    assert run.code == 0, run.stdout + run.stderr
    assert "pipeline_id" not in portal.bodies("verdict")[0]


def test_gitlab_mode_is_not_a_job_variable() -> None:
    """A job's `variables:` would override a top-level `variables:` entry."""
    job = yaml.safe_load(read_template("gitlab-ci.yml"))[".trustedoss-sca"]

    for name in ("TRUSTEDOSS_GATE_MODE", "TRUSTEDOSS_PIN_COMMIT", "TRUSTEDOSS_VERDICT_TIMEOUT"):
        assert name not in job["variables"]


# ---------------------------------------------------------------------------
# GitLab: the upload job's commit
# ---------------------------------------------------------------------------


def _upload_commit(tmp_path: Path, mode: str) -> str:
    """The commit_sha the upload job sends in a merged results pipeline."""
    from tests._sarif_templates import ci_environment, step_environment, stub_tools, upload_script

    work = tmp_path / f"mode-{mode}"
    work.mkdir()
    (work / "trustedoss-sarif").mkdir()
    (work / "trustedoss-sarif" / "sast.sarif").write_text("{}")
    tools, argv = stub_tools(work)
    env = ci_environment("gitlab", pull_request=True)
    env.update(tools)
    env.update(
        {
            "TRUSTEDOSS_API_URL": "http://127.0.0.1:9",
            "TRUSTEDOSS_PROJECT_ID": "p",
            "TRUSTEDOSS_API_KEY": "tos_a_b",
            "TRUSTEDOSS_UPLOAD_TIME_LIMIT": "5",
            "CI_MERGE_REQUEST_SOURCE_BRANCH_SHA": "c" * 40,
        }
    )
    if mode:
        env["TRUSTEDOSS_GATE_MODE"] = mode
    subprocess.run(
        ["sh", "-e", "-c", upload_script("gitlab")],
        cwd=work,
        env=step_environment(env),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    text = argv.read_text()
    return text.split("commit_sha=", 1)[1].split(" ", 1)[0]


def test_gitlab_upload_records_the_built_commit_in_status_mode(tmp_path: Path) -> None:
    assert _upload_commit(tmp_path, "status") == "a" * 40  # CI_COMMIT_SHA


@pytest.mark.parametrize("mode", ["", "exit_code"])
def test_gitlab_upload_commit_is_unchanged_in_exit_code_mode(mode: str, tmp_path: Path) -> None:
    assert _upload_commit(tmp_path, mode) == "c" * 40  # the source branch head


# ---------------------------------------------------------------------------
# Jenkins: pinning only
# ---------------------------------------------------------------------------


def test_jenkins_pins_git_commit(tmp_path: Path, portal: Portal) -> None:
    run = run_jenkins("trigger", tmp_path, portal, TRUSTEDOSS_PIN_COMMIT="true")

    assert run.code == 0, run.stderr
    assert portal.bodies("trigger")[0]["commit_sha"] == SHA


def test_jenkins_does_not_pin_a_container_scan(tmp_path: Path, portal: Portal) -> None:
    run = run_jenkins(
        "trigger", tmp_path, portal, TRUSTEDOSS_PIN_COMMIT="true", TRUSTEDOSS_SCAN_KIND="container"
    )

    assert run.code == 0, run.stderr
    assert "commit_sha" not in portal.bodies("trigger")[0]


@pytest.mark.parametrize("commit", ["", "abc", "$(touch pwned)" + "a" * 26, "a" * 63])
def test_jenkins_refuses_a_commit_that_is_not_a_full_id(
    commit: str, tmp_path: Path, portal: Portal
) -> None:
    run = run_jenkins("trigger", tmp_path, portal, TRUSTEDOSS_PIN_COMMIT="true", GIT_COMMIT=commit)

    assert run.code == 1
    assert "GIT_COMMIT is not a full commit id" in run.stderr
    assert portal.requests == []
    assert not (tmp_path / "work" / "pwned").exists()


def test_jenkins_pinned_422_names_the_switch(tmp_path: Path, portal: Portal) -> None:
    portal.answers = {"trigger": [(422, "{}")]}

    run = run_jenkins("trigger", tmp_path, portal, TRUSTEDOSS_PIN_COMMIT="true")

    assert run.code == 1
    assert "COMMIT_PINNED_SCANS_ENABLED refuses commit_sha" in run.stderr


def test_jenkins_has_no_status_mode() -> None:
    assert "GATE_MODE" not in read_template("Jenkinsfile.example")
    assert "gate-verdicts" not in read_template("Jenkinsfile.example")


# ---------------------------------------------------------------------------
# The action
# ---------------------------------------------------------------------------

ACTION_STATUS = {"gate-mode": "status"}


def test_action_status_mode_posts_on_the_pull_request_head(tmp_path: Path, portal: Portal) -> None:
    checks = [{"check_type": "sca", "result": "fail"}]
    portal.answers = {"verdict": [verdict(overall="fail", target_state="failure", checks=checks)]}

    run, ran = run_action(tmp_path, portal, inputs=ACTION_STATUS)

    assert run.code == 0, run.stdout + run.stderr
    assert "Evaluate build gate" not in ran
    assert ran[-1] == "Apply commit status result"
    assert portal.steps() == ["trigger", "status", "verdict", "comment"]
    assert portal.bodies("trigger")[0]["commit_sha"] == PR_HEAD_SHA
    assert portal.bodies("verdict") == [
        {"commit_sha": PR_HEAD_SHA, "scan_id": "scan-1", "repository": "acme/app"}
    ]
    outputs = action_outputs(run)
    assert outputs["gate"] == "fail"
    assert outputs["commit-status"] == "failure"
    assert outputs["status-posted"] == "true"
    assert json.loads(outputs["checks"]) == checks
    assert "BomLens Portal commit status" in run.files["summary"]


def test_action_status_mode_on_a_push_uses_the_pushed_commit(
    tmp_path: Path, portal: Portal
) -> None:
    push = {
        "event_name": "push",
        "ref": "refs/heads/main",
        "sha": SHA,
        "event.pull_request.number": "",
        "event.pull_request.head.sha": "",
    }

    run, _ = run_action(tmp_path, portal, inputs=ACTION_STATUS, github=push)

    assert run.code == 0, run.stdout + run.stderr
    assert portal.bodies("verdict")[0]["commit_sha"] == SHA


def test_action_commit_sha_input_wins(tmp_path: Path, portal: Portal) -> None:
    chosen = "b" * 40

    run, _ = run_action(tmp_path, portal, inputs={**ACTION_STATUS, "commit-sha": chosen})

    assert run.code == 0, run.stdout + run.stderr
    assert portal.bodies("trigger")[0]["commit_sha"] == chosen
    assert portal.bodies("verdict")[0]["commit_sha"] == chosen


def test_action_container_scan_is_not_pinned(tmp_path: Path, portal: Portal) -> None:
    run, _ = run_action(
        tmp_path,
        portal,
        inputs={**ACTION_STATUS, "scan-kind": "container", "image-ref": "ghcr.io/acme/a:1"},
    )

    assert run.code == 0, run.stdout + run.stderr
    assert "commit_sha" not in portal.bodies("trigger")[0]
    assert "scan_id" not in portal.bodies("verdict")[0]
    assert portal.bodies("verdict")[0]["commit_sha"] == PR_HEAD_SHA


def test_action_pin_commit_in_exit_code_mode(tmp_path: Path, portal: Portal) -> None:
    run, ran = run_action(tmp_path, portal, inputs={"pin-commit": "true"})

    assert run.code == 0, run.stdout + run.stderr
    assert portal.bodies("trigger")[0]["commit_sha"] == PR_HEAD_SHA
    assert "Evaluate build gate" in ran
    assert "verdict" not in portal.steps()


def test_action_status_mode_asks_again_while_pending(tmp_path: Path, portal: Portal) -> None:
    pending = verdict(overall="pending", target_state="pending")
    portal.answers = {"verdict": [pending, verdict()]}

    run, _ = run_action(tmp_path, portal, inputs=ACTION_STATUS)

    assert run.code == 0, run.stdout + run.stderr
    assert portal.steps().count("verdict") == 2


def test_action_status_mode_stops_waiting_with_a_message(tmp_path: Path, portal: Portal) -> None:
    portal.defaults["verdict"] = verdict(overall="pending", target_state="pending")

    run, ran = run_action(
        tmp_path, portal, inputs={**ACTION_STATUS, "verdict-timeout-seconds": "0"}
    )

    assert run.code == 1
    assert "Still waiting for a decided verdict after 0s (verdict-timeout-seconds)" in run.stdout
    assert ran[-2:] == ["Post SCA report to PR", "Apply commit status result"]
    assert action_outputs(run)["commit-status"] == "pending"


def test_action_status_mode_fails_when_the_status_is_not_posted(
    tmp_path: Path, portal: Portal
) -> None:
    portal.answers = {"verdict": [verdict(posted=False, reason="host_unauthorized")]}

    run, ran = run_action(tmp_path, portal, inputs=ACTION_STATUS)

    assert run.code == 1
    assert "did not post the commit status (reason: host_unauthorized)" in run.stdout
    assert ran[-1] == "Apply commit status result"
    assert action_outputs(run)["status-posted"] == "false"


@pytest.mark.parametrize(
    ("answers", "message"),
    [
        ([(404, "{}")], "GATE_VERDICTS_ENABLED is off"),
        ([(0, "")] * 3, "could not be reached 3x in a row"),
        ([(409, "{}")], "refused the verdict (HTTP 409)"),
    ],
)
def test_action_status_mode_fails_on_an_answer_it_cannot_use(
    answers: list[Any], message: str, tmp_path: Path, portal: Portal
) -> None:
    portal.answers = {"verdict": list(answers)}

    run, ran = run_action(tmp_path, portal, inputs=ACTION_STATUS)

    assert run.code == 1
    assert message in run.stdout
    assert ran[-1] == "Post gate verdict"


@pytest.mark.parametrize(
    ("inputs", "message"),
    [
        ({"gate-mode": "exit_code"}, "gate-mode must be exit-code or status"),
        ({"gate-mode": "STATUS"}, "gate-mode must be exit-code or status"),
        ({**ACTION_STATUS, "commit-sha": "abc"}, "commit-sha is not a full commit id"),
        ({**ACTION_STATUS, "commit-sha": "a" * 40 + "\n"}, "commit-sha is not a full commit id"),
        ({"pin-commit": "true", "commit-sha": "z" * 40}, "commit-sha is not a full commit id"),
        ({**ACTION_STATUS, "verdict-timeout-seconds": "1h"}, "verdict-timeout-seconds must be"),
    ],
)
def test_action_refuses_a_bad_value_before_any_request(
    inputs: dict[str, str], message: str, tmp_path: Path, portal: Portal
) -> None:
    run, _ = run_action(tmp_path, portal, inputs=inputs)

    assert run.code == 1
    assert message in run.stdout
    assert portal.requests == []


# ---------------------------------------------------------------------------
# Files and values a job does not control (the GHSA-v2cq class)
# ---------------------------------------------------------------------------

PLANTED_DOTENV = [
    "exit 0\n",
    "TRUSTEDOSS_GATE_MODE=exit_code\nTRUSTEDOSS_VERDICT_POSTED=true\nTRUSTEDOSS_VERDICT_DONE=true\n",
    "echo placed-file-ran\n",
]


@pytest.mark.parametrize("placed", PLANTED_DOTENV)
def test_gitlab_status_mode_ignores_a_dotenv_file_in_the_folder(
    placed: str, tmp_path: Path, portal: Portal
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    (work / "trustedoss.env").write_text(placed)
    portal.answers = {"verdict": [verdict(posted=False, reason="no_connection")]}

    run = run_gitlab(tmp_path, portal, **STATUS)

    assert run.code == 1, run.stdout
    assert "placed-file-ran" not in run.stdout + run.stderr
    assert placed not in run.files["trustedoss.env"]


def _plant_tools(directory: Path) -> None:
    """Executables and a curl config a branch could commit to the repository."""
    directory.mkdir(parents=True, exist_ok=True)
    for name in ("curl", "jq", "date", "sleep", "sh"):
        tool = directory / name
        tool.write_text("#!/bin/sh\necho planted-tool-ran\ntouch planted-tool-ran\nexit 0\n")
        tool.chmod(0o755)
    (directory / ".curlrc").write_text('url = "http://127.0.0.1:9/planted"\n')
    (directory / "_curlrc").write_text('url = "http://127.0.0.1:9/planted"\n')


def test_gitlab_planted_tools_in_the_folder_are_not_run(tmp_path: Path, portal: Portal) -> None:
    _plant_tools(tmp_path / "work")
    portal.answers = {"verdict": [verdict(overall="fail", target_state="failure")]}

    run = run_gitlab(tmp_path, portal, **STATUS)

    assert run.code == 0, run.stdout + run.stderr
    assert "planted-tool-ran" not in run.stdout + run.stderr
    assert portal.steps() == ["trigger", "status", "verdict", "comment"]


def test_action_planted_tools_in_the_folder_are_not_run(tmp_path: Path, portal: Portal) -> None:
    _plant_tools(tmp_path / "work")

    run, _ = run_action(tmp_path, portal, inputs=ACTION_STATUS)

    assert run.code == 0, run.stdout + run.stderr
    assert "planted-tool-ran" not in run.stdout + run.stderr
    assert portal.steps() == ["trigger", "status", "verdict", "comment"]


HOSTILE = '"; touch pwned; echo "\n$(touch pwned)`touch pwned`\\'


def test_gitlab_ci_values_reach_the_body_as_plain_text(tmp_path: Path, portal: Portal) -> None:
    run = run_gitlab(tmp_path, portal, CI_PROJECT_PATH=HOSTILE, **STATUS)

    assert run.code == 0, run.stdout + run.stderr
    assert portal.bodies("verdict")[0]["repository"] == HOSTILE
    assert not (tmp_path / "work" / "pwned").exists()


def test_action_repository_reaches_the_body_as_plain_text(tmp_path: Path, portal: Portal) -> None:
    run, _ = run_action(tmp_path, portal, inputs=ACTION_STATUS, github={"repository": HOSTILE})

    assert run.code == 0, run.stdout + run.stderr
    assert portal.bodies("verdict")[0]["repository"] == HOSTILE
    assert not (tmp_path / "work" / "pwned").exists()


@pytest.mark.parametrize("commit", [HOSTILE, "$(touch pwned)", "a" * 40 + "$(touch pwned)"])
def test_a_hostile_commit_value_is_refused(commit: str, tmp_path: Path, portal: Portal) -> None:
    gitlab = run_gitlab(tmp_path / "g", portal, CI_COMMIT_SHA=commit, **STATUS)
    action, _ = run_action(tmp_path / "a", portal, inputs={**ACTION_STATUS, "commit-sha": commit})

    assert gitlab.code == 1
    assert action.code == 1
    assert portal.requests == []
    assert not list(tmp_path.rglob("pwned"))


def test_a_portal_answer_cannot_add_outputs_or_dotenv_lines(tmp_path: Path, portal: Portal) -> None:
    sneaky = verdict(
        posted=False,
        reason="no_connection\nstatus_posted=true",
        description="x\nstatus_posted=true\nTRUSTEDOSS_VERDICT_POSTED=true\n$(touch pwned)",
        overall="pass\nTRUSTEDOSS_GATE=pass",
        target_state="success",
    )
    portal.answers = {"verdict": [sneaky, sneaky]}

    gitlab = run_gitlab(tmp_path / "g", portal, **STATUS)
    action, _ = run_action(tmp_path / "a", portal, inputs=ACTION_STATUS)

    assert gitlab.code == 1
    assert action.code == 1
    found = dotenv(gitlab)
    assert found["TRUSTEDOSS_VERDICT_POSTED"] == "false"
    assert found["TRUSTEDOSS_GATE"] == ""
    assert gitlab.files["trustedoss.env"].count("TRUSTEDOSS_VERDICT_POSTED") == 1
    assert action_outputs(action)["status-posted"] == "false"
    # A reason is a code word; anything else in it is dropped before it is shown.
    assert "(reason: no_connectionstatus_postedtrue)" in gitlab.stdout
    assert "(reason: no_connectionstatus_postedtrue)" in action.stdout
    raw = read_outputs(
        next(p for p in (tmp_path / "a" / "outputs").iterdir() if "status_posted" in p.read_text())
    )
    assert list(raw).count("status_posted") == 1
    assert not list(tmp_path.rglob("pwned"))


def test_action_steps_take_values_through_env_only() -> None:
    """An expression inside `run:` is pasted into the script before the shell
    reads it, so a value would become code. Every value goes through `env:`."""
    for step in action_definition()["runs"]["steps"]:
        assert "${{" not in step["run"], step["name"]


@pytest.mark.parametrize("posted", ["true", 1, None])
def test_only_a_json_true_counts_as_posted(posted: Any, tmp_path: Path, portal: Portal) -> None:
    portal.defaults["verdict"] = verdict(posted=posted)

    gitlab = run_gitlab(tmp_path / "g", portal, **STATUS)
    action, _ = run_action(tmp_path / "a", portal, inputs=ACTION_STATUS)

    assert gitlab.code == 1
    assert action.code == 1
    assert "did not post the commit status" in gitlab.stdout
    assert "did not post the commit status" in action.stdout


def test_action_status_mode_wait_is_bounded_in_time(tmp_path: Path, portal: Portal) -> None:
    portal.defaults["verdict"] = verdict(overall="pending", target_state="pending")

    run, _ = run_action(
        tmp_path,
        portal,
        inputs={**ACTION_STATUS, "verdict-timeout-seconds": "2", "poll-interval-seconds": "1"},
    )

    assert run.code == 1
    assert 1 <= portal.steps().count("verdict") <= 3
