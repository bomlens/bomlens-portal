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
import re
import shutil
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import pytest
import yaml  # type: ignore[import-untyped]  # PyYAML ships no stubs

from tests._ci_runs import (
    KEY,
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
from tests._sarif_templates import repo_root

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
        {
            "commit_sha": SHA,
            "scan_id": "scan-1",
            "pipeline_id": 11,
            "repository": "acme/app",
            "ref": "refs/heads/feature/x",
        }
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


PRIORITY_WAIT = "Waiting: sca 3 finding(s) waiting for a priority"


def test_a_priority_that_is_never_computed_does_not_hold_the_job(
    tmp_path: Path, portal: Portal
) -> None:
    """Unit 4-23: with the worker down nothing computes the priorities a gate
    waits for, so every answer is pending. The job ends by its own limit, not
    passing, and says what the gate waited for."""
    portal.defaults["verdict"] = verdict(
        overall="pending", target_state="pending", description=PRIORITY_WAIT
    )

    started = time.monotonic()
    run = run_gitlab(
        tmp_path, portal, TRUSTEDOSS_VERDICT_TIMEOUT="2", TRUSTEDOSS_POLL_INTERVAL="1", **STATUS
    )

    assert run.code == 1
    assert time.monotonic() - started < 60
    assert f"verdict pending: {PRIORITY_WAIT}" in run.stdout
    assert "still waiting for a decided verdict after 2s" in run.stdout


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
    # Named, because the pinned scan may not be the branch's current result.
    # With its commit: a portal that returns checks refuses the scan alone.
    assert _gate_query(portal) == [
        ("ref", "refs/heads/feature/x"),
        ("scan_id", "scan-1"),
        ("commit_sha", SHA),
    ]


def _gate_query(portal: Portal) -> list[tuple[str, str]]:
    (query,) = [r.query for r in portal.requests if r.step == "gate"]
    return parse_qsl(query)


@pytest.mark.parametrize(
    "values",
    [
        {},
        {"TRUSTEDOSS_PIN_COMMIT": "false"},
        # A container scan has no commit to pin.
        {
            "TRUSTEDOSS_PIN_COMMIT": "true",
            "TRUSTEDOSS_SCAN_KIND": "container",
            "TRUSTEDOSS_IMAGE_REF": "registry.example/a:1",
        },
    ],
)
def test_gitlab_names_no_scan_without_a_pin(
    values: dict[str, str], tmp_path: Path, portal: Portal
) -> None:
    run = run_gitlab(tmp_path, portal, **values)

    assert run.code == 0, run.stdout + run.stderr
    assert _gate_query(portal) == [("ref", "refs/heads/feature/x")]


FORK = {
    "CI_MERGE_REQUEST_IID": "7",
    "CI_MERGE_REQUEST_SOURCE_PROJECT_ID": "4",
    "CI_MERGE_REQUEST_PROJECT_ID": "3",
}


@pytest.mark.parametrize(
    ("values", "sent"),
    [
        ({"CI_COMMIT_REF_NAME": "main"}, "refs/heads/main"),
        ({"CI_COMMIT_REF_NAME": "v1.2.0", "CI_COMMIT_TAG": "v1.2.0"}, "refs/tags/v1.2.0"),
        (
            {"CI_MERGE_REQUEST_SOURCE_PROJECT_ID": "3", "CI_MERGE_REQUEST_PROJECT_ID": "3"},
            "refs/heads/feature/x",
        ),
        # A fork's branch is not one of this project.
        (FORK, "feature/x"),
        ({**FORK, "CI_COMMIT_REF_NAME": "refs/heads/main"}, "refs/merge-requests/7/head"),
        # The full name would be longer than the portal takes.
        ({"CI_COMMIT_REF_NAME": "f" * 250}, "f" * 250),
    ],
    ids=["branch", "tag", "merge-request", "fork", "fork-full-name", "long"],
)
def test_gitlab_sends_the_full_name_of_the_ref(
    values: dict[str, str], sent: str, tmp_path: Path, portal: Portal
) -> None:
    """To the scan, the gate and the verdict alike. The verdict names no other."""
    for mode in ("exit_code", "status"):
        run = run_gitlab(tmp_path, portal, TRUSTEDOSS_GATE_MODE=mode, **values)
        assert run.code == 0, run.stdout + run.stderr
    assert [body["metadata"]["ref"] for body in portal.bodies("trigger")] == [sent, sent]
    assert _gate_query(portal) == [("ref", sent)]
    in_verdict = None if values.items() >= FORK.items() or sent[0] == "f" else sent
    assert [body.get("ref") for body in portal.bodies("verdict")] == [in_verdict]


@pytest.mark.parametrize(
    ("github", "sent"),
    [
        ({}, "refs/heads/feature/x"),
        ({"event.pull_request.head.repo.full_name": "someone/app"}, "refs/pull/7/head"),
        # The fork was deleted.
        ({"event.pull_request.head.repo.full_name": ""}, "refs/pull/7/head"),
        # Names the portal cannot group scans by, and one that only looks like them.
        ({"event.pull_request.head.ref": "fix/#12"}, "refs/pull/7/head"),
        ({"event.pull_request.head.ref": "\ud55c\uae00"}, "refs/pull/7/head"),
        ({"event.pull_request.head.ref": "f" * 245}, "refs/pull/7/head"),
        ({"event.pull_request.head.ref": "f" * 244}, "refs/heads/" + "f" * 244),
        ({"event.pull_request.head.ref": "refs/heads/main"}, "refs/heads/refs/heads/main"),
        ({"event_name": "pull_request_target", "ref": "refs/heads/main"}, "refs/heads/feature/x"),
        (
            {
                "event_name": "push",
                "ref": "refs/tags/v1",
                "event.pull_request.number": "",
                "event.pull_request.head.ref": "",
                "event.pull_request.head.repo.full_name": "",
            },
            "refs/tags/v1",
        ),
    ],
)
def test_the_action_sends_the_branch_of_a_pull_request(
    github: dict[str, str], sent: str, tmp_path: Path, portal: Portal
) -> None:
    """To the scan, the gate and the verdict alike."""
    for mode in ("exit-code", "status"):
        run, _ = run_action(tmp_path, portal, inputs={"gate-mode": mode}, github=github)
        assert run.code == 0, run.stdout + run.stderr
    assert [body["metadata"]["ref"] for body in portal.bodies("trigger")] == [sent, sent]
    assert _gate_query(portal) == [("ref", sent)]
    assert [body.get("ref") for body in portal.bodies("verdict")] == [sent]


#: What a portal that does not know ``ref`` answers.
NO_REF: Any = (422, json.dumps({"title": "Invalid Request", "detail": "invalid field(s): ref"}))


@pytest.mark.parametrize("client", ["gitlab", "action"])
def test_a_portal_that_does_not_know_the_ref_is_asked_without_it(
    client: str, tmp_path: Path, portal: Portal
) -> None:
    def run() -> Any:
        if client == "gitlab":
            return run_gitlab(tmp_path, portal, **STATUS)
        return run_action(tmp_path, portal, inputs=ACTION_STATUS)[0]

    portal.answers = {"verdict": [NO_REF, verdict()]}
    assert run().code == 0
    first, second = portal.bodies("verdict")
    assert first.pop("ref").startswith("refs/")
    assert first == second

    # Once, and only for that.
    other: Any = (NO_REF[0], NO_REF[1].replace("ref", "scan_id"))
    for answers, asked in (([NO_REF, NO_REF, verdict()], 2), ([other, verdict()], 1)):
        before = len(portal.bodies("verdict"))
        portal.answers = {"verdict": answers}
        assert run().code == 1
        assert len(portal.bodies("verdict")) - before == asked


@pytest.mark.parametrize(
    ("event", "values", "sent"),
    [
        ("merged_result", {"TRUSTEDOSS_PIN_COMMIT": "true"}, "merged_result"),
        ("merge_train", {"TRUSTEDOSS_PIN_COMMIT": "true"}, "merge_train"),
        ("merged_result", {"TRUSTEDOSS_GATE_MODE": "status"}, "merged_result"),
        ("detached", {"TRUSTEDOSS_PIN_COMMIT": "true"}, None),
        # Nothing is pinned, so the request stays as it was.
        ("merged_result", {}, None),
    ],
)
def test_gitlab_says_when_the_commit_is_a_merged_result(
    event: str, values: dict[str, str], sent: str | None, tmp_path: Path, portal: Portal
) -> None:
    run = run_gitlab(tmp_path, portal, CI_MERGE_REQUEST_EVENT_TYPE=event, **values)

    assert run.code == 0, run.stdout + run.stderr
    metadata = portal.bodies("trigger")[0]["metadata"]
    assert metadata.get("merge_request_event_type") == sent
    if sent and "TRUSTEDOSS_PIN_COMMIT" in values:
        assert ("scan_id", "scan-1") in _gate_query(portal)


def test_gitlab_pinned_gate_stops_when_the_scan_is_gone(tmp_path: Path, portal: Portal) -> None:
    portal.answers = {"gate": [(404, '{"title":"Scan Snapshot Not Found"}')]}

    run = run_gitlab(tmp_path, portal, TRUSTEDOSS_PIN_COMMIT="true")

    assert run.code == 1
    assert "gate-result fetch failed: Scan Snapshot Not Found" in run.stdout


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


def _upload_commit(tmp_path: Path, mode: str, **extra: str) -> str:
    """The commit_sha the upload job sends in a merged results pipeline."""
    from tests._sarif_templates import ci_environment, step_environment, stub_tools, upload_script

    work = tmp_path / f"mode-{mode}-{len(extra)}"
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
    env.update(extra)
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


def _queries(portal: Portal, step: str) -> list[list[tuple[str, str]]]:
    return [parse_qsl(r.query) for r in portal.requests if r.step == step]


PULL_REF = ("ref", "refs/pull/7/merge")
BRANCH_REF = ("ref", "refs/heads/feature/x")


@pytest.mark.parametrize(
    ("values", "query"),
    [
        # Named, because the pinned scan may not be the ref's current result.
        # With its commit: a portal that returns checks refuses the scan alone.
        (
            {"TRUSTEDOSS_PIN_COMMIT": "true"},
            [PULL_REF, ("scan_id", "scan-1"), ("commit_sha", SHA)],
        ),
        ({}, [PULL_REF]),
        ({"TRUSTEDOSS_PIN_COMMIT": "false"}, [PULL_REF]),
        ({"TRUSTEDOSS_PIN_COMMIT": "TRUE"}, [PULL_REF]),
        # A container scan has no commit to pin.
        ({"TRUSTEDOSS_PIN_COMMIT": "true", "TRUSTEDOSS_SCAN_KIND": "container"}, [PULL_REF]),
    ],
)
def test_jenkins_names_the_scan_only_with_a_pin(
    values: dict[str, str], query: list[tuple[str, str]], tmp_path: Path, portal: Portal
) -> None:
    run = run_jenkins("gate", tmp_path, portal, **values)

    assert run.code == 0, run.stderr
    assert _queries(portal, "gate") == [query]


@pytest.mark.parametrize("status", [404, 422])
def test_jenkins_pinned_gate_fails_with_the_portals_reason(
    status: int, tmp_path: Path, portal: Portal
) -> None:
    """The status is read after curl failed, so the job still has to stop."""
    portal.answers = {"gate": [(status, '{"title":"Scan refused","detail":"A newer one ended."}')]}

    run = run_jenkins("gate", tmp_path, portal, TRUSTEDOSS_PIN_COMMIT="true")

    assert run.code == 1
    assert run.stdout == ""
    assert f"unexpected HTTP {status} from gate-result: Scan refused: A newer one ended." in (
        run.stderr
    )


def test_jenkins_gate_fails_when_the_portal_does_not_answer(tmp_path: Path, portal: Portal) -> None:
    run = run_jenkins("gate", tmp_path, portal, TRUSTEDOSS_API_URL="http://127.0.0.1:1")

    assert run.code == 1
    assert run.stdout == ""
    assert "from gate-result" in run.stderr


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
        {
            "commit_sha": PR_HEAD_SHA,
            "scan_id": "scan-1",
            "repository": "acme/app",
            "ref": "refs/heads/feature/x",
        }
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
    assert portal.bodies("verdict")[0]["ref"] == "refs/heads/main"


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


@pytest.mark.parametrize(
    ("inputs", "query"),
    [
        # Named, because the pinned scan may not be the ref's current result.
        (
            {"pin-commit": "true"},
            [BRANCH_REF, ("scan_id", "scan-1"), ("commit_sha", PR_HEAD_SHA)],
        ),
        ({}, [BRANCH_REF]),
        ({"pin-commit": "false"}, [BRANCH_REF]),
        # A container scan has no commit to pin.
        (
            {"pin-commit": "true", "scan-kind": "container", "image-ref": "ghcr.io/acme/a:1"},
            [BRANCH_REF],
        ),
    ],
)
def test_action_names_the_scan_only_with_a_pin(
    inputs: dict[str, str], query: list[tuple[str, str]], tmp_path: Path, portal: Portal
) -> None:
    """The SARIF file describes the scan the verdict is about."""
    run, _ = run_action(tmp_path, portal, inputs={**inputs, "sarif-file": "out.sarif"})

    assert run.code == 0, run.stdout + run.stderr
    assert _queries(portal, "gate") == [query]
    assert _queries(portal, "sarif") == [[p for p in query if p[0] != "commit_sha"]]


def test_action_pinned_gate_stops_when_the_scan_is_gone(tmp_path: Path, portal: Portal) -> None:
    portal.answers = {"gate": [(404, '{"title":"Scan Snapshot Not Found"}')]}

    run, _ = run_action(tmp_path, portal, inputs={"pin-commit": "true"})

    assert run.code == 1
    assert "Scan Snapshot Not Found" in run.stdout


def test_action_pin_against_a_portal_that_cannot_pin_stops_at_the_trigger(
    tmp_path: Path, portal: Portal
) -> None:
    """Such a portal may not know ``scan_id`` either: it is never asked."""
    portal.answers = {"trigger": [(422, '{"detail":"Extra inputs are not permitted"}')]}

    run, _ = run_action(tmp_path, portal, inputs={"pin-commit": "true"})

    assert run.code == 1
    assert "COMMIT_PINNED_SCANS_ENABLED refuses commit_sha" in run.stdout
    assert portal.steps() == ["trigger"]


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


# ---------------------------------------------------------------------------
# Review fixes of PR #875: the wait loop, refusal bodies and the key
# ---------------------------------------------------------------------------


def _hostile_number(tmp_path: Path) -> str:
    return f"a[$(touch {tmp_path}/pwned)]"


@pytest.mark.parametrize("name", ["TRUSTEDOSS_POLL_INTERVAL", "TRUSTEDOSS_VERDICT_TIMEOUT"])
def test_gitlab_refuses_a_wait_value_shell_arithmetic_would_run(
    name: str, tmp_path: Path, portal: Portal
) -> None:
    portal.defaults["verdict"] = verdict(overall="pending", target_state="pending")

    run = run_gitlab(tmp_path, portal, **{name: _hostile_number(tmp_path)}, **STATUS)

    assert run.code == 1
    assert f"FATAL: {name} must be a number of seconds" in run.stdout
    assert portal.requests == []
    assert not (tmp_path / "pwned").exists()


@pytest.mark.parametrize("name", ["poll-interval-seconds", "verdict-timeout-seconds"])
def test_action_refuses_a_wait_value_shell_arithmetic_would_run(
    name: str, tmp_path: Path, portal: Portal
) -> None:
    portal.defaults["verdict"] = verdict(overall="pending", target_state="pending")

    run, _ = run_action(tmp_path, portal, inputs={**ACTION_STATUS, name: _hostile_number(tmp_path)})

    assert run.code == 1
    assert f"::error::{name} must be a number of seconds" in run.stdout
    assert portal.requests == []
    assert not (tmp_path / "pwned").exists()


@pytest.mark.parametrize(
    ("name", "value"),
    [("TRUSTEDOSS_POLL_INTERVAL", "12345"), ("TRUSTEDOSS_VERDICT_TIMEOUT", "123456")],
)
def test_gitlab_refuses_a_wait_value_too_long_to_add(
    name: str, value: str, tmp_path: Path, portal: Portal
) -> None:
    run = run_gitlab(tmp_path, portal, **{name: value}, **STATUS)

    assert run.code == 1
    assert f"FATAL: {name} must be a number of seconds" in run.stdout
    assert portal.requests == []


@pytest.mark.parametrize("body", ["null", "[]", "<html>"])
def test_a_201_that_is_not_a_verdict_stops_with_its_own_message(
    body: str, tmp_path: Path, portal: Portal
) -> None:
    portal.defaults["verdict"] = (201, body)

    gitlab = run_gitlab(tmp_path / "g", portal, **STATUS)
    action, _ = run_action(tmp_path / "a", portal, inputs=ACTION_STATUS)

    for run in (gitlab, action):
        assert run.code == 1
        assert "answered 201 with a body that is not a verdict." in run.stdout
        assert "target_state" not in run.stdout


@pytest.mark.parametrize(
    ("name", "value"),
    [("poll-interval-seconds", "12345"), ("verdict-timeout-seconds", "123456")],
)
def test_action_refuses_a_wait_value_too_long_to_add(
    name: str, value: str, tmp_path: Path, portal: Portal
) -> None:
    run, _ = run_action(tmp_path, portal, inputs={**ACTION_STATUS, name: value})

    assert run.code == 1
    assert f"::error::{name} must be a number of seconds" in run.stdout
    assert portal.requests == []


def test_the_verdict_step_checks_the_wait_values_again(tmp_path: Path, portal: Portal) -> None:
    """The verdict step must not rely on the trigger step for its arithmetic."""
    definition = action_definition()
    step = next(s for s in definition["runs"]["steps"] if s.get("id") == "verdict")
    env = {
        "TOS_API_URL": portal.url,
        "TOS_API_KEY": KEY,
        "TOS_PROJECT_ID": "project-1",
        "TOS_VERDICT_SHA": SHA,
        "VERDICT_TIMEOUT": "5",
        "POLL_INTERVAL": _hostile_number(tmp_path),
        "GITHUB_OUTPUT": str(tmp_path / "out"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
    }
    for name in ("TOS_SCAN_ID", "TOS_PIN_SHA", "TOS_REPOSITORY", "TOS_REF"):
        env[name] = ""

    done = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
        cwd=tmp_path,
        env={"PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", **env},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert done.returncode == 1
    assert "poll-interval-seconds must be a number of seconds" in done.stdout
    assert portal.requests == []
    assert not (tmp_path / "pwned").exists()


def _sleep_shim(tmp_path: Path, *, real: bool) -> Path:
    """A `sleep` that records how long it was asked to wait."""
    log = tmp_path / "slept"
    real_sleep = shutil.which("sleep")
    assert real_sleep
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    then = f'exec "{real_sleep}" "$1"' if real else "exit 0"
    (bin_dir / "sleep").write_text(f'#!/bin/sh\necho "$1" >> "{log}"\n{then}\n')
    (bin_dir / "sleep").chmod(0o755)
    return log


def _slept(log: Path) -> list[int]:
    return [int(x) for x in log.read_text().split()] if log.exists() else []


def test_gitlab_last_wait_is_cut_to_the_time_left(tmp_path: Path, portal: Portal) -> None:
    log = _sleep_shim(tmp_path, real=True)
    portal.defaults["verdict"] = verdict(overall="pending", target_state="pending")

    run = run_gitlab(
        tmp_path, portal, TRUSTEDOSS_VERDICT_TIMEOUT="2", TRUSTEDOSS_POLL_INTERVAL="50", **STATUS
    )

    assert run.code == 1
    assert "still waiting for a decided verdict after 2s" in run.stdout
    # Asked, waited what was left, asked once more at the limit.
    assert portal.steps().count("verdict") == 2
    assert all(1 <= s <= 2 for s in _slept(log)[-1:])


def test_action_last_wait_is_cut_to_the_time_left(tmp_path: Path, portal: Portal) -> None:
    log = _sleep_shim(tmp_path, real=True)
    portal.defaults["verdict"] = verdict(overall="pending", target_state="pending")

    run, _ = run_action(
        tmp_path,
        portal,
        inputs={**ACTION_STATUS, "verdict-timeout-seconds": "2", "poll-interval-seconds": "50"},
    )

    assert run.code == 1
    assert "Still waiting for a decided verdict after 2s" in run.stdout
    assert portal.steps().count("verdict") == 2
    assert all(1 <= s <= 2 for s in _slept(log)[-1:])


def test_gitlab_poll_interval_is_capped(tmp_path: Path, portal: Portal) -> None:
    log = _sleep_shim(tmp_path, real=False)
    pending = verdict(overall="pending", target_state="pending")
    portal.answers = {"verdict": [pending, verdict()]}

    run = run_gitlab(
        tmp_path,
        portal,
        TRUSTEDOSS_VERDICT_TIMEOUT="3600",
        TRUSTEDOSS_POLL_INTERVAL="9999",
        **STATUS,
    )

    assert run.code == 0, run.stdout + run.stderr
    assert _slept(log)[-1] == 300


def test_action_poll_interval_is_capped(tmp_path: Path, portal: Portal) -> None:
    log = _sleep_shim(tmp_path, real=False)
    pending = verdict(overall="pending", target_state="pending")
    portal.answers = {"verdict": [pending, verdict()]}

    run, _ = run_action(
        tmp_path,
        portal,
        inputs={
            **ACTION_STATUS,
            "verdict-timeout-seconds": "3600",
            "poll-interval-seconds": "9999",
        },
    )

    assert run.code == 0, run.stdout + run.stderr
    assert _slept(log)[-1] == 300


STALLED = (201, json.dumps({}), {"Stall": "6"})


def test_gitlab_a_stalled_answer_does_not_outlast_the_limit(tmp_path: Path, portal: Portal) -> None:
    portal.answers = {"verdict": [STALLED]}

    started = time.monotonic()
    run = run_gitlab(tmp_path, portal, TRUSTEDOSS_VERDICT_TIMEOUT="2", **STATUS)
    took = time.monotonic() - started

    assert run.code == 1
    assert "still waiting for an answer from BomLens Portal after 2s" in run.stdout
    assert took < 5.5


def test_action_a_stalled_answer_does_not_outlast_the_limit(tmp_path: Path, portal: Portal) -> None:
    portal.answers = {"verdict": [STALLED]}

    started = time.monotonic()
    run, _ = run_action(tmp_path, portal, inputs={**ACTION_STATUS, "verdict-timeout-seconds": "2"})
    took = time.monotonic() - started

    assert run.code == 1
    assert "Still waiting for an answer from BomLens Portal after 2s" in run.stdout
    assert took < 5.5


@pytest.mark.parametrize(
    "retry_after",
    [{"Retry-After": ""}, {"Retry-After": "99999999999999999999"}],
    ids=["missing", "20-digits"],
)
def test_a_429_waits_within_the_limit_and_asks_again(
    retry_after: dict[str, str], tmp_path: Path, portal: Portal
) -> None:
    for name, run_it in (
        ("g", lambda: run_gitlab(tmp_path / "g", portal, TRUSTEDOSS_VERDICT_TIMEOUT="2", **STATUS)),
        (
            "a",
            lambda: run_action(
                tmp_path / "a", portal, inputs={**ACTION_STATUS, "verdict-timeout-seconds": "2"}
            )[0],
        ),
    ):
        portal.requests.clear()
        portal.answers = {"verdict": [(429, "{}", retry_after), verdict()]}

        run = run_it()

        assert run.code == 0, (name, run.stdout + run.stderr)
        assert portal.steps().count("verdict") == 2, name
        expected = "60s" if not retry_after["Retry-After"] else "99999s"
        assert f"again in {expected}" in run.stdout, name


ECHOED = json.dumps(
    {
        "type": "https://proxy.example/errors/blocked",
        "title": "Blocked",
        "detail": f"Authorization: Bearer {KEY}\n::stop-commands::x\n::error::forged",
        "headers": {"Authorization": f"Bearer {KEY}"},
    }
)


@pytest.mark.parametrize(
    "answer",
    [(409, ECHOED), (502, ECHOED), (502, f"<html>Authorization: Bearer {KEY}</html>")],
    ids=["409", "502", "502-html"],
)
def test_a_refusal_body_shows_no_key_and_no_workflow_command(
    answer: tuple[int, str], tmp_path: Path, portal: Portal
) -> None:
    portal.defaults["verdict"] = answer

    gitlab = run_gitlab(tmp_path / "g", portal, **STATUS)
    action, _ = run_action(tmp_path / "a", portal, inputs=ACTION_STATUS)

    for run in (gitlab, action):
        assert run.code == 1
        assert KEY not in run.stdout + run.stderr
        lines = (run.stdout + run.stderr).splitlines()
        assert not any(line.startswith(("::stop-commands", "::error::forged")) for line in lines)
        assert '"headers"' not in run.stdout
    if answer[1] == ECHOED:
        shown = "Blocked: Authorization: Bearer [masked] ::stop-commands::x ::error::forged"
        assert shown in gitlab.stdout
        assert shown in action.stdout


def test_a_refusal_body_is_cut_short(tmp_path: Path, portal: Portal) -> None:
    portal.defaults["verdict"] = (409, json.dumps({"title": "Busy", "detail": "x" * 5000}))

    run = run_gitlab(tmp_path, portal, **STATUS)

    assert run.code == 1
    line = next(x for x in run.stdout.splitlines() if "refused the verdict" in x)
    assert "Busy: " + "x" * 290 in line
    assert "x" * 300 not in line


def test_action_verdict_request_keeps_the_key_off_the_command_line(
    tmp_path: Path, portal: Portal
) -> None:
    run, _ = run_action(tmp_path, portal, inputs=ACTION_STATUS)

    assert run.code == 0, run.stdout + run.stderr
    verdict_calls = [c for c in run.calls if "gate-verdicts" in c]
    assert verdict_calls
    assert not any(KEY in c for c in verdict_calls)
    assert "--max-time" in verdict_calls[0]
    assert portal.requests[2].headers["Authorization"] == f"Bearer {KEY}"


def test_gitlab_verdict_request_has_a_time_limit(tmp_path: Path, portal: Portal) -> None:
    run = run_gitlab(tmp_path, portal, **STATUS)

    assert run.code == 0, run.stdout + run.stderr
    verdict_calls = [c for c in run.calls if "gate-verdicts" in c]
    assert "--connect-timeout" in verdict_calls[0]
    assert "--max-time" in verdict_calls[0]
    assert KEY not in verdict_calls[0]


def test_status_mode_warns_that_the_job_passes_on_a_failing_gate(
    tmp_path: Path, portal: Portal
) -> None:
    portal.defaults["verdict"] = verdict(overall="fail", target_state="failure")

    gitlab = run_gitlab(tmp_path / "g", portal, **STATUS)
    action, _ = run_action(tmp_path / "a", portal, inputs=ACTION_STATUS)

    assert gitlab.code == 0
    assert "this job passes even when the gate fails" in gitlab.stdout
    assert action.code == 0
    assert "> [!WARNING]" in action.files["summary"]
    assert "this job passes even when the gate fails" in action.files["summary"]


def test_the_guide_warns_before_switching() -> None:
    root = Path(__file__).resolve().parents[4]
    for path in (
        "docs-site/docs/ci-integration/gate-mode.md",
        "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/ci-integration/gate-mode.md",
    ):
        text = (root / path).read_text()
        assert text.index(":::warning") < text.index("## ", text.index(":::warning"))
        assert text.index(":::warning") < text.index("```yaml")


def test_the_nightly_yaml_install_updates_the_package_list_first() -> None:
    """The script does, which tests/unit/test_ci_apt_install.py checks."""
    root = Path(__file__).resolve().parents[4]
    workflow = (root / ".github/workflows/docs-uat.yml").read_text()
    line = next(x for x in workflow.splitlines() if "python3-yaml" in x)
    assert line.rstrip().endswith("|| scripts/ci/apt-install.sh python3-yaml")


# ---------------------------------------------------------------------------
# Job log summary (unit 4-19)
# ---------------------------------------------------------------------------

LINK = "https://portal.example.com/projects/p1/gate-verdicts/v1"
LINES = [
    "=== BomLens Portal gate verdict ===",
    "This job does not fail on a failing gate; read the result on the commit status.",
    "Overall: fail (commit status: failure, posted: true)",
    "  sca: violation [block] blocking=2",
    "Most severe findings:",
    "  [critical] sca: CVE-1 a@1",
    "  and 1 more",
    f"Gate verdict details: {LINK}",
    "===================================",
]


def _summary_verdict(**changes: Any) -> tuple[int, str]:
    values: dict[str, Any] = {
        "overall": "fail",
        "target_state": "failure",
        "summary_lines": LINES,
        "verdict_url": LINK,
        **changes,
    }
    return verdict(**values)


def test_gitlab_status_mode_prints_the_verdict_summary(tmp_path: Path, portal: Portal) -> None:
    portal.answers = {"verdict": [_summary_verdict()]}

    run = run_gitlab(tmp_path, portal, **STATUS)

    assert run.code == 0, run.stdout + run.stderr
    assert "\n".join(LINES) + "\n" in run.stdout


def test_action_status_mode_prints_the_verdict_summary(tmp_path: Path, portal: Portal) -> None:
    portal.answers = {"verdict": [_summary_verdict()]}

    run, _ = run_action(tmp_path, portal, inputs=ACTION_STATUS)

    assert run.code == 0, run.stdout + run.stderr
    assert "\n".join(LINES) + "\n" in run.stdout
    assert action_outputs(run)["verdict-url"] == LINK
    assert f"| Details | {LINK} |" in run.files["summary"]
    assert "  [critical] sca: CVE-1 a@1" in run.files["summary"]


@pytest.mark.parametrize("runner", ["gitlab", "action"])
def test_a_summary_line_cannot_act_as_a_runner_command(
    runner: str, tmp_path: Path, portal: Portal
) -> None:
    hostile = [
        "::set-output name=a::b",
        "   ::error::x",
        "##[group]y",
        "a\n::warning::z",
        "```\n::stop-commands::t",
        7,
        None,
    ]
    portal.answers = {"verdict": [_summary_verdict(summary_lines=hostile)]}

    if runner == "gitlab":
        run = run_gitlab(tmp_path, portal, **STATUS)
    else:
        run, _ = run_action(tmp_path, portal, inputs=ACTION_STATUS)

    assert run.code == 0, run.stdout + run.stderr
    lines = run.stdout.splitlines()
    assert not any(line.lstrip().startswith("::") for line in lines if "masked" not in line)
    assert "##[" not in run.stdout
    if runner == "action":
        assert run.files["summary"].count("```") == 2


@pytest.mark.parametrize(
    "url",
    [
        "http://portal.example.com/x",
        "https://portal.example.com/x y",
        "https://portal.example.com/x\n::set-output name=a::b",
        "https://portal.example.com/$(touch pwned)",
        12,
    ],
)
def test_the_verdict_url_output_is_a_plain_https_link_or_empty(
    url: object, tmp_path: Path, portal: Portal
) -> None:
    portal.answers = {"verdict": [_summary_verdict(verdict_url=url, summary_lines=[])]}

    run, _ = run_action(tmp_path, portal, inputs=ACTION_STATUS)

    assert run.code == 0, run.stdout + run.stderr
    assert not action_outputs(run).get("verdict-url")


@pytest.mark.parametrize("guide", ["gitlab-ci.md", "github-actions.md"])
@pytest.mark.parametrize(
    "locale_root",
    ["docs-site/docs", "docs-site/i18n/ko/docusaurus-plugin-content-docs/current"],
)
def test_the_quick_start_leads_with_the_mode_a_release_has(locale_root: str, guide: str) -> None:
    """PR #886 review: v0.30.1 has no gate mode, so a copied status example
    never posts a status. The 0.32.0 release swaps the order and pins the
    first release that has the mode; this test changes with it."""
    text = (repo_root() / locale_root / "ci-integration" / guide).read_text(encoding="utf-8")
    exit_code = text.index("{#quick-start-exit-code}")
    status = text.index("{#quick-start-status}")
    assert exit_code < status
    section = text[status : text.index("\n## ", status)]
    assert "TRUSTEDOSS_GATE_MODE: status" in section or "gate-mode: status" in section
    for block in re.findall(r"```yaml\n(.*?)```", text, re.DOTALL):
        if re.search(r"(GATE_MODE|gate-mode): status", block):
            assert "bomlens-portal/" not in block, block
    # The host's own steps, and the exit code job until they are done.
    assert "(../admin-guide/merge-gate-operations.md#require-" in section
    assert "(../admin-guide/merge-gate-operations.md#rollout)" in section
