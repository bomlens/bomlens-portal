# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a CI run does when its ref is being scanned already, and when its scan
read another ref than the pull request's.

The scan action and the trigger and status stages of the Jenkins example run as
they are against a stub portal.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests._ci_runs import (
    PR_HEAD_SHA,
    SHA,
    Portal,
    Run,
    run_action,
    run_jenkins,
    running_portal,
)

OTHER = "9" * 40
#: Each way a job can start, and the commit it is about.
JOBS = {"exit-code": PR_HEAD_SHA, "status": PR_HEAD_SHA, "jenkins": SHA}
STARTED = (202, '{"id":"scan-2"}')


@pytest.fixture
def portal() -> Iterator[Portal]:
    with running_portal() as running:
        yield running


def _busy(**more: Any) -> tuple[int, str]:
    return 409, json.dumps({"title": "Busy", "scan_already_in_progress": True, **more})


#: Another scan holds the ref. With an id, the portal leaves it to the caller to look.
NAMED = _busy(active_scan_id="scan-1")
NOT_NAMED = _busy(active_scan_commit_differs=True)


def _reads(commit: str | None, status: str = "running", **metadata: Any) -> tuple[int, str]:
    return 200, json.dumps({"status": status, "commit_sha": commit, "metadata": metadata})


def _run(job: str, tmp_path: Path, portal: Portal, *, kind: str = "source", **more: str) -> Run:
    if job == "jenkins":
        return run_jenkins("trigger", tmp_path, portal, TRUSTEDOSS_SCAN_KIND=kind, **more)
    given = {"gate-mode": job, "scan-kind": kind, **more}
    if kind == "container":
        given["image-ref"] = "ghcr.io/acme/app:1"
    return run_action(tmp_path, portal, inputs=given)[0]


def _asked(portal: Portal) -> list[str]:
    """The steps, and for a scan that was read its id."""
    return [r.step if r.step != "status" else r.path.rsplit("/", 1)[1] for r in portal.requests]


@pytest.mark.parametrize("busy", [NAMED, NOT_NAMED, _busy()], ids=["named", "not named", "ended"])
@pytest.mark.parametrize("job", JOBS)
def test_a_scan_of_another_commit_is_waited_for(
    job: str, busy: tuple[int, str], tmp_path: Path, portal: Portal
) -> None:
    portal.answers = {
        "trigger": [busy, busy, STARTED],
        "status": [_reads(OTHER)] * 2 if busy is NAMED else [],
    }
    run = _run(job, tmp_path, portal)
    assert run.code == 0, run.stdout + run.stderr
    looked = ["scan-1"] if busy is NAMED else []
    assert _asked(portal)[: 3 + 2 * len(looked)] == [
        *["trigger", *looked] * 2,
        "trigger",
    ]
    if job == "jenkins":
        assert run.stdout.split() == ["scan-2"]
    else:
        assert _asked(portal)[3 + 2 * len(looked)] == "scan-2"
    assert (run.stdout + run.stderr).count("Waiting to scan this one.") == 1


@pytest.mark.parametrize("job", ["exit-code", "jenkins"])
def test_the_scan_of_the_same_commit_is_shared(job: str, tmp_path: Path, portal: Portal) -> None:
    """Also when its commit is known only after it was checked out."""
    portal.answers = {
        "trigger": [NAMED] * 3,
        "status": [_reads(None), (200, '{"status":"running"}'), _reads(JOBS[job])],
    }
    run = _run(job, tmp_path, portal)
    assert run.code == 0, run.stdout + run.stderr
    assert portal.steps().count("trigger") == 3
    assert "Attaching to the scan already running for this ref: scan-1" in run.stdout + run.stderr


@pytest.mark.parametrize("status", [404, 500])
@pytest.mark.parametrize("job", ["exit-code", "jenkins"])
def test_a_scan_that_cannot_be_read_is_not_shared(
    job: str, status: int, tmp_path: Path, portal: Portal
) -> None:
    portal.answers = {
        "trigger": [NAMED, STARTED],
        "status": [(status, json.dumps({"commit_sha": JOBS[job]}))],
    }
    run = _run(job, tmp_path, portal)
    assert run.code == 0, run.stdout + run.stderr
    assert portal.steps().count("trigger") == 2


def test_a_build_that_does_not_know_its_commit_shares_nothing(
    tmp_path: Path, portal: Portal
) -> None:
    portal.answers = {"trigger": [NAMED, STARTED], "status": [_reads(None)]}
    run = _run("jenkins", tmp_path, portal, GIT_COMMIT="")
    assert (run.code, run.stdout.split()) == (0, ["scan-2"])


@pytest.mark.parametrize("busy", [NAMED, NOT_NAMED], ids=["named", "not named"])
@pytest.mark.parametrize("job", JOBS)
def test_a_ref_that_stays_busy_fails_the_run(
    job: str, busy: tuple[int, str], tmp_path: Path, portal: Portal
) -> None:
    """Without a scan of its commit there is nothing to pass on."""
    portal.defaults["trigger"] = busy
    portal.defaults["status"] = _reads(OTHER)
    limit = {"TRUSTEDOSS_POLL_TIMEOUT": "1"} if job == "jenkins" else {"poll-timeout-seconds": "1"}
    run = _run(job, tmp_path, portal, **limit)
    assert run.code == 1
    assert "did not finish within 1s, so this commit was not scanned." in run.stdout + run.stderr
    assert set(portal.steps()) <= {"trigger", "status"}


@pytest.mark.parametrize("job", JOBS)
def test_a_container_scan_has_no_commit_to_compare(
    job: str, tmp_path: Path, portal: Portal
) -> None:
    portal.answers = {"trigger": [NAMED]}
    run = _run(job, tmp_path, portal, kind="container")
    assert run.code == 0, run.stdout + run.stderr
    assert portal.steps().count("trigger") == 1


@pytest.mark.parametrize("timeout", ["", "x", "a[$(id)]", "12345678"])
def test_the_action_refuses_a_timeout_that_is_no_number(
    timeout: str, tmp_path: Path, portal: Portal
) -> None:
    run = _run("exit-code", tmp_path, portal, **{"poll-timeout-seconds": timeout})
    assert run.code == 1 and "poll-timeout-seconds must be a number" in run.stdout
    assert portal.requests == []


_FELL_BACK = _reads(OTHER, "succeeded", ref_fallback={"requested_ref": "x", "reason": "y"})


@pytest.mark.parametrize("job", JOBS)
def test_a_pull_request_is_not_judged_by_the_default_branch(
    job: str, tmp_path: Path, portal: Portal
) -> None:
    portal.defaults["status"] = _FELL_BACK
    run = (
        run_jenkins("status", tmp_path, portal)
        if job == "jenkins"
        else _run(job, tmp_path, portal, **{"fail-on-gate": "false"})
    )
    assert run.code == 1
    assert "It says nothing about this pull request." in run.stdout
    assert not {"gate", "verdict", "comment"} & set(portal.steps())


@pytest.mark.parametrize("job", ["exit-code", "jenkins"])
def test_a_push_is_judged_as_before(job: str, tmp_path: Path, portal: Portal) -> None:
    portal.defaults["status"] = _FELL_BACK
    if job == "jenkins":
        run = run_jenkins("status", tmp_path, portal, CHANGE_ID="")
    else:
        push = {"event_name": "push", "ref": "refs/heads/main", "event.pull_request.number": ""}
        run = run_action(tmp_path, portal, github=push)[0]
    assert run.code == 0, run.stdout + run.stderr
