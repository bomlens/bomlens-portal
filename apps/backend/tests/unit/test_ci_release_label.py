# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The optional release label of the GitHub Action and the two templates.

A pipeline that sets none sends the request it sent before (the golden file of
test_ci_default_mode_golden.py holds that). A label is the user's own string,
so it has to reach ``metadata.release`` exactly, with nothing in it run by the
shell or able to change the rest of the body.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from schemas.scan import ScanCreate
from tests._ci_runs import (
    PR_HEAD_SHA,
    SHA,
    Portal,
    Run,
    run_action,
    run_gitlab,
    run_jenkins,
    running_portal,
)

pytestmark = pytest.mark.skipif(
    not (shutil.which("jq") and shutil.which("dash")), reason="jq and dash are required"
)

CIS = ("action", "gitlab", "jenkins")

# Each would break a body built by string concatenation, or run a command in a
# script that expands the value a second time.
HOSTILE = [
    'v1" , "source_type": "upload',
    "v1\ntrusted=yes",
    "v1$(touch ran)",
    "v1`touch ran`",
    "v1';touch ran;'",
    "v1\\\\n ${HOME}",
    "--arg",
]


def _trigger(ci: str, tmp: Path, portal: Portal, release: str | None) -> Run:
    values = {} if release is None else {"TRUSTEDOSS_RELEASE": release}
    if ci == "gitlab":
        return run_gitlab(tmp, portal, **values)
    if ci == "jenkins":
        return run_jenkins("trigger", tmp, portal, **values)
    inputs = {} if release is None else {"release": release}
    run, _ = run_action(tmp, portal, inputs=inputs, stop_after="Trigger TrustedOSS scan")
    return run


def _sent(ci: str, tmp: Path, release: str | None) -> tuple[Run, dict[str, Any]]:
    with running_portal() as portal:
        run = _trigger(ci, tmp, portal, release)
        (body,) = portal.bodies("trigger")
    return run, body


@pytest.mark.parametrize("ci", CIS)
def test_a_label_is_sent_as_metadata_release(ci: str, tmp_path: Path) -> None:
    run, body = _sent(ci, tmp_path, "v1.4.0/rc_1-a")
    assert run.code == 0, run.stdout + run.stderr
    assert body["metadata"]["release"] == "v1.4.0/rc_1-a"
    ScanCreate.model_validate(body)


@pytest.mark.parametrize("ci", CIS)
@pytest.mark.parametrize("release", [None, ""])
def test_no_label_leaves_the_key_out(ci: str, release: str | None, tmp_path: Path) -> None:
    _, body = _sent(ci, tmp_path, release)
    assert "release" not in body["metadata"]


@pytest.mark.parametrize("ci", CIS)
@pytest.mark.parametrize("release", HOSTILE)
def test_a_hostile_label_arrives_as_written_and_runs_nothing(
    ci: str, release: str, tmp_path: Path
) -> None:
    run, body = _sent(ci, tmp_path, release)
    assert body["metadata"]["release"] == release
    assert set(body) == {"kind", "metadata"}
    assert "source_type" not in body["metadata"]
    assert not list(tmp_path.rglob("ran")), run.stdout + run.stderr


@pytest.mark.parametrize("ci", CIS)
def test_attaching_to_a_running_scan_says_the_label_is_not_added(ci: str, tmp_path: Path) -> None:
    with running_portal() as portal:
        portal.answers["trigger"] = [(409, '{"active_scan_id":"scan-0"}')]
        # It reads the commit the job is about.
        own = PR_HEAD_SHA if ci == "action" else SHA
        portal.defaults["status"] = (200, json.dumps({"status": "succeeded", "commit_sha": own}))
        run = _trigger(ci, tmp_path, portal, "v1")
    assert "label is not added" in run.stdout + run.stderr


HINT = "A release label may hold letters, digits and . _ / - only, at most 100 characters."


@pytest.mark.parametrize("ci", CIS)
@pytest.mark.parametrize(
    ("release", "status", "hinted"),
    [("v1+build.2", 422, True), (None, 422, False), ("", 422, False), ("v1+build.2", 400, False)],
)
def test_a_refused_trigger_names_the_label_rule_without_the_value(
    ci: str, release: str | None, status: int, hinted: bool, tmp_path: Path
) -> None:
    with running_portal() as portal:
        portal.answers["trigger"] = [(status, '{"title":"Unprocessable Entity"}')]
        run = _trigger(ci, tmp_path, portal, release)
    output = run.stdout + run.stderr
    assert run.code != 0
    assert output.count(HINT) == int(hinted), output
    assert "v1+build.2" not in output
