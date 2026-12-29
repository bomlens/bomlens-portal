# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The backend container outlives its own shutdown.

On the stop signal uvicorn gives open requests ``--timeout-graceful-shutdown``
seconds, and only then does the application finish the password reset requests
it is handling, save the counts of failed sign-ins and close the database
connections. Docker and Kubernetes kill the container when their own period is
over, so that period has to be longer than all of it together.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from core.db import DISPOSE_SECONDS
from services.password_reset_requests import _SHUTDOWN_SECONDS
from services.sign_in_failure_store import CANCEL_SECONDS, CLOSE_SECONDS

ROOT = Path(__file__).resolve().parents[4]
#: What the application takes after the open requests, at the longest.
APPLICATION = _SHUTDOWN_SECONDS + CLOSE_SECONDS + CANCEL_SECONDS + DISPOSE_SECONDS
#: For ending the worker processes.
MARGIN = 5


def _open_requests_get(command: str) -> int:
    [seconds] = re.findall(r"--timeout-graceful-shutdown (\d+)", command)
    return int(seconds)


def _image_command() -> str:
    lines = (ROOT / "apps/backend/Dockerfile.prod").read_text().splitlines()
    [command] = [line for line in lines if line.startswith("CMD ")]
    return command


def _compose(name: str) -> dict[str, object]:
    service: dict[str, object] = yaml.safe_load((ROOT / name).read_text())["services"]["backend"]
    return service


def _stop_period(name: str) -> int:
    value = str(_compose(name)["stop_grace_period"])
    assert re.fullmatch(r"\d+s", value), value
    return int(value[:-1])


def test_compose_waits_longer_than_the_shutdown_takes() -> None:
    assert "command" not in _compose("docker-compose.yml")
    needed = _open_requests_get(_image_command()) + APPLICATION + MARGIN
    assert _stop_period("docker-compose.yml") >= needed


def test_the_development_stack_waits_longer_than_the_shutdown_takes() -> None:
    command = str(_compose("docker-compose.dev.yml")["command"])
    needed = _open_requests_get(command) + APPLICATION + MARGIN
    assert _stop_period("docker-compose.dev.yml") >= needed


def test_the_chart_waits_longer_than_the_shutdown_takes() -> None:
    chart = ROOT / "charts/trustedoss"
    values = yaml.safe_load((chart / "values.yaml").read_text())["backend"]
    needed = _open_requests_get(_image_command()) + APPLICATION + MARGIN
    assert values["terminationGracePeriodSeconds"] >= needed
    template = (chart / "templates/deployment-backend.yaml").read_text()
    # In the pod's spec, next to its containers.
    assert re.search(
        r"^      terminationGracePeriodSeconds: "
        r"\{\{ \.Values\.backend\.terminationGracePeriodSeconds \}\}$",
        template,
        re.MULTILINE,
    )
    assert re.search(r"^      containers:$", template, re.MULTILINE)
    assert not re.search(r"^ +(command|args):", template, re.MULTILINE)


@pytest.mark.parametrize("overlay", ["docker-compose.demo.yml", "docker-compose.smoke.yml"])
def test_no_overlay_shortens_it(overlay: str) -> None:
    assert not {"stop_grace_period", "command"} & set(_compose(overlay))
