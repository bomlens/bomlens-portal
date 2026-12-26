# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A mistyped rate limit must not take the limit away.

slowapi logs a string it cannot parse and serves the request without a limit.
Several of these settings used to stop at .env, so a value like ``5/min`` did
no harm until docker-compose.yml started to pass it.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from structlog.testing import capture_logs

from core import config
from scripts import check_config

BACKEND = Path(__file__).resolve().parents[2]
UNPARSEABLE = ["5", "5/min", "off", "0", "five/minute", '"5/minute"', "5/minute extra"]
# These parse: the first refuses every request, the others name no period.
UNPARSEABLE += ["0/minute", "5/0 minute", "5 per 00 minute", "5/minute; 0/hour"]


def _settings() -> dict[str, tuple[str, str]]:
    """Accessor to (setting, default), for each ``_rate_limit_env`` call."""
    found = {}
    for fn in ast.parse((BACKEND / "core/config.py").read_text()).body:
        for node in ast.walk(fn):
            if (
                isinstance(fn, ast.FunctionDef)
                and isinstance(node, ast.Call)
                and getattr(node.func, "id", "") == "_rate_limit_env"
            ):
                found[fn.name] = (ast.literal_eval(node.args[0]), ast.literal_eval(node.args[1]))
    return found


SETTINGS = _settings()


@pytest.fixture(autouse=True)
def _forget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "_REJECTED_RATE_LIMITS", {})


def test_every_rate_limit_setting_is_read_through_the_check() -> None:
    names = {name for name, _default in SETTINGS.values()}
    assert {"REGISTRATION_RATE_LIMIT", "SEARCH_RATE_LIMIT", "WEBHOOK_RATE_LIMIT"} <= names
    unchecked = [
        f"{path.relative_to(BACKEND)}:{node.lineno}"
        for path in BACKEND.rglob("*.py")
        if "tests" not in path.parts and ".venv" not in path.parts
        for node in ast.walk(ast.parse(path.read_text()))
        if isinstance(node, ast.Call)
        and getattr(node.func, "attr", getattr(node.func, "id", "")) != "_rate_limit_env"
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and str(node.args[0].value).endswith("_RATE_LIMIT")
    ]
    assert not unchecked, unchecked


@pytest.mark.parametrize("value", UNPARSEABLE)
@pytest.mark.parametrize("accessor", sorted(SETTINGS))
def test_an_unusable_value_leaves_the_default(
    accessor: str, value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    name, default = SETTINGS[accessor]
    read = getattr(config, accessor)
    monkeypatch.setenv(name, value)
    with capture_logs() as logs:
        assert read() == default
        assert read() == default
    # Once per value: some of these are read on every request.
    (entry,) = [e for e in logs if e["event"] == "config.rate_limit_invalid"]
    assert (entry["env_var"], entry["log_level"]) == (name, "warning")

    monkeypatch.setenv(name, " 7 per hour; 2/second ")
    assert read() == "7 per hour; 2/second"
    monkeypatch.setenv(name, "  ")
    assert read() == default


_PRINT_LIMITS = """
import json, main
from core.ratelimit import limiter
found = {}
for route, limits in limiter._route_limits.items():
    found.setdefault(route, []).extend(str(limit.limit) for limit in limits)
for route, groups in limiter._dynamic_route_limits.items():
    found.setdefault(route, []).extend(str(limit.limit) for group in groups for limit in group)
print("LIMITS" + json.dumps(found, sort_keys=True))
"""


def _limits_of_a_started_app(value: str | None) -> dict[str, list[str]]:
    """What each route is limited to, in a process started with ``value`` in
    every rate limit setting: some limits are read once, on import."""
    env = {k: v for k, v in os.environ.items() if not k.endswith("_RATE_LIMIT")}
    if value is not None:
        env |= {name: value for name, _default in SETTINGS.values()}
    done = subprocess.run(  # noqa: S603 - this interpreter and a fixed script
        [sys.executable, "-c", _PRINT_LIMITS],
        cwd=BACKEND,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    lines = [line for line in done.stdout.splitlines() if line.startswith("LIMITS")]
    assert lines, done.stderr[-2000:]
    limits: dict[str, list[str]] = json.loads(lines[0].removeprefix("LIMITS"))
    return limits


def test_every_route_keeps_its_limit_when_no_setting_is_usable() -> None:
    normal = _limits_of_a_started_app(None)
    assert "api.v1.auth.register" in normal  # read on import
    assert "api.v1.client_errors.report_client_error_endpoint" in normal  # on each request
    assert all(normal.values())
    assert _limits_of_a_started_app("5/min") == normal


@pytest.mark.parametrize("quiet", [True, False])
def test_the_check_before_the_start_refuses_the_value(
    quiet: bool, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("WEBHOOK_RATE_LIMIT", "5/min")
    assert check_config.run(quiet=quiet) == 1
    printed = capsys.readouterr().out
    assert "WEBHOOK_RATE_LIMIT: '5/min' is not a rate limit" in printed

    monkeypatch.setenv("WEBHOOK_RATE_LIMIT", "5/minute")
    assert check_config.run(quiet=quiet) == 0
