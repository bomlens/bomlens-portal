# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Guard: the policy switches of configmap-env.yaml, on by default since
0.32.0, for the ways a release's values can hold them: missing, null, empty
or set.

``helm upgrade --reuse-values`` renders the new templates with the old chart's
values, so an upgrade from a chart that did not know a key (0.30.1) renders
with the key missing. That has to mean the default, on. A value that says
``false`` has to stay ``false``, and an empty one stays empty, which the
portal reads as off.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from core.config import (
    change_requests_enabled,
    check_policies_write_enabled,
    gate_checks_enabled,
    vcs_connections_enabled,
)
from tests.integration.test_helm_check_config_job import _BASE_SET, CHART_DIR, HELM

pytestmark = pytest.mark.skipif(HELM is None, reason="helm binary not available")

SWITCHES = {
    "changeRequests": "CHANGE_REQUESTS_ENABLED",
    "checkPoliciesWrite": "CHECK_POLICIES_WRITE_ENABLED",
    "gateChecks": "GATE_CHECKS_ENABLED",
    "vcsConnections": "VCS_CONNECTIONS_ENABLED",
}

READS = {
    "changeRequests": change_requests_enabled,
    "checkPoliciesWrite": check_policies_write_enabled,
    "gateChecks": gate_checks_enabled,
    "vcsConnections": vcs_connections_enabled,
}


def _render(chart: Path, *args: str) -> dict[str, str]:
    assert HELM is not None
    command = [HELM, "template", "switches", str(chart), "--show-only"]
    command += ["templates/configmap-env.yaml", *_BASE_SET, *args]
    done = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    documents = [doc for doc in yaml.safe_load_all(done.stdout) if doc]
    # The ConfigMap the pods read and its hook copy for the Jobs.
    data = [doc["data"] for doc in documents if "CHANGE_REQUESTS_ENABLED" in doc["data"]]
    assert data
    assert all(entry == data[0] for entry in data)
    return dict(data[0])


@pytest.fixture
def chart_without_the_keys(tmp_path: Path) -> Path:
    """The chart with values.yaml as 0.30.1 had it: none of the keys."""
    chart = tmp_path / "trustedoss"
    shutil.copytree(CHART_DIR, chart)
    values = chart / "values.yaml"
    text = values.read_text(encoding="utf-8")
    for key in SWITCHES:
        text, removed = re.subn(rf"(?m)^  {key}:.*\n", "", text)
        assert removed == 1, key
    values.write_text(text, encoding="utf-8")
    assert not set(SWITCHES) & set(yaml.safe_load(text)["env"])
    return chart


def test_values_without_the_keys_render_the_switches_on(chart_without_the_keys: Path) -> None:
    data = _render(chart_without_the_keys)
    assert {name: data[name] for name in SWITCHES.values()} == dict.fromkeys(
        SWITCHES.values(), "true"
    )


@pytest.mark.parametrize("value", ["false", "true"])
@pytest.mark.parametrize("key", SWITCHES)
def test_a_value_that_is_set_is_kept(chart_without_the_keys: Path, key: str, value: str) -> None:
    for chart in (CHART_DIR, chart_without_the_keys):
        data = _render(chart, "--set", f"env.{key}={value}")
        assert data[SWITCHES[key]] == value
        # The other switches do not follow.
        assert {data[name] for k, name in SWITCHES.items() if k != key} == {"true"}


@pytest.mark.parametrize("key", SWITCHES)
def test_a_null_value_means_the_default(
    chart_without_the_keys: Path, tmp_path: Path, key: str
) -> None:
    """Null reaches the template as a missing key or as nil, depending on
    whether the chart has a default and where the null is written."""
    values = tmp_path / "null.yaml"
    values.write_text(f"env:\n  {key}: null\n", encoding="utf-8")
    in_chart = tmp_path / "null-in-chart"
    shutil.copytree(chart_without_the_keys, in_chart)
    text = (in_chart / "values.yaml").read_text(encoding="utf-8")
    text, added = re.subn(r"(?m)^env:\n", f"env:\n  {key}: null\n", text)
    assert added == 1
    (in_chart / "values.yaml").write_text(text, encoding="utf-8")
    for chart, args in [
        (CHART_DIR, ["--set", f"env.{key}=null"]),
        (CHART_DIR, ["-f", str(values)]),
        (chart_without_the_keys, ["-f", str(values)]),
        (in_chart, []),
    ]:
        assert _render(chart, *args)[SWITCHES[key]] == "true", (chart.name, args)


@pytest.mark.parametrize("key", SWITCHES)
def test_an_empty_value_stays_empty_and_reads_as_off(
    chart_without_the_keys: Path, monkeypatch: pytest.MonkeyPatch, key: str
) -> None:
    for chart in (CHART_DIR, chart_without_the_keys):
        value = _render(chart, "--set-string", f"env.{key}=")[SWITCHES[key]]
        assert value == ""
        monkeypatch.setenv(SWITCHES[key], value)
        assert READS[key]() is False


def test_the_chart_as_shipped_renders_the_switches_on() -> None:
    data = _render(CHART_DIR)
    assert {data[name] for name in SWITCHES.values()} == {"true"}


@pytest.mark.parametrize(
    ("args", "rendered"),
    [
        ([], ""),
        (["--set", "env.gateFieldReflectsExceptions=null"], ""),
        (["--set", "env.gateFieldReflectsExceptions=false"], "false"),
        (["--set", "env.gateFieldReflectsExceptions=true"], "true"),
    ],
)
def test_exceptions_in_the_gate_are_left_to_the_organizations_unless_set(
    args: list[str], rendered: str
) -> None:
    """A ``false`` that an older chart left in the release's values stays."""
    assert _render(CHART_DIR, *args)["GATE_FIELD_REFLECTS_EXCEPTIONS"] == rendered
