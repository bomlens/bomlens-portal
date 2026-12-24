# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Guard: the two policy switches of configmap-env.yaml, on by default since
0.32.0, for the three ways a release's values can hold them.

``helm upgrade --reuse-values`` renders the new templates with the old chart's
values, so an upgrade from a chart that did not know a key (0.30.1) renders
with the key missing. That has to mean the default, on. A value that says
``false`` has to stay ``false``.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.integration.test_helm_check_config_job import _BASE_SET, CHART_DIR, HELM

pytestmark = pytest.mark.skipif(HELM is None, reason="helm binary not available")

SWITCHES = {
    "changeRequests": "CHANGE_REQUESTS_ENABLED",
    "checkPoliciesWrite": "CHECK_POLICIES_WRITE_ENABLED",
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
    """The chart with values.yaml as 0.30.1 had it: neither key."""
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
        # The other switch does not follow.
        other = next(name for k, name in SWITCHES.items() if k != key)
        assert data[other] == "true"


def test_the_chart_as_shipped_renders_the_switches_on() -> None:
    data = _render(CHART_DIR)
    assert {data[name] for name in SWITCHES.values()} == {"true"}
