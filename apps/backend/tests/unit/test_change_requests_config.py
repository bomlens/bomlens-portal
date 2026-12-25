# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``CHANGE_REQUESTS_ENABLED``: on by default everywhere it is set (unit 4-03).

An organization created on 0.32.0 or later holds a loosening for approval, which
needs this switch, so it must be on by default in the code, in both compose
files, in the Helm chart and in the template, and read on every call (rule #11)
so the routes, the queue and the sweep follow it without a restart of the
module.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from core.config import change_requests_enabled

REPO = Path(__file__).resolve().parents[4]


@pytest.mark.parametrize(
    ("raw", "on"),
    [
        (None, True),
        ("", False),
        ("false", False),
        ("ture", False),
        ("true", True),
        ("1", True),
        ("YES", True),
        (" on ", True),
    ],
)
def test_unset_is_on_and_anything_but_a_yes_is_off(
    monkeypatch: pytest.MonkeyPatch, raw: str | None, on: bool
) -> None:
    if raw is None:
        monkeypatch.delenv("CHANGE_REQUESTS_ENABLED", raising=False)
    else:
        monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", raw)
    assert change_requests_enabled() is on


def test_it_is_read_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "true")
    assert change_requests_enabled()
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "false")
    assert not change_requests_enabled()


@pytest.mark.parametrize("name", ["docker-compose.yml", "docker-compose.dev.yml"])
def test_compose_passes_it_on_and_an_empty_value_through(name: str) -> None:
    # `-`, not `:-`: an empty value in .env reaches the backend and reads as off.
    compose = yaml.safe_load((REPO / name).read_text())
    assert compose["x-backend-env"]["CHANGE_REQUESTS_ENABLED"] == (
        "${CHANGE_REQUESTS_ENABLED-true}"
    )


def test_the_helm_chart_passes_it_on_by_default() -> None:
    chart = REPO / "charts" / "trustedoss"
    values = yaml.safe_load((chart / "values.yaml").read_text())
    assert values["env"]["changeRequests"] is True
    configmap = (chart / "templates" / "configmap-env.yaml").read_text()
    # test_helm_policy_switches.py renders it.
    line = next(row for row in configmap.splitlines() if "CHANGE_REQUESTS_ENABLED:" in row)
    assert "trustedoss.onUnlessSet" in line and '"changeRequests"' in line


def test_the_template_and_both_references_document_it_on() -> None:
    template = (REPO / ".env.example").read_text()
    assert re.search(r"^# CHANGE_REQUESTS_ENABLED=true$", template, re.M)
    for reference in (
        REPO / "docs-site" / "docs" / "reference" / "env-variables.md",
        REPO
        / "docs-site"
        / "i18n"
        / "ko"
        / "docusaurus-plugin-content-docs"
        / "current"
        / "reference"
        / "env-variables.md",
    ):
        assert re.search(
            r"^\| `CHANGE_REQUESTS_ENABLED` \| `true` \|", reference.read_text(), re.M
        ), reference
