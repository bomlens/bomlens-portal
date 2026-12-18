# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``CHANGE_REQUESTS_ENABLED``: off by default everywhere it is set (unit 4-03).

Before 0.31.0 only behaviour-neutral code may merge, so the switch must be off
by default in the code, in compose, in the Helm chart and in the template, and
read on every call (rule #11) so the routes, the queue and the sweep follow it
without a restart of the module.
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
        (None, False),
        ("", False),
        ("false", False),
        ("ture", False),
        ("true", True),
        ("1", True),
        ("YES", True),
        (" on ", True),
    ],
)
def test_only_an_explicit_yes_turns_it_on(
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


def test_compose_passes_it_off_by_default() -> None:
    compose = yaml.safe_load((REPO / "docker-compose.yml").read_text())
    assert compose["x-backend-env"]["CHANGE_REQUESTS_ENABLED"] == (
        "${CHANGE_REQUESTS_ENABLED:-false}"
    )


def test_the_helm_chart_passes_it_off_by_default() -> None:
    chart = REPO / "charts" / "trustedoss"
    values = yaml.safe_load((chart / "values.yaml").read_text())
    assert values["env"]["changeRequests"] is False
    configmap = (chart / "templates" / "configmap-env.yaml").read_text()
    assert "CHANGE_REQUESTS_ENABLED: {{ .Values.env.changeRequests | quote }}" in configmap


def test_the_template_and_both_references_document_it_off() -> None:
    template = (REPO / ".env.example").read_text()
    assert re.search(r"^# CHANGE_REQUESTS_ENABLED=false$", template, re.M)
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
            r"^\| `CHANGE_REQUESTS_ENABLED` \| `false` \|", reference.read_text(), re.M
        ), reference
