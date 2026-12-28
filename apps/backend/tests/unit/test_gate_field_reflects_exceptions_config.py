# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``GATE_FIELD_REFLECTS_EXCEPTIONS`` (unit 4-24, the 0.32.0 switch).

Off by default in the code, both compose files, the Helm chart, the template
and both references; read on every call. It changes no schema, so the OpenAPI
document is the same either way. The startup deprecation warning for the
environment tokens fires only with the switch on, a token set and a stored
connection for that token's host.
"""

from __future__ import annotations

import copy
import re
from collections.abc import MutableMapping
from pathlib import Path
from typing import Any

import pytest
import yaml
from structlog.testing import capture_logs

from core.config import gate_field_reflects_exceptions_enabled
from services.deployment_token_notice import warn_deployment_default_tokens

REPO = Path(__file__).resolve().parents[4]
KO = REPO / "docs-site" / "i18n" / "ko" / "docusaurus-plugin-content-docs" / "current"
NAME = "GATE_FIELD_REFLECTS_EXCEPTIONS"
TOKENS = ("GITHUB_TOKEN", "TRUSTEDOSS_GITHUB_TOKEN", "GITLAB_TOKEN", "TRUSTEDOSS_GITLAB_TOKEN")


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
        monkeypatch.delenv(NAME, raising=False)
    else:
        monkeypatch.setenv(NAME, raw)
    assert gate_field_reflects_exceptions_enabled() is on


def test_it_is_read_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(NAME, "true")
    assert gate_field_reflects_exceptions_enabled()
    monkeypatch.setenv(NAME, "false")
    assert not gate_field_reflects_exceptions_enabled()


@pytest.mark.parametrize("compose", ["docker-compose.yml", "docker-compose.dev.yml"])
def test_both_compose_files_pass_it_off_by_default(compose: str) -> None:
    loaded = yaml.safe_load((REPO / compose).read_text())
    assert loaded["x-backend-env"][NAME] == f"${{{NAME}:-false}}"


def test_the_helm_chart_passes_it_off_by_default() -> None:
    chart = REPO / "charts" / "trustedoss"
    values = yaml.safe_load((chart / "values.yaml").read_text())
    assert values["env"]["gateFieldReflectsExceptions"] is False
    configmap = (chart / "templates" / "configmap-env.yaml").read_text()
    assert f"{NAME}: {{{{ .Values.env.gateFieldReflectsExceptions | quote }}}}" in configmap
    assert "| `env.gateFieldReflectsExceptions` | `false` |" in (chart / "README.md").read_text()


def test_the_template_and_every_reference_document_it_off() -> None:
    template = (REPO / ".env.example").read_text()
    assert re.search(rf"^# {NAME}=false$", template, re.M)
    for reference in (
        REPO / "docs-site" / "docs" / "reference" / "env-variables.md",
        KO / "reference" / "env-variables.md",
    ):
        assert re.search(rf"^\| `{NAME}` \| `false` \|", reference.read_text(), re.M), reference
    for helm in (
        REPO / "docs-site" / "docs" / "installation" / "helm.md",
        KO / "installation" / "helm.md",
    ):
        assert "| `env.gateFieldReflectsExceptions` | `false` |" in helm.read_text(), helm
    for page in (
        REPO / "docs-site" / "docs" / "reference" / "gate-result-checks.md",
        KO / "reference" / "gate-result-checks.md",
    ):
        assert f"{NAME}=true" in page.read_text(), page


def test_the_document_differs_by_the_released_numbers_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from main import app

    monkeypatch.setenv(NAME, "false")
    off = copy.deepcopy(app.openapi())
    monkeypatch.setenv(NAME, "true")
    on = copy.deepcopy(app.openapi())
    schemas = on["components"]["schemas"]
    for model, field in (
        ("GateResultResponse", "released_by_exception"),
        ("GovernanceGate", "released_by_exception"),
        ("ReleaseSnapshot", "gate_released_by_exception"),
        ("DiffGateDelta", "base_released_by_exception"),
        ("DiffGateDelta", "target_released_by_exception"),
        ("ActionQueue", "gate_released_count"),
    ):
        assert field not in schemas[model].get("required", [])
        del schemas[model]["properties"][field]
    assert on == off


# ---------------------------------------------------------------------------
# The startup deprecation warning
# ---------------------------------------------------------------------------


class _Scalars:
    def __init__(self, values: list[str]) -> None:
        self._values = values

    def scalars(self) -> list[str]:
        return self._values


class _Session:
    """Answers the connection query with the stored API addresses of the
    host kind it asks for."""

    def __init__(self, stored: dict[str, list[str]]) -> None:
        self.stored = stored
        self.asked: list[str] = []

    async def execute(self, statement: Any) -> _Scalars:
        (host_kind,) = statement.compile().params.values()
        self.asked.append(host_kind)
        return _Scalars(self.stored.get(host_kind, []))


@pytest.fixture
def tokens(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    for name in TOKENS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("GITLAB_API_BASE", raising=False)
    monkeypatch.setenv(NAME, "true")
    return monkeypatch


async def _warned(session: _Session) -> tuple[list[str], list[MutableMapping[str, Any]]]:
    with capture_logs() as logs:
        warned = await warn_deployment_default_tokens(session)  # type: ignore[arg-type]
    return warned, [e for e in logs if e["event"] == "vcs.deployment_default_token_deprecated"]


async def test_a_token_whose_host_has_a_connection_is_warned(tokens) -> None:
    tokens.setenv("GITHUB_TOKEN", "ghp_x")
    session = _Session({"github": ["https://api.github.com"]})
    warned, logs = await _warned(session)
    assert warned == ["GITHUB_TOKEN"]
    assert [(e["log_level"], e["variable"], e["host"]) for e in logs] == [
        ("warning", "GITHUB_TOKEN", "api.github.com")
    ]
    assert "ghp_x" not in str(logs)
    assert "PR comments still use GITHUB_TOKEN" in logs[0]["detail"]


async def test_nothing_while_the_switch_is_off(tokens) -> None:
    tokens.setenv(NAME, "false")
    tokens.setenv("GITHUB_TOKEN", "ghp_x")
    session = _Session({"github": ["https://api.github.com"]})
    assert await _warned(session) == ([], [])
    assert session.asked == []


async def test_nothing_without_a_token(tokens) -> None:
    session = _Session(
        {"github": ["https://api.github.com"], "gitlab": ["https://gitlab.com/api/v4"]}
    )
    assert await _warned(session) == ([], [])
    assert session.asked == []


async def test_nothing_without_a_connection_for_that_host(tokens) -> None:
    tokens.setenv("GITLAB_TOKEN", "glpat_x")
    tokens.setenv("GITLAB_API_BASE", "https://git.example.com/api/v4/")
    session = _Session(
        {"gitlab": ["https://gitlab.com/api/v4"], "github": ["https://api.github.com"]}
    )
    assert await _warned(session) == ([], [])
    assert session.asked == ["gitlab"]


async def test_the_gitlab_host_follows_its_api_base(tokens) -> None:
    tokens.setenv("TRUSTEDOSS_GITLAB_TOKEN", "glpat_x")
    tokens.setenv("GITLAB_API_BASE", "https://Git.Example.com/api/v4")
    session = _Session(
        {"gitlab": ["https://other.example.com/api/v4", "https://git.example.com/api/v4"]}
    )
    warned, logs = await _warned(session)
    assert warned == ["TRUSTEDOSS_GITLAB_TOKEN"]
    assert logs[0]["host"] == "git.example.com"


async def test_both_hosts_are_judged_separately(tokens) -> None:
    tokens.setenv("GITHUB_TOKEN", "ghp_x")
    tokens.setenv("GITLAB_TOKEN", "glpat_x")
    session = _Session({"gitlab": ["https://gitlab.com/api/v4"]})
    warned, _ = await _warned(session)
    assert warned == ["GITLAB_TOKEN"]
    assert session.asked == ["github", "gitlab"]
