# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``VCS_CONNECTIONS_ENABLED`` (unit 4-07): on by default in the code, both
compose files, the Helm chart, the template and both references; an empty value
turns it off; read on every call. The startup deprecation warning for the
environment tokens follows it, and needs a token set and a stored connection for
that token's host.
"""

from __future__ import annotations

import re
from collections.abc import MutableMapping
from pathlib import Path
from typing import Any

import pytest
import yaml
from structlog.testing import capture_logs

from core.config import vcs_connections_enabled
from services.deployment_token_notice import warn_deployment_default_tokens

REPO = Path(__file__).resolve().parents[4]
EN = REPO / "docs-site" / "docs"
KO = REPO / "docs-site" / "i18n" / "ko" / "docusaurus-plugin-content-docs" / "current"
NAME = "VCS_CONNECTIONS_ENABLED"
TOKENS = ("GITHUB_TOKEN", "TRUSTEDOSS_GITHUB_TOKEN", "GITLAB_TOKEN", "TRUSTEDOSS_GITLAB_TOKEN")


@pytest.mark.parametrize(
    ("raw", "on"),
    [(None, True), ("", False), ("false", False), ("ture", False), ("true", True), (" ON ", True)],
)
def test_it_is_on_unless_a_value_says_otherwise(
    monkeypatch: pytest.MonkeyPatch, raw: str | None, on: bool
) -> None:
    if raw is None:
        monkeypatch.delenv(NAME, raising=False)
    else:
        monkeypatch.setenv(NAME, raw)
    assert vcs_connections_enabled() is on


@pytest.mark.parametrize("compose", ["docker-compose.yml", "docker-compose.dev.yml"])
def test_both_compose_files_pass_it_on(compose: str) -> None:
    loaded = yaml.safe_load((REPO / compose).read_text())
    assert loaded["x-backend-env"][NAME] == f"${{{NAME}-true}}"


def test_the_chart_the_template_and_every_reference_say_on() -> None:
    chart = REPO / "charts" / "trustedoss"
    assert yaml.safe_load((chart / "values.yaml").read_text())["env"]["vcsConnections"] is True
    configmap = (chart / "templates" / "configmap-env.yaml").read_text()
    line = next(row for row in configmap.splitlines() if f"{NAME}:" in row)
    assert 'include "trustedoss.onUnlessSet"' in line and '"vcsConnections"' in line
    assert re.search(rf"^# {NAME}=true$", (REPO / ".env.example").read_text(), re.M)
    row = "| `env.vcsConnections` | `true` |"
    assert row in (chart / "README.md").read_text()
    for root in (EN, KO):
        assert row in (root / "installation" / "helm.md").read_text(), root
        variables = (root / "reference" / "env-variables.md").read_text()
        assert f"| `{NAME}` | `true` |" in variables, root


@pytest.mark.parametrize("root", [EN, KO], ids=["en", "ko"])
def test_the_guides_say_what_posting_needs_and_what_stays(root: Path) -> None:
    upgrade = (root / "installation" / "upgrade.md").read_text()
    section = upgrade.split("{#vcs-connections-default}")[1].split("\n## ")[0]
    for said in (f"{NAME}=false", "GATE_VERDICTS_ENABLED=false", "GITHUB_APP_ENCRYPTION_KEY"):
        assert said in section, said
    guide = (root / "admin-guide" / "vcs-connections.md").read_text()
    intro = guide.split("{#screen}")[0]
    for said in (f"{NAME}=false", "GATE_VERDICTS_ENABLED", "beat", "pipeline_id"):
        assert said in intro, said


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


async def test_an_unset_setting_warns_too(tokens) -> None:
    tokens.delenv(NAME)
    tokens.setenv("GITHUB_TOKEN", "ghp_x")
    assert (await _warned(_Session({"github": ["https://api.github.com"]})))[0] == ["GITHUB_TOKEN"]


@pytest.mark.parametrize("value", ["", "false"])
async def test_nothing_while_connections_are_off(tokens, value: str) -> None:
    tokens.setenv(NAME, value)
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
