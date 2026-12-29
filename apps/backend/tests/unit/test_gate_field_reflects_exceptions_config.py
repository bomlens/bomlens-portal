# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``GATE_FIELD_REFLECTS_EXCEPTIONS`` (unit 4-24).

Empty in both compose files, the Helm chart, the template and both references,
which leaves the choice to each organization; a value decides for all of them.
Read on every call. The OpenAPI document is the same either way. The startup
deprecation warning for the environment tokens needs a token set and a stored
connection for that token's host, and is silent unless the variable says on.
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

from core.config import gate_reflects_exceptions_for_all
from services.deployment_token_notice import warn_deployment_default_tokens

REPO = Path(__file__).resolve().parents[4]
KO = REPO / "docs-site" / "i18n" / "ko" / "docusaurus-plugin-content-docs" / "current"
NAME = "GATE_FIELD_REFLECTS_EXCEPTIONS"
HELM_ROW = '| `env.gateFieldReflectsExceptions` | `""` |'
TOKENS = ("GITHUB_TOKEN", "TRUSTEDOSS_GITHUB_TOKEN", "GITLAB_TOKEN", "TRUSTEDOSS_GITLAB_TOKEN")


@pytest.mark.parametrize(
    ("raw", "for_all"),
    [
        (None, None),
        ("", None),
        ("  ", None),
        ("false", False),
        ("ture", False),
        ("true", True),
        ("1", True),
        ("YES", True),
        (" on ", True),
    ],
)
def test_a_value_decides_for_every_organization_and_none_leaves_it_to_them(
    monkeypatch: pytest.MonkeyPatch, raw: str | None, for_all: bool | None
) -> None:
    if raw is None:
        monkeypatch.delenv(NAME, raising=False)
    else:
        monkeypatch.setenv(NAME, raw)
    assert gate_reflects_exceptions_for_all() is for_all


@pytest.mark.parametrize("compose", ["docker-compose.yml", "docker-compose.dev.yml"])
def test_both_compose_files_pass_it_empty(compose: str) -> None:
    loaded = yaml.safe_load((REPO / compose).read_text())
    assert loaded["x-backend-env"][NAME] == f"${{{NAME}:-}}"


def test_the_template_the_chart_and_every_reference_leave_it_empty() -> None:
    assert re.search(rf"^# {NAME}=$", (REPO / ".env.example").read_text(), re.M)
    chart = REPO / "charts" / "trustedoss"
    values = yaml.safe_load((chart / "values.yaml").read_text())
    assert values["env"]["gateFieldReflectsExceptions"] == ""
    for page, row in (
        (REPO / "docs-site" / "docs" / "reference" / "env-variables.md", f"| `{NAME}` | (empty) |"),
        (KO / "reference" / "env-variables.md", f"| `{NAME}` | (빈 값) |"),
        (REPO / "docs-site" / "docs" / "installation" / "helm.md", HELM_ROW),
        (KO / "installation" / "helm.md", HELM_ROW),
        (chart / "README.md", HELM_ROW),
    ):
        assert row in page.read_text(), page


@pytest.mark.parametrize("root", [REPO / "docs-site" / "docs", KO], ids=["en", "ko"])
def test_the_guides_name_the_setting_and_who_changes_it(root: Path) -> None:
    upgrade = (root / "installation" / "upgrade.md").read_text()
    section = upgrade.split("{#one-gate-verdict}")[1].split("\n## ")[0]
    assert '{"gate_reflects_exceptions": true}' in section and "0154" in section
    assert "check-policies-api.md#settings" in section and NAME in section
    settings = (root / "reference" / "check-policies-api.md").read_text()
    assert "`gate_reflects_exceptions`" in settings.split("{#settings}")[1].split("\n## ")[0]


def test_the_document_has_the_released_numbers_whatever_the_setting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from main import app

    documents = []
    for value in ("", "false", "true"):
        monkeypatch.setenv(NAME, value)
        documents.append(copy.deepcopy(app.openapi()))
    assert documents[0] == documents[1] == documents[2]
    schemas = documents[0]["components"]["schemas"]
    for model, field in (
        ("GateResultResponse", "released_by_exception"),
        ("GovernanceGate", "released_by_exception"),
        ("ReleaseSnapshot", "gate_released_by_exception"),
        ("DiffGateDelta", "base_released_by_exception"),
        ("DiffGateDelta", "target_released_by_exception"),
        ("ActionQueue", "gate_released_count"),
    ):
        assert field in schemas[model]["properties"]
        assert field not in schemas[model].get("required", [])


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


@pytest.mark.parametrize("value", [None, "", "false"])
async def test_nothing_unless_the_deployment_says_on(tokens, value: str | None) -> None:
    if value is None:
        tokens.delenv(NAME)
    else:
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
