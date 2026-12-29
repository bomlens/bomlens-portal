# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``GATE_FIELD_REFLECTS_EXCEPTIONS`` (unit 4-24).

Empty in both compose files, the Helm chart, the template and both references,
which leaves the choice to each organization; a value decides for all of them.
Read on every call. The OpenAPI document is the same either way.
"""

from __future__ import annotations

import copy
import re
from pathlib import Path

import pytest
import yaml

from core.config import gate_reflects_exceptions_for_all

REPO = Path(__file__).resolve().parents[4]
KO = REPO / "docs-site" / "i18n" / "ko" / "docusaurus-plugin-content-docs" / "current"
NAME = "GATE_FIELD_REFLECTS_EXCEPTIONS"
HELM_ROW = '| `env.gateFieldReflectsExceptions` | `""` |'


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
