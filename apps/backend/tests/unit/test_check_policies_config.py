# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``CHECK_POLICIES_WRITE_ENABLED`` and the vocabularies of unit 4-05a.

The switch is off by default in the code, in compose, in the Helm chart, in
the template and in both references, and read on every call (rule #11). The
schema literals equal the model vocabularies and the strictness order.
"""

from __future__ import annotations

import re
import typing
from pathlib import Path

import pytest
import yaml

from core.config import check_policies_write_enabled
from models.auth import POLICY_CHANGE_APPROVAL_VALUES
from models.security_check_vocab import (
    CHECK_POLICY_BLOCK_PRIORITY_VALUES,
    CHECK_POLICY_BLOCK_SEVERITY_VALUES,
    CHECK_POLICY_ENFORCEMENT_MODE_VALUES,
    CHECK_POLICY_MISSING_RUN_MODE_VALUES,
)
from schemas import check_policy as schema
from services.check_policy_service import FIELD_VALUES
from services.policy_strictness import STRICTNESS, RankedOrder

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
        monkeypatch.delenv("CHECK_POLICIES_WRITE_ENABLED", raising=False)
    else:
        monkeypatch.setenv("CHECK_POLICIES_WRITE_ENABLED", raw)
    assert check_policies_write_enabled() is on


def test_it_is_read_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHECK_POLICIES_WRITE_ENABLED", "true")
    assert check_policies_write_enabled()
    monkeypatch.setenv("CHECK_POLICIES_WRITE_ENABLED", "false")
    assert not check_policies_write_enabled()


def test_compose_passes_it_off_by_default() -> None:
    compose = yaml.safe_load((REPO / "docker-compose.yml").read_text())
    assert compose["x-backend-env"]["CHECK_POLICIES_WRITE_ENABLED"] == (
        "${CHECK_POLICIES_WRITE_ENABLED:-false}"
    )


def test_the_helm_chart_passes_it_off_by_default() -> None:
    chart = REPO / "charts" / "trustedoss"
    values = yaml.safe_load((chart / "values.yaml").read_text())
    assert values["env"]["checkPoliciesWrite"] is False
    configmap = (chart / "templates" / "configmap-env.yaml").read_text()
    assert "CHECK_POLICIES_WRITE_ENABLED: {{ .Values.env.checkPoliciesWrite | quote }}" in configmap


def test_the_template_and_both_references_document_it_off() -> None:
    template = (REPO / ".env.example").read_text()
    assert re.search(r"^# CHECK_POLICIES_WRITE_ENABLED=false$", template, re.M)
    ko = REPO / "docs-site" / "i18n" / "ko" / "docusaurus-plugin-content-docs" / "current"
    for reference in (
        REPO / "docs-site" / "docs" / "reference" / "env-variables.md",
        ko / "reference" / "env-variables.md",
    ):
        assert re.search(
            r"^\| `CHECK_POLICIES_WRITE_ENABLED` \| `false` \|", reference.read_text(), re.M
        ), reference
    for page in (
        REPO / "docs-site" / "docs" / "reference" / "check-policies-api.md",
        ko / "reference" / "check-policies-api.md",
    ):
        assert "CHECK_POLICIES_WRITE_ENABLED=true" in page.read_text(), page


def _literal(annotation: object) -> tuple[object, ...]:
    return typing.get_args(annotation)


def test_the_schema_literals_equal_the_vocabularies() -> None:
    assert _literal(schema.BlockSeverity) == CHECK_POLICY_BLOCK_SEVERITY_VALUES
    assert _literal(schema.EnforcementMode) == CHECK_POLICY_ENFORCEMENT_MODE_VALUES
    assert _literal(schema.MissingRunMode) == CHECK_POLICY_MISSING_RUN_MODE_VALUES
    assert _literal(schema.PolicyChangeApproval) == POLICY_CHANGE_APPROVAL_VALUES
    assert _literal(schema.BlockPriority) == CHECK_POLICY_BLOCK_PRIORITY_VALUES
    assert FIELD_VALUES == {
        "block_severity": CHECK_POLICY_BLOCK_SEVERITY_VALUES,
        "enforcement_mode": CHECK_POLICY_ENFORCEMENT_MODE_VALUES,
        "missing_run_mode": CHECK_POLICY_MISSING_RUN_MODE_VALUES,
        "block_priority": CHECK_POLICY_BLOCK_PRIORITY_VALUES,
    }


def test_the_approval_order_is_the_vocabulary_loosest_first() -> None:
    order = STRICTNESS["policy_change_approval"]
    assert isinstance(order, RankedOrder)
    assert order.loosest_first == POLICY_CHANGE_APPROVAL_VALUES


def test_the_migration_check_is_frozen_to_the_model_vocabulary() -> None:
    import importlib.util

    path = Path(__file__).resolve().parents[2] / "alembic/versions/0124_policy_change_settings.py"
    spec = importlib.util.spec_from_file_location("policy_change_settings_0124", path)
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    assert migration._VOCAB_CHECKS == {
        "ck_organizations_policy_change_approval": POLICY_CHANGE_APPROVAL_VALUES
    }
