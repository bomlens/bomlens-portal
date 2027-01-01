# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Stage 2a settings and the audit exclusions of migration 0105.

The flag turns the stage 2a findings workflow on. It was off by default until
its last screen shipped (unit 2a-14c, plan revision 1, R8) and is on by
default since: unset means on, and a value set to anything but an explicit
true token, a typo included, turns it off.

The audit exclusion list decides which tables the ORM listener writes audit
rows for. Stage 2a adds two high-volume bookkeeping tables to it and leaves
holds, exceptions and judgment states audited (R13), so the whole list is
pinned here: a table that drops off or joins it shows up as a diff.

``SECURITY_FINDING_RESOLVED_RETENTION_DAYS`` decides when a resolved finding
may be deleted (unit 2a-03). A value below its minimum, 0 included, must not
shorten the window: the default is used.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from core.audit import _NON_AUDITED_TABLES
from core.config import (
    security_check_drop_hold_min,
    security_check_drop_hold_ratio,
    security_finding_resolved_retention_days,
    security_finding_states_enabled,
)
from models import Base


def test_on_when_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SECURITY_FINDING_STATES_ENABLED", raising=False)
    assert security_finding_states_enabled() is True


_COMPOSE_LINE = re.compile(
    r"^\s+SECURITY_FINDING_STATES_ENABLED: "
    r"\$\{SECURITY_FINDING_STATES_ENABLED(?P<op>:?-)(?P<default>[^}]*)\}$",
    re.M,
)


def _render(op: str, default: str, env: dict[str, str]) -> str:
    """Compose's interpolation of ``${VAR<op>default}`` (compose file spec):
    ``:-`` takes the default when VAR is unset or empty, ``-`` only when unset."""
    name = "SECURITY_FINDING_STATES_ENABLED"
    if name not in env:
        return default
    if op == ":-" and env[name] == "":
        return default
    return env[name]


def _compose_entry() -> tuple[str, str]:
    compose = (Path(__file__).resolve().parents[4] / "docker-compose.yml").read_text()
    [match] = list(_COMPOSE_LINE.finditer(compose))
    return match.group("op"), match.group("default")


def test_compose_passes_the_same_default() -> None:
    """docker-compose.yml fills an unset variable with the code's default."""
    _op, default = _compose_entry()
    assert default == "true"


@pytest.mark.parametrize(
    ("env", "enabled"),
    [
        ({}, True),
        ({"SECURITY_FINDING_STATES_ENABLED": ""}, False),
        ({"SECURITY_FINDING_STATES_ENABLED": "false"}, False),
        ({"SECURITY_FINDING_STATES_ENABLED": "true"}, True),
    ],
)
def test_compose_renders_an_empty_value_as_off(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str], enabled: bool
) -> None:
    """An empty ``SECURITY_FINDING_STATES_ENABLED=`` in .env reaches the backend
    as empty and turns the workflow off; ``:-`` would have turned it into the
    default (2a-14c security review S1)."""
    op, default = _compose_entry()
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", _render(op, default, env))
    assert security_finding_states_enabled() is enabled


def test_an_empty_value_is_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "")
    assert security_finding_states_enabled() is False


@pytest.mark.parametrize("raw", ["true", "TRUE", "1", "yes", "on", " true "])
def test_on_for_true_tokens(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", raw)
    assert security_finding_states_enabled() is True


@pytest.mark.parametrize("raw", ["", "false", "0", "no", "off", "ture", "enabled"])
def test_off_for_anything_else(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", raw)
    assert security_finding_states_enabled() is False


def test_read_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")
    assert security_finding_states_enabled() is False
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    assert security_finding_states_enabled() is True


def test_resolved_retention_defaults_to_two_years(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SECURITY_FINDING_RESOLVED_RETENTION_DAYS", raising=False)
    assert security_finding_resolved_retention_days() == 730


@pytest.mark.parametrize(("raw", "days"), [("365", 365), ("1000", 1000), ("9999", 3650)])
def test_resolved_retention_accepts_one_year_to_ten(
    monkeypatch: pytest.MonkeyPatch, raw: str, days: int
) -> None:
    monkeypatch.setenv("SECURITY_FINDING_RESOLVED_RETENTION_DAYS", raw)
    assert security_finding_resolved_retention_days() == days


@pytest.mark.parametrize("raw", ["0", "-1", "30", "364", "junk"])
def test_resolved_retention_below_the_minimum_uses_the_default(
    monkeypatch: pytest.MonkeyPatch, raw: str
) -> None:
    monkeypatch.setenv("SECURITY_FINDING_RESOLVED_RETENTION_DAYS", raw)
    assert security_finding_resolved_retention_days() == 730


def test_resolved_retention_is_read_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_RESOLVED_RETENTION_DAYS", "400")
    assert security_finding_resolved_retention_days() == 400
    monkeypatch.setenv("SECURITY_FINDING_RESOLVED_RETENTION_DAYS", "500")
    assert security_finding_resolved_retention_days() == 500


def test_audit_exclusions_are_pinned() -> None:
    assert _NON_AUDITED_TABLES == {
        "audit_logs",
        "alembic_version",
        "report_downloads",
        "audit_export_cursors",
        "security_check_upload_rejections",
        "security_check_results",
        "security_check_rules",
        "security_findings",
        "security_check_units",
        "security_finding_targets",
        "posture_daily_snapshots",
        "operator_alert_states",
        "operator_alert_notices",
        "sign_in_failure_counts",
        "source_match_results",
        "source_match_evidence",
        "source_match_reviews",
        "source_match_items",
        "source_match_decisions",
        "source_match_bundles",
        "source_match_deleted_refs",
    }


@pytest.mark.parametrize(
    "table",
    [
        "security_finding_holds",
        "finding_exceptions",
        "security_check_judgment_states",
        "transition_approvals",
    ],
)
def test_decision_tables_stay_audited(table: str) -> None:
    assert table in Base.metadata.tables
    assert table not in _NON_AUDITED_TABLES


def test_every_excluded_table_exists() -> None:
    """A misspelt name would exclude nothing and audit the real table."""
    missing = _NON_AUDITED_TABLES - set(Base.metadata.tables) - {"alembic_version"}
    assert not missing, missing


def test_drop_hold_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SECURITY_CHECK_DROP_HOLD_MIN", raising=False)
    monkeypatch.delenv("SECURITY_CHECK_DROP_HOLD_RATIO", raising=False)
    assert security_check_drop_hold_min() == 20
    assert security_check_drop_hold_ratio() == 0.5


@pytest.mark.parametrize(
    ("raw", "count"),
    [("5", 5), ("0", 1), ("-3", 1), ("junk", 20), ("", 20), ("999999999", 100_000)],
)
def test_drop_hold_min_is_clamped_toward_holding(
    monkeypatch: pytest.MonkeyPatch, raw: str, count: int
) -> None:
    """A lower limit holds more resolutions, never fewer, so a value below 1
    becomes 1; junk is the default."""
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", raw)
    assert security_check_drop_hold_min() == count


@pytest.mark.parametrize(
    ("raw", "ratio"),
    [("0.25", 0.25), ("-1", 0.0), ("7", 1.0), ("nan", 0.5), ("inf", 0.5), ("half", 0.5)],
)
def test_drop_hold_ratio_is_clamped_into_zero_to_one(
    monkeypatch: pytest.MonkeyPatch, raw: str, ratio: float
) -> None:
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_RATIO", raw)
    assert security_check_drop_hold_ratio() == ratio


def test_drop_hold_settings_are_read_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "3")
    assert security_check_drop_hold_min() == 3
    monkeypatch.setenv("SECURITY_CHECK_DROP_HOLD_MIN", "4")
    assert security_check_drop_hold_min() == 4


def test_the_helm_chart_passes_the_switch_with_the_same_default() -> None:
    """Helm installs turn the workflow off the way compose installs do: one
    value, rendered into the ConfigMap that backend, workers and beat read."""
    import yaml

    chart = Path(__file__).resolve().parents[4] / "charts" / "trustedoss"
    values = yaml.safe_load((chart / "values.yaml").read_text())
    assert values["env"]["securityFindingStates"] is True
    configmap = (chart / "templates" / "configmap-env.yaml").read_text()
    assert (
        "SECURITY_FINDING_STATES_ENABLED: {{ .Values.env.securityFindingStates | quote }}"
        in configmap
    )
