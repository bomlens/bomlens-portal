# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The security check findings SLA without a database (unit 2a-12).

The window settings and their order, the Python reading of ``due_on`` and of
"overdue", the vocabularies the API and the catalogs share with the service
(hardening rule 2), and the sweep's window. The SQL twins are held to these
functions on PostgreSQL by ``tests/integration/test_security_finding_sla.py``.
"""

from __future__ import annotations

import json
import re
import typing
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from core import config
from models.scan import VULN_SEVERITY_VALUES
from models.security_check_vocab import CHECK_TYPE_VALUES
from schemas.security_finding_read import SecurityFindingItem, SlaFilter
from services import security_finding_sla as sla
from services.due_date import (
    security_finding_committed_due_on,
    security_finding_due_on,
    security_finding_overdue,
)
from services.security_check_alerts import MESSAGE_KEYS, SLA_BREACH
from tasks import security_finding_sla as sweep

LOCALES = Path(__file__).resolve().parents[3] / "frontend" / "src" / "locales"
PLACEHOLDER = re.compile(r"{{(\w+)}}")


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for check in CHECK_TYPE_VALUES:
        for severity in sla.SLA_SEVERITIES:
            monkeypatch.delenv(
                f"SECURITY_FINDING_SLA_DAYS_{check.upper()}_{severity.upper()}", raising=False
            )
    for severity in sla.SLA_SEVERITIES:
        monkeypatch.delenv(f"VULN_SLA_DAYS_{severity.upper()}", raising=False)


# ---------------------------------------------------------------------------
# Windows
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("severity", "days"), [("critical", 7), ("high", 7), ("medium", 14), ("low", 30)]
)
def test_the_secret_gate_has_short_defaults(severity: str, days: int) -> None:
    assert config.security_finding_sla_days("secret_detection", severity) == days


@pytest.mark.parametrize("check", [c for c in CHECK_TYPE_VALUES if c != "secret_detection"])
@pytest.mark.parametrize("severity", ["critical", "high", "medium", "low"])
def test_other_gates_follow_the_sca_windows(
    check: str, severity: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert config.security_finding_sla_days(check, severity) == config.vuln_sla_days(severity)
    monkeypatch.setenv(f"VULN_SLA_DAYS_{severity.upper()}", "41")
    assert config.security_finding_sla_days(check, severity) == 41


def test_the_secret_gate_default_wins_over_the_sca_window(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VULN_SLA_DAYS_LOW", "400")
    assert config.security_finding_sla_days("secret_detection", "low") == 30


@pytest.mark.parametrize("check", CHECK_TYPE_VALUES)
def test_a_gate_key_wins_over_every_fallback(check: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VULN_SLA_DAYS_HIGH", "41")
    monkeypatch.setenv(f"SECURITY_FINDING_SLA_DAYS_{check.upper()}_HIGH", " 3 ")
    assert config.security_finding_sla_days(check, "high") == 3
    # Only that gate and severity.
    assert config.security_finding_sla_days(check, "critical") != 3
    other = next(c for c in CHECK_TYPE_VALUES if c != check)
    assert config.security_finding_sla_days(other, "high") != 3


@pytest.mark.parametrize("raw", ["", "  ", "abc", "0", "-5", "3651", "1.5"])
def test_an_unusable_value_counts_as_unset(raw: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_SLA_DAYS_SAST_HIGH", raw)
    monkeypatch.setenv("SECURITY_FINDING_SLA_DAYS_SECRET_DETECTION_HIGH", raw)
    assert config.security_finding_sla_days("sast", "high") == 30
    assert config.security_finding_sla_days("secret_detection", "high") == 7


def test_the_bounds_are_inclusive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_SLA_DAYS_SAST_HIGH", "3650")
    assert config.security_finding_sla_days("sast", "high") == 3650
    monkeypatch.setenv("SECURITY_FINDING_SLA_DAYS_SAST_HIGH", "1")
    assert config.security_finding_sla_days("sast", "high") == 1


@pytest.mark.parametrize("severity", ["info", "unknown", "", "bogus"])
def test_severities_without_a_window(severity: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(f"SECURITY_FINDING_SLA_DAYS_SAST_{severity.upper()}", "5")
    assert config.security_finding_sla_days("sast", severity) is None


def test_the_window_severities_are_the_stored_ones_with_a_window() -> None:
    assert set(sla.SLA_SEVERITIES) == {
        s for s in VULN_SEVERITY_VALUES if config.vuln_sla_days(s) is not None
    }
    assert set(config.SECURITY_FINDING_SLA_DEFAULT_DAYS) <= set(CHECK_TYPE_VALUES)


# ---------------------------------------------------------------------------
# due_on and overdue (Python twins)
# ---------------------------------------------------------------------------


def test_due_on_is_the_utc_day_of_the_start_plus_window_and_pauses() -> None:
    # 23:30 at UTC-5 is already the next UTC day.
    from zoneinfo import ZoneInfo

    start = datetime(2026, 12, 1, 23, 30, tzinfo=ZoneInfo("America/New_York"))
    assert security_finding_due_on(sla_started_at=start, days=7) == date(2026, 12, 9)
    assert security_finding_due_on(sla_started_at=start, days=7, paused_days=3) == date(
        2026, 12, 12
    )


def test_no_start_or_no_window_is_no_deadline() -> None:
    start = datetime(2026, 12, 1, tzinfo=UTC)
    assert security_finding_due_on(sla_started_at=None, days=7) is None
    assert security_finding_due_on(sla_started_at=start, days=None) is None


@pytest.mark.parametrize(
    ("due_on", "open_status", "paused", "expected"),
    [
        (date(2026, 12, 7), True, False, True),
        # The last day itself is not late.
        (date(2026, 12, 8), True, False, False),
        (date(2026, 12, 9), True, False, False),
        (date(2026, 12, 7), False, False, False),
        (date(2026, 12, 7), True, True, False),
        (None, True, False, False),
    ],
)
def test_overdue(due_on: date | None, open_status: bool, paused: bool, expected: bool) -> None:
    today = date(2026, 12, 8)
    assert (
        security_finding_overdue(due_on=due_on, open_status=open_status, paused=paused, today=today)
        is expected
    )


# ---------------------------------------------------------------------------
# Shared vocabularies (hardening rule 2)
# ---------------------------------------------------------------------------


def test_the_filter_values_are_the_api_values() -> None:
    assert set(typing.get_args(SlaFilter)) == set(sla.SLA_FILTER_VALUES)
    for value in sla.SLA_FILTER_VALUES:
        sla.sla_filter(value, date(2026, 12, 8), 7)
    with pytest.raises(ValueError):
        sla.sla_filter("late", date(2026, 12, 8), 7)


def test_the_list_item_carries_the_sla_fields() -> None:
    assert {"due_on", "overdue", "sla_paused", "sla_paused_days", "sla_started_at"} <= set(
        SecurityFindingItem.model_fields
    )


def _catalog(lang: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(
        (LOCALES / lang / "notifications.json").read_text(encoding="utf-8")
    )
    return data["message"]  # type: ignore[no-any-return]


def test_the_breach_text_matches_its_english_fallback_and_what_it_carries() -> None:
    assert SLA_BREACH in MESSAGE_KEYS
    since = datetime(2026, 12, 7, 3, 5, tzinfo=UTC)
    title, body = sweep.message_text("Billing", 4, since)
    values = {"project_name": "Billing", "count": "4", "since": since.isoformat()}
    for lang in ("en", "ko"):
        text = _catalog(lang)[SLA_BREACH]
        used = set(PLACEHOLDER.findall(text["title"])) | set(PLACEHOLDER.findall(text["body"]))
        assert used == set(values), lang
    en = _catalog("en")[SLA_BREACH]
    assert PLACEHOLDER.sub(lambda m: values[m.group(1)], en["title"]) == title
    assert PLACEHOLDER.sub(lambda m: values[m.group(1)], en["body"]) == body


# ---------------------------------------------------------------------------
# The sweep's window
# ---------------------------------------------------------------------------

NOW = datetime(2026, 12, 14, 3, 5, tzinfo=UTC)


@pytest.mark.parametrize(
    ("anchor", "expected"),
    [
        (None, NOW - timedelta(hours=24)),
        (NOW, NOW - timedelta(hours=24)),
        (NOW + timedelta(minutes=1), NOW - timedelta(hours=24)),
        (NOW - timedelta(hours=50), NOW - timedelta(hours=50)),
        (NOW - timedelta(days=7), NOW - timedelta(days=7)),
        (NOW - timedelta(days=30), NOW - timedelta(days=7)),
    ],
)
def test_window_start(anchor: datetime | None, expected: datetime) -> None:
    assert sweep.window_start(anchor, now=NOW) == expected


def test_the_sweep_does_nothing_with_the_flag_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "false")

    def boom(**_kwargs: Any) -> None:
        raise AssertionError("refreshed while off")

    monkeypatch.setattr(sweep, "refresh_all", boom)
    summary = sweep.run_sweep(now=NOW)
    assert summary["skipped_reason"] == "disabled"
    assert "detail_code" not in summary
    assert sweep.security_finding_sla_refresh_task() == {
        "enabled": False,
        "skipped_reason": "disabled",
    }


def test_an_unexpected_error_is_no_anchor(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")

    def boom(**_kwargs: Any) -> None:
        raise RuntimeError("database gone")

    monkeypatch.setattr(sweep, "refresh_all", boom)
    summary = sweep.security_finding_sla_sweep_task()
    assert summary["skipped_reason"] == "unexpected:RuntimeError"
    assert "detail_code" not in summary


@pytest.mark.parametrize("raw", ["0", "-1", "3651", "99999999", "x"])
def test_the_sca_fallback_has_the_same_bounds(raw: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """S2: an out of range ``VULN_SLA_DAYS_*`` falls back to its default, on
    the SCA list and on every gate that falls back to it."""
    monkeypatch.setenv("VULN_SLA_DAYS_HIGH", raw)
    assert config.vuln_sla_days("high") == 30
    assert config.security_finding_sla_days("sast", "high") == 30


def test_the_sca_fallback_bounds_are_inclusive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VULN_SLA_DAYS_HIGH", "3650")
    assert config.security_finding_sla_days("iac", "high") == 3650


# ---------------------------------------------------------------------------
# The committed day of a package finding (stage 2b-09b)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("computed", "committed", "expected"),
    [
        (date(2026, 12, 9), date(2026, 12, 5), date(2026, 12, 5)),
        (date(2026, 12, 9), date(2026, 12, 9), date(2026, 12, 9)),
        (date(2026, 12, 9), date(2026, 12, 20), date(2026, 12, 9)),
        (date(2026, 12, 9), None, date(2026, 12, 9)),
        (None, date(2026, 12, 20), date(2026, 12, 20)),
        (None, None, None),
    ],
)
def test_the_committed_day_wins_only_when_earlier(
    computed: date | None, committed: date | None, expected: date | None
) -> None:
    assert (
        security_finding_committed_due_on(computed=computed, committed_due_on=committed) == expected
    )
