# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A setting that is ignored is named in the log, and its value is not.

The value may be a password that landed in the wrong variable, and logs are
collected, forwarded and pasted into tickets.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from structlog.testing import capture_logs

from core import config
from integrations.license_fetcher import cache_ttl_seconds
from integrations.trivy import trivy_db_refresh_interval_hours
from services import (
    admin_disk_service,
    admin_health_service,
    license_policy_service,
    policy_gate,
)
from services.task_run_recorder import task_run_retention_days

WORD = "Zq7vXw2kTn9rLp4s"
DIGITS = "918273645546372819"


@pytest.mark.parametrize(
    ("name", "raw", "read", "applied"),
    [
        ("DB_POOL_SIZE", DIGITS, config.db_pool_size, 200),
        ("DB_POOL_SIZE", f"-{DIGITS}", config.db_pool_size, 1),
        ("DISK_HARD_LIMIT_PCT", WORD, config.disk_hard_limit_pct, 95),
        ("DISK_HARD_LIMIT_PCT", DIGITS, config.disk_hard_limit_pct, 100),
        ("DISK_HARD_LIMIT_PCT", f"-{DIGITS}", config.disk_hard_limit_pct, 50),
        ("LOGIN_THROTTLE_FAILURES", WORD, config.login_throttle_failures, 10),
        ("LOGIN_THROTTLE_WINDOWS", WORD, config.login_throttle_windows, (60, 300, 900, 1800)),
        ("PERMISSION_CACHE_TTL_SECONDS", WORD, config.permission_cache_ttl_seconds, 0),
        (
            "SECURITY_CHECK_RUN_RETENTION_DAYS",
            f"-{DIGITS}",
            config.security_check_run_retention_days,
            None,
        ),
        ("TRIVY_DB_REFRESH_HOURS", WORD, trivy_db_refresh_interval_hours, 168),
        ("TASK_RUN_RETENTION_DAYS", WORD, task_run_retention_days, 90),
        ("DISK_THRESHOLD_WARNING_PCT", WORD, admin_disk_service._threshold_warning, 80),
        ("DISK_THRESHOLD_CRITICAL_PCT", "nan", admin_disk_service._threshold_critical, 90),
        ("HEALTH_ACTIVE_SCANS_WARN", WORD, admin_health_service._active_scans_warn, 50),
        ("HEALTH_ACTIVE_SCANS_CRIT", WORD, admin_health_service._active_scans_crit, 200),
        ("GATE_EPSS_THRESHOLD", WORD, policy_gate._resolve_epss_threshold, None),
        ("GATE_EPSS_THRESHOLD", DIGITS, policy_gate._resolve_epss_threshold, None),
        ("GATE_EPSS_ON_MISSING_DATA", WORD, policy_gate._resolve_epss_on_missing_data, "allow"),
        (
            "GATE_KEV_ON_MISSING_DATA",
            WORD,
            lambda: policy_gate._resolve_axis_on_missing_data("GATE_KEV_ON_MISSING_DATA"),
            "allow",
        ),
        ("LICENSE_WAIVE_MAX_DAYS", WORD, license_policy_service._max_waive_days, 90),
        ("LICENSE_WAIVE_MAX_DAYS", f"-{DIGITS}", license_policy_service._max_waive_days, 90),
        ("MALICIOUS_WAIVE_MAX_DAYS", WORD, license_policy_service._max_malicious_waive_days, None),
        (
            "MALICIOUS_WAIVE_MAX_DAYS",
            f"-{DIGITS}",
            license_policy_service._max_malicious_waive_days,
            None,
        ),
        ("LICENSE_FETCH_TTL_SECONDS", WORD, cache_ttl_seconds, 24 * 3600),
    ],
)
def test_the_name_is_logged_and_the_value_is_not(
    monkeypatch: pytest.MonkeyPatch, name: str, raw: str, read: Callable[[], Any], applied: Any
) -> None:
    monkeypatch.setenv(name, raw)
    with capture_logs() as logs:
        value = read()
    if applied is not None:
        assert value == applied
    assert [entry["env_var"] for entry in logs] == [name]
    assert WORD.lower() not in repr(logs).lower() and DIGITS not in repr(logs)


@pytest.mark.parametrize(("raw", "days"), [("", 90), ("30", 30), ("-1", 0), (DIGITS, 36_500)])
def test_the_retention_stays_a_number_of_days(
    monkeypatch: pytest.MonkeyPatch, raw: str, days: int
) -> None:
    monkeypatch.setenv("TASK_RUN_RETENTION_DAYS", raw)
    assert task_run_retention_days() == days
