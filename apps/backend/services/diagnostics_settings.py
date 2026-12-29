# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The settings the diagnostics file names, and what it may say about each.

A list of names, not a walk over ``os.environ``: a setting is in the file
because somebody wrote it here. Nothing returns what the variable holds as
text. A choice is one of its listed values, a number has to fit its range, and
anything that names a place, a person or a secret is only ``configured`` or
not.

The accessors in ``core.config`` replace a value they cannot use with the
default, which would read as "nobody changed this". So the variable is looked
at as well: ``invalid`` means that what is written there is not what applies,
and ``overridden`` that it could be, but another setting decides. Many are read
only while another one is on, and few accessors know: the code that uses them
asks both. ``needs`` says which, and the tests compare it with that code. Two
kinds are not declared: a setting that still does something without the other
one, and a feature that waits for an address, which the file has as
``configured``.

The file is made in the backend container, so a setting only a worker gets is
not listed: it would read as its default whatever the worker has.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from math import isfinite
from typing import Final

from limits import parse_many

from core import config
from integrations.trivy import trivy_db_refresh_interval_hours
from services import admin_disk_service, admin_health_service, task_run_recorder

DEFAULT: Final = "default"
SET: Final = "set"
INVALID: Final = "invalid"
OUT_OF_RANGE: Final = "out_of_range"
OVERRIDDEN: Final = "overridden"
NOT_SHOWN: Final = "not_shown"


#: The other settings a value is used with. All of them have to say yes.
Needs = tuple[Callable[[], bool], ...]


def _source_scans_in_process() -> bool:
    return config.scan_engine() == "inprocess"


def _source_scans_with_the_engine() -> bool:
    return config.scan_engine() == "bomlens"


def _source_is_kept() -> bool:
    return config.scan_source_retention() == "latest"


@dataclass(frozen=True)
class Choice:
    values: tuple[str, ...]
    default: str
    effective: Callable[[], str]
    #: Other words the portal takes for one of ``values``, in upper case.
    aliases: Mapping[str, str] = field(default_factory=dict)
    needs: Needs = ()


@dataclass(frozen=True)
class Number:
    """``low`` to ``high`` is what the file may show, wide enough for any
    sensible value and too narrow for a number that is really a secret."""

    low: float
    high: float
    default: float
    effective: Callable[[], float]
    #: Takes only what ``int()`` takes. The others are percentages.
    whole: bool = True
    #: Raised when another setting asks for more.
    raised_by_another: bool = False
    needs: Needs = ()


@dataclass(frozen=True)
class Switch:
    default: bool
    effective: Callable[[], bool]
    needs: Needs = ()
    #: ``effective`` asks ``needs`` itself, so its "off" can be theirs.
    asks_itself: bool = False


def _exceptions_in_gate() -> str:
    for_all = config.gate_reflects_exceptions_for_all()
    return "organization" if for_all is None else str(for_all).lower()


CHOICES: Final[dict[str, Choice]] = {
    "APP_ENV": Choice(("dev", "test", "demo", "staging", "prod"), "dev", config.app_env),
    "LOG_LEVEL": Choice(
        ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"),
        "INFO",
        config.log_level,
        # ``logging`` has both names.
        aliases={"WARN": "WARNING", "FATAL": "CRITICAL"},
    ),
    # Unset: each organization's own setting decides.
    "GATE_FIELD_REFLECTS_EXCEPTIONS": Choice(
        ("organization", "true", "false"),
        "organization",
        _exceptions_in_gate,
        aliases={"1": "true", "YES": "true", "ON": "true",
                 "0": "false", "NO": "false", "OFF": "false"},
    ),
    "TRUSTEDOSS_SCAN_BACKEND": Choice(("real", "mock"), "real", config.scan_backend_mode),
    "SCAN_EXECUTOR": Choice(
        ("inprocess", "local_docker", "k8s_job"),
        "inprocess",
        config.scan_executor_mode,
        needs=(_source_scans_in_process,),
    ),
    "SCAN_ENGINE": Choice(config.SCAN_ENGINE_VALUES, "inprocess", config.scan_engine),
    "SCAN_CONTAINER_ENGINE": Choice(
        config.SCAN_ENGINE_VALUES, "inprocess", config.scan_container_engine
    ),
    "SCAN_SOURCE_RETENTION": Choice(
        ("latest", "sbom-only", "none"), "latest", config.scan_source_retention
    ),
}

NUMBERS: Final[dict[str, Number]] = {
    "ACCESS_TOKEN_EXPIRE_MINUTES": Number(0, 10_000, 30, config.access_token_expire_minutes),
    "REFRESH_TOKEN_EXPIRE_DAYS": Number(0, 400, 7, config.refresh_token_expire_days),
    "PERMISSION_CACHE_TTL_SECONDS": Number(0, 3600, 0, config.permission_cache_ttl_seconds),
    "LOGIN_THROTTLE_FAILURES": Number(
        0, 1000, 10, config.login_throttle_failures, needs=(config.login_throttle_enabled,)
    ),
    "UVICORN_WORKERS": Number(0, 256, 4, config.uvicorn_workers),
    "DB_POOL_SIZE": Number(0, 1000, 5, config.db_pool_size),
    "DB_MAX_OVERFLOW": Number(0, 1000, 3, config.db_max_overflow),
    "DB_POOL_TIMEOUT": Number(0, 3600, 30, config.db_pool_timeout_seconds),
    "SCAN_CONCURRENCY_CAP_PER_TEAM": Number(0, 10_000, 10, config.scan_concurrency_cap_per_team),
    "SCAN_QUEUE_SLOT_COUNT": Number(
        0, 10_000, 2, config.scan_queue_slot_count, needs=(config.queue_backlog_metrics_enabled,)
    ),
    "SCAN_SOFT_TIME_LIMIT_SECONDS": Number(
        0, 100_000, 3600, config.scan_soft_time_limit_seconds
    ),
    "SCAN_HARD_TIME_LIMIT_SECONDS": Number(
        0, 100_000, 3900, config.scan_hard_time_limit_seconds, raised_by_another=True
    ),
    "VULN_REMATCH_INTERVAL_HOURS": Number(0, 168, 6, config.vuln_rematch_interval_hours),
    "VULN_REMATCH_BATCH_SIZE": Number(0, 5000, 50, config.vuln_rematch_batch_size),
    "TRIVY_DB_REFRESH_HOURS": Number(0, 9000, 168, trivy_db_refresh_interval_hours),
    "TASK_RUN_RETENTION_DAYS": Number(0, 4000, 90, task_run_recorder.task_run_retention_days),
    "AUDIT_LOG_RETENTION_DAYS": Number(0, 4000, 90, config.audit_log_retention_days),
    "AUDIT_EXPORT_LAG_SECONDS": Number(0, 3600, 30, config.audit_export_lag_seconds),
    "QUEUE_BACKLOG_ALERT_SCAN_QUEUE_THRESHOLD": Number(
        0, 100_000, 10, config.queue_backlog_alert_scan_queue_threshold
    ),
    "QUEUE_BACKLOG_ALERT_DEFAULT_QUEUE_THRESHOLD": Number(
        0, 100_000, 100, config.queue_backlog_alert_default_queue_threshold
    ),
    "QUEUE_BACKLOG_ALERT_SECURITY_CHECK_QUEUE_THRESHOLD": Number(
        0, 100_000, 50, config.queue_backlog_alert_security_check_queue_threshold
    ),
    "HEALTH_ACTIVE_SCANS_WARN": Number(
        0, 100_000, 50, admin_health_service._active_scans_warn
    ),
    "HEALTH_ACTIVE_SCANS_CRIT": Number(
        0, 100_000, 200, admin_health_service._active_scans_crit
    ),
    "DISK_THRESHOLD_WARNING_PCT": Number(
        0, 100, 80, admin_disk_service._threshold_warning, whole=False
    ),
    "DISK_THRESHOLD_CRITICAL_PCT": Number(
        0, 100, 90, admin_disk_service._threshold_critical, whole=False
    ),
    "DISK_HARD_LIMIT_PCT": Number(0, 100, 95, config.disk_hard_limit_pct, whole=False),
}

SWITCHES: Final[dict[str, Switch]] = {
    "AUTH_AUTO_REGISTER": Switch(False, config.auto_register_enabled),
    "AUTH_SELF_REGISTRATION": Switch(True, config.self_registration_enabled),
    "BLOCK_PRIORITY_ENABLED": Switch(False, config.block_priority_enabled),
    "BOMLENS_FORMAT_COMPAT_ENABLED": Switch(True, config.bomlens_format_compat_enabled),
    "CDXGEN_FETCH_LICENSE": Switch(False, config.cdxgen_fetch_license),
    "CELERY_WORKER_REMOTE_CONTROL": Switch(True, config.celery_worker_remote_control),
    "CHANGE_REQUESTS_ENABLED": Switch(True, config.change_requests_enabled),
    "CHECK_POLICIES_WRITE_ENABLED": Switch(True, config.check_policies_write_enabled),
    "COMMIT_PINNED_SCANS_ENABLED": Switch(False, config.commit_pinned_scans_enabled),
    "COMMIT_STATUS_FORGERY_CHECK_ENABLED": Switch(
        False,
        config.commit_status_forgery_check_enabled,
        needs=(config.gate_verdicts_enabled,),
        asks_itself=True,
    ),
    "COMMIT_STATUS_PENDING_ENABLED": Switch(
        False,
        config.commit_status_pending_enabled,
        needs=(config.gate_verdicts_enabled,),
        asks_itself=True,
    ),
    "COSIGN_KEYLESS": Switch(False, config.cosign_keyless),
    "DEMO_ALLOW_SANDBOX_SCANS": Switch(False, config.demo_allow_sandbox_scans),
    "DEMO_READ_ONLY": Switch(False, config.demo_read_only),
    "DEPENDENCY_SCOPE_EXCLUDED_ENABLED": Switch(False, config.dependency_scope_excluded_enabled),
    "DEPLOYMENT_RECORDS_ENABLED": Switch(
        False, config.deployment_records_enabled, needs=(config.services_enabled,)
    ),
    "EOL_ENABLED": Switch(True, config.eol_enabled),
    "EOL_REFRESH_ENABLED": Switch(
        False, config.eol_refresh_enabled, needs=(config.eol_enabled,)
    ),
    "EPSS_REFRESH_ENABLED": Switch(False, config.epss_refresh_enabled),
    "EXTERNAL_PACKAGE_LOOKUP_ENABLED": Switch(True, config.external_package_lookup_enabled),
    "FINDING_HISTORY_ENABLED": Switch(True, config.finding_history_enabled),
    "GATE_CHECKS_ENABLED": Switch(True, config.gate_checks_enabled),
    "GATE_VERDICTS_ENABLED": Switch(False, config.gate_verdicts_enabled),
    "GROUP_CASCADE_ENABLED": Switch(True, config.group_cascade_enabled),
    "INTAKE_REQUESTS_ENABLED": Switch(False, config.intake_requests_enabled),
    "KEV_REFRESH_ENABLED": Switch(True, config.kev_refresh_enabled),
    "LICENSE_FETCH_ENABLED": Switch(True, config.license_fetch_enabled),
    "LOGIN_THROTTLE_ENABLED": Switch(True, config.login_throttle_enabled),
    "MALICIOUS_ENABLED": Switch(True, config.malicious_enabled),
    "MALICIOUS_REFRESH_ENABLED": Switch(
        False, config.malicious_refresh_enabled, needs=(config.malicious_enabled,)
    ),
    "METRICS_ENABLED": Switch(False, config.metrics_enabled),
    "POSTURE_SNAPSHOTS_ENABLED": Switch(True, config.posture_snapshots_enabled),
    "PRIORITY_STORAGE_ENABLED": Switch(False, config.priority_storage_enabled),
    "QUEUE_BACKLOG_ALERT_ENABLED": Switch(
        False, config.queue_backlog_alert_enabled, needs=(config.queue_backlog_metrics_enabled,)
    ),
    "QUEUE_BACKLOG_METRICS_ENABLED": Switch(False, config.queue_backlog_metrics_enabled),
    # It reads the source a scan has kept.
    "REACHABILITY_ENABLED": Switch(
        True, config.reachability_enabled, needs=(_source_is_kept,)
    ),
    "RISK_V2_ENABLED": Switch(False, config.risk_v2_enabled),
    "SCANCODE_ENABLED": Switch(False, config.scancode_enabled),
    "SCANOSS_ENABLED": Switch(
        False, config.scanoss_enabled, needs=(_source_scans_in_process,)
    ),
    "SCAN_BOMLENS_STAGE1_READ_ONLY_ROOT": Switch(
        True, config.bomlens_stage1_read_only_root, needs=(_source_scans_with_the_engine,)
    ),
    "SCAN_LOG_PERSIST_ENABLED": Switch(True, config.scan_log_persist_enabled),
    "SCAN_SCOPE_FILTER_ENABLED": Switch(True, config.scan_scope_filter_enabled),
    "SCAN_SCOPE_FILTER_MAVEN_ENABLED": Switch(
        True,
        config.scan_scope_filter_maven_enabled,
        needs=(config.scan_scope_filter_enabled, _source_scans_in_process),
    ),
    "SCAN_SCOPE_FILTER_NODE_ENABLED": Switch(
        True,
        config.scan_scope_filter_node_enabled,
        needs=(config.scan_scope_filter_enabled, _source_scans_in_process),
    ),
    "SCAN_SCOPE_FILTER_NON_DEPLOYABLE_ENABLED": Switch(
        True,
        config.scan_scope_filter_non_deployable_enabled,
        needs=(config.scan_scope_filter_enabled,),
    ),
    "SECURITY_CHECK_REPORTED_SERVICE_ENABLED": Switch(
        False, config.security_check_reported_service_enabled
    ),
    "SECURITY_FINDING_STATES_ENABLED": Switch(True, config.security_finding_states_enabled),
    "SERVICES_ENABLED": Switch(False, config.services_enabled),
    "SMTP_USE_STARTTLS": Switch(True, config.smtp_use_starttls),
    "TRIVY_DB_BOOTSTRAP_ON_START": Switch(True, config.trivy_db_bootstrap_on_start),
    "VCS_CONNECTIONS_ENABLED": Switch(False, config.vcs_connections_enabled),
    "VULN_SLA_ALERTS_ENABLED": Switch(True, config.vuln_sla_alerts_enabled),
    "WEBHOOK_CAPACITY_RETRY_ENABLED": Switch(True, config.webhook_capacity_retry_enabled),
}

RATES: Final[dict[str, str]] = {
    "API_READ_RATE_LIMIT": "60/minute",
    "CSV_EXPORT_RATE_LIMIT": "5/minute",
    "PASSWORD_RESET_RATE_LIMIT": "5/minute",
    "REFRESH_RATE_LIMIT": "30/minute",
    "REGISTRATION_RATE_LIMIT": "5/minute",
    "SCAN_TRIGGER_RATE_LIMIT": "20/minute",
    "SEARCH_RATE_LIMIT": "20/minute",
    "WEBHOOK_RATE_LIMIT": "120/minute",
}
#: The most requests a rate limit may show.
RATE_HIGH: Final = 100_000
RATE_PERIODS: Final = ("second", "minute", "hour", "day")

#: Addresses, paths, names and secrets. Only whether each holds anything.
PRESENCE: Final[tuple[str, ...]] = (
    "API_KEY_HMAC_SECRET",
    "AUDIT_EXPORT_TOKEN",
    "AUDIT_EXPORT_URL",
    "AUDIT_HASH_KEY",
    "BACKUPS_ROOT",
    "CORS_ALLOWED_ORIGINS",
    "COSIGN_KEY_PATH",
    "DATABASE_URL",
    "DATABASE_URL_APP",
    "EPSS_FEED_URL",
    "GITHUB_API_URL",
    "GITHUB_APP_ENCRYPTION_KEY",
    "GITHUB_CLIENT_ID",
    "GITHUB_CLIENT_SECRET",
    "GITLAB_API_BASE",
    "GOOGLE_CLIENT_ID",
    "GOOGLE_CLIENT_SECRET",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "KEV_FEED_URL",
    "METRICS_TOKEN",
    "NO_PROXY",
    "OIDC_CLIENT_ID",
    "OIDC_CLIENT_SECRET",
    "OIDC_GROUP_ROLE_MAP",
    "OIDC_ISSUER",
    "PORTAL_PUBLIC_URL",
    "REDIS_URL",
    "SCANOSS_API_KEY",
    "SCANOSS_API_URL",
    "SCAN_BOMLENS_IMAGE",
    "SECRET_KEY",
    "SECURITY_CHECK_STORAGE_PATH",
    "SLACK_WEBHOOK_URL",
    "SMTP_HOST",
    "SMTP_PASSWORD",
    "SMTP_USER",
    "SSL_CERT_FILE",
    "TEAMS_WEBHOOK_URL",
    "TICKET_WEBHOOK_TOKEN",
    "TICKET_WEBHOOK_URL",
    "TRIVY_CACHE_DIR",
    "TRIVY_DB_REPOSITORY",
    "WORKSPACE_HOST_PATH",
)

_ON: Final = frozenset({"1", "true", "yes", "on"})
_OFF: Final = frozenset({"0", "false", "no", "off"})
_RATE: Final = re.compile(r"([0-9]{1,9})/(second|minute|hour|day)")


def _raw(name: str) -> str:
    return os.getenv(name, "").strip()


def _applies(effective: Callable[[], object]) -> object:
    """What the portal uses, or ``None`` when its own reading fails."""
    try:
        return effective()
    except Exception:  # noqa: BLE001 - the state says so
        return None


def _used(needs: Needs) -> bool:
    return all(_applies(need) for need in needs)


def read_choice(name: str) -> tuple[str, str | None]:
    """``(state, value that applies)``. No value when it is not used."""
    state, value = _read_choice(name)
    if _used(CHOICES[name].needs):
        return state, value
    return (state if state == INVALID else OVERRIDDEN), None


def _read_choice(name: str) -> tuple[str, str | None]:
    spec = CHOICES[name]
    raw = _raw(name)
    applied = _applies(spec.effective)
    if isinstance(applied, str):
        applied = spec.aliases.get(applied.upper(), applied)
    value = applied if isinstance(applied, str) and applied in spec.values else None
    written = spec.aliases.get(raw.upper(), raw)
    if value is None or (raw and written.lower() != value.lower()):
        return INVALID, value
    return (DEFAULT if value == spec.default else SET), value


def _written(raw: str, spec: Number) -> float:
    if not raw:
        return spec.default
    try:
        return float(int(raw)) if spec.whole else float(raw)
    except (ValueError, OverflowError):
        return float("nan")


def read_number(name: str) -> tuple[str, float | None]:
    """``(state, number that applies)``. No number when it is not used. A
    percentage has one decimal: a long row of them is more likely a secret than
    a threshold."""
    state, number = _read_number(name)
    if _used(NUMBERS[name].needs):
        return state, number
    return (state if state in (INVALID, OUT_OF_RANGE) else OVERRIDDEN), None


def _read_number(name: str) -> tuple[str, float | None]:
    spec = NUMBERS[name]
    raw = _raw(name)
    written = _written(raw, spec)
    if spec.whole and not isfinite(written):
        return INVALID, None
    if raw and isfinite(written) and not spec.low <= written <= spec.high:
        return OUT_OF_RANGE, None
    applied = _applies(spec.effective)
    if applied is None and isfinite(written):
        # Fails for another setting's sake: the hard scan limit reads the soft
        # one. This one is as it was written.
        applied = int(written) if written.is_integer() else written
    if not isinstance(applied, int | float) or not isfinite(applied):
        return INVALID, None
    if not spec.low <= applied <= spec.high:
        return OUT_OF_RANGE, None
    shown = applied if spec.whole else round(applied, 1)
    if raw and written != applied:
        raised = spec.raised_by_another and applied > written
        return (OVERRIDDEN if raised else INVALID), shown
    return (DEFAULT if applied == spec.default else SET), shown


def read_switch(name: str) -> tuple[str, bool]:
    """``(state, whether it is on)``: off when another setting keeps it off."""
    spec = SWITCHES[name]
    raw = _raw(name).lower()
    on = bool(_applies(spec.effective))
    used = _used(spec.needs)
    if raw and raw not in _ON | _OFF:
        return INVALID, on and used
    if spec.asks_itself and not used:
        return (OVERRIDDEN, False) if raw in _ON else (DEFAULT, False)
    if raw and (raw in _ON) != on:
        return INVALID, on and used
    if on and not used:
        return OVERRIDDEN, False
    return (DEFAULT if on == spec.default else SET), on


def read_rate(name: str) -> tuple[str, int | None, str | None]:
    """``(state, requests, period)``. Another form the limiter accepts, such as
    two limits at once, is ``not_shown``. ``RATELIMIT_DISABLED`` turns all of
    them off."""
    from core.ratelimit import _limiter_enabled

    state, requests, period = _read_rate(name)
    if state == INVALID or _limiter_enabled():
        return state, requests, period
    return OVERRIDDEN, None, None


def _read_rate(name: str) -> tuple[str, int | None, str | None]:
    raw = _raw(name) or RATES[name]
    match = _RATE.fullmatch(raw)
    if match is None:
        try:
            parse_many(raw)
        except ValueError:
            return INVALID, None, None
        return NOT_SHOWN, None, None
    requests = int(match[1])
    if requests > RATE_HIGH:
        return OUT_OF_RANGE, None, None
    return (DEFAULT if raw == RATES[name] else SET), requests, match[2]


def is_configured(name: str) -> bool:
    return bool(_raw(name))


__all__ = [
    "CHOICES",
    "NUMBERS",
    "PRESENCE",
    "RATES",
    "RATE_HIGH",
    "RATE_PERIODS",
    "SWITCHES",
    "is_configured",
    "read_choice",
    "read_number",
    "read_rate",
    "read_switch",
]
