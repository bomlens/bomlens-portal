# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
A scheduled task that is switched off leaves a ``skipped`` row.

Its return value decides that: without ``skipped_reason`` the row says
``succeeded``, and "off" cannot be told from "ran and had nothing to do". Each
scheduled task is run here with its switch off and read back from
``task_runs``. A task added to the schedule has to be put in one of the two
tables below, so this file fails until somebody has decided. It does not
notice a switch added to a task that is already in a table.
"""

from __future__ import annotations

import importlib
import uuid
from collections.abc import Iterator

import pytest
import sqlalchemy as sa

from core.config import database_url_sync
from models.sync_state import SYNC_SKIPPED_DISABLED, TASK_SKIPPED_NOT_CONFIGURED
from models.task_run import TaskRun
from tasks.celery_app import _TASK_INCLUDES, _build_beat_schedule, celery_app
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

_OFF = "false"

#: Task -> the settings that switch it off, and the reason its row gives.
SWITCHES: dict[str, tuple[dict[str, str], str]] = {
    "audit_log_retention_report": ({"AUDIT_EXPORT_URL": ""}, TASK_SKIPPED_NOT_CONFIGURED),
    "change_request_expiry": ({"CHANGE_REQUESTS_ENABLED": _OFF}, SYNC_SKIPPED_DISABLED),
    "commit_status_guard": (
        {"COMMIT_STATUS_PENDING_ENABLED": _OFF, "COMMIT_STATUS_FORGERY_CHECK_ENABLED": _OFF},
        SYNC_SKIPPED_DISABLED,
    ),
    "deployment_record_retention": ({"AUDIT_LOG_RETENTION_DAYS": "0"}, SYNC_SKIPPED_DISABLED),
    "eol_catalog_refresh": (
        {"EOL_ENABLED": _OFF, "EOL_REFRESH_ENABLED": _OFF},
        SYNC_SKIPPED_DISABLED,
    ),
    "epss_catalog_refresh": ({"EPSS_REFRESH_ENABLED": _OFF}, SYNC_SKIPPED_DISABLED),
    "export_audit_log": ({"AUDIT_EXPORT_URL": ""}, TASK_SKIPPED_NOT_CONFIGURED),
    "finding_episode_seed": ({"FINDING_HISTORY_ENABLED": _OFF}, SYNC_SKIPPED_DISABLED),
    "finding_priority_backfill": ({"PRIORITY_STORAGE_ENABLED": _OFF}, SYNC_SKIPPED_DISABLED),
    "finding_priority_catch_up": ({"PRIORITY_STORAGE_ENABLED": _OFF}, SYNC_SKIPPED_DISABLED),
    "gate_verdict_repost": ({"GATE_VERDICTS_ENABLED": _OFF}, SYNC_SKIPPED_DISABLED),
    "gate_verdict_retention": ({"AUDIT_LOG_RETENTION_DAYS": "0"}, SYNC_SKIPPED_DISABLED),
    "kev_catalog_refresh": ({"KEV_REFRESH_ENABLED": _OFF}, SYNC_SKIPPED_DISABLED),
    "malicious_catalog_refresh": (
        {"MALICIOUS_ENABLED": _OFF, "MALICIOUS_REFRESH_ENABLED": _OFF},
        SYNC_SKIPPED_DISABLED,
    ),
    "posture_snapshot": ({"POSTURE_SNAPSHOTS_ENABLED": _OFF}, SYNC_SKIPPED_DISABLED),
    "queue_backlog_alert_check": (
        {"QUEUE_BACKLOG_ALERT_ENABLED": _OFF, "QUEUE_BACKLOG_METRICS_ENABLED": _OFF},
        SYNC_SKIPPED_DISABLED,
    ),
    "security_check_unit_retire_sweep": (
        {"SECURITY_FINDING_STATES_ENABLED": _OFF},
        SYNC_SKIPPED_DISABLED,
    ),
    "security_finding_exception_expiry": (
        {"SECURITY_FINDING_STATES_ENABLED": _OFF},
        SYNC_SKIPPED_DISABLED,
    ),
    "security_finding_initial_calc": (
        {"SECURITY_FINDING_STATES_ENABLED": _OFF},
        SYNC_SKIPPED_DISABLED,
    ),
    "security_finding_sla_refresh": (
        {"SECURITY_FINDING_STATES_ENABLED": _OFF},
        SYNC_SKIPPED_DISABLED,
    ),
    "security_finding_sla_sweep": (
        {"SECURITY_FINDING_STATES_ENABLED": _OFF},
        SYNC_SKIPPED_DISABLED,
    ),
    "toolchain_cache_cleaner": ({"TOOLCHAIN_CACHE_MAX_BYTES": "0"}, SYNC_SKIPPED_DISABLED),
    "trivy_db_refresh": ({"TRUSTEDOSS_SCAN_BACKEND": "mock"}, SYNC_SKIPPED_DISABLED),
    "vuln_sla_sweep": ({"VULN_SLA_ALERTS_ENABLED": _OFF}, SYNC_SKIPPED_DISABLED),
}

#: Task -> why no setting switches it off.
ALWAYS_ON: dict[str, str] = {
    "anonymisation_expiry_sweep": "closes approval requests whose time has run out",
    "auth_token_retention": "removes expired sign-in tokens",
    "backup.run": "the nightly backup; a backup that did not run must not look normal",
    "bomlens_engine_reaper": "scheduled only while the engine is in use",
    "finding_episode_retention": "removes rows written before the history was switched off too",
    "operator_alert_check": "says what has stopped; nothing else would say it was off",
    "operational_retention": "each table's own period decides; zero keeps nothing",
    "posture_snapshot_retention": "removes rows written before snapshots were switched off too",
    "sca_identity_backfill": "a data repair that ends by itself",
    "sca_verdict_consistency": "a check of stored data",
    "scan_retention": "each kind's own setting decides what is kept",
    "scan_schedule_poll": "projects have schedules or do not",
    "scan_source_cleaner": "frees disk space",
    "security_check_alerts": "each project's own settings decide",
    "security_check_reclaim": "puts back uploads whose worker was stopped",
    "security_check_retention": "each table's own period decides",
    "source_archive_cleaner": "frees disk space",
    "source_match_preview_sweep": "closes previews whose worker was stopped",
    "stale_scan_reaper": "closes scans whose worker was stopped",
    "vulnerability_rematch_enqueue": "finds new vulnerabilities in stored SBOMs",
    "workspace_cleaner": "frees disk space",
}


def _scheduled(monkeypatch: pytest.MonkeyPatch) -> dict[str, dict[str, object]]:
    # The engine adds an entry of its own.
    monkeypatch.setenv("SCAN_ENGINE", "bomlens")
    return _build_beat_schedule()


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()
    # What a worker does when it starts; importing the app registers no task.
    for module in _TASK_INCLUDES:
        importlib.import_module(module)


@pytest.fixture
def connection() -> Iterator[sa.Connection]:
    engine = sa.create_engine(database_url_sync())
    with engine.connect() as conn:
        yield conn
    engine.dispose()


def test_every_scheduled_task_is_in_one_of_the_tables(monkeypatch: pytest.MonkeyPatch) -> None:
    scheduled = {
        str(entry["task"]).removeprefix("trustedoss.") for entry in _scheduled(monkeypatch).values()
    }

    assert scheduled == SWITCHES.keys() | ALWAYS_ON.keys()
    assert not SWITCHES.keys() & ALWAYS_ON.keys()
    assert all(ALWAYS_ON.values())


@pytest.mark.parametrize("name", sorted(SWITCHES))
def test_a_switched_off_task_is_recorded_as_skipped(
    monkeypatch: pytest.MonkeyPatch, connection: sa.Connection, name: str
) -> None:
    settings, reason = SWITCHES[name]
    entry = next(e for e in _scheduled(monkeypatch).values() if e["task"] == f"trustedoss.{name}")
    monkeypatch.delenv("SCAN_ENGINE")
    for key, value in settings.items():
        monkeypatch.setenv(key, value)

    task_id = uuid.uuid4().hex
    celery_app.tasks[entry["task"]].apply(
        args=entry.get("args", ()), kwargs=entry.get("kwargs", {}), task_id=task_id
    )

    row = connection.execute(
        sa.select(TaskRun.outcome, TaskRun.skipped_reason, TaskRun.error).where(
            TaskRun.celery_task_id == task_id
        )
    ).one()
    assert tuple(row) == ("skipped", reason, None)
