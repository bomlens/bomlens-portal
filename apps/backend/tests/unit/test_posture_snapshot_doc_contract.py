# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Doc oracle for the daily posture snapshots (unit 5-02, hardening rule 4).

The operator page promises setting names, defaults, limits, task names and
times, and log events. Each is read here from the code and looked for in the
EN and KO pages, ``.env.example``, both compose files and the Helm chart, so a
change on either side fails until the other follows.
"""

from __future__ import annotations

import pathlib
import re

import pytest
from celery.schedules import crontab

REPO_ROOT = pathlib.Path(__file__).resolve().parents[4]
EN = REPO_ROOT / "docs-site" / "docs" / "admin-guide" / "posture-snapshots.md"
KO = (
    REPO_ROOT
    / "docs-site"
    / "i18n"
    / "ko"
    / "docusaurus-plugin-content-docs"
    / "current"
    / "admin-guide"
    / "posture-snapshots.md"
)
PAGES = pytest.mark.parametrize("page", [EN, KO], ids=["en", "ko"])


def _defaults() -> tuple[int, int, int]:
    import os

    from core.config import POSTURE_SNAPSHOT_RETENTION_MIN_DAYS, posture_snapshot_retention_days

    saved = os.environ.pop("POSTURE_SNAPSHOT_RETENTION_DAYS", None)
    try:
        default = posture_snapshot_retention_days()
        os.environ["POSTURE_SNAPSHOT_RETENTION_DAYS"] = "999999"
        ceiling = posture_snapshot_retention_days()
    finally:
        os.environ.pop("POSTURE_SNAPSHOT_RETENTION_DAYS", None)
        if saved is not None:
            os.environ["POSTURE_SNAPSHOT_RETENTION_DAYS"] = saved
    return default, POSTURE_SNAPSHOT_RETENTION_MIN_DAYS, ceiling


@PAGES
def test_the_page_names_the_settings_and_their_limits(page: pathlib.Path) -> None:
    text = page.read_text(encoding="utf-8")
    default, minimum, ceiling = _defaults()
    assert (default, minimum, ceiling) == (1095, 400, 3650)
    for needle in (
        "POSTURE_SNAPSHOTS_ENABLED",
        "POSTURE_SNAPSHOT_RETENTION_DAYS",
        f"`{default}`",
        str(minimum),
        str(ceiling),
        "env.postureSnapshots",
        "env.postureSnapshotRetentionDays",
        "posture_daily_snapshots",
    ):
        assert needle in text, (page.name, needle)


@PAGES
def test_the_page_names_the_tasks_at_their_scheduled_times(page: pathlib.Path) -> None:
    from tasks.celery_app import _build_beat_schedule
    from tasks.posture_snapshot import POSTURE_SNAPSHOT_RETENTION_TASK, POSTURE_SNAPSHOT_TASK

    text = page.read_text(encoding="utf-8")
    schedule = {entry["task"]: entry["schedule"] for entry in _build_beat_schedule().values()}
    assert schedule[POSTURE_SNAPSHOT_TASK] == crontab(minute=48)
    assert schedule[POSTURE_SNAPSHOT_RETENTION_TASK] == crontab(minute=30, hour=4)
    assert POSTURE_SNAPSHOT_TASK in text and ":48" in text
    assert POSTURE_SNAPSHOT_RETENTION_TASK in text and "04:30 UTC" in text


@PAGES
def test_the_page_names_the_log_events_and_the_summary_keys(page: pathlib.Path) -> None:
    from services.posture_snapshot_service import SWEEP_BUDGET_SECONDS, SweepSummary

    text = page.read_text(encoding="utf-8")
    for event in ("posture_snapshot.sweep_done", "posture_snapshot.measure_failed"):
        assert event in text, (page.name, event)
    keys = set(SweepSummary().as_dict()) - {"enabled"}
    for key in keys:
        assert f"`{key}`" in text, (page.name, key)
    assert SWEEP_BUDGET_SECONDS == 1800
    assert re.search(r"30 ?(minutes|분)", text), page.name


@PAGES
def test_the_page_names_every_column(page: pathlib.Path) -> None:
    from models.posture_snapshot import PostureDailySnapshot

    text = page.read_text(encoding="utf-8")
    for column in PostureDailySnapshot.__table__.columns.keys():
        assert f"`{column}`" in text, (page.name, column)


def test_the_settings_reach_the_containers_and_the_chart() -> None:
    default, _, _ = _defaults()
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "POSTURE_SNAPSHOTS_ENABLED: ${POSTURE_SNAPSHOTS_ENABLED:-false}" in compose
    assert (
        f"POSTURE_SNAPSHOT_RETENTION_DAYS: ${{POSTURE_SNAPSHOT_RETENTION_DAYS:-{default}}}"
        in compose
    )
    dev = (REPO_ROOT / "docker-compose.dev.yml").read_text(encoding="utf-8")
    assert "POSTURE_SNAPSHOTS_ENABLED: ${POSTURE_SNAPSHOTS_ENABLED:-false}" in dev
    env = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    assert re.search(r"^# POSTURE_SNAPSHOTS_ENABLED=false$", env, re.M)
    assert re.search(rf"^# POSTURE_SNAPSHOT_RETENTION_DAYS={default}$", env, re.M)
    values = (REPO_ROOT / "charts" / "trustedoss" / "values.yaml").read_text(encoding="utf-8")
    assert re.search(r"^  postureSnapshots: false$", values, re.M)
    assert re.search(rf"^  postureSnapshotRetentionDays: {default}$", values, re.M)
    configmap = (
        REPO_ROOT / "charts" / "trustedoss" / "templates" / "configmap-env.yaml"
    ).read_text(encoding="utf-8")
    assert "POSTURE_SNAPSHOTS_ENABLED: {{ .Values.env.postureSnapshots | quote }}" in configmap
    assert (
        "POSTURE_SNAPSHOT_RETENTION_DAYS: {{ .Values.env.postureSnapshotRetentionDays | quote }}"
        in configmap
    )
