# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The first state calculation is on the beat, periodic, on the security
check queue (stage 2a, R1: not once at worker start)."""

from __future__ import annotations

from datetime import timedelta


def test_the_first_calculation_runs_every_fifteen_minutes_on_the_security_check_queue() -> None:
    from celery.schedules import schedule

    from tasks.celery_app import _build_beat_schedule, celery_app
    from tasks.security_finding_initial_calc import security_finding_initial_calc_task

    name = security_finding_initial_calc_task.name
    [entry] = [e for e in _build_beat_schedule().values() if e["task"] == name]
    assert isinstance(entry["schedule"], schedule)
    assert entry["schedule"].run_every == timedelta(minutes=15)
    options = entry["options"]
    assert isinstance(options, dict)
    assert options["expires"] == 15 * 60
    assert name in celery_app.tasks
    assert celery_app.conf.task_routes[name]["queue"] == "trustedoss.security_check"
