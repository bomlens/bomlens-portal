# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The consistency check's wiring, without a database (stage 2b-12, 2b-17).

What this pins:

* The consistency check runs daily at 03:25 UTC on the default queue; the
  cutover beat of 2b-12 is gone (stage 2b-17 dropped the scan rows'
  verdict columns it moved).
* The consistency task tells every active super admin when a count is not
  zero and nobody when the check is clean; its English text is the catalog's
  and the Korean text needs the same parameters.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from celery.schedules import crontab

from services.sca_verdict_consistency import ConsistencyReport
from tasks import sca_verdict_consistency as consistency_task
from tasks.celery_app import _build_beat_schedule, celery_app

REPO = Path(__file__).resolve().parents[4]
BACKEND = REPO / "apps" / "backend"
FLAG = "SCA_VERDICT_CUTOVER_ENABLED"
VERSIONS = BACKEND / "alembic" / "versions"
LOCALES = REPO / "apps" / "frontend" / "src" / "locales"
GUIDE_EN = REPO / "docs-site" / "docs" / "admin-guide" / "security-check-uploads.md"
KO_ROOT = REPO / "docs-site" / "i18n" / "ko" / "docusaurus-plugin-content-docs" / "current"
GUIDE_KO = KO_ROOT / "admin-guide" / "security-check-uploads.md"
PLACEHOLDER = re.compile(r"{{(\w+)}}")


# ---------------------------------------------------------------------------
# The beat
# ---------------------------------------------------------------------------


def _entry_of(task: str) -> dict[str, Any]:
    [entry] = [e for e in _build_beat_schedule().values() if e["task"] == task]
    return entry


def test_the_consistency_check_runs_daily_at_0325() -> None:
    entry = _entry_of(consistency_task.TASK_NAME)
    schedule = entry["schedule"]
    assert isinstance(schedule, crontab)
    assert (schedule.hour, schedule.minute) == ({3}, {25})
    assert schedule.day_of_week == set(range(7))
    taken = [
        (e["schedule"].hour, e["schedule"].minute)
        for e in _build_beat_schedule().values()
        if e["task"] != consistency_task.TASK_NAME and isinstance(e["schedule"], crontab)
    ]
    assert not any(3 in hours and 25 in minutes for hours, minutes in taken)


def test_the_check_runs_on_the_default_queue_and_the_cutover_beat_is_gone() -> None:
    """Stage 2b-17: the cutover beat went with the scan rows' verdict columns."""
    routes = celery_app.conf.task_routes
    assert consistency_task.TASK_NAME not in routes
    assert consistency_task.TASK_NAME in celery_app.tasks
    assert "trustedoss.sca_verdict_cutover" not in celery_app.tasks
    assert "trustedoss.sca_verdict_cutover" not in routes
    assert all(
        e["task"] != "trustedoss.sca_verdict_cutover" for e in _build_beat_schedule().values()
    )


# ---------------------------------------------------------------------------
# The consistency task and its notification
# ---------------------------------------------------------------------------


class _FakeSession:
    def rollback(self) -> None:
        pass


def _run_check(
    monkeypatch: pytest.MonkeyPatch,
    report: ConsistencyReport,
    admins: list[uuid.UUID],
    *,
    refuse: bool = False,
) -> tuple[dict[str, Any], list[tuple[tuple[Any, ...], dict[str, Any]]], list[Any]]:
    from contextlib import contextmanager

    sent: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    stored: list[Any] = []

    @contextmanager
    def scope() -> Any:
        yield _FakeSession()

    monkeypatch.setattr(consistency_task, "sync_session_scope", scope)
    monkeypatch.setattr(consistency_task, "check_consistency", lambda session: report)
    monkeypatch.setattr(consistency_task, "_active_super_admin_ids", lambda session: admins)
    monkeypatch.setattr(consistency_task, "store_report", stored.append)
    import tasks.notify as notify

    def delay(*args: Any, **kwargs: Any) -> None:
        if refuse:
            raise ConnectionError("broker down")
        sent.append((args, kwargs))

    monkeypatch.setattr(notify.send_notification_task, "delay", delay)
    summary = consistency_task.sca_verdict_consistency_task.run()
    return summary, sent, stored


def test_a_clean_check_tells_nobody(monkeypatch: pytest.MonkeyPatch) -> None:
    report = ConsistencyReport(checked_at=datetime(2026, 12, 17, 3, 25, tzinfo=UTC))
    summary, sent, stored = _run_check(monkeypatch, report, [uuid.uuid4()])
    assert sent == [] and summary["notifications_queued"] == 0
    assert stored == [report]


def test_a_defect_tells_every_super_admin_once(monkeypatch: pytest.MonkeyPatch) -> None:
    report = ConsistencyReport(checked_at=datetime(2026, 12, 17, 3, 25, tzinfo=UTC))
    report.add("unlinked_rows", [(uuid.uuid4(), "sca", 3)])
    report.add("untargeted_rows", [(uuid.uuid4(), "container", 2)])
    admins = [uuid.uuid4(), uuid.uuid4()]
    summary, sent, stored = _run_check(monkeypatch, report, admins)
    assert summary["notifications_queued"] == 2
    assert stored == [report]
    assert [kwargs["user_id"] for _, kwargs in sent] == [str(a) for a in admins]
    for args, kwargs in sent:
        assert args[0] == "security_check" and args[2] == [] and args[3] == []
        # The ticket webhook guide tells adapters to deduplicate on it.
        assert args[1]["checked_at"] == report.checked_at.isoformat()
        assert kwargs["in_app_message_key"] == "sca_verdict_consistency_defects"
        assert kwargs["in_app_params"] == {"defect_count": 5, "pair_count": 2}
        assert kwargs["in_app_link"] == "/admin/health"
        assert "5 defects in 2 projects" in kwargs["in_app_body"]


def test_a_broker_failure_costs_the_notification_not_the_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = ConsistencyReport(checked_at=datetime(2026, 12, 17, 3, 25, tzinfo=UTC))
    report.add("unlinked_rows", [(uuid.uuid4(), "sca", 1)])
    summary, sent, stored = _run_check(monkeypatch, report, [uuid.uuid4()], refuse=True)
    assert sent == [] and summary["notifications_queued"] == 0
    assert stored == [report] and summary["defects_unlinked_rows"] == 1


def _catalog(lang: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(
        (LOCALES / lang / "notifications.json").read_text(encoding="utf-8")
    )
    return data["message"][consistency_task.MESSAGE_KEY]  # type: ignore[no-any-return]


def test_the_notification_text_is_the_catalogs_with_the_same_parameters() -> None:
    title, body = consistency_task.message_text(5, 2)
    values = {"defect_count": "5", "pair_count": "2"}
    en = _catalog("en")
    for lang in ("en", "ko"):
        text = _catalog(lang)
        used = set(PLACEHOLDER.findall(text["title"])) | set(PLACEHOLDER.findall(text["body"]))
        assert used == set(values), lang
    assert PLACEHOLDER.sub(lambda m: values[m.group(1)], en["title"]) == title
    assert PLACEHOLDER.sub(lambda m: values[m.group(1)], en["body"]) == body


def test_the_notification_kind_is_one_the_enum_holds() -> None:
    from models.notification import NOTIFICATION_KIND_VALUES

    assert consistency_task.NOTIFICATION_KIND in NOTIFICATION_KIND_VALUES
