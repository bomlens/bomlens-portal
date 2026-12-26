# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Celery app module loaded by the worker and beat subprocesses of
``test_task_run_worker.py``. Not a test module.

The real application with a few more tasks, each ending in one of the ways a
run can end. ``TASK_RUN_PROBE_PREFIX`` keeps every broker key of the
subprocesses apart from the other tests', because a short visibility timeout
would otherwise put their unfinished messages back too.
"""

from __future__ import annotations

import os
import time
from typing import Any

import redis
from celery.exceptions import Ignore, Reject, SoftTimeLimitExceeded
from celery.schedules import schedule

from notifications import NotificationDeliveryError
from tasks import celery_app as app_module
from tasks.celery_app import celery_app

PREFIX = os.environ["TASK_RUN_PROBE_PREFIX"]
QUEUE = "test.task-run-probe"

celery_app.conf.broker_transport_options = {
    "global_keyprefix": PREFIX,
    "visibility_timeout": int(os.environ.get("TASK_RUN_PROBE_VISIBILITY", "600")),
}
celery_app.conf.result_backend_transport_options = {"global_keyprefix": PREFIX}
celery_app.conf.task_default_queue = QUEUE


def note(key: str, value: str) -> None:
    with redis.Redis.from_url(os.environ["REDIS_URL"]) as client:
        client.rpush(f"{PREFIX}note:{key}", value)


@celery_app.task(name="tests.run.ok")  # type: ignore[misc]
def ok() -> dict[str, Any]:
    return {"detail_code": "probe.ok"}


@celery_app.task(name="tests.run.fail")  # type: ignore[misc]
def fail(text: str = "") -> None:
    raise ValueError(text)


@celery_app.task(name="tests.run.deliver", bind=True, max_retries=1)  # type: ignore[misc]
def deliver(self: Any, text: str) -> None:
    """Raises a type whose message is stored, on both attempts."""
    try:
        try:
            raise ConnectionRefusedError(111, text)
        except OSError as cause:
            raise NotificationDeliveryError(text) from cause
    except NotificationDeliveryError as exc:
        raise self.retry(exc=exc, countdown=0) from exc


@celery_app.task(name="tests.run.second_time", bind=True, max_retries=3)  # type: ignore[misc]
def second_time(self: Any) -> dict[str, Any]:
    if self.request.retries == 0:
        raise self.retry(exc=ValueError("not yet"), countdown=0)
    ok.apply_async(task_id=f"{self.request.id}-child")
    return {"detail_code": "probe.ok"}


@celery_app.task(name="tests.run.ignore")  # type: ignore[misc]
def ignore() -> None:
    raise Ignore()


@celery_app.task(name="tests.run.reject")  # type: ignore[misc]
def reject() -> None:
    raise Reject("no", requeue=False)


@celery_app.task(name="tests.run.exit")  # type: ignore[misc]
def leave() -> None:
    raise SystemExit(3)


@celery_app.task(name="tests.run.hang", bind=True)  # type: ignore[misc]
def hang(self: Any, seconds: float, only_first: bool = True) -> dict[str, Any]:
    """Says which process runs it, then sleeps; at once the second time."""
    key = f"pid:{self.request.id}"
    note(key, str(os.getpid()))
    with redis.Redis.from_url(os.environ["REDIS_URL"]) as client:
        delivery = client.llen(f"{PREFIX}note:{key}")
    if delivery == 1 or not only_first:
        time.sleep(seconds)
    return {"detail_code": f"probe.delivery_{delivery}"}


@celery_app.task(name="tests.run.stubborn")  # type: ignore[misc]
def stubborn() -> None:
    """Sent with a soft and a hard limit; only the hard one ends it."""
    try:
        time.sleep(60)
    except SoftTimeLimitExceeded:
        time.sleep(60)


def _probe_schedule() -> dict[str, dict[str, object]]:
    """One task under two entries, and one that retries."""
    every = schedule(1.0)
    return {
        "probe-one": {"task": "tests.run.ok", "schedule": every},
        "probe-two": {"task": "tests.run.ok", "schedule": every, "options": {"expires": 600}},
        "probe-retry": {"task": "tests.run.second_time", "schedule": every},
    }


app_module._base_beat_schedule = _probe_schedule
celery_app.conf.beat_schedule = app_module._build_beat_schedule()
