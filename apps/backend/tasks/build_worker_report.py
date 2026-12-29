# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Worker boot hook: report whether ``worker-build`` answers.

Not a Celery task. It runs where ``WORKER_BUILD_URL`` is set, which is on the
scan workers: they are the ones that share a network with it. With the
in-process engine a scan worker without that address reports too, because its
source scans fail as they do when nothing answers. A task on the
scan queue would wait behind the scans it reports on, so this is a thread.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any

import structlog
from celery.signals import worker_ready

from core.config import scan_engine
from integrations.build_worker import client
from services import build_worker_status

log = structlog.get_logger("tasks.build_worker_report")


def report_once() -> int:
    """Look for ``worker-build`` and record how many answered."""
    try:
        answering = client.usable_workers()
    except client.BuildWorkerUnavailable:
        # No address, or none that can be used.
        answering = 0
    build_worker_status.record(answering)
    return answering


def _loop() -> None:
    last: int | None = None
    while True:
        try:
            answering = report_once()
            if answering == 0 and last != 0:
                log.warning(
                    "build_worker_missing",
                    detail="worker-build does not answer; source builds need it",
                )
            elif answering and last == 0:
                log.info("build_worker_back", answering=answering)
            last = answering
        except Exception as exc:  # noqa: BLE001 - reported again in a minute
            log.warning("build_worker_report_failed", error_type=type(exc).__name__)
        time.sleep(build_worker_status.REPORT_SECONDS)


def _needs_it(consumer: Any | None) -> bool:
    """Whether this worker takes source scans that build in ``worker-build``."""
    if scan_engine() != "inprocess" or consumer is None:
        return False
    # Imported here: the app imports this module.
    from tasks.celery_app import _SCAN_QUEUE

    return _SCAN_QUEUE in consumer.app.amqp.queues.consume_from


@worker_ready.connect  # type: ignore[misc]
def _on_worker_ready(sender: Any | None = None, **_: Any) -> None:
    if "WORKER_BUILD_URL" in os.environ or _needs_it(sender):
        threading.Thread(target=_loop, name="build-worker-report", daemon=True).start()
