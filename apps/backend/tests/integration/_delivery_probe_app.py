# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The real Celery application, for the worker subprocess of
``test_notification_delivery_worker.py``. Not a test module.

Everything goes to one queue under this run's own key prefix, and the two
delivery tasks give up after two retries instead of five.
"""

from __future__ import annotations

import os

from tasks.celery_app import celery_app
from tasks.notify import send_notification_task
from tasks.ticket_webhook import post_ticket_event_task

PREFIX = os.environ["DELIVERY_PROBE_PREFIX"]
QUEUE = "test.delivery-probe"

celery_app.conf.broker_transport_options = {"global_keyprefix": PREFIX}
celery_app.conf.result_backend_transport_options = {"global_keyprefix": PREFIX}
celery_app.conf.task_default_queue = QUEUE
celery_app.conf.task_routes = {}

send_notification_task.max_retries = 2
post_ticket_event_task.max_retries = 2
