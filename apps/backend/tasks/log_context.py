# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Carry the request id from the dispatching request into the worker.

A scan starts as an HTTP request and finishes minutes later inside a worker
process. Until now those two halves could not be joined up in the logs. The
middleware binds ``request_id`` for the request, but ``apply_async`` sends
only the task arguments, so every log line the worker emits belongs to no
request at all. Answering "what happened to the scan that user kicked off"
meant guessing from timestamps.

Three signals close that gap, and none of them requires touching a call site:

``before_task_publish``
    Runs in the dispatching process, where the request context still exists.
    Copies ``request_id`` into the message headers.

``task_prerun``
    Runs in the worker. Reads the header back and binds it, together with the
    task name and the Celery task id, so every line the task logs carries all
    three. The two key names are the ones the tasks already use by hand
    (``task_name`` in 22 modules, ``task_id`` in 12), so the handler writes
    the same field rather than a second one under a different name. Where
    both paths run, the values agree and the task's own bind simply wins.

``task_postrun``
    Clears what was bound. Worker processes are reused, so a value left behind
    would attach itself to the next task that runs in that slot and quietly
    misattribute its logs.

Doing this at the signal level rather than per task matters for coverage.
Twenty-four task modules bind some context by hand today and each one binds a
different subset; a task added tomorrow binds whatever its author remembers.
The signals cover every task, including ones dispatched by beat, which have no
request id at all and are simply left without one.

The same handlers open and close the run's ``task_runs`` row
(``services.task_run_recorder``). Two more cover a run whose process was
killed, which ``task_postrun`` never sees: ``task_revoked`` and
:class:`RecordedRequest`, both in the worker's main process. And
``after_task_publish`` notes that beat is publishing (``services.beat_signal``).

The handlers never raise. A logging concern must not be able to fail a scan,
so each one swallows its own errors: losing a context field is a degradation,
losing the task is an outage.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog
from billiard.exceptions import TimeLimitExceeded
from celery.signals import (
    after_task_publish,
    before_task_publish,
    task_postrun,
    task_prerun,
    task_revoked,
)
from celery.worker.request import Request

from models.sync_state import TASK_SKIPPED_IGNORED
from models.task_run import TASK_RUN_CANCELLED, TASK_RUN_EXPIRED
from notifications.outcome import attached_result
from services.beat_signal import record_beat_publish
from services.task_run_recorder import record_finish, record_start, record_stopped_by_parent

log = structlog.get_logger("tasks.log_context")

#: Header key on the Celery message. Namespaced to avoid colliding with the
#: protocol's own header names, present and future.
REQUEST_ID_HEADER = "bomlens_portal_request_id"

#: The same header as releases before 0.27.0 wrote it. Read, never written, for
#: one release: a message the previous release queued before the upgrade keeps
#: its request id in the worker's logs.
LEGACY_REQUEST_ID_HEADER = "trusca_request_id"

#: The beat entry that sent the message (``tasks.celery_app`` puts it on every
#: entry). Celery copies a message's own headers onto its retries, so they keep
#: it; a task that sends another task does not pass it on.
SCHEDULE_NAME_HEADER = "bomlens_portal_schedule_name"

#: The id of the ``task_runs`` row this delivery opens. Set in the worker by
#: :class:`RecordedRequest`, never sent.
RUN_ID_HEADER = "bomlens_portal_run_id"

#: Context keys this module owns. ``task_postrun`` clears exactly these, so a
#: task that binds something of its own keeps responsibility for unbinding it.
_BOUND_KEYS = ("request_id", "task_name", "task_id")


def _current_request_id() -> str | None:
    """The request id bound to this context, if any.

    Absent for anything beat dispatches, and for a task dispatched by another
    task. Both are legitimate: the point is to propagate an id that exists,
    not to invent one that does not.
    """
    bound = structlog.contextvars.get_contextvars()
    value = bound.get("request_id")
    return str(value) if value else None


def _header_request_id(request: Any) -> str | None:
    """The request id on a task's request: the current header, else the legacy one."""
    if request is None:
        return None
    for header in (REQUEST_ID_HEADER, LEGACY_REQUEST_ID_HEADER):
        value = getattr(request, header, None)
        if value:
            return str(value)
    return None


def _request_id_of(task: Any) -> str | None:
    """The request id this task was dispatched with, if any."""
    try:
        return _header_request_id(getattr(task, "request", None))
    except Exception:  # noqa: BLE001 - a missing field is not worth an error
        return None


def _schedule_name_of(task: Any) -> str | None:
    """The beat entry that sent this run, if beat sent it."""
    try:
        value = getattr(getattr(task, "request", None), SCHEDULE_NAME_HEADER, None)
        return str(value) if value else None
    except Exception:  # noqa: BLE001 - a missing field is not worth an error
        return None


def _run_id_of(task: Any, *, create: bool = False) -> uuid.UUID | None:
    """The id of this execution's ``task_runs`` row.

    It lives on the task's request, which belongs to one execution. A run that
    did not come through a worker (``.apply()``) has none until ``create``
    makes one.
    """
    try:
        request = getattr(task, "request", None)
        value = getattr(request, RUN_ID_HEADER, None)
        if value:
            return uuid.UUID(str(value))
        if not create:
            return None
        made = uuid.uuid4()
        if request is not None:
            setattr(request, RUN_ID_HEADER, str(made))
        return made
    except Exception:  # noqa: BLE001 - history must not fail the task
        return uuid.uuid4() if create else None


def _attempt_of(task: Any) -> int:
    """Which try this is, counting from 1.

    Celery counts retries from 0, so the first run reports ``retries == 0``.
    The column counts attempts, which reads better in a list and matches how
    an operator says it ("failed on the third attempt").
    """
    try:
        request = getattr(task, "request", None)
        retries = getattr(request, "retries", 0) if request else 0
        return int(retries) + 1
    except Exception:  # noqa: BLE001 - default to a first attempt
        return 1


def attach_request_id(
    headers: dict[str, Any] | None = None,
    **_: Any,
) -> None:
    """Copy the dispatching request's id onto the outgoing message.

    Celery protocol 2 puts custom keys in ``headers``, which is what the
    worker sees on the other side as ``task.request``.
    """
    try:
        if headers is None:
            return
        # A retry carries the headers of the run that sent it.
        headers.pop(RUN_ID_HEADER, None)
        request_id = _current_request_id()
        if request_id:
            headers[REQUEST_ID_HEADER] = request_id
    except Exception as exc:  # noqa: BLE001 - never break a dispatch
        log.warning("log_context.attach_failed", error=str(exc))


def bind_task_context(
    task_id: str | None = None,
    task: Any = None,
    **_: Any,
) -> None:
    """Bind the request id, task name and task id, and open a history row."""
    try:
        fields: dict[str, str] = {}
        if task_id:
            fields["task_id"] = str(task_id)
        name = getattr(task, "name", None)
        if name:
            fields["task_name"] = str(name)

        request_id = _header_request_id(getattr(task, "request", None))
        if request_id:
            fields["request_id"] = request_id

        if fields:
            structlog.contextvars.bind_contextvars(**fields)
    except Exception as exc:  # noqa: BLE001 - never fail a task
        log.warning("log_context.bind_failed", error=str(exc))

    # Outside the try above on purpose: the recorder has its own error
    # handling, and a failure to bind context should not also skip the row.
    record_start(
        run_id=_run_id_of(task, create=True) or uuid.uuid4(),
        task_name=str(getattr(task, "name", "") or "unknown"),
        celery_task_id=str(task_id) if task_id else None,
        request_id=_request_id_of(task),
        attempt=_attempt_of(task),
        schedule_name=_schedule_name_of(task),
    )


def _outcome_of(state: str | None, retval: Any) -> tuple[str, BaseException | None, Any]:
    """``(outcome, error, summary)`` for the state Celery ended a run in.

    For every state but ``SUCCESS``, ``retval`` is the exception that caused
    it. Seen on a real prefork worker (``tests/integration/
    test_task_run_worker.py``):

    ``RETRY``     another attempt was published. The exception is Celery's
                  ``Retry``, which carries the real one.
    ``FAILURE``   nothing will run it again; the last attempt of a task that
                  used up its retries ends here too, with its own exception.
    ``IGNORED``   the task asked for its result to be dropped.
    ``REJECTED``  with ``requeue`` the message comes back; without it, it is
                  gone. Celery also raises this when a retry could not be
                  published.
    no state      something outside ``Exception`` ended the run, such as the
                  process being told to exit.
    """
    error = retval if isinstance(retval, BaseException) else None
    if state == "SUCCESS":
        return "succeeded", None, retval
    if state == "RETRY":
        cause = getattr(error, "exc", None)
        return "retrying", cause if isinstance(cause, BaseException) else error, None
    if state == "IGNORED":
        return "skipped", None, {"skipped_reason": TASK_SKIPPED_IGNORED}
    if state == "REJECTED":
        return "retrying" if getattr(error, "requeue", False) else "failed", error, None
    if state is None:
        return "interrupted", error, None
    return "failed", error, None


def close_task_run(
    task_id: str | None = None,
    task: Any = None,
    retval: Any = None,
    state: str | None = None,
    **_: Any,
) -> None:
    """Close the history row, then unbind the context.

    The recorder downgrades a success to ``skipped`` when the task's return
    value says it did no work.
    """
    outcome, error, summary = _outcome_of(state, retval)
    if summary is None:
        # A run that raised returns nothing; a delivery leaves its summary, and
        # only that type, on the exception.
        summary = attached_result(error)
    run_id = _run_id_of(task)
    if run_id is not None:
        record_finish(run_id=run_id, outcome=outcome, retval=summary, error=error)
    clear_task_context()


def close_revoked_run(
    request: Any = None,
    terminated: bool = False,
    expired: bool = False,
    **_: Any,
) -> None:
    """Close what a cancelled or expired message leaves open.

    Runs in the worker's main process. A cancel that killed a running task
    leaves its row open. A message thrown away before it started has no row of
    its own, but when an earlier delivery of it was killed, that one's row is
    still open and no later run will close it.
    """
    try:
        task_id = getattr(request, "id", None)
        if not task_id:
            return
        record_stopped_by_parent(
            celery_task_id=str(task_id),
            attempt=int(getattr(request, "retries", 0) or 0) + 1,
            detail_code=TASK_RUN_EXPIRED if expired and not terminated else TASK_RUN_CANCELLED,
        )
    except Exception as exc:  # noqa: BLE001 - never stop the worker
        log.warning("log_context.close_revoked_failed", error_type=type(exc).__name__)


def note_beat_publish(headers: dict[str, Any] | None = None, **_: Any) -> None:
    """Note a scheduled message that has been handed to the broker.

    A worker that retries a scheduled run publishes the schedule name again,
    so a message counts only on its first attempt: that one beat sent.
    """
    if headers and headers.get(SCHEDULE_NAME_HEADER) and not headers.get("retries"):
        record_beat_publish()


class RecordedRequest(Request):  # type: ignore[misc]
    """A delivered message, given the id of the ``task_runs`` row it will open.

    Built in the worker's main process, once per delivery, so two deliveries
    of one message get two rows, and the main process knows which row belongs
    to a child it kills.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._request_dict[RUN_ID_HEADER] = str(uuid.uuid4())

    def on_timeout(self, soft: bool, timeout: float) -> None:
        """The hard limit kills the child and acknowledges the message, so no
        signal handler runs and no later delivery closes the row."""
        super().on_timeout(soft, timeout)
        if soft:
            return
        record_stopped_by_parent(
            celery_task_id=str(self.id),
            attempt=int(self._request_dict.get("retries") or 0) + 1,
            timed_out_run=uuid.UUID(self._request_dict[RUN_ID_HEADER]),
            error=TimeLimitExceeded(timeout),
        )


def clear_task_context(**_: Any) -> None:
    """Unbind what this module bound.

    Only these keys. Clearing everything would also drop context a task bound
    for itself, and would clear the request context in an eager-mode test that
    dispatches inside a request.
    """
    try:
        structlog.contextvars.unbind_contextvars(*_BOUND_KEYS)
    except Exception as exc:  # noqa: BLE001 - never fail a task
        log.warning("log_context.clear_failed", error=str(exc))


# Connected explicitly rather than with the ``@signal.connect`` decorator.
# Celery ships no type information for those decorators, so decorating erases
# the annotations from the functions below them and mypy stops checking their
# bodies. Calling ``connect`` keeps the functions typed, and it puts every
# connection in one visible place.
before_task_publish.connect(attach_request_id)
task_prerun.connect(bind_task_context)
task_postrun.connect(close_task_run)
task_revoked.connect(close_revoked_run)
after_task_publish.connect(note_beat_publish)
