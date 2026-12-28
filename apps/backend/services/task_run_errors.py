# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What ``task_runs.error`` says about the exception that ended a run.

An exception's message is written by whoever raised it: a driver puts row
values in it, a client library the request it sent, a subprocess wrapper the
whole command line. A filter removes the credential shapes it knows and lets
through the ones it does not. So the message is not what is stored. For each
exception in the chain this module writes

* its type,
* a phrase built here from typed attributes (an errno, an HTTP status, an
  SQLSTATE, an exit status), and
* the place in the portal's own code it passed through last,

and the message only for the types in :data:`MESSAGE_TYPES`, whose text the
portal composes itself. Those messages still go through
``integrations._secret_scrub.scrub_secrets``, the filter the scan log uses.
The full message and traceback are in the worker's log under the same
``task_id``.
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
from pathlib import Path

import httpx
from billiard.exceptions import SoftTimeLimitExceeded, TimeLimitExceeded
from sqlalchemy.exc import DBAPIError

from integrations._secret_scrub import scrub_secrets

#: Longest text stored. The column is read in a list.
MAX_CHARS = 500
#: Longest message read before the filter runs, which wants bounded input.
_MAX_MESSAGE_CHARS = 2000
#: Exceptions described from one chain.
_MAX_CHAIN = 5

_BACKEND_ROOT = Path(__file__).resolve().parents[1]
_SQLSTATE = re.compile(r"[0-9A-Z]{5}")
_UNPRINTABLE = re.compile(r"[^\x20-\x7e\xa0-\U0010ffff]+")


class TaskPartsFailed(RuntimeError):
    """A pass went over many items and some failed; the message is a count.

    The items' own errors are in the log. Do not put their text here: this
    type is in :data:`MESSAGE_TYPES`.
    """


#: Exceptions whose message is stored: every place that raises one builds the
#: text from counts, ids, status codes and exception type names. The exact
#: type, not its subclasses, which may say anything. Add a type only after
#: reading every ``raise`` of it.
MESSAGE_TYPES = frozenset(
    {
        "services.task_run_errors.TaskPartsFailed",
        "notifications.NotificationDeliveryError",
        "integrations.ticket_webhook.TicketWebhookDeliveryError",
        "tasks.audit_export.AuditExportDeliveryError",
        "tasks.scan_followup._FollowupWaiting",
        "tasks.webhook_capacity_retry._WebhookStillAtCapacity",
        "tasks._scan_pipeline.ScanSaveDeferred",
        "services.sca_identity_link.ScanIdentityLinkBusy",
    }
)


def describe_error(error: BaseException) -> str:
    """The text for ``task_runs.error``. Never raises."""
    try:
        text = " <- ".join(_describe_one(exc) for exc in _chain(error))
        return text[:MAX_CHARS]
    except Exception:  # noqa: BLE001 - the row must still be closed
        return type(error).__name__[:MAX_CHARS]


def _chain(error: BaseException) -> list[BaseException]:
    """``error`` and what caused it, as a traceback would show them."""
    chain: list[BaseException] = []
    current: BaseException | None = error
    while current is not None and len(chain) < _MAX_CHAIN:
        if any(current is seen for seen in chain):
            break
        chain.append(current)
        if current.__cause__ is not None:
            current = current.__cause__
        else:
            current = None if current.__suppress_context__ else current.__context__
    return chain


def _describe_one(exc: BaseException) -> str:
    text = type(exc).__name__
    try:
        said = _message(exc) or _phrase(exc)
    except Exception:  # noqa: BLE001 - a __str__ or a property that raises
        said = ""
    if said:
        text += f": {said}"
    place = _raised_at(exc)
    return f"{text} ({place})" if place else text


def _message(exc: BaseException) -> str:
    kind = type(exc)
    if f"{kind.__module__}.{kind.__qualname__}" not in MESSAGE_TYPES:
        return ""
    raw = str(exc)
    if len(raw) > _MAX_MESSAGE_CHARS:
        # Not the word the cut falls in: half a URL with a password in it no
        # longer looks like one to the filter.
        raw = raw[:_MAX_MESSAGE_CHARS].rpartition(" ")[0]
    # The filter works on one line at a time.
    scrubbed = " ".join(scrub_secrets(line) for line in raw.splitlines())
    return _UNPRINTABLE.sub(" ", scrubbed).strip()


def _phrase(exc: BaseException) -> str:
    """What typed attributes say. Numbers and fixed words only."""
    if isinstance(exc, SoftTimeLimitExceeded):
        return "the task's soft time limit passed"
    if isinstance(exc, TimeLimitExceeded):
        return "the task's hard time limit passed and its process was stopped"
    if isinstance(exc, httpx.HTTPStatusError):
        return f"HTTP {int(exc.response.status_code)}"
    if isinstance(exc, DBAPIError):
        return _sqlstate(exc.orig)
    if isinstance(exc, subprocess.CalledProcessError):
        return f"exit status {int(exc.returncode)}"
    if isinstance(exc, subprocess.TimeoutExpired):
        return "the command ran out of time"
    if isinstance(exc, socket.gaierror):
        return "the host name could not be resolved"
    if isinstance(exc, OSError) and isinstance(exc.errno, int):
        # The system's words for the number, not exc.strerror, which the
        # raiser can set.
        return f"[Errno {exc.errno}] {os.strerror(exc.errno)}"
    return _sqlstate(exc)


def _sqlstate(exc: object) -> str:
    code = getattr(exc, "pgcode", None) or getattr(exc, "sqlstate", None)
    if isinstance(code, str) and _SQLSTATE.fullmatch(code):
        return f"SQLSTATE {code}"
    return ""


def _raised_at(exc: BaseException) -> str:
    """``tasks/backup.py:641``: the innermost frame in the portal's code."""
    place = ""
    tb = exc.__traceback__
    while tb is not None:
        path = Path(tb.tb_frame.f_code.co_filename)
        if path.is_relative_to(_BACKEND_ROOT) and "site-packages" not in path.parts:
            place = f"{path.relative_to(_BACKEND_ROOT)}:{tb.tb_lineno}"
        tb = tb.tb_next
    return place


__all__ = ["MAX_CHARS", "MESSAGE_TYPES", "TaskPartsFailed", "describe_error"]
