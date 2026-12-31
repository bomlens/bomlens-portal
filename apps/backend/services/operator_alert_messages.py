# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What an operator alert says.

The inbox renders ``message_key`` and ``params`` in the reader's language. The
English here is what is stored beside them and what email, Slack, Teams and a
ticket carry; ``tests/unit/test_operator_alert_messages.py`` holds it equal to
the English catalog.

A text names volumes and beat entries, which are the portal's own identifiers.
It never carries a path, a host, a destination or an exception message.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from services.operator_alert_rules import Group, Problem, Reading, name_of

KIND: Final = "operator_alert"
#: More names than this are counted instead.
MAX_NAMES: Final = 5

LINKS: Final[Mapping[str, str]] = {
    "disk": "/admin/disk",
    "backup": "/admin/health",
    "audit_export": "/admin/health",
    "tasks": "/admin/tasks",
    "source_match": "/admin/source-match",
}

_LEVELS: Final = {"warning": "Warning", "critical": "Critical"}

_DISK_BODY = "Open Disk in the administration menu."
#: Message key to its English title and body, as in the catalog.
ENGLISH: Final[Mapping[str, tuple[str, str]]] = {
    "operator_alert_disk_problem": (
        "Disk space is running out ({level})",
        "Volumes above their limit: {volumes}. " + _DISK_BODY,
    ),
    "operator_alert_disk_unreadable": (
        "A volume cannot be read ({level})",
        "Volumes that cannot be read: {unreadable}. " + _DISK_BODY,
    ),
    "operator_alert_disk_problem_unreadable": (
        "Volumes need attention ({level})",
        "Volumes above their limit: {volumes}. Volumes that cannot be read: {unreadable}. "
        + _DISK_BODY,
    ),
    "operator_alert_disk_recovered": (
        "The volumes are fine again",
        "Every volume reported before is below its limit and can be read.",
    ),
    "operator_alert_backup_problem": (
        "The automatic backup needs attention",
        "The last scheduled backup failed or did not finish. "
        "Open System health in the administration menu for the reason.",
    ),
    "operator_alert_backup_recovered": (
        "The automatic backup works again",
        "A scheduled backup has finished.",
    ),
    "operator_alert_audit_export_problem": (
        "The audit log export has stopped",
        "Audit rows are not reaching the configured destination. "
        "Open System health in the administration menu for the reason.",
    ),
    "operator_alert_audit_export_recovered": (
        "The audit log export works again",
        "Audit rows are reaching the configured destination.",
    ),
    "operator_alert_tasks_problem": (
        "Scheduled tasks are not running",
        "No run has started when it was due: {tasks}. "
        "Open Scheduled tasks in the administration menu.",
    ),
    "operator_alert_tasks_recovered": (
        "The scheduled tasks are running again",
        "Every scheduled task reported before has started again.",
    ),
    "operator_alert_source_match_problem": (
        "Source matching is paused",
        "The match service failed for several projects. Scans go on without it for now, and the "
        "build gate still counts the libraries found before. Open Source matching in the "
        "administration menu.",
    ),
    "operator_alert_source_match_recovered": (
        "Source matching is no longer paused",
        "The next source scan asks the match service again.",
    ),
}


@dataclass(frozen=True)
class Message:
    key: str
    params: dict[str, Any]


def joined(names: Iterable[str]) -> str:
    """At most :data:`MAX_NAMES` names, and how many more there are."""
    every = sorted(names)
    rest = len(every) - MAX_NAMES
    return ", ".join(every[:MAX_NAMES]) + (f" (+{rest})" if rest > 0 else "")


def _volume(subject: str, reading: Reading) -> str:
    name = name_of(subject)
    return name if reading.used_pct is None else f"{name} {reading.used_pct}%"


def problem_message(group: Group, problem: Problem, readings: Mapping[str, Reading]) -> Message:
    if group == "disk":
        full = [s for s in problem.subjects if not readings[s].unreadable]
        unread = [s for s in problem.subjects if readings[s].unreadable]
        params: dict[str, Any] = {"alert_level": problem.severity}
        if full:
            params["volumes"] = joined(_volume(s, readings[s]) for s in full)
        if unread:
            params["unreadable"] = joined(name_of(s) for s in unread)
        key = "problem_unreadable" if full and unread else "problem" if full else "unreadable"
        return Message(f"operator_alert_disk_{key}", params)
    if group == "tasks":
        names = joined(name_of(s) for s in problem.subjects)
        return Message("operator_alert_tasks_problem", {"tasks": names})
    return Message(f"operator_alert_{group}_problem", {})


def recovery_message(group: Group) -> Message:
    return Message(f"operator_alert_{group}_recovered", {})


def english(key: str, params: Mapping[str, Any]) -> tuple[str, str]:
    values = dict(params)
    if "alert_level" in values:
        values["level"] = _LEVELS[values["alert_level"]]
    title, body = ENGLISH[key]
    return title.format(**values), body.format(**values)


__all__ = [
    "ENGLISH",
    "KIND",
    "LINKS",
    "MAX_NAMES",
    "Message",
    "english",
    "joined",
    "problem_message",
    "recovery_message",
]
