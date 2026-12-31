# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What an operator alert says: the stored English is the catalog's, Korean has
the same placeholders, and no text needs more than its notice carries."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from models.operator_alert import ALERT_GROUPS
from notifications.dispatcher import _BUILDERS
from schemas.notification_routing import ROUTABLE_KINDS, NotificationRoutingRuleIn
from services.notification_service import _message_fields, _safe_link
from services.operator_alert_messages import (
    ENGLISH,
    KIND,
    LINKS,
    MAX_NAMES,
    english,
    joined,
    problem_message,
    recovery_message,
)
from services.operator_alert_rules import Group, Problem, Reading, disk_subject, task_subject

LOCALES = Path(__file__).resolve().parents[3] / "frontend" / "src" / "locales"
PLACEHOLDER = re.compile(r"{{(\w+)}}")
WARNING = Reading("bad")
FULL = Reading("bad", "critical", used_pct=92.1)
UNREADABLE = Reading("bad", "critical", unreadable=True)
A, B = disk_subject("workspace"), disk_subject("trivy_db")
TASK = task_subject("daily")
#: A notice of every kind, with what it is about.
NOTICES: list[tuple[Group, dict[str, Reading]]] = [
    ("disk", {A: FULL, B: Reading("bad", used_pct=81.0)}),
    ("disk", {A: UNREADABLE}),
    ("disk", {A: UNREADABLE, B: FULL}),
    ("backup", {"backup": WARNING}),
    ("audit_export", {"audit_export": WARNING}),
    ("tasks", {TASK: WARNING}),
    ("source_match", {"source_match": WARNING}),
]


def _catalog(lang: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((LOCALES / lang / "notifications.json").read_text())
    return data


def _messages() -> list[tuple[str, dict[str, Any]]]:
    found = [
        problem_message(g, Problem(tuple(readings), "critical", True), readings)
        for g, readings in NOTICES
    ]
    found += [recovery_message(g) for g in LINKS]  # type: ignore[arg-type]
    return [(message.key, message.params) for message in found]


def test_every_message_is_covered_here_and_in_both_catalogs() -> None:
    keys = {key for key, _ in _messages()}
    assert keys == set(ENGLISH)
    for lang in ("en", "ko"):
        assert {k for k in _catalog(lang)["message"] if k.startswith("operator_alert_")} == keys


@pytest.mark.parametrize(("key", "params"), _messages())
def test_the_stored_english_is_the_catalogs(key: str, params: dict[str, Any]) -> None:
    catalog = _catalog("en")
    values = dict(params)
    if "alert_level" in params:
        values["level"] = catalog["alert_level"][params["alert_level"]]
    text = catalog["message"][key]
    filled = [PLACEHOLDER.sub(lambda m: values[m.group(1)], text[p]) for p in ("title", "body")]
    assert english(key, params) == tuple(filled)


@pytest.mark.parametrize("key", sorted(ENGLISH))
def test_korean_uses_the_same_values(key: str) -> None:
    en, ko = _catalog("en"), _catalog("ko")
    assert set(en["alert_level"]) == set(ko["alert_level"]) == {"warning", "critical"}
    for part in ("title", "body"):
        assert set(PLACEHOLDER.findall(en["message"][key][part])) == set(
            PLACEHOLDER.findall(ko["message"][key][part])
        )


@pytest.mark.parametrize(("key", "params"), _messages())
def test_the_inbox_keeps_every_value(key: str, params: dict[str, Any]) -> None:
    kept = _message_fields(key, params)
    assert kept["message_key"] == key
    assert (kept["params"] or {}) == params


def test_every_group_has_a_page() -> None:
    assert set(LINKS) == set(ALERT_GROUPS)


def test_the_links_are_ones_the_inbox_accepts() -> None:
    assert {link: _safe_link(link) for link in LINKS.values()} == {v: v for v in LINKS.values()}


def test_a_full_and_an_unreadable_volume_are_told_apart() -> None:
    readings = {A: UNREADABLE, B: FULL}
    message = problem_message("disk", Problem((B, A), "critical", True), readings)
    assert message.params == {
        "alert_level": "critical",
        "volumes": "trivy_db 92.1%",
        "unreadable": "workspace",
    }


def test_more_names_than_fit_are_counted() -> None:
    assert joined(["b", "a"]) == "a, b"
    assert joined("abcde") == "a, b, c, d, e"
    assert MAX_NAMES == 5
    assert joined("gfedcba") == "a, b, c, d, e (+2)"


def test_the_channels_carry_the_same_text() -> None:
    title, body = english("operator_alert_tasks_problem", {"tasks": "daily"})
    email, slack, teams = _BUILDERS[KIND]({"title": title, "body": body})
    assert (email["subject"], email["body_text"]) == (f"BomLens Portal - {title}", body)
    assert title in slack["text"] and body in slack["text"]
    assert teams == {"title": title, "text": body}


def test_no_routing_rule_can_name_an_operator_alert() -> None:
    """Rules are looked up by project, and this belongs to none."""
    assert KIND not in ROUTABLE_KINDS
    assert NotificationRoutingRuleIn(name="x", kinds=["scan_failed"]).kinds == ["scan_failed"]
    with pytest.raises(ValueError, match="unknown notification kinds: operator_alert"):
        NotificationRoutingRuleIn(name="x", kinds=[KIND])
