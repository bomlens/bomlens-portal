# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The kinds a routing rule may name are the kinds a rule can be asked about."""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any, cast

import pytest
from pydantic import ValidationError

from models import NotificationRoutingRule
from models.notification import NOTIFICATION_KIND_VALUES
from notifications.audience import SHAREABLE_KINDS
from notifications.dispatcher import _BUILDERS
from schemas.notification_routing import NotificationRoutingRuleIn
from services.notification_routing_service import _collect


def _rule(kinds: list[str]) -> NotificationRoutingRuleIn:
    return NotificationRoutingRuleIn(name="r", kinds=kinds, channels=["email"])


def _addresses(rule_kinds: list[str], sent: str) -> list[str]:
    rule = SimpleNamespace(
        kinds=rule_kinds,
        min_severity=None,
        project_id=None,
        channels=["email"],
        email_recipients=["ops@example.com"],
    )
    extra = _collect(
        [cast(NotificationRoutingRule, rule)],
        kind=sent,
        severity="critical",
        project_id=uuid.uuid4(),
    )
    return extra.recipients


def test_a_rule_accepts_every_kind_that_can_leave_the_portal() -> None:
    # An operator alert belongs to no project, so no rule is looked up for it.
    can_leave = sorted((SHAREABLE_KINDS & set(_BUILDERS)) - {"operator_alert"})
    assert "new_critical_cve" in can_leave and "scan_completed" in can_leave
    for kind in can_leave:
        assert _rule([kind]).kinds == [kind]


def test_a_rule_accepts_every_inbox_kind() -> None:
    """Rules written against earlier releases keep working when sent again."""
    earlier = [kind for kind in NOTIFICATION_KIND_VALUES if kind != "operator_alert"]
    assert _rule(earlier).kinds == earlier


@pytest.mark.parametrize(
    "kind", ["password_reset", "user_deactivated", "operator_alert", "nonsense"]
)
def test_a_rule_refuses_a_kind_it_can_never_be_asked_about(kind: str) -> None:
    with pytest.raises(ValidationError, match="unknown notification kinds: " + kind):
        _rule([kind])


@pytest.mark.parametrize(
    ("rule_kinds", "sent", "matches"),
    [
        (["new_critical_cve"], "new_critical_cve", True),
        # The inbox name of the same event, which stored rules may carry.
        (["cve_detected"], "new_critical_cve", True),
        (["cve_detected"], "scan_completed", False),
        (["scan_completed"], "new_critical_cve", False),
        ([], "new_critical_cve", True),
    ],
)
def test_new_vulnerabilities_match_either_name(
    rule_kinds: list[str], sent: str, matches: bool
) -> None:
    expected: list[Any] = ["ops@example.com"] if matches else []
    assert _addresses(rule_kinds, sent) == expected
