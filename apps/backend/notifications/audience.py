# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which notification kinds may go to anybody but the person they are for.

A list of what may be shared rather than of what may not. A kind missing from
a list of exceptions goes out unnoticed; a kind missing from this one stays
inside, and ``tests/unit/tasks/test_recipient_only_kinds.py`` fails until it
is put on one side.
"""

from __future__ import annotations

from typing import Final

#: May reach the ticket webhook, a routing rule's extra recipients, and the
#: shared Slack and Teams channels.
SHAREABLE_KINDS: Final[frozenset[str]] = frozenset(
    {
        "approval_pending",
        "approval_state_changed",
        "change_request_decided",
        "commit_status_forged",
        "cve_detected",
        "exception_decided",
        "exception_requested",
        "license_violation",
        "malicious_detected",
        "new_critical_cve",
        "operator_alert",
        "policy_gate_failed",
        "queue_backlog_alert",
        "scan_completed",
        "scan_failed",
        "security_check",
        "vuln_sla_breach",
        "webhook_capacity_retry_exhausted",
    }
)

#: About one person's account, and sent to that person only.
RECIPIENT_ONLY_KINDS: Final[frozenset[str]] = frozenset(
    {"account_security", "password_reset", "user_deactivated"}
)


def is_shareable(kind: str) -> bool:
    """Whether ``kind`` may leave for anybody but the person it is for."""
    return kind in SHAREABLE_KINDS


__all__ = ["RECIPIENT_ONLY_KINDS", "SHAREABLE_KINDS", "is_shareable"]
