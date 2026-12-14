# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Closed vocabularies of the stage 2 finding workflow (migration 0105).

The finding layer (``security_findings``) gets a state in stage 2a, and the
tables around it (verdict units, per-unit observation, holds, exceptions) get
their own small vocabularies. They live here, in one module, so the judgment
module, the services and the schema read the same tuples. As with
:mod:`models.security_check_vocab`, each tuple also exists as a literal in
migration 0105, which stays frozen; the two copies are held together by
``tests/unit/test_security_finding_vocab_contract.py`` (migration literals)
and ``tests/integration/test_security_finding_state_schema.py`` (the live
``pg_constraint`` definitions).

Nothing here imports SQLAlchemy.
"""

from __future__ import annotations

#: The stored status vocabulary. It is the ``vuln_finding_status`` enum the
#: SCA findings already use (decision D2-2: one stored vocabulary, labels per
#: gate). The enum is the one source in the database; this copy is pinned to
#: ``models.scan.VULN_FINDING_STATUS_VALUES`` by the contract test.
FINDING_STATUS_VALUES: tuple[str, ...] = (
    "new",
    "analyzing",
    "exploitable",
    "not_affected",
    "false_positive",
    "suppressed",
    "fixed",
)

#: Open statuses the resolution model may move to ``fixed`` on its own
#: (stage 2a plan, revision 1, R10). Also the "open" set for SLA and the due
#: date index.
AUTO_RESOLVABLE_STATUSES: tuple[str, ...] = ("new", "analyzing", "exploitable")

#: Statuses a person closed. The resolution model never changes them; a
#: recurrence only records ``resolved_at`` and ``reopened_count`` (R10).
HUMAN_CLOSED_STATUSES: tuple[str, ...] = ("not_affected", "false_positive", "suppressed")

#: The resolved status. Reached automatically from an auto-resolvable status
#: or chosen by a person; either way ``resolved_at`` is recorded.
RESOLVED_STATUS = "fixed"

#: Status a finding gets when a baseline run first sees it.
INITIAL_STATUS = "new"

#: Why a resolution happened (``security_findings.resolution_context``). The
#: plan's resolution model names the first six; ``superseded`` is D2-8 (a
#: version bump that replaces one package finding with another).
RESOLUTION_CONTEXT_VALUES: tuple[str, ...] = (
    "general",
    "tool_version_changed",
    "rules_listing_hold",
    "drop_hold",
    "unit_retired_hold",
    "initial_calc",
    "superseded",
)

#: Resolution contexts excluded from mean time to remediate: the time is not
#: when the fix happened (``initial_calc``; ``unit_retired_hold``, recorded
#: when a person released a retired scan target's hold, unit 2a-10) or nothing
#: was fixed (``superseded``).
RESOLUTION_CONTEXTS_EXCLUDED_FROM_MTTR: tuple[str, ...] = (
    "initial_calc",
    "unit_retired_hold",
    "superseded",
)

#: A finding's state in one verdict unit (``security_finding_targets.state``).
TARGET_STATE_VALUES: tuple[str, ...] = ("present", "absent", "held")

#: The target state of a resolution waiting for a person. Retention keeps a
#: finding with such a target.
TARGET_STATE_HELD = "held"

#: Why a resolution was held instead of recorded. Shared by
#: ``security_finding_targets.hold_reason`` and ``security_finding_holds.reason``.
HOLD_REASON_VALUES: tuple[str, ...] = (
    "rules_listing",
    "tool_version_changed",
    "drop",
    "unit_retired",
    "initial_calc",
)

#: The resolution context a released hold records, per hold reason. Every
#: hold reason resolves under exactly one context.
HOLD_REASON_RESOLUTION_CONTEXT: dict[str, str] = {
    "rules_listing": "rules_listing_hold",
    "tool_version_changed": "tool_version_changed",
    "drop": "drop_hold",
    "unit_retired": "unit_retired_hold",
    "initial_calc": "initial_calc",
}

#: Life of a hold (``security_finding_holds.status``). ``released`` records
#: the held resolutions; ``dismissed`` keeps the findings open.
HOLD_STATUS_VALUES: tuple[str, ...] = ("open", "released", "dismissed")

#: How a verdict unit was retired (``security_check_units.retired_kind``):
#: by the daily sweep after ``SECURITY_CHECK_TARGET_RETIRE_DAYS`` without a
#: baseline run, or by a Group Admin.
UNIT_RETIRED_KIND_VALUES: tuple[str, ...] = ("auto", "manual")

#: What an exception covers (``finding_exceptions.scope_kind``).
EXCEPTION_SCOPE_VALUES: tuple[str, ...] = ("finding", "project_rule", "path_pattern", "group_rule")

#: Life of an exception. Rows are never deleted (D2-7); terminal states keep
#: the record.
EXCEPTION_STATUS_VALUES: tuple[str, ...] = (
    "requested",
    "approved",
    "rejected",
    "expired",
    "revoked",
)

#: The one status in which an exception applies to findings.
EXCEPTION_ACTIVE_STATUS = "approved"

#: Statuses that end an exception. ``closed_at`` is set exactly for these.
EXCEPTION_CLOSED_STATUSES: tuple[str, ...] = ("rejected", "expired", "revoked")

#: Statuses an exception reaches only after approval; ``approved_at`` is set
#: for these.
EXCEPTION_APPROVED_STATUSES: tuple[str, ...] = ("approved", "expired", "revoked")

#: What the approver decided (``finding_exceptions.decision_kind``).
EXCEPTION_DECISION_KIND_VALUES: tuple[str, ...] = ("accept", "compensating_control")

#: Which approved exception a finding records when several cover it
#: (``security_findings.active_exception_id``): the narrowest scope first.
#: Not stored; a permutation of :data:`EXCEPTION_SCOPE_VALUES`.
EXCEPTION_SCOPE_PRIORITY: tuple[str, ...] = (
    "finding",
    "project_rule",
    "path_pattern",
    "group_rule",
)

#: Scopes wider than one finding. Agreed between two Group Admins (D2-5): only
#: a Group Admin may ask for one, and another Group Admin decides.
EXCEPTION_WIDE_SCOPES: tuple[str, ...] = ("project_rule", "path_pattern", "group_rule")

#: The status a finding reads as while an approved exception covers it and
#: its own status is open (N5, R11). Nobody sets it on a security finding
#: directly; every gate bans it as a target.
EXCEPTION_EFFECTIVE_STATUS = "suppressed"


__all__ = [
    "AUTO_RESOLVABLE_STATUSES",
    "EXCEPTION_ACTIVE_STATUS",
    "EXCEPTION_APPROVED_STATUSES",
    "EXCEPTION_CLOSED_STATUSES",
    "EXCEPTION_DECISION_KIND_VALUES",
    "EXCEPTION_EFFECTIVE_STATUS",
    "EXCEPTION_SCOPE_PRIORITY",
    "EXCEPTION_SCOPE_VALUES",
    "EXCEPTION_STATUS_VALUES",
    "EXCEPTION_WIDE_SCOPES",
    "FINDING_STATUS_VALUES",
    "HOLD_REASON_RESOLUTION_CONTEXT",
    "HOLD_REASON_VALUES",
    "HOLD_STATUS_VALUES",
    "HUMAN_CLOSED_STATUSES",
    "INITIAL_STATUS",
    "RESOLUTION_CONTEXTS_EXCLUDED_FROM_MTTR",
    "RESOLUTION_CONTEXT_VALUES",
    "RESOLVED_STATUS",
    "TARGET_STATE_HELD",
    "TARGET_STATE_VALUES",
    "UNIT_RETIRED_KIND_VALUES",
]
