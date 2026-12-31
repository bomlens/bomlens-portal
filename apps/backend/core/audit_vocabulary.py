# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The names that can appear in ``audit_logs.target_table``.

The audit filters accept these names and no others. Three sources:

  - every model table the flush listener audits (all of ``Base.metadata``
    minus ``core.audit._NON_AUDITED_TABLES``);
  - :data:`DIRECT_AUDIT_TARGETS`, names that code writes itself. Some are
    model tables the listener skips, and ``backups`` and ``diagnostics``
    are not tables at all;
  - :data:`LEGACY_AUDIT_TARGETS`, names older rows carry.

``schemas.admin_ops.AuditTargetTable`` lists the result, and
``tests/unit/test_audit_vocabulary.py`` fails when the two differ or when
code writes a name that is not in :data:`DIRECT_AUDIT_TARGETS`.
"""

from __future__ import annotations

from core.audit import _NON_AUDITED_TABLES
from models import Base

#: Every ``target_table`` that code passes to an audit row itself, as opposed
#: to the flush listener filling it in from the model.
DIRECT_AUDIT_TARGETS: frozenset[str] = frozenset(
    {
        "api_keys",
        "backups",
        "change_requests",
        "commit_status_pendings",
        "component_approvals",
        "deployment_records",
        "diagnostics",
        "finding_exceptions",
        "gate_verdicts",
        "oauth_identities",
        "project_security_check_settings",
        "projects",
        "scans",
        "security_check_judgment_states",
        "security_check_runs",
        "security_check_units",
        "security_finding_holds",
        "security_findings",
        "services",
        "source_match_bundles",
        "source_match_decisions",
        "source_match_evidence",
        "source_match_registrations",
        "transition_approvals",
        "users",
        "vulnerability_findings",
    }
)

#: ``teams`` was renamed to ``groups`` in migration 0088. ``audit_logs`` is
#: append-only, so rows written before the upgrade keep the old name.
LEGACY_AUDIT_TARGETS: frozenset[str] = frozenset({"teams"})

_SAME_TABLE: tuple[frozenset[str], ...] = (frozenset({"teams", "groups"}),)


def audit_target_tables() -> frozenset[str]:
    """Every value the ``target_table`` filter accepts."""
    listened = frozenset(Base.metadata.tables) - _NON_AUDITED_TABLES
    return listened | DIRECT_AUDIT_TARGETS | LEGACY_AUDIT_TARGETS


def target_table_aliases(name: str) -> frozenset[str]:
    """The names one table has been recorded under, ``name`` included."""
    for names in _SAME_TABLE:
        if name in names:
            return names
    return frozenset({name})
