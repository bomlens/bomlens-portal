# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Whether a ``gate_policies`` write loosens the build gate (unit 4-05b).

The build gate resolves its policy along a project's whole group chain
(``services.gate_policy_service.resolve_for_project``): the nearest group
that sets a threshold wins, then the organization row, then the deployment's
environment answer; ``approval_required_statuses`` is the union of the chain
and the organization row. That walk uses the stored ``path`` whatever
``GROUP_CASCADE_ENABLED`` says, so a group row reaches every group below it.

A write loosens when, for any group of the organization whose chain contains
the written group (every group for an organization write), any field of what
it resolves to is weaker after the write than before
(``policy_strictness.loosens``). As for check policies (4-05a) every group is
compared, including a group with no project yet. An organization write also
compares what a group with no row of its own and no ancestor row resolves to,
so an organization with no groups cannot take an unapproved loosening either.

The functions here are pure: the caller reads the rows and the deployment
fallback and passes them in.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from services.check_policy_service import FieldLoosening, Judgment
from services.policy_strictness import loosens

#: The policy columns of ``gate_policies``, in the order the API lists them.
GATE_FIELDS: tuple[str, ...] = (
    "epss_threshold",
    "reachable_critical_only",
    "malicious_blocks",
    "approval_required_statuses",
)

_FALL_THROUGH: tuple[str, ...] = GATE_FIELDS[:3]

#: Loosened entries a write reports and stores in a request's payload.
LOOSENED_LIST_LIMIT = 100


@dataclass(frozen=True)
class GateRowValues:
    """The policy columns of one ``gate_policies`` row; None is "inherit"."""

    epss_threshold: float | None = None
    reachable_critical_only: bool | None = None
    malicious_blocks: bool | None = None
    approval_required_statuses: tuple[str, ...] | None = None

    @classmethod
    def of(cls, row: Any) -> GateRowValues:
        statuses = row.approval_required_statuses
        return cls(
            epss_threshold=float(row.epss_threshold) if row.epss_threshold is not None else None,
            reachable_critical_only=row.reachable_critical_only,
            malicious_blocks=row.malicious_blocks,
            approval_required_statuses=tuple(statuses) if statuses is not None else None,
        )

    def as_dict(self) -> dict[str, Any]:
        statuses = self.approval_required_statuses
        return {
            "epss_threshold": self.epss_threshold,
            "reachable_critical_only": self.reachable_critical_only,
            "malicious_blocks": self.malicious_blocks,
            "approval_required_statuses": list(statuses) if statuses is not None else None,
        }


@dataclass(frozen=True)
class DeploymentFallback:
    """What a field resolves to where no row decides it (``policy_gate``)."""

    epss_threshold: float | None
    reachable_critical_only: bool
    malicious_blocks: bool


def deployment_fallback() -> DeploymentFallback:
    """The environment answers, read now (core rule 11)."""
    from services.policy_gate import (
        _resolve_epss_threshold,
        _resolve_gate_malicious_enabled,
        _resolve_reachable_critical_only,
    )

    return DeploymentFallback(
        epss_threshold=_resolve_epss_threshold(),
        reachable_critical_only=_resolve_reachable_critical_only(),
        malicious_blocks=_resolve_gate_malicious_enabled(),
    )


def gate_chain(
    group_id: uuid.UUID, stored_path: Sequence[uuid.UUID] | None
) -> tuple[uuid.UUID, ...]:
    """Nearest first, the whole stored path (the build gate ignores the cascade)."""
    return (group_id, *reversed(list(stored_path or [])))


def effective_gate(
    chain: Sequence[uuid.UUID],
    groups: Mapping[uuid.UUID, GateRowValues],
    org_row: GateRowValues | None,
    fallback: DeploymentFallback,
) -> dict[str, Any]:
    """What a project whose group chain is ``chain`` is judged by."""
    resolved: dict[str, Any] = {}
    for name in _FALL_THROUGH:
        value: Any = None
        for group_id in chain:
            row = groups.get(group_id)
            if row is not None and getattr(row, name) is not None:
                value = getattr(row, name)
                break
        if value is None and org_row is not None:
            value = getattr(org_row, name)
        if value is None:
            value = getattr(fallback, name)
        resolved[name] = value
    named: set[str] = set()
    for group_id in chain:
        row = groups.get(group_id)
        if row is not None and row.approval_required_statuses:
            named |= set(row.approval_required_statuses)
    if org_row is not None and org_row.approval_required_statuses:
        named |= set(org_row.approval_required_statuses)
    resolved["approval_required_statuses"] = frozenset(named)
    return resolved


def _shown(name: str, value: Any) -> Any:
    if name == "approval_required_statuses":
        return sorted(value)
    return value


def judge_gate(
    groups: Sequence[tuple[uuid.UUID, Sequence[uuid.UUID] | None]],
    projects_by_group: Mapping[uuid.UUID, int],
    before: Mapping[uuid.UUID | None, GateRowValues],
    after: Mapping[uuid.UUID | None, GateRowValues],
    *,
    target_group_id: uuid.UUID | None,
    fallback: DeploymentFallback,
) -> Judgment:
    """Compare every reached group's resolved gate policy before and after. Pure."""
    loosened: list[FieldLoosening] = []
    changed: list[uuid.UUID] = []
    affected_projects = 0
    loosened_projects = 0
    org_before, org_after = before.get(None), after.get(None)
    rows_before = {k: v for k, v in before.items() if k is not None}
    rows_after = {k: v for k, v in after.items() if k is not None}

    def compare(group_id: uuid.UUID | None, chain: Sequence[uuid.UUID]) -> tuple[bool, bool]:
        old = effective_gate(chain, rows_before, org_before, fallback)
        new = effective_gate(chain, rows_after, org_after, fallback)
        any_loosened = False
        for name in GATE_FIELDS:
            if loosens(name, old[name], new[name]):
                any_loosened = True
                loosened.append(
                    FieldLoosening(group_id, name, _shown(name, old[name]), _shown(name, new[name]))
                )
        return any_loosened, old != new

    for group_id, path in groups:
        chain = gate_chain(group_id, path)
        if target_group_id is not None and target_group_id not in chain:
            continue
        projects = projects_by_group.get(group_id, 0)
        affected_projects += projects
        group_loosened, group_changed = compare(group_id, chain)
        if group_changed:
            changed.append(group_id)
        if group_loosened:
            loosened_projects += projects
    if target_group_id is None:
        # What a group with no row anywhere on its chain resolves to.
        compare(None, ())
    return Judgment(
        classification="loosening" if loosened else "other",
        loosened=tuple(loosened[:LOOSENED_LIST_LIMIT]),
        loosened_count=len(loosened),
        affected_project_count=affected_projects,
        loosened_project_count=loosened_projects,
        changed_groups=tuple(changed),
    )


__all__ = [
    "GATE_FIELDS",
    "DeploymentFallback",
    "GateRowValues",
    "deployment_fallback",
    "effective_gate",
    "gate_chain",
    "judge_gate",
]
