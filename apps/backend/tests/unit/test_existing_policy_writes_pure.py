# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Pure parts of unit 4-05b: the gate policy judgment, the moved path a
group preview uses, and the audit diff additions."""

from __future__ import annotations

import uuid
from typing import Any

from core.audit import (
    AUDIT_EXTRAS_ATTRIBUTE,
    _augment_one_shot_extras,
    _serialize_value,
    set_audit_extras,
)
from schemas.scan import ProjectUpdate
from services.gate_policy_judgment import (
    DeploymentFallback,
    GateRowValues,
    effective_gate,
    gate_chain,
    judge_gate,
)
from services.policy_loosening_preview import moved_path

FALLBACK = DeploymentFallback(
    epss_threshold=None, reachable_critical_only=False, malicious_blocks=True
)
ROOT, CHILD, GRAND, SIBLING = (uuid.uuid4() for _ in range(4))
GROUPS: list[tuple[uuid.UUID, list[uuid.UUID] | None]] = [
    (ROOT, []),
    (CHILD, [ROOT]),
    (GRAND, [ROOT, CHILD]),
    (SIBLING, [ROOT]),
]
PROJECTS = {ROOT: 1, CHILD: 0, GRAND: 2, SIBLING: 4}


def _judge(before: dict[Any, GateRowValues], after: dict[Any, GateRowValues], target: Any) -> Any:
    return judge_gate(GROUPS, PROJECTS, before, after, target_group_id=target, fallback=FALLBACK)


def test_gate_chain_is_nearest_first_over_the_whole_stored_path() -> None:
    assert gate_chain(GRAND, [ROOT, CHILD]) == (GRAND, CHILD, ROOT)
    assert gate_chain(ROOT, None) == (ROOT,)


def test_nearest_row_wins_then_organization_then_deployment() -> None:
    rows = {
        ROOT: GateRowValues(epss_threshold=0.3, malicious_blocks=False),
        CHILD: GateRowValues(epss_threshold=0.5),
    }
    org = GateRowValues(reachable_critical_only=True, epss_threshold=0.9)
    resolved = effective_gate((GRAND, CHILD, ROOT), rows, org, FALLBACK)
    assert resolved["epss_threshold"] == 0.5
    assert resolved["malicious_blocks"] is False
    assert resolved["reachable_critical_only"] is True
    assert effective_gate((), {}, None, FALLBACK)["malicious_blocks"] is True


def test_approval_statuses_are_the_union_of_chain_and_organization() -> None:
    rows = {
        ROOT: GateRowValues(approval_required_statuses=("suppressed",)),
        CHILD: GateRowValues(approval_required_statuses=("accepted",)),
    }
    org = GateRowValues(approval_required_statuses=("false_positive",))
    resolved = effective_gate((GRAND, CHILD, ROOT), rows, org, FALLBACK)
    assert resolved["approval_required_statuses"] == frozenset(
        {"suppressed", "accepted", "false_positive"}
    )


def test_a_group_row_judges_only_the_groups_below_it() -> None:
    judgment = _judge({}, {CHILD: GateRowValues(malicious_blocks=False)}, CHILD)
    assert judgment.classification == "loosening"
    assert set(judgment.changed_groups) == {CHILD, GRAND}
    assert {item.group_id for item in judgment.loosened} == {CHILD, GRAND}
    # ROOT and SIBLING are not below CHILD: their projects are not counted.
    assert judgment.affected_project_count == 2
    assert judgment.loosened_project_count == 2


def test_adding_a_threshold_or_a_status_is_not_loosening() -> None:
    judgment = _judge(
        {},
        {CHILD: GateRowValues(epss_threshold=0.5, approval_required_statuses=("suppressed",))},
        CHILD,
    )
    assert judgment.classification == "other"
    assert set(judgment.changed_groups) == {CHILD, GRAND}
    assert judgment.loosened_project_count == 0


def test_a_row_shadowed_by_a_nearer_row_changes_nothing_below() -> None:
    before = {GRAND: GateRowValues(malicious_blocks=True)}
    after = {**before, CHILD: GateRowValues(malicious_blocks=False)}
    judgment = _judge(before, after, CHILD)
    assert judgment.changed_groups == (CHILD,)
    assert judgment.loosened_project_count == 0


def test_an_organization_write_reaches_every_group_and_the_empty_chain() -> None:
    judgment = _judge({}, {None: GateRowValues(reachable_critical_only=True)}, None)
    assert set(judgment.changed_groups) == {ROOT, CHILD, GRAND, SIBLING}
    assert judgment.affected_project_count == 7
    assert judgment.loosened_project_count == 7
    # The extra comparison for a group with no row on its chain.
    assert None in {item.group_id for item in judgment.loosened}


def test_an_organization_with_no_groups_still_judges_the_empty_chain() -> None:
    judgment = judge_gate(
        [],
        {},
        {},
        {None: GateRowValues(malicious_blocks=False)},
        target_group_id=None,
        fallback=FALLBACK,
    )
    assert judgment.classification == "loosening"
    assert judgment.changed_groups == ()


def test_dropping_a_status_reports_the_sorted_lists() -> None:
    before = {ROOT: GateRowValues(approval_required_statuses=("suppressed", "accepted"))}
    judgment = _judge(before, {}, ROOT)
    entry = next(item for item in judgment.loosened if item.group_id == ROOT)
    assert entry.before == ["accepted", "suppressed"]
    assert entry.after == []


def test_moved_path_keeps_the_subtree_below_the_new_parent() -> None:
    new_root = uuid.uuid4()
    assert moved_path([ROOT, CHILD], CHILD, [new_root], SIBLING) == [new_root, SIBLING, CHILD]
    # The moved group itself has no entry for itself in its path.
    assert moved_path([ROOT], CHILD, [new_root], SIBLING) == [new_root, SIBLING]
    # Moved to the top.
    assert moved_path([ROOT, CHILD], CHILD, None, None) == [CHILD]


def test_audit_serializes_a_uuid_array() -> None:
    first, second = uuid.uuid4(), uuid.uuid4()
    assert _serialize_value([first, second]) == [str(first), str(second)]
    assert _serialize_value((first,)) == [str(first)]


def test_audit_extras_are_used_once_and_never_replace_a_column() -> None:
    class Row:
        pass

    row = Row()
    set_audit_extras(row, {"policy_loosened_project_count": 2, "name": "extra"})
    diff = _augment_one_shot_extras(row, {"name": "column"})
    assert diff == {"policy_loosened_project_count": 2, "name": "column"}
    assert AUDIT_EXTRAS_ATTRIBUTE not in row.__dict__
    assert _augment_one_shot_extras(row, {"name": "column"}) == {"name": "column"}


def test_a_project_cannot_be_moved_between_groups() -> None:
    # 4-05b registers ``current_group`` handlers for project requests but does
    # not move ``change_requests.group_id`` with a project, because no write
    # moves a project. Adding one needs that follow (see the report).
    assert "team_id" not in ProjectUpdate.model_fields


def test_making_a_gate_block_loosens_for_each_unapproved_exemption() -> None:
    """PR #842 review M-1: the exempt project of a group whose gate starts to
    block is a loosening; a group that already blocked, or a write that does
    not make it block, is not."""
    from services.check_policy_service import RowValues, UnapprovedExemption, judge

    exempt_project, other_project = uuid.uuid4(), uuid.uuid4()
    exempt = {
        GRAND: [UnapprovedExemption(exempt_project)],
        SIBLING: [UnapprovedExemption(other_project)],
    }
    blocking = judge(
        "iac",
        GROUPS,
        PROJECTS,
        {},
        {CHILD: RowValues(enforcement_mode="block")},
        target_group_id=CHILD,
        unapproved_exemptions=exempt,
    )
    assert blocking.classification == "loosening"
    assert [(item.group_id, item.project_id) for item in blocking.loosened] == [
        (GRAND, exempt_project)
    ]
    assert blocking.loosened_project_count == 1
    warning = judge(
        "iac",
        GROUPS,
        PROJECTS,
        {},
        {CHILD: RowValues(enforcement_mode="warn")},
        target_group_id=CHILD,
        unapproved_exemptions=exempt,
    )
    assert warning.classification == "other"
    already = judge(
        "iac",
        GROUPS,
        PROJECTS,
        {GRAND: RowValues(enforcement_mode="block")},
        {GRAND: RowValues(enforcement_mode="block"), CHILD: RowValues(enforcement_mode="block")},
        target_group_id=CHILD,
        unapproved_exemptions=exempt,
    )
    assert [item.project_id for item in already.loosened] == []
