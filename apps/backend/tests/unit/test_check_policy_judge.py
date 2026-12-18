# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The loosening judgment of a check policy write (unit 4-05a). Pure.

Pinned per field, per affected group (a deep subtree, an empty group, groups
outside the subtree), with the cascade off, and for the organization floor
against the built-in default.
"""

from __future__ import annotations

import uuid

import pytest

from services.check_policy_service import RowValues, judge, validate_values

ROOT, CHILD, GRAND, EMPTY, SIBLING = (uuid.uuid4() for _ in range(5))
#: Stored ``path`` (ancestors, root first) of each group.
GROUPS = [
    (ROOT, []),
    (CHILD, [ROOT]),
    (GRAND, [ROOT, CHILD]),
    (EMPTY, [ROOT, CHILD]),
    (SIBLING, [ROOT]),
]
PROJECTS = {ROOT: 1, GRAND: 2, SIBLING: 4}


def _judge(before, after, target, check_type="sast"):
    return judge(check_type, GROUPS, PROJECTS, before, after, target_group_id=target)


@pytest.mark.parametrize(
    ("field", "strict", "looser", "floor"),
    [
        ("block_severity", "low", "high", {}),
        ("enforcement_mode", "block", "warn", {}),
        ("missing_run_mode", "failed", "pending", {"missing_run_mode": "pending"}),
    ],
)
def test_each_field_loosens_across_the_subtree_only(field, strict, looser, floor) -> None:
    org = RowValues(**floor)
    before = {None: org, CHILD: RowValues(**{field: strict})}
    after = {None: org, CHILD: RowValues(**{field: looser})}
    judgment = _judge(before, after, CHILD)
    assert judgment.classification == "loosening"
    assert {(item.group_id, item.field) for item in judgment.loosened} == {
        (CHILD, field),
        (GRAND, field),
        (EMPTY, field),
    }
    assert judgment.affected_project_count == 2
    assert judgment.loosened_project_count == 2
    # The reverse direction tightens.
    assert _judge(after, before, CHILD).classification == "other"


def test_a_nearer_group_row_shields_its_subtree() -> None:
    before = {
        CHILD: RowValues(enforcement_mode="block"),
        GRAND: RowValues(enforcement_mode="block"),
    }
    after = {
        CHILD: RowValues(enforcement_mode="observe"),
        GRAND: RowValues(enforcement_mode="block"),
    }
    judgment = _judge(before, after, CHILD)
    assert {item.group_id for item in judgment.loosened} == {CHILD, EMPTY}
    assert judgment.loosened_project_count == 0


def test_with_the_cascade_off_only_the_group_itself_is_affected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "false")
    before = {ROOT: RowValues(enforcement_mode="block")}
    after: dict = {}
    judgment = _judge(before, after, ROOT)
    assert {item.group_id for item in judgment.loosened} == {ROOT}
    assert judgment.affected_project_count == 1


def test_a_value_under_the_floor_changes_nothing() -> None:
    """SCA blocks by default; a group's observe is floored."""
    judgment = _judge({}, {CHILD: RowValues(enforcement_mode="observe")}, CHILD, "sca")
    assert judgment.classification == "other"
    assert judgment.loosened == ()


def test_an_organization_row_below_the_default_loosens_without_any_group() -> None:
    judgment = judge(
        "sca", [], {}, {}, {None: RowValues(enforcement_mode="warn")}, target_group_id=None
    )
    assert judgment.classification == "loosening"
    assert [(i.group_id, i.field, i.before, i.after) for i in judgment.loosened] == [
        (None, "enforcement_mode", "block", "warn")
    ]


def test_an_organization_row_reaches_every_group() -> None:
    judgment = _judge(
        {None: RowValues(block_severity="low")}, {None: RowValues(block_severity="high")}, None
    )
    assert {item.group_id for item in judgment.loosened} == {
        ROOT,
        CHILD,
        GRAND,
        EMPTY,
        SIBLING,
        None,
    }
    assert judgment.affected_project_count == 7
    assert judgment.loosened_project_count == 7


def test_lowering_the_floor_where_every_group_is_stricter_still_loosens_the_floor() -> None:
    strict = {gid: RowValues(enforcement_mode="block") for gid, _ in GROUPS}
    judgment = _judge(
        {**strict, None: RowValues(enforcement_mode="block")},
        {**strict, None: RowValues(enforcement_mode="observe")},
        None,
    )
    assert [(i.group_id, i.field) for i in judgment.loosened] == [(None, "enforcement_mode")]
    assert judgment.loosened_project_count == 0


def test_the_loosened_list_is_capped_but_the_count_is_not() -> None:
    many: list[tuple[uuid.UUID, list[uuid.UUID]]] = [(uuid.uuid4(), []) for _ in range(150)]
    judgment = judge(
        "sast",
        many,
        {},
        {None: RowValues(enforcement_mode="block")},
        {None: RowValues(enforcement_mode="observe")},
        target_group_id=None,
    )
    assert len(judgment.loosened) == 100
    assert judgment.loosened_count == 151


def test_values_outside_the_domain_are_refused() -> None:
    from services.check_policy_service import CheckPolicyInvalid

    with pytest.raises(CheckPolicyInvalid):
        validate_values({"enforcement_mode": "never"})
    with pytest.raises(CheckPolicyInvalid):
        validate_values({"severity": "high"})
    assert validate_values({"block_severity": "info"}) == RowValues(block_severity="info")
