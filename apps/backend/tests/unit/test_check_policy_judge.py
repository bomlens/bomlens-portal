# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The loosening judgment of a check policy write (unit 4-05a). Pure.

Pinned per field, per affected group (a deep subtree, an empty group, groups
outside the subtree), with the cascade off, and for the organization floor
against the built-in default.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest

from services.check_policy_service import RowValues, judge, validate_values
from services.security_check_policy import fold_check_policy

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


def test_a_group_value_the_default_hides_still_loosens() -> None:
    """SCA blocks by default: a group's own block going to observe, or away,
    resolves the same today, but a lowered floor would let it through."""
    before = {CHILD: RowValues(enforcement_mode="block")}
    for after in ({CHILD: RowValues(enforcement_mode="observe")}, {}):
        judgment = _judge(before, after, CHILD, "sca")
        assert judgment.classification == "loosening"
        assert {(i.group_id, i.field, i.before, i.hidden) for i in judgment.loosened} == {
            (group, "enforcement_mode", "block", True) for group in (CHILD, GRAND, EMPTY)
        }
        assert judgment.loosened_project_count == 2


def test_a_hidden_value_that_tightens_does_not_loosen() -> None:
    judgment = _judge(
        {CHILD: RowValues(enforcement_mode="observe")},
        {CHILD: RowValues(enforcement_mode="warn")},
        CHILD,
        "sca",
    )
    assert judgment.classification == "other"


def test_the_changed_groups_are_those_whose_value_moves() -> None:
    """A nearer row shields the grandchild: its value does not move, so the
    write needs no authority there. A floored value still moves the group
    value of every group under it."""
    shielded = _judge(
        {CHILD: RowValues(enforcement_mode="block"), GRAND: RowValues(enforcement_mode="block")},
        {CHILD: RowValues(enforcement_mode="warn"), GRAND: RowValues(enforcement_mode="block")},
        CHILD,
    )
    assert set(shielded.changed_groups) == {CHILD, EMPTY}
    floored = _judge({}, {CHILD: RowValues(enforcement_mode="observe")}, CHILD, "sca")
    assert floored.classification == "other"
    assert set(floored.changed_groups) == {CHILD, GRAND, EMPTY}
    unchanged = _judge(
        {CHILD: RowValues(enforcement_mode="block")},
        {CHILD: RowValues(enforcement_mode="block")},
        CHILD,
    )
    assert unchanged.changed_groups == ()
    organization = _judge({}, {None: RowValues(block_severity="low")}, None)
    assert set(organization.changed_groups) == {ROOT, CHILD, GRAND, EMPTY, SIBLING}


# The editor's marker and its "inherit" value (apps/frontend
# ``checkPolicyModel.ts``) read the same cases.
_CASES = json.loads(
    (Path(__file__).parents[1] / "fixtures" / "check_policy_loosening_cases.json").read_text()
)


@pytest.mark.parametrize("case", _CASES, ids=[case["name"] for case in _CASES])
def test_the_editor_cases_match_the_server(case: dict) -> None:
    def rows(values: dict[uuid.UUID | None, dict | None]) -> dict[uuid.UUID | None, RowValues]:
        return {key: RowValues(**row) for key, row in values.items() if row is not None}

    check = case["check_type"]
    if case["scope"] == "organization":
        before, after = rows({None: case["own"]}), rows({None: case["next"]})
        judgment = judge(check, [], {}, before, after, target_group_id=None)
        scope_id: uuid.UUID | None = None
        chain: tuple[uuid.UUID, ...] = ()
    else:
        # ``ancestors`` is nearest first; a stored path is root first.
        above = [uuid.uuid4() for _ in case["ancestors"]]
        target = uuid.uuid4()
        groups = [(group, above[i + 1 :][::-1]) for i, group in enumerate(above)]
        groups.append((target, above[::-1]))
        shared: dict[uuid.UUID | None, dict | None] = {None: case["organization"]}
        shared.update(zip(above, case["ancestors"], strict=True))
        before = rows({**shared, target: case["own"]})
        after = rows({**shared, target: case["next"]})
        judgment = judge(check, groups, {}, before, after, target_group_id=target)
        scope_id, chain = target, (target, *above)
    loosened = {item.field for item in judgment.loosened if item.group_id == scope_id}
    assert loosened == set(case["loosened"])
    without = {key: row for key, row in before.items() if key != scope_id}
    group_rows = {key: row for key, row in without.items() if key is not None}
    inherited = fold_check_policy(check, chain, group_rows, without.get(None))
    assert {name: getattr(inherited, name) for name in case["inherit"]} == case["inherit"]
