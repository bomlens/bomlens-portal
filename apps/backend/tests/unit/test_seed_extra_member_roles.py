"""Roles the e2e seed gives its extra members."""

from __future__ import annotations

import pytest

from scripts.seed_e2e_user import _extra_member_role


def _roles(count: int, *, team_admin: bool, viewer: bool) -> list[str]:
    return [
        _extra_member_role(i, count, team_admin=team_admin, viewer=viewer) for i in range(count)
    ]


@pytest.mark.parametrize(
    ("count", "team_admin", "viewer", "expected"),
    [
        (3, False, False, ["developer", "developer", "developer"]),
        (3, True, False, ["group_admin", "developer", "developer"]),
        (3, False, True, ["developer", "developer", "viewer"]),
        (3, True, True, ["group_admin", "developer", "viewer"]),
        (1, True, True, ["group_admin"]),
    ],
)
def test_extra_member_roles(
    count: int, team_admin: bool, viewer: bool, expected: list[str]
) -> None:
    assert _roles(count, team_admin=team_admin, viewer=viewer) == expected
