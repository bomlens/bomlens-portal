# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``in_subtree``, the in-memory form of ``subtree_scope_filter([root])``
that a group move is judged with before the database holds the new path."""

from __future__ import annotations

import uuid

import pytest

from services.group_service import in_subtree

ROOT, MID, LEAF, OTHER = (uuid.uuid4() for _ in range(4))


@pytest.mark.parametrize(
    ("cascade", "group", "path", "expected"),
    [
        ("true", ROOT, [], True),
        ("true", LEAF, [ROOT, MID], True),
        ("true", LEAF, [OTHER, MID], False),
        ("false", ROOT, [], True),
        ("false", LEAF, [ROOT, MID], False),
    ],
)
def test_in_subtree_follows_the_cascade_switch(
    monkeypatch: pytest.MonkeyPatch,
    cascade: str,
    group: uuid.UUID,
    path: list[uuid.UUID],
    expected: bool,
) -> None:
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", cascade)
    assert in_subtree(group, path, ROOT) is expected
