# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Namespace lists on connection bindings and app credentials (PR #861 review)."""

from __future__ import annotations

import pytest

from services.vcs_connection_service import (
    VcsConnectionError,
    clean_namespaces,
    in_namespaces,
    namespace_covers,
)


@pytest.mark.parametrize(
    ("namespaces", "repo", "expected"),
    [
        (["team-a"], "team-a/api", True),
        (["team-a"], "team-a/sub/api", True),
        (["Team-A"], "team-a/API", True),
        (["team-a/api"], "team-a/api", True),
        (["team-a"], "team-ab/api", False),
        (["team-a"], "team-a-tools/api", False),
        (["team-a"], "team-b/api", False),
        (["team-a/api"], "team-a/api-v2", False),
        (["team-a/api"], "team-a", False),
        (["team-b", "team-a"], "team-a/x", True),
        ([], "team-a/api", False),
    ],
)
def test_in_namespaces_matches_whole_segments(
    namespaces: list[str], repo: str, expected: bool
) -> None:
    assert in_namespaces(namespaces, repo) is expected


def test_an_empty_binding_list_serves_everything() -> None:
    assert namespace_covers([], "anyone/anything") is True
    assert namespace_covers(["team-a"], "anyone/anything") is False


def test_clean_namespaces_trims_and_deduplicates() -> None:
    assert clean_namespaces([" team-a/ ", "/Team-A", "team-b/api"]) == ("team-a", "team-b/api")


@pytest.mark.parametrize(
    "bad", ["", " ", "/", "a//b", "../a", "a/..", "-a", "a b", "a/b/c/d/e/f/g/h/i", "ä"]
)
def test_clean_namespaces_refuses(bad: str) -> None:
    with pytest.raises(VcsConnectionError):
        clean_namespaces([bad])


def test_clean_namespaces_caps_the_list() -> None:
    assert len(clean_namespaces([f"n{i}" for i in range(100)])) == 100
    with pytest.raises(VcsConnectionError):
        clean_namespaces([f"n{i}" for i in range(101)])
