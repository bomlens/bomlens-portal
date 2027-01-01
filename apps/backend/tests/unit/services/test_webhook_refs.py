# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which ref a webhook delivery is scanned as."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from services.webhook_service import _github_ref, _gitlab_previous_sha, _gitlab_ref

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "webhooks"


def _payload(name: str) -> dict[str, Any]:
    payload: dict[str, Any] = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return payload


@pytest.mark.parametrize(
    ("head", "ref"),
    [
        ({}, "refs/heads/feature/rate-limit"),
        ({"repo": {"id": 1, "full_name": "acme/widgets"}}, "refs/pull/12/head"),
        # The fork was deleted.
        ({"repo": None}, "refs/pull/12/head"),
        ({"repo": {}}, "refs/pull/12/head"),
        # Names no scan can be grouped by.
        ({"ref": "fix/#12"}, "refs/pull/12/head"),
        ({"ref": "f" * 245}, "refs/pull/12/head"),
        ({"ref": None}, "refs/pull/12/head"),
    ],
)
def test_a_pull_request(head: dict[str, Any], ref: str) -> None:
    payload = _payload("github_pull_request_opened.json")
    payload["pull_request"]["head"].update(head)
    assert _github_ref(payload, "pull_request") == ref


def test_a_pull_request_without_a_repository_or_a_number() -> None:
    payload = _payload("github_pull_request_opened.json")
    del payload["pull_request"]["head"]["repo"]
    assert _github_ref(payload, "pull_request") == "refs/pull/12/head"
    del payload["pull_request"]["number"]
    assert _github_ref(payload, "pull_request") is None
    assert _github_ref({"pull_request": {"head": "x"}}, "pull_request") is None


@pytest.mark.parametrize(
    ("change", "ref"),
    [
        ({}, "refs/heads/chore/pin-oidc"),
        ({"source_project_id": 1}, "refs/merge-requests/7/head"),
        ({"source_project_id": None, "target_project_id": None}, "refs/merge-requests/7/head"),
        ({"source_branch": "fix/#12"}, "refs/merge-requests/7/head"),
        ({"source_branch": None, "iid": None}, None),
    ],
)
def test_a_merge_request(change: dict[str, Any], ref: str | None) -> None:
    payload = _payload("gitlab_merge_request_update.json")
    payload["object_attributes"].update(change)
    assert _gitlab_ref(payload, "Merge Request Hook") == ref


@pytest.mark.parametrize("ref", ["refs/heads/main", "refs/tags/v1", None, 5])
def test_a_push(ref: object) -> None:
    named = ref if isinstance(ref, str) else None
    assert _github_ref({"ref": ref}, "push") == named
    assert _gitlab_ref({"ref": ref}, "Push Hook") == named


def test_a_merge_request_names_the_commit_before() -> None:
    """A push has it as ``before``, a merge request as ``oldrev`` beside the rest."""
    event = {"before": "a", "object_attributes": {"oldrev": "b"}}
    assert _gitlab_previous_sha(event, "Push Hook") == "a"
    assert _gitlab_previous_sha(event, "Merge Request Hook") == "b"
    assert _gitlab_previous_sha({"before": "a"}, "Merge Request Hook") is None
