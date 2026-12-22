# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a code host shows of a gate verdict (stage 4, unit 4-19): the status
description within each host's limit, the status link, and the line in the
merge request comment."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from integrations.vcs.base import (
    DESCRIPTION_MAX,
    GITHUB_DESCRIPTION_MAX,
    VcsCredential,
    clip_description,
    description_limit,
)
from integrations.vcs.github import GitHubAdapter
from models.security_check_vocab import CHECK_TYPE_VALUES
from services.gate_verdict_posting import plan_status
from services.policy_gate import GateResult
from services.portal_urls import URL_MAX, gate_verdict_url
from services.sca_comment import (
    CommentSummary,
    CommitStatusNote,
    build_pr_comment_markdown,
)
from tests.unit.test_gate_verdict_posting import gate

PROJECT = uuid.UUID("00000000-0000-0000-0000-0000000000a1")
VERDICT = uuid.UUID("00000000-0000-0000-0000-0000000000b2")
SHA = "a" * 40

#: Every gate the portal knows, SCA first, so the text is as long as it gets.
CHECKS = ("sca", *(name for name in CHECK_TYPE_VALUES if name != "sca"))


def _long(mode: str = "block") -> list[Any]:
    return [gate(name, "violation", mode=mode, blocking=1234) for name in CHECKS]


@pytest.mark.parametrize(("host", "limit"), [("github", 140), ("gitlab", 255), (None, 140)])
def test_the_limit_of_each_host(host: str | None, limit: int) -> None:
    assert description_limit(host) == limit


@pytest.mark.parametrize("limit", [GITHUB_DESCRIPTION_MAX, DESCRIPTION_MAX])
def test_a_long_gate_list_fits_and_keeps_the_result(limit: int) -> None:
    mixed = [
        *_long()[:2],
        *[gate(n, "violation", mode="warn", blocking=2) for n in CHECKS[2:4]],
        *[gate(n, "violation", mode="observe", blocking=7) for n in CHECKS[4:]],
        gate("x", "no_run"),
    ]
    plan = plan_status(mixed, [413, 422], limit)
    assert len(plan.description) <= limit
    # The deciding gates keep their reasons longest (unit 4-22a): the
    # observed and warned details go first.
    first = (
        f"Blocked: sca, {CHECKS[1]}"
        if limit == GITHUB_DESCRIPTION_MAX
        else f"Blocked: sca 1234 at or above critical; {CHECKS[1]} 1234"
    )
    assert plan.description.startswith(first)
    assert plan.description.isascii()


def test_the_shortest_form_names_two_gates_and_counts_the_rest() -> None:
    plan = plan_status(_long(), limit=50)
    assert plan.description == f"Blocked: sca, {CHECKS[1]} +{len(CHECKS) - 2} more"


def test_the_middle_form_names_every_gate() -> None:
    plan = plan_status(_long(), limit=GITHUB_DESCRIPTION_MAX)
    assert plan.description == "Blocked: " + ", ".join(CHECKS)


def test_a_short_list_keeps_the_detail_of_each_gate() -> None:
    plan = plan_status([gate(state="violation", blocking=3)], limit=GITHUB_DESCRIPTION_MAX)
    assert plan.description == "Blocked: sca 3 at or above critical"


@pytest.mark.parametrize("limit", [10, 23, 35])
def test_no_limit_is_ever_exceeded(limit: int) -> None:
    mixed = [*_long()[:3], gate("dast", "violation", mode="observe", blocking=9)]
    plan = plan_status(mixed, [500], limit)
    assert len(plan.description) <= limit
    assert plan.description.endswith("...")


def test_clipping_counts_characters_not_bytes() -> None:
    text = "가나다라" * 100
    clipped = clip_description(text, 140)
    assert clipped is not None and len(clipped) == 140
    assert clipped == text[:137] + "..."
    assert clip_description(text[:140], 140) == text[:140]
    clipped.encode("utf-8")


async def test_github_clips_a_multibyte_description_and_sends_the_link() -> None:
    seen: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(201, json={"state": "success", "context": "a/b"})

    credential = VcsCredential(host_kind="github", api_base_url="https://api.github.com", token="t")
    async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as http:
        async with GitHubAdapter(credential, http_client=http) as adapter:
            await adapter.post_commit_status(
                repo_full_name="a/b",
                sha=SHA,
                state="success",
                name="bomlens-portal/x",
                description="검" * 200,
                target_url="https://portal.example.com/projects/p",
            )
    body = json.loads(seen[0].content)
    assert len(body["description"]) == 140
    assert body["target_url"] == "https://portal.example.com/projects/p"


@pytest.mark.parametrize(
    ("base", "expected"),
    [
        ("https://portal.example.com", "https://portal.example.com"),
        ("https://portal.example.com:8443/sca/", "https://portal.example.com:8443/sca"),
        ("  https://portal.example.com/ ", "https://portal.example.com"),
    ],
)
def test_the_link_is_the_verdict_page(
    monkeypatch: pytest.MonkeyPatch, base: str, expected: str
) -> None:
    monkeypatch.setenv("PORTAL_PUBLIC_URL", base)
    assert gate_verdict_url(PROJECT, VERDICT) == (
        f"{expected}/projects/{PROJECT}/gate-verdicts/{VERDICT}"
    )


@pytest.mark.parametrize(
    "base",
    [
        "",
        "http://portal.example.com",
        "portal.example.com",
        "javascript:alert(1)",
        "https://",
        "https://user:secret@portal.example.com",
        "https://portal.example.com?next=https://evil.example",
        "https://portal.example.com#x",
        "https://portal.example.com/a b",
        "https://portal.example.com/)[x](https://evil.example",
        "https://portal.example.com:99999",
        "https://portal.exämple.com",
        "https://portal.example.com/" + "p" * URL_MAX,
    ],
)
def test_an_unsafe_or_overlong_base_gives_no_link(
    monkeypatch: pytest.MonkeyPatch, base: str
) -> None:
    monkeypatch.setenv("PORTAL_PUBLIC_URL", base)
    assert gate_verdict_url(PROJECT, VERDICT) is None


def _gate_result() -> GateResult:
    return GateResult(
        gate="pass",
        reason=None,
        scan_id=uuid.uuid4(),
        critical_cve_count=0,
        forbidden_license_count=0,
        project_id=PROJECT,
        evaluated_at=datetime.now(tz=UTC),
    )


def _summary(note: CommitStatusNote | None) -> CommentSummary:
    return CommentSummary(
        components_count=1,
        severity_distribution={},
        license_distribution={},
        commit_status=note,
    )


def test_the_comment_says_the_commit_status_in_words_with_the_link() -> None:
    note = CommitStatusNote(
        target_state="failure",
        description="Blocked: sast 2 at or above high",
        delivery_state="posted",
        verdict_url="https://portal.example.com/projects/p/gate-verdicts/v",
    )
    body = build_pr_comment_markdown(gate_result=_gate_result(), summary=_summary(note))
    lines = body.splitlines()
    assert lines[3:6] == [
        "**Commit status**: **FAILED**. Blocked: sast 2 at or above high",
        "[Gate verdict details](https://portal.example.com/projects/p/gate-verdicts/v)",
        "",
    ]


def test_an_unconfirmed_post_is_said_and_no_link_is_invented() -> None:
    note = CommitStatusNote("pending", "Waiting: sast", "unknown")
    body = build_pr_comment_markdown(gate_result=_gate_result(), summary=_summary(note))
    assert "**PENDING** (not confirmed on the code host). Waiting: sast" in body
    assert "Gate verdict details" not in body


def test_without_a_verdict_the_comment_is_unchanged() -> None:
    body = build_pr_comment_markdown(gate_result=_gate_result(), summary=_summary(None))
    assert "Commit status" not in body


@pytest.mark.parametrize("limit", [GITHUB_DESCRIPTION_MAX, DESCRIPTION_MAX])
def test_one_character_over_the_limit_is_clipped(limit: int) -> None:
    assert clip_description("a" * limit, limit) == "a" * limit
    assert clip_description("a" * (limit + 1), limit) == "a" * (limit - 3) + "..."
