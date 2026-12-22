# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A transcript of what ``post_pr_comment`` sends and returns (unit 4-07).

Shared by the golden test and the script that wrote the golden file. The
golden file was written by running :func:`transcript` against the module as
it was before 4-07 moved the forge clients into ``integrations.vcs``
(``git show 3a1ceae5:apps/backend/services/sca_comment.py``), so the test
compares the adapter-backed module with the old code, request by request.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from types import ModuleType
from typing import Any

import httpx

TOKEN = "golden-not-a-real-token"  # noqa: S105

Script = list[Any]


def _comment(cid: int, body: str) -> dict[str, Any]:
    return {
        "id": cid,
        "body": body,
        "html_url": f"https://github.com/acme/widgets/pull/7#issuecomment-{cid}",
        "user": {"login": "bomlens-bot", "id": 99},
    }


def _note(nid: int, body: str) -> dict[str, Any]:
    return {
        "id": nid,
        "body": body,
        "author": {"id": 7, "username": "bomlens-bot"},
        "web_url": f"https://gitlab.example.com/acme/platform/api/-/merge_requests/42#note_{nid}",
    }


def scenarios(marker: str) -> list[tuple[str, str, str, int, Script]]:
    """(label, provider, repo, number, scripted answers)."""
    filler = [_comment(1000 + i, "unrelated") for i in range(100)]
    return [
        ("github-create", "github", "acme/widgets", 7, [(200, []), (201, _comment(5, marker))]),
        (
            "github-update",
            "github",
            "acme/widgets",
            7,
            [(200, [_comment(4, "hi"), _comment(5, marker + "\nold")]), (200, _comment(5, "x"))],
        ),
        (
            "github-update-page-2",
            "github",
            "acme/widgets",
            7,
            [(200, filler), (200, [_comment(6, marker)]), (200, {"id": 6})],
        ),
        ("github-401", "github", "acme/widgets", 7, [(401, {"message": "Bad credentials"})]),
        ("github-404", "github", "acme/widgets", 7, [(404, {"message": "Not Found"})]),
        ("github-500", "github", "acme/widgets", 7, [(502, {})]),
        ("github-create-422", "github", "acme/widgets", 7, [(200, []), (422, {})]),
        (
            "github-update-403",
            "github",
            "acme/widgets",
            7,
            [(200, [_comment(5, marker)]), (403, {})],
        ),
        ("github-not-a-list", "github", "acme/widgets", 7, [(200, {"oops": 1})]),
        ("github-transport", "github", "acme/widgets", 7, ["connect-error"]),
        ("github-redirect", "github", "acme/widgets", 7, [(302, {})]),
        (
            "gitlab-create",
            "gitlab",
            "acme/platform/api",
            42,
            [(200, []), (201, _note(101, marker + "\nbody"))],
        ),
        (
            "gitlab-update",
            "gitlab",
            "acme/platform/api",
            42,
            [(200, [_note(100, "x " + marker)]), (200, _note(100, "new"))],
        ),
        ("gitlab-404", "gitlab", "acme/platform/api", 42, [(404, {"message": "404 Not found"})]),
        ("gitlab-401", "gitlab", "acme/platform/api", 42, [(401, {})]),
        (
            "gitlab-put-500",
            "gitlab",
            "acme/platform/api",
            42,
            [(200, [_note(9, marker)]), (500, {})],
        ),
        ("gitlab-post-302", "gitlab", "acme/platform/api", 42, [(200, []), (302, {})]),
        ("gitlab-transport", "gitlab", "acme/platform/api", 42, ["connect-error"]),
    ]


def _recorder(script: Script, calls: list[dict[str, Any]]) -> Callable[[httpx.Request], Any]:
    def handle(request: httpx.Request) -> httpx.Response:
        body = request.content.decode() if request.content else None
        calls.append(
            {
                "method": request.method,
                "url": str(request.url),
                # The token is replaced so the golden file holds no
                # credential-shaped string; that it was sent is still checked.
                "headers": {
                    k: v.replace(TOKEN, "<token>")
                    for k, v in sorted(request.headers.items())
                    if k.lower()
                    in (
                        "authorization",
                        "private-token",
                        "accept",
                        "x-github-api-version",
                        "user-agent",
                    )
                },
                "json": json.loads(body) if body else None,
            }
        )
        answer = script.pop(0)
        if answer == "connect-error":
            raise httpx.ConnectError("connection refused", request=request)
        status, payload = answer
        return httpx.Response(status, json=payload, request=request)

    return handle


async def transcript(module: ModuleType, gate_result: Any, summary: Any) -> list[dict[str, Any]]:
    """Run every scenario against ``module.post_pr_comment`` and record it."""
    out: list[dict[str, Any]] = []
    for label, provider, repo, number, script in scenarios(module.COMMENT_MARKER):
        calls: list[dict[str, Any]] = []
        transport = httpx.MockTransport(_recorder(list(script), calls))
        async with httpx.AsyncClient(transport=transport) as client:
            try:
                posted = await module.post_pr_comment(
                    repo_full_name=repo,
                    pr_number=number,
                    gate_result=gate_result,
                    summary=summary,
                    github_token=TOKEN,
                    provider=provider,
                    http_client=client,
                )
                outcome: dict[str, Any] = {
                    "status": posted.status,
                    "comment_id": posted.comment_id,
                    "comment_url": posted.comment_url,
                    "body_preview": posted.body_preview,
                }
            except module.SCACommentError as exc:
                outcome = {
                    "error": type(exc).__name__,
                    "message": str(exc),
                    "status_code": exc.status_code,
                    "title": exc.title,
                }
        out.append({"scenario": label, "calls": calls, "outcome": outcome})
    return out
