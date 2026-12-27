# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""GitHub REST adapter (unit 4-07).

Written from GitHub's public REST documentation (commit statuses, branch
protection, issue comments, users). GitHub was not measured in 4-00 (user
decision 12-18); the fixtures in the tests are the documented examples.

The change-note methods are the PR comment client that lived in
``services.sca_comment`` until 4-07, moved without changing a URL, header,
verb or message for the deployment default credential: the comment output is
held to a golden test. On a connection path (PR #861 review) a transport
error names only its class, and an existing comment is ours only when its
author is the token's account (:meth:`VcsAdapter._owns_note`). Every
change-note method checks the repository shape first, like the status
methods.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

import httpx

from integrations.vcs.base import (
    GITHUB_DESCRIPTION_MAX,
    CommitStatus,
    MergeSettings,
    NoteResult,
    PostedStatus,
    StatusAuthor,
    TokenUser,
    VcsAdapter,
    VcsBadGateway,
    VcsInputError,
    VcsNotFound,
    VcsUnauthorized,
    author_from,
    clip_description,
    same_id,
    validate_sha,
    validate_state,
    validate_status_name,
    validate_target_url,
)
from integrations.vcs.repo import REPO_PATTERNS

#: Portal state to GitHub state. GitHub has four.
_TO_GITHUB = {
    "pending": "pending",
    "running": "pending",
    "success": "success",
    "failed": "failure",
    "canceled": "error",
}
_FROM_GITHUB = {"pending": "pending", "success": "success", "failure": "failed", "error": "failed"}


def github_headers(token: str, agent: str) -> dict[str, str]:
    """Standard GitHub REST headers. Token is in-memory only."""
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": agent,
    }


def _repo(repo_full_name: str) -> str:
    if not REPO_PATTERNS["github"].match(repo_full_name or ""):
        raise VcsInputError("repo_full_name must look like 'owner/repo'")
    return repo_full_name


def _status_from(payload: Any) -> CommitStatus:
    if not isinstance(payload, dict):
        raise VcsBadGateway("github status entry was not an object")
    raw_state = str(payload.get("state") or "")
    raw_id = payload.get("id")
    return CommitStatus(
        id=str(raw_id) if raw_id is not None else None,
        name=str(payload.get("context") or ""),
        state=_FROM_GITHUB.get(raw_state, raw_state),
        host_state=raw_state,
        description=payload.get("description"),
        target_url=payload.get("target_url"),
        author=author_from(payload.get("creator"), name_key="login"),
        created_at=payload.get("created_at"),
    )


_CHECK_CONCLUSIONS = {
    "success": "success",
    "neutral": "success",
    "skipped": "success",
    "failure": "failed",
    "timed_out": "failed",
    "action_required": "failed",
    "startup_failure": "failed",
    "stale": "failed",
    "cancelled": "canceled",
}


def _check_run_from(payload: dict[str, Any]) -> CommitStatus:
    raw_app = payload.get("app")
    app: dict[str, Any] = raw_app if isinstance(raw_app, dict) else {}
    app_id = app.get("id")
    slug = app.get("slug")
    raw_status = str(payload.get("status") or "")
    conclusion = payload.get("conclusion")
    host_state: str | None
    if raw_status == "completed" and isinstance(conclusion, str):
        state = _CHECK_CONCLUSIONS.get(conclusion, "failed")
        host_state = conclusion
    else:
        state = "running" if raw_status == "in_progress" else "pending"
        host_state = raw_status or None
    raw_id = payload.get("id")
    return CommitStatus(
        id=str(raw_id) if raw_id is not None else None,
        name=str(payload.get("name") or ""),
        state=state,
        host_state=host_state,
        description=None,
        target_url=payload.get("html_url"),
        author=StatusAuthor(
            id=f"app:{app_id}" if app_id is not None else None,
            username=str(slug) if slug else None,
        ),
        created_at=payload.get("started_at"),
    )


class GitHubAdapter(VcsAdapter):
    host_kind = "github"
    change_request_ref = re.compile(r"refs/pull/([1-9][0-9]{0,17})/(?:head|merge)")

    @staticmethod
    def confirmed_change_request(payload: dict[str, Any]) -> int | None:
        """By repository id: ``head.repo`` is null once the fork is deleted, and
        ``head.repo.fork`` says that the repository is itself a fork of another,
        which is also true of a pull request inside such a repository."""
        pull = payload.get("pull_request")
        pull = pull if isinstance(pull, dict) else {}
        ids = []
        for side in ("head", "base"):
            branch = pull.get(side)
            repo = branch.get("repo") if isinstance(branch, dict) else None
            ids.append(repo.get("id") if isinstance(repo, dict) else None)
        number = pull.get("number")
        return number if same_id(number, number) and same_id(*ids) else None

    def _headers(self) -> dict[str, str]:
        return github_headers(self._credential.token, self._agent)

    async def get_token_user(self) -> TokenUser:
        payload = await self._json("GET", f"{self._base}/user", what="get-user")
        if not isinstance(payload, dict) or payload.get("id") is None:
            raise VcsBadGateway("github get-user response had no id")
        login = payload.get("login")
        return TokenUser(id=str(payload["id"]), username=str(login) if login else None)

    async def post_commit_status(
        self,
        *,
        repo_full_name: str,
        sha: str,
        state: str,
        name: str,
        description: str | None = None,
        target_url: str | None = None,
        pipeline_id: int | None = None,
    ) -> PostedStatus:
        """POST a status. ``pipeline_id`` has no meaning on GitHub and is ignored."""
        del pipeline_id
        repo = _repo(repo_full_name)
        body: dict[str, Any] = {
            "state": _TO_GITHUB[validate_state(state)],
            "context": validate_status_name(name),
        }
        clipped = clip_description(description, GITHUB_DESCRIPTION_MAX)
        if clipped is not None:
            body["description"] = clipped
        target = validate_target_url(target_url)
        if target is not None:
            body["target_url"] = target
        payload = await self._json(
            "POST",
            f"{self._base}/repos/{repo}/statuses/{validate_sha(sha)}",
            what="post-status",
            ok=(201,),
            json=body,
        )
        return PostedStatus(status=_status_from(payload))

    async def list_commit_statuses(
        self,
        *,
        repo_full_name: str,
        sha: str,
        pipeline_id: int | None = None,
    ) -> list[CommitStatus]:
        """Every status on the commit, newest first, as GitHub returns them."""
        del pipeline_id
        repo = _repo(repo_full_name)
        payload = await self._json(
            "GET",
            f"{self._base}/repos/{repo}/commits/{validate_sha(sha)}/statuses",
            what="list-statuses",
            params={"per_page": 100},
        )
        if not isinstance(payload, list):
            raise VcsBadGateway("github statuses response was not a list")
        return [_status_from(entry) for entry in payload]

    async def list_check_runs(
        self, *, repo_full_name: str, sha: str, name: str
    ) -> list[CommitStatus]:
        """The latest check runs on the commit named ``name``, as statuses.

        A required check matches by name across commit statuses and check
        runs, so a workflow job named like the portal's status satisfies it
        (unit 4-14). The author is the app that created the run
        (``app:<id>``, its slug as the login); the state is the conclusion
        once completed, else ``pending``. Needs the checks read permission:
        a 403 raises :class:`VcsUnauthorized` like any other call."""
        repo = _repo(repo_full_name)
        payload = await self._json(
            "GET",
            f"{self._base}/repos/{repo}/commits/{validate_sha(sha)}/check-runs",
            what="list-check-runs",
            params={"check_name": validate_status_name(name), "filter": "latest", "per_page": 100},
        )
        runs = payload.get("check_runs") if isinstance(payload, dict) else None
        if not isinstance(runs, list):
            raise VcsBadGateway("github check-runs response had no list")
        return [_check_run_from(run) for run in runs if isinstance(run, dict)]

    async def get_merge_settings(self, *, repo_full_name: str) -> MergeSettings:
        """The default branch and its required status checks.

        GitHub answers 404 on the protection endpoint when the branch has no
        required checks, which reads as "not required" rather than unknown.
        """
        repo = _repo(repo_full_name)
        info = await self._json("GET", f"{self._base}/repos/{repo}", what="get-repository")
        branch = info.get("default_branch") if isinstance(info, dict) else None
        if not isinstance(branch, str) or not branch:
            return MergeSettings(default_branch=None, requires_passing_checks=None)
        try:
            checks = await self._json(
                "GET",
                f"{self._base}/repos/{repo}/branches/{quote(branch, safe='')}"
                "/protection/required_status_checks",
                what="get-required-checks",
            )
        except VcsNotFound:
            return MergeSettings(
                default_branch=branch, requires_passing_checks=False, required_check_names=()
            )
        names: list[str] = []
        if isinstance(checks, dict):
            for context in checks.get("contexts") or []:
                if isinstance(context, str) and context not in names:
                    names.append(context)
            for check in checks.get("checks") or []:
                ctx = check.get("context") if isinstance(check, dict) else None
                if isinstance(ctx, str) and ctx not in names:
                    names.append(ctx)
        return MergeSettings(
            default_branch=branch,
            requires_passing_checks=bool(names),
            required_check_names=tuple(names),
        )

    # -- change notes (moved from services.sca_comment, unchanged) --------

    async def _find_existing_comment(
        self, *, repo_full_name: str, pr_number: int, marker: str
    ) -> dict[str, Any] | None:
        """Page through PR comments looking for one carrying our marker.

        GitHub paginates issue comments at 100/page; for PRs with pathological
        bot noise we cap at 5 pages (500 comments) - beyond that we fall back
        to creating a new comment rather than scanning indefinitely.
        """
        repo = _repo(repo_full_name)
        for page in range(1, 6):
            url = (
                f"{self._base}/repos/{repo}/issues/{pr_number}/comments"
                f"?per_page=100&page={page}"
            )
            try:
                response = await self._send("GET", url)
            except httpx.HTTPError as exc:
                raise VcsBadGateway(
                    f"github get-comments failed: {self._transport_reason(exc)}"
                ) from exc

            if response.status_code in (401, 403):
                raise VcsUnauthorized(
                    f"github rejected token while listing comments: {response.status_code}",
                )
            if response.status_code >= 500:
                raise VcsBadGateway(
                    f"github returned {response.status_code} listing comments",
                )
            if response.status_code == 404:
                # PR or repo not visible: propagate as unauthorized so the
                # caller can surface a single "GitHub auth failed" message.
                # The dash is escaped so this moved line keeps the message the
                # comment endpoint has always returned, byte for byte.
                raise VcsUnauthorized(
                    "github returned 404 listing comments \u2014 token lacks read access",
                )
            if response.status_code != 200:
                raise VcsBadGateway(
                    f"github returned unexpected {response.status_code} listing comments",
                )

            items = response.json()
            if not isinstance(items, list):
                raise VcsBadGateway("github comments response was not a list")
            for entry in items:
                body = (entry or {}).get("body") or ""
                if (
                    isinstance(body, str)
                    and body.startswith(marker)
                    and self._owns_note((entry or {}).get("user"))
                ):
                    return dict(entry)
            if len(items) < 100:
                return None
        return None

    async def _create_comment(
        self, *, repo_full_name: str, pr_number: int, body: str
    ) -> dict[str, Any]:
        url = f"{self._base}/repos/{_repo(repo_full_name)}/issues/{pr_number}/comments"
        try:
            response = await self._send("POST", url, json={"body": body})
        except httpx.HTTPError as exc:
            raise VcsBadGateway(
                f"github post-comment failed: {self._transport_reason(exc)}"
            ) from exc

        if response.status_code in (401, 403):
            raise VcsUnauthorized(
                f"github rejected token while posting comment: {response.status_code}",
            )
        if response.status_code >= 500:
            raise VcsBadGateway(
                f"github returned {response.status_code} posting comment",
            )
        if response.status_code not in (200, 201):
            raise VcsBadGateway(
                f"github returned unexpected {response.status_code} posting comment",
            )
        payload = response.json()
        if not isinstance(payload, dict):
            raise VcsBadGateway("github post-comment response was not an object")
        return payload

    async def _update_comment(
        self, *, repo_full_name: str, comment_id: int, body: str
    ) -> dict[str, Any]:
        url = f"{self._base}/repos/{_repo(repo_full_name)}/issues/comments/{comment_id}"
        try:
            response = await self._send("PATCH", url, json={"body": body})
        except httpx.HTTPError as exc:
            raise VcsBadGateway(
                f"github patch-comment failed: {self._transport_reason(exc)}"
            ) from exc

        if response.status_code in (401, 403):
            raise VcsUnauthorized(
                f"github rejected token while updating comment: {response.status_code}",
            )
        if response.status_code >= 500:
            raise VcsBadGateway(
                f"github returned {response.status_code} updating comment",
            )
        if response.status_code != 200:
            raise VcsBadGateway(
                f"github returned unexpected {response.status_code} updating comment",
            )
        payload = response.json()
        if not isinstance(payload, dict):
            raise VcsBadGateway("github patch-comment response was not an object")
        return payload

    async def upsert_change_note(
        self,
        *,
        repo_full_name: str,
        number: int,
        body: str,
        marker: str,
    ) -> NoteResult:
        """Update the comment that starts with ``marker``, or create one."""
        existing = await self._find_existing_comment(
            repo_full_name=repo_full_name, pr_number=number, marker=marker
        )
        if existing is not None:
            comment_id = int(existing["id"])
            updated = await self._update_comment(
                repo_full_name=repo_full_name, comment_id=comment_id, body=body
            )
            return NoteResult(
                status="updated",
                note_id=int(updated.get("id", comment_id)),
                url=str(updated.get("html_url") or existing.get("html_url") or ""),
            )
        created = await self._create_comment(
            repo_full_name=repo_full_name, pr_number=number, body=body
        )
        new_id = created.get("id")
        return NoteResult(
            status="posted",
            note_id=int(new_id) if isinstance(new_id, int) else None,
            url=str(created.get("html_url") or ""),
        )


__all__ = ["GitHubAdapter", "github_headers"]
