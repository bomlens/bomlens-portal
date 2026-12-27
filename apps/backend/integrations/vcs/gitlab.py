# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""GitLab REST adapter (unit 4-07).

Commit statuses follow what 4-00 measured on a GitLab 19.5 instance
(``devsecops-stage4-gitlab-probe-2026-12-18.md``):

- A post always names ``pipeline_id`` and never ``ref``. Without it GitLab
  attaches the status to the newest pipeline of the commit, which may belong
  to another branch or merge request (4-00 a, c, e).
- Posting the state a status already has (pending to pending, running to
  running) answers 400 ``Cannot transition status``. The status on the host
  is then what the caller asked for, so the adapter reports success with
  ``unchanged=True``. Any other 400 is an error.
- The description is limited to 255 characters and ``target_url`` to http
  and https (4-00 f). The name has no host limit; the portal applies D4-9.

The change-note methods are the merge request note client that lived in
``services.sca_comment`` until 4-07, moved without changing a URL, header,
verb or message.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

import httpx

from integrations.vcs.base import (
    CommitStatus,
    MergeSettings,
    NoteResult,
    PostedStatus,
    TokenUser,
    VcsAdapter,
    VcsBadGateway,
    VcsError,
    VcsInputError,
    VcsNotFound,
    VcsRefused,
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

#: GitLab's answer to a same-state post (4-00 a), matched as a substring of
#: the 400 body's ``message``. The body is read for this and never echoed.
_SAME_STATE_MESSAGE = "Cannot transition status"


def gitlab_headers(token: str, agent: str) -> dict[str, str]:
    """GitLab REST headers. Token is in-memory only, never logged."""
    return {
        "PRIVATE-TOKEN": token,
        "User-Agent": agent,
    }


def gitlab_project_path(repo_full_name: str) -> str:
    """URL-encode the project path for GitLab's ``:id`` path segment."""
    return quote(repo_full_name, safe="")


def _project(repo_full_name: str) -> str:
    if not REPO_PATTERNS["gitlab"].match(repo_full_name or ""):
        raise VcsInputError("repo_full_name must look like 'group/project'")
    return gitlab_project_path(repo_full_name)


def _status_from(payload: Any) -> CommitStatus:
    if not isinstance(payload, dict):
        raise VcsBadGateway("gitlab status entry was not an object")
    raw_state = str(payload.get("status") or "")
    raw_id = payload.get("id")
    pipeline = payload.get("pipeline_id")
    return CommitStatus(
        id=str(raw_id) if raw_id is not None else None,
        name=str(payload.get("name") or ""),
        state=raw_state,
        host_state=raw_state,
        description=payload.get("description"),
        target_url=payload.get("target_url"),
        author=author_from(payload.get("author"), name_key="username"),
        pipeline_id=pipeline if isinstance(pipeline, int) else None,
        created_at=payload.get("created_at"),
    )


def _is_same_state(response: httpx.Response) -> bool:
    try:
        payload = response.json()
    except ValueError:
        return False
    message = payload.get("message") if isinstance(payload, dict) else None
    if isinstance(message, list):
        message = " ".join(str(m) for m in message)
    return isinstance(message, str) and _SAME_STATE_MESSAGE in message


class GitLabAdapter(VcsAdapter):
    host_kind = "gitlab"
    change_request_ref = re.compile(r"refs/merge-requests/([1-9][0-9]{0,17})/(?:head|merge)")

    @staticmethod
    def confirmed_change_request(payload: dict[str, Any]) -> int | None:
        attributes = payload.get("object_attributes")
        if payload.get("object_kind") != "merge_request" or not isinstance(attributes, dict):
            return None
        iid = attributes.get("iid")
        same = same_id(attributes.get("source_project_id"), attributes.get("target_project_id"))
        return iid if same_id(iid, iid) and same else None

    def _headers(self) -> dict[str, str]:
        return gitlab_headers(self._credential.token, self._agent)

    async def get_token_user(self) -> TokenUser:
        payload = await self._json("GET", f"{self._base}/user", what="get-user")
        if not isinstance(payload, dict) or payload.get("id") is None:
            raise VcsBadGateway("gitlab get-user response had no id")
        username = payload.get("username")
        return TokenUser(id=str(payload["id"]), username=str(username) if username else None)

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
        project = _project(repo_full_name)
        if not isinstance(pipeline_id, int) or isinstance(pipeline_id, bool) or pipeline_id < 1:
            raise VcsInputError("pipeline_id is required to post a GitLab commit status")
        body: dict[str, Any] = {
            "state": validate_state(state),
            "name": validate_status_name(name),
            "pipeline_id": pipeline_id,
        }
        clipped = clip_description(description)
        if clipped is not None:
            body["description"] = clipped
        target = validate_target_url(target_url)
        if target is not None:
            body["target_url"] = target
        url = f"{self._base}/projects/{project}/statuses/{validate_sha(sha)}"
        try:
            response = await self._send("POST", url, json=body)
        except httpx.HTTPError as exc:
            raise VcsBadGateway(f"gitlab post-status failed: {type(exc).__name__}") from exc
        if response.status_code == 400 and _is_same_state(response):
            # GitLab gives the same message for any transition it refuses
            # (success to pending, say), so the state is read back: only a
            # status already in the asked-for state is unchanged.
            current = await self._current_state(repo_full_name, sha, name, pipeline_id)
            if current == body["state"]:
                return PostedStatus(status=None, unchanged=True)
            raise VcsRefused("gitlab refused the status transition", response_code=400)
        code = response.status_code
        if code in (401, 403):
            raise VcsUnauthorized(
                f"gitlab rejected the token for post-status: {code}", response_code=code
            )
        if code == 404:
            # 4-00 a: also the answer when pipeline_id belongs to another commit.
            raise VcsNotFound("gitlab returned 404 for post-status", response_code=code)
        if code >= 500:
            raise VcsBadGateway(f"gitlab returned {code} for post-status", response_code=code)
        if code != 201:
            raise VcsBadGateway(
                f"gitlab returned unexpected {code} for post-status", response_code=code
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise VcsBadGateway("gitlab post-status response was not JSON") from exc
        return PostedStatus(status=_status_from(payload))

    async def _current_state(
        self, repo_full_name: str, sha: str, name: str, pipeline_id: int
    ) -> str | None:
        """The state of the status ``name`` on the pipeline, or None when it
        is not there or the read fails (then nothing is assumed)."""
        try:
            statuses = await self.list_commit_statuses(
                repo_full_name=repo_full_name, sha=sha, pipeline_id=pipeline_id
            )
        except VcsError:
            return None
        for status in statuses:
            if status.name == name and status.pipeline_id in (None, pipeline_id):
                return status.state
        return None

    async def list_commit_statuses(
        self,
        *,
        repo_full_name: str,
        sha: str,
        pipeline_id: int | None = None,
    ) -> list[CommitStatus]:
        """The newest status per name and ref (GitLab's default, ``all=false``)."""
        project = _project(repo_full_name)
        params: dict[str, Any] = {"per_page": 100}
        if pipeline_id is not None:
            params["pipeline_id"] = int(pipeline_id)
        payload = await self._json(
            "GET",
            f"{self._base}/projects/{project}/repository/commits/{validate_sha(sha)}/statuses",
            what="list-statuses",
            params=params,
        )
        if not isinstance(payload, list):
            raise VcsBadGateway("gitlab statuses response was not a list")
        return [_status_from(entry) for entry in payload]

    async def get_pipeline_sha(self, *, repo_full_name: str, pipeline_id: int) -> str | None:
        """The commit a pipeline of the project ran on (unit 4-14: a
        pipeline id from a hook body is checked here before it is trusted).
        A pipeline of another project answers 404 (:class:`VcsNotFound`)."""
        project = _project(repo_full_name)
        payload = await self._json(
            "GET",
            f"{self._base}/projects/{project}/pipelines/{int(pipeline_id)}",
            what="get-pipeline",
        )
        sha = payload.get("sha") if isinstance(payload, dict) else None
        return sha if isinstance(sha, str) else None

    async def get_merge_settings(self, *, repo_full_name: str) -> MergeSettings:
        project = _project(repo_full_name)
        info = await self._json("GET", f"{self._base}/projects/{project}", what="get-project")
        if not isinstance(info, dict):
            raise VcsBadGateway("gitlab project response was not an object")

        def flag(key: str) -> bool | None:
            value = info.get(key)
            return value if isinstance(value, bool) else None

        branch = info.get("default_branch")
        return MergeSettings(
            default_branch=branch if isinstance(branch, str) else None,
            requires_passing_checks=flag("only_allow_merge_if_pipeline_succeeds"),
            required_check_names=None,
            allows_skipped_pipeline=flag("allow_merge_on_skipped_pipeline"),
            merge_results_pipelines=flag("merge_pipelines_enabled"),
            merge_trains=flag("merge_trains_enabled"),
        )

    # -- change notes (moved from services.sca_comment, unchanged) --------

    async def _find_existing_note(
        self, *, repo_full_name: str, mr_iid: int, marker: str
    ) -> dict[str, Any] | None:
        """Page through MR notes looking for one carrying our marker.

        Same five-page cap as the GitHub side and for the same reason: past
        that the comment thread is noise and posting a new note is better than
        reading forever.
        """
        project = _project(repo_full_name)
        for page in range(1, 6):
            url = (
                f"{self._base}/projects/{project}/merge_requests/{mr_iid}/notes"
                f"?per_page=100&page={page}"
            )
            try:
                response = await self._send("GET", url)
            except httpx.HTTPError as exc:
                raise VcsBadGateway(
                    f"gitlab get-notes failed: {self._transport_reason(exc)}"
                ) from exc

            if response.status_code in (401, 403):
                raise VcsUnauthorized(
                    f"gitlab rejected token while listing notes: {response.status_code}",
                )
            if response.status_code >= 500:
                raise VcsBadGateway(
                    f"gitlab returned {response.status_code} listing notes",
                )
            if response.status_code == 404:
                raise VcsBadGateway(
                    "gitlab returned 404 listing notes - token lacks read access, "
                    "or the project path or merge request iid does not exist",
                )
            if response.status_code != 200:
                raise VcsBadGateway(
                    f"gitlab returned unexpected {response.status_code} listing notes",
                )

            notes = response.json()
            if not isinstance(notes, list):
                raise VcsBadGateway("gitlab notes response was not a list")
            for note in notes:
                if (
                    isinstance(note, dict)
                    and marker in (note.get("body") or "")
                    and self._owns_note(note.get("author"))
                ):
                    return note
            if len(notes) < 100:
                return None
        return None

    async def _create_note(self, *, repo_full_name: str, mr_iid: int, body: str) -> dict[str, Any]:
        project = _project(repo_full_name)
        url = f"{self._base}/projects/{project}/merge_requests/{mr_iid}/notes"
        try:
            response = await self._send("POST", url, json={"body": body})
        except httpx.HTTPError as exc:
            raise VcsBadGateway(f"gitlab post-note failed: {self._transport_reason(exc)}") from exc

        if response.status_code in (401, 403):
            raise VcsUnauthorized(
                f"gitlab rejected token while posting note: {response.status_code}",
            )
        if response.status_code >= 500:
            raise VcsBadGateway(
                f"gitlab returned {response.status_code} posting note",
            )
        if response.status_code not in (200, 201):
            raise VcsBadGateway(
                f"gitlab returned unexpected {response.status_code} posting note",
            )
        payload = response.json()
        if not isinstance(payload, dict):
            raise VcsBadGateway("gitlab post-note response was not an object")
        return payload

    async def _update_note(
        self, *, repo_full_name: str, mr_iid: int, note_id: int, body: str
    ) -> dict[str, Any]:
        """PUT, where the GitHub client PATCHes; the note is scoped under the MR."""
        project = _project(repo_full_name)
        url = f"{self._base}/projects/{project}/merge_requests/{mr_iid}/notes/{note_id}"
        try:
            response = await self._send("PUT", url, json={"body": body})
        except httpx.HTTPError as exc:
            raise VcsBadGateway(f"gitlab put-note failed: {self._transport_reason(exc)}") from exc

        if response.status_code in (401, 403):
            raise VcsUnauthorized(
                f"gitlab rejected token while updating note: {response.status_code}",
            )
        if response.status_code >= 500:
            raise VcsBadGateway(
                f"gitlab returned {response.status_code} updating note",
            )
        if response.status_code != 200:
            raise VcsBadGateway(
                f"gitlab returned unexpected {response.status_code} updating note",
            )
        payload = response.json()
        if not isinstance(payload, dict):
            raise VcsBadGateway("gitlab put-note response was not an object")
        return payload

    async def upsert_change_note(
        self,
        *,
        repo_full_name: str,
        number: int,
        body: str,
        marker: str,
    ) -> NoteResult:
        """Update the note that contains ``marker``, or create one."""
        existing = await self._find_existing_note(
            repo_full_name=repo_full_name, mr_iid=number, marker=marker
        )
        if existing is not None:
            note_id = int(existing["id"])
            updated = await self._update_note(
                repo_full_name=repo_full_name, mr_iid=number, note_id=note_id, body=body
            )
            return NoteResult(
                status="updated",
                note_id=int(updated.get("id", note_id)),
                url=str(updated.get("web_url") or existing.get("web_url") or ""),
            )
        created = await self._create_note(repo_full_name=repo_full_name, mr_iid=number, body=body)
        new_id = created.get("id")
        return NoteResult(
            status="posted",
            note_id=int(new_id) if isinstance(new_id, int) else None,
            url=str(created.get("web_url") or ""),
        )


__all__ = ["GitLabAdapter", "gitlab_headers", "gitlab_project_path"]
