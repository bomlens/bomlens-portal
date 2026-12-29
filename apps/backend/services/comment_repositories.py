# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which groups may comment on which repositories with the deployment token.

``GITHUB_TOKEN`` and ``GITLAB_TOKEN`` are one identity for every project, so
the operator pairs repositories with groups in ``PR_COMMENT_REPOSITORIES``::

    github:acme/shop=<group id>,gitlab:platform/payments=<group id>

An entry names a provider, a repository or a namespace above it, and the group
that may comment there: the project's own group or one above it, as the group
cascade rule judges it. ``*`` in place of the group id allows every group. A
pull request or merge request comment is posted only when an entry allows it,
so with no entry none is posted.

An entry that cannot be read allows nothing and is reported by its position
only: what was typed there may be a secret.
"""

from __future__ import annotations

import os
import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from models.auth import Group
from services import group_service
from services.deployment_token_notice import TOKEN_VARIABLES
from services.sca_comment import SCACommentError

log = structlog.get_logger("startup")

ENV_VAR = "PR_COMMENT_REPOSITORIES"

#: Path segments as the comment request accepts them (schemas.policy_gate),
#: and the most a path has: owner and repository on GitHub, eight on GitLab.
_SEGMENT = re.compile(r"\A[a-z0-9][a-z0-9._-]*\Z")
_MAX_SEGMENTS = {"github": 2, "gitlab": 8}
#: What each host calls the request a comment is posted on.
_REQUEST = {"github": "pull request", "gitlab": "merge request"}


@dataclass(frozen=True)
class CommentRepository:
    """One readable entry of ``PR_COMMENT_REPOSITORIES``."""

    #: Its place in the list, from 1.
    position: int
    provider: str
    #: Lower case, without slashes around it.
    path: str
    #: None: every group.
    group_id: uuid.UUID | None

    def covers(self, provider: str, repo_full_name: str) -> bool:
        """The repository itself or one under it, by whole path segments."""
        repo = repo_full_name.lower()
        return provider == self.provider and (repo == self.path or repo.startswith(f"{self.path}/"))


class CommentRepositoryNotAllowed(SCACommentError):
    """No entry pairs the repository with the project's group."""

    status_code = 422
    title = "Repository Not Allowed"


def _parse(position: int, entry: str) -> CommentRepository | None:
    target, _, group = entry.partition("=")
    provider, _, path = target.partition(":")
    provider, path, group = provider.strip().lower(), path.strip().lower(), group.strip()
    segments = path.split("/")
    if (
        provider not in _MAX_SEGMENTS
        or len(segments) > _MAX_SEGMENTS[provider]
        or not all(_SEGMENT.match(segment) for segment in segments)
        # Neither code host has a repository or a namespace of such a name.
        or path.endswith(".git")
    ):
        return None
    if group == "*":
        return CommentRepository(position, provider, path, None)
    try:
        return CommentRepository(position, provider, path, uuid.UUID(group))
    except ValueError:
        return None


def comment_repositories() -> tuple[list[CommentRepository], list[int]]:
    """The entries, and the positions of those that cannot be read. Read at
    call time (CLAUDE.md rule 11). An empty place, as after a last comma, is
    neither."""
    entries: list[CommentRepository] = []
    unreadable: list[int] = []
    for position, raw in enumerate((os.getenv(ENV_VAR) or "").split(","), 1):
        if not raw.strip():
            continue
        entry = _parse(position, raw)
        if entry is None:
            unreadable.append(position)
        else:
            entries.append(entry)
    return entries, unreadable


def comment_repository_warnings() -> list[str]:
    """What an operator should know about the setting, without its values."""
    entries, unreadable = comment_repositories()
    warnings: list[str] = []
    if unreadable:
        places = ", ".join(str(position) for position in unreadable)
        warnings.append(
            f"{ENV_VAR}: the entry at position {places} is ignored; write each one as "
            "github:owner/repo=<group id> or gitlab:group/project=<group id>"
        )
    for provider, names in TOKEN_VARIABLES.items():
        token = next((name for name in names if os.getenv(name)), None)
        if token is not None and not any(entry.provider == provider for entry in entries):
            warnings.append(
                f"{token} is set and {ENV_VAR} allows no {provider}: repository, so no "
                f"{_REQUEST[provider]} comment is posted; pair each repository with its "
                "group there"
            )
    return warnings


async def warn_comment_repositories(session: AsyncSession) -> list[str]:
    """Log those warnings at startup, and the entries whose group is not there."""
    warnings = comment_repository_warnings()
    entries, _ = comment_repositories()
    wanted = {entry.group_id for entry in entries if entry.group_id is not None}
    if wanted:
        known = set(await session.scalars(select(Group.id).where(Group.id.in_(wanted))))
        places = [e.position for e in entries if e.group_id is not None and e.group_id not in known]
        if places:
            warnings.append(
                f"{ENV_VAR}: no group has the id in the entry at position "
                f"{', '.join(map(str, places))}, so it allows nothing"
            )
    for warning in warnings:
        log.warning("pr_comment_repositories", env_var=ENV_VAR, detail=warning)
    return warnings


def is_allowed(
    entries: Sequence[CommentRepository],
    *,
    provider: str,
    repo_full_name: str,
    group_id: uuid.UUID,
    group_path: Sequence[uuid.UUID],
) -> bool:
    return any(
        entry.group_id is None or group_service.in_subtree(group_id, group_path, entry.group_id)
        for entry in entries
        if entry.covers(provider, repo_full_name)
    )


async def assert_comment_allowed(
    session: AsyncSession, *, group_id: uuid.UUID, provider: str, repo_full_name: str
) -> None:
    """Raise unless an entry lets the project's group comment on the repository."""
    entries, _ = comment_repositories()
    path = await session.scalar(select(Group.path).where(Group.id == group_id))
    if not is_allowed(
        entries,
        provider=provider,
        repo_full_name=repo_full_name,
        group_id=group_id,
        group_path=path or [],
    ):
        raise CommentRepositoryNotAllowed(
            f"{ENV_VAR} does not allow this repository for the project's group "
            f"({group_id}); a portal administrator can add it there"
        )


__all__ = [
    "ENV_VAR",
    "CommentRepository",
    "CommentRepositoryNotAllowed",
    "assert_comment_allowed",
    "comment_repositories",
    "comment_repository_warnings",
    "is_allowed",
    "warn_comment_repositories",
]
