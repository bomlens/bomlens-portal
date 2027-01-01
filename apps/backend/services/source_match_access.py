# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Who may read a source match review, and what the source match services share.

:func:`load_review` is the one way to a review for a request. It answers in this
order, so that no answer says more than the caller may know:

1. 404 when the project does not exist, the caller has no role in its group, or
   the project has no such review. The three read the same.
2. 403 when the caller's role there is below developer.

State comes after both: :func:`require_files` is for a caller that needs the
files, and answers 409 once they are gone.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

import structlog
from sqlalchemy import func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from core.authz import assert_team_access
from core.security import CurrentUser, _has_at_least
from models import Project
from models.source_match import SourceMatchReview
from services import approval_core
from services.security_check_access import effective_project_role
from services.source_match_switch import matching_on

log = structlog.get_logger("source_match.access")

REVIEW_READ_MIN_ROLE = "developer"
#: Longest wait for a lock in an API call.
LOCK_TIMEOUT_SECONDS = 10


class SourceMatchError(Exception):
    """Base class. Each carries an HTTP status."""

    status_code: int = 400
    title: str = "Source Match Error"
    type_uri: str = "https://docs.trustedoss.io/errors/source-match"


class SourceMatchReviewNotFound(SourceMatchError):
    status_code = 404
    title = "Source Match Review Not Found"
    type_uri = "https://docs.trustedoss.io/errors/source-match-review-not-found"

    def __init__(self) -> None:
        # The same words whatever was missing.
        super().__init__("no such source match review")


class SourceMatchBundleNotFound(SourceMatchError):
    status_code = 404
    title = "Source Match Preview Not Found"
    type_uri = "https://docs.trustedoss.io/errors/source-match-preview-not-found"

    def __init__(self) -> None:
        super().__init__("no such source match preview")


class SourceMatchForbidden(SourceMatchError):
    status_code = 403
    title = "Source Match Forbidden"
    type_uri = "https://docs.trustedoss.io/errors/source-match-forbidden"


class SourceMatchFilesDeleted(SourceMatchError):
    status_code = 409
    title = "Source Match Files Deleted"
    type_uri = "https://docs.trustedoss.io/errors/source-match-files-deleted"


class SourceMatchProjectNotFound(SourceMatchError):
    status_code = 404
    title = "Project Not Found"
    type_uri = "https://docs.trustedoss.io/errors/source-match-project-not-found"

    def __init__(self) -> None:
        super().__init__("no such project")


class SourceMatchConflict(SourceMatchError):
    """The state does not allow it. ``reason`` is stable, for a screen's text."""

    status_code = 409
    title = "Source Match Conflict"
    type_uri = "https://docs.trustedoss.io/errors/source-match-conflict"

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason


class SourceMatchStale(SourceMatchError):
    """Somebody changed it first. ``current`` is the tag to try again with."""

    status_code = 412
    title = "Source Match Changed"
    type_uri = "https://docs.trustedoss.io/errors/source-match-changed"

    def __init__(self, current: str) -> None:
        super().__init__("the settings changed since they were read")
        self.current = current


class SourceMatchInvalid(SourceMatchError):
    status_code = 422
    title = "Source Match Invalid"
    type_uri = "https://docs.trustedoss.io/errors/source-match-invalid"

    def __init__(self, field: str, detail: str) -> None:
        super().__init__(detail)
        self.field = field


class SourceMatchBusy(SourceMatchError):
    status_code = 503
    title = "Source Match Busy"
    type_uri = "https://docs.trustedoss.io/errors/source-match-busy"


async def reachable_project(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    *,
    resource: str,
    resource_id: uuid.UUID,
    deny: Callable[[], SourceMatchError],
) -> tuple[Project, str]:
    """The project and the caller's role in its group, or ``deny()`` when either
    is missing: the two must read the same."""
    project = (
        await session.execute(
            select(Project)
            .where(Project.id == project_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if project is None or (
        # A key for one project reaches no other project of the group.
        actor.api_key_project_id is not None and actor.api_key_project_id != project_id
    ):
        raise deny()
    await assert_team_access(
        session,
        actor,
        project.team_id,
        log=log,
        resource=resource,
        resource_id=str(resource_id),
        deny=deny,
    )
    role = await effective_project_role(session, actor, project.team_id)
    if role is None:
        raise deny()
    return project, role


def require_role(role: str, least: str) -> None:
    if not _has_at_least(role, least):
        raise SourceMatchForbidden(f"this requires role >= {least} in the project's group")


async def refuse_off(session: AsyncSession, project_id: uuid.UUID) -> None:
    """Nothing is decided, nor read to decide, while the project is not matched. What
    there is stays. Call it once the caller may know that there is something."""
    if not await session.scalar(select(matching_on(project_id))):
        raise SourceMatchConflict("matching_off", "source matching is off for this project")


@asynccontextmanager
async def writing(session: AsyncSession) -> AsyncIterator[None]:
    """One change: bounded lock waits, and a rollback of everything on a refusal."""
    try:
        await session.execute(
            select(func.set_config("lock_timeout", f"{LOCK_TIMEOUT_SECONDS * 1000}ms", True))
        )
        yield
    except DBAPIError as exc:
        await session.rollback()
        if approval_core.is_lock_busy(exc):
            raise SourceMatchBusy("another change is under way; try again") from None
        raise
    except BaseException:
        await session.rollback()
        raise


async def load_review(
    session: AsyncSession, *, actor: CurrentUser, project_id: uuid.UUID, review_id: uuid.UUID
) -> SourceMatchReview:
    """The review, for a developer of the project's own group or above."""
    _, role = await reachable_project(
        session,
        actor,
        project_id,
        resource="source_match_review",
        resource_id=review_id,
        deny=SourceMatchReviewNotFound,
    )
    review = (
        await session.execute(
            select(SourceMatchReview).where(
                SourceMatchReview.id == review_id, SourceMatchReview.project_id == project_id
            )
        )
    ).scalar_one_or_none()
    if review is None:
        raise SourceMatchReviewNotFound()
    require_role(role, REVIEW_READ_MIN_ROLE)
    return review


def require_files(review: SourceMatchReview) -> None:
    """Call it with a review from :func:`load_review`, never before."""
    if review.files_deleted_at is not None:
        raise SourceMatchFilesDeleted("the files of this review have been deleted")


__all__ = [
    "LOCK_TIMEOUT_SECONDS",
    "REVIEW_READ_MIN_ROLE",
    "SourceMatchBundleNotFound",
    "SourceMatchBusy",
    "SourceMatchConflict",
    "SourceMatchError",
    "SourceMatchFilesDeleted",
    "SourceMatchForbidden",
    "SourceMatchInvalid",
    "SourceMatchProjectNotFound",
    "SourceMatchReviewNotFound",
    "SourceMatchStale",
    "load_review",
    "reachable_project",
    "refuse_off",
    "require_files",
    "require_role",
    "writing",
]
