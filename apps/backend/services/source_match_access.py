# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Who may read a source match review.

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

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.authz import assert_team_access
from core.security import CurrentUser, _has_at_least
from models import Project
from models.source_match import SourceMatchReview
from services.security_check_access import effective_project_role

log = structlog.get_logger("source_match.access")

REVIEW_READ_MIN_ROLE = "developer"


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


class SourceMatchForbidden(SourceMatchError):
    status_code = 403
    title = "Source Match Forbidden"
    type_uri = "https://docs.trustedoss.io/errors/source-match-forbidden"


class SourceMatchFilesDeleted(SourceMatchError):
    status_code = 409
    title = "Source Match Files Deleted"
    type_uri = "https://docs.trustedoss.io/errors/source-match-files-deleted"


async def load_review(
    session: AsyncSession, *, actor: CurrentUser, project_id: uuid.UUID, review_id: uuid.UUID
) -> SourceMatchReview:
    """The review, for a developer of the project's own group or above."""
    project = (
        await session.execute(select(Project).where(Project.id == project_id))
    ).scalar_one_or_none()
    if project is None or (
        # A key for one project reaches no other project of the group.
        actor.api_key_project_id is not None and actor.api_key_project_id != project_id
    ):
        raise SourceMatchReviewNotFound()
    await assert_team_access(
        session,
        actor,
        project.team_id,
        log=log,
        resource="source_match_review",
        resource_id=str(review_id),
        deny=SourceMatchReviewNotFound,
    )
    role = await effective_project_role(session, actor, project.team_id)
    if role is None:
        raise SourceMatchReviewNotFound()
    review = (
        await session.execute(
            select(SourceMatchReview).where(
                SourceMatchReview.id == review_id, SourceMatchReview.project_id == project_id
            )
        )
    ).scalar_one_or_none()
    if review is None:
        raise SourceMatchReviewNotFound()
    if not _has_at_least(role, REVIEW_READ_MIN_ROLE):
        raise SourceMatchForbidden(
            f"this requires role >= {REVIEW_READ_MIN_ROLE} in the project's group"
        )
    return review


def require_files(review: SourceMatchReview) -> None:
    """Call it with a review from :func:`load_review`, never before."""
    if review.files_deleted_at is not None:
        raise SourceMatchFilesDeleted("the files of this review have been deleted")


__all__ = [
    "REVIEW_READ_MIN_ROLE",
    "SourceMatchError",
    "SourceMatchFilesDeleted",
    "SourceMatchForbidden",
    "SourceMatchReviewNotFound",
    "load_review",
    "require_files",
]
