# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``load_review``: who gets a source match review, by role and by its state."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import pytest

from core.security import CurrentUser
from models.source_match import SourceMatchReview
from services.source_match_access import (
    SourceMatchFilesDeleted,
    SourceMatchForbidden,
    SourceMatchReviewNotFound,
    load_review,
    require_files,
)
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
    principal_for,
)

pytestmark = pytest.mark.integration

FULL, FORBIDDEN, HIDDEN = "review", SourceMatchForbidden, SourceMatchReviewNotFound


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


#: Role in the target project's group, role in another group, and what a review
#: that exists reads as.
CALLERS: dict[str, tuple[str | None, str | None, Any]] = {
    "stranger": (None, None, HIDDEN),
    "developer elsewhere": (None, "developer", HIDDEN),
    "group admin elsewhere": (None, "group_admin", HIDDEN),
    "viewer": ("viewer", None, FORBIDDEN),
    # The highest role of a caller is not the one that counts.
    "viewer, developer elsewhere": ("viewer", "developer", FORBIDDEN),
    "viewer, group admin elsewhere": ("viewer", "group_admin", FORBIDDEN),
    "developer": ("developer", None, FULL),
    "group admin": ("group_admin", None, FULL),
    "super admin": (None, None, FULL),
}


class _World:
    def __init__(self) -> None:
        self.project_id = uuid.UUID(int=0)
        self.team_id = uuid.UUID(int=0)
        self.actor: Any = None
        #: Reviews by state: with its files, without them, another project's.
        self.reviews: dict[str, uuid.UUID] = {}


async def _build(session: Any, caller: str) -> _World:
    here, elsewhere, _ = CALLERS[caller]
    world = _World()
    organization = await make_organization(session)
    team = await make_team(session, organization=organization)
    other_team = await make_team(session, organization=organization)
    user = await make_user(session, is_superuser=caller == "super admin")
    roles: dict[uuid.UUID, str] = {}
    for group, role in ((team, here), (other_team, elsewhere)):
        if role is not None:
            await make_membership(session, user=user, team=group, role=role)
            roles[group.id] = role
    project = await make_project(session, team=team)
    sibling = await make_project(session, team=team)
    for state, owner in (("kept", project), ("deleted", project), ("sibling", sibling)):
        review = SourceMatchReview(
            project_id=owner.id,
            origin="branch",
            files={},
            total_bytes=0,
            files_deleted_at=datetime.now(UTC) if state == "deleted" else None,
        )
        session.add(review)
        await session.flush()
        world.reviews[state] = review.id
    await session.commit()
    world.project_id, world.team_id = project.id, team.id
    world.actor = principal_for(user, team_ids=list(roles), team_roles=roles)
    return world


async def _answer(
    session: Any, actor: CurrentUser, project_id: uuid.UUID, review_id: uuid.UUID
) -> Any:
    """The review, or the type and words of the refusal."""
    try:
        return await load_review(session, actor=actor, project_id=project_id, review_id=review_id)
    except (SourceMatchForbidden, SourceMatchReviewNotFound) as exc:
        return type(exc), str(exc)


@pytest.mark.parametrize("state", ["kept", "deleted", "sibling", "unknown", "unknown project"])
@pytest.mark.parametrize("caller", CALLERS)
async def test_every_caller_and_state(db_factory: Any, caller: str, state: str) -> None:
    async with db_factory() as session:
        world = await _build(session, caller)
        project_id = uuid.uuid4() if state == "unknown project" else world.project_id
        review_id = world.reviews.get(state, uuid.uuid4())
        answer = await _answer(session, world.actor, project_id, review_id)

        expected = CALLERS[caller][2] if state in ("kept", "deleted") else HIDDEN
        if expected is FULL:
            assert isinstance(answer, SourceMatchReview) and answer.id == review_id
            # Only a caller who has the review learns that its files are gone.
            if state == "deleted":
                with pytest.raises(SourceMatchFilesDeleted):
                    require_files(answer)
            else:
                require_files(answer)
        else:
            assert answer[0] is expected
        if expected is HIDDEN:
            assert answer == (HIDDEN, "no such source match review")


@pytest.mark.parametrize("scope", ["this project", "another project"])
async def test_a_key_of_one_project_reaches_no_other(db_factory: Any, scope: str) -> None:
    async with db_factory() as session:
        world = await _build(session, "developer")
        actor = CurrentUser(
            id=world.actor.id,
            email=world.actor.email,
            role="developer",
            team_ids=[world.team_id],
            team_roles={world.team_id: "developer"},
            is_active=True,
            is_superuser=False,
            via_api_key=True,
            api_key_project_id=world.project_id if scope == "this project" else uuid.uuid4(),
            api_key_roles={world.team_id: "developer"},
        )
        answer = await _answer(session, actor, world.project_id, world.reviews["kept"])
        if scope == "this project":
            assert isinstance(answer, SourceMatchReview)
        else:
            assert answer[0] is SourceMatchReviewNotFound


async def test_a_role_taken_away_since_sign_in_does_not_count(db_factory: Any) -> None:
    async with db_factory() as session:
        world = await _build(session, "viewer")
        world.actor = CurrentUser(
            id=world.actor.id,
            email=world.actor.email,
            role="developer",
            team_ids=[world.team_id],
            team_roles={world.team_id: "developer"},
            is_active=True,
            is_superuser=False,
        )
        answer = await _answer(session, world.actor, world.project_id, world.reviews["kept"])
        assert answer[0] is SourceMatchForbidden


def test_the_status_codes_routers_will_send() -> None:
    assert [
        error.status_code
        for error in (SourceMatchReviewNotFound, SourceMatchForbidden, SourceMatchFilesDeleted)
    ] == [404, 403, 409]
