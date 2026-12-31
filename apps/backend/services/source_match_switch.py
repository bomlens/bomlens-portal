# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Whether a project's source is matched now, and what follows for its evidence.

One condition (:func:`matching_on`) answers for the scan that is about to send,
the settings and the evidence, so they cannot disagree.

Locks. A change of the switches and a scan that is finishing exclude each other,
so evidence never keeps the state of a switch that has moved. In this order:

1. the registration's, exclusive for a change of the registration, else shared;
2. the project's, exclusive for a change of its switch or its evidence, shared
   for a scan that is finishing.

A release takes the organization first (``services.change_request_service``), and
a finishing scan holds its own scan row; neither is taken after these two.
"""

from __future__ import annotations

import uuid
from typing import Any, Final

from sqlalchemy import (
    ColumnElement,
    Update,
    and_,
    case,
    delete,
    exists,
    func,
    literal_column,
    or_,
    select,
    update,
)
from sqlalchemy.orm import Session, aliased
from sqlalchemy.sql.dml import Delete

from models import Project
from models.source_match import EVIDENCE_ACTIVE, EVIDENCE_RELEASE_PENDING, SourceMatchEvidence
from models.source_match_registration import (
    APPLY_TO_ALL,
    PROJECT_ENABLED,
    SourceMatchProject,
    SourceMatchRegistration,
)

_REGISTRATION_LOCK: Final = 0x534D5231
_PROJECT_LOCK: Final = 0x534D5232


def lock_registration(*, exclusive: bool) -> Any:
    lock = func.pg_advisory_xact_lock if exclusive else func.pg_advisory_xact_lock_shared
    return select(lock(_REGISTRATION_LOCK, 0))


def lock_project(project_id: uuid.UUID, *, exclusive: bool) -> Any:
    lock = func.pg_advisory_xact_lock if exclusive else func.pg_advisory_xact_lock_shared
    return select(lock(_PROJECT_LOCK, func.hashtext(str(project_id))))


def matching_on(project_id: Any) -> ColumnElement[bool]:
    """The registration is live and enabled, and applies to the project.

    Under ``all`` a project nobody decided about needs a default branch: a scan
    of a branch nobody named could not be told from one of the default branch.
    """
    registration = aliased(SourceMatchRegistration)
    choice = aliased(SourceMatchProject)
    own = (
        exists()
        .where(choice.project_id == project_id, choice.generation == registration.generation)
        .correlate_except(choice)
    )
    named = (
        exists()
        .where(
            Project.id == project_id,
            func.btrim(func.coalesce(Project.default_branch, "")) != "",
        )
        .correlate_except(Project)
    )
    return (
        exists()
        .where(
            registration.deleted_at.is_(None),
            registration.enabled,
            or_(
                own.where(choice.state == PROJECT_ENABLED),
                and_(registration.apply_to == APPLY_TO_ALL, ~own, named),
            ),
        )
        .correlate_except(registration)
    )


def live_registration(session: Session) -> SourceMatchRegistration | None:
    return session.scalars(
        select(SourceMatchRegistration)
        .where(SourceMatchRegistration.deleted_at.is_(None))
        .execution_options(populate_existing=True)
    ).one_or_none()


def why_off(session: Session, project_id: uuid.UUID, generation: int) -> str | None:
    """Why ``project_id`` is not matched under ``generation``, if it is not."""
    live = live_registration(session)
    if live is None or live.generation != generation:
        return "registration_deleted"
    if not live.enabled:
        return "registration_disabled"
    if not session.scalar(select(matching_on(project_id))):
        return "project_disabled"
    return None


def evidence_state(project_id: Any) -> ColumnElement[str]:
    return case((matching_on(project_id), EVIDENCE_ACTIVE), else_=EVIDENCE_RELEASE_PENDING)


def follow_switch(project_id: uuid.UUID | None = None) -> tuple[Delete, Update]:
    """Bring the evidence of a project, or of all, in line with the switches.

    A project that is off keeps its evidence until somebody releases it. When
    none of it lists a component there is nothing to release, and it goes. An
    empty row beside others stays: it says that its branch was clean.
    """
    row = SourceMatchEvidence
    other = aliased(SourceMatchEvidence)
    of_project = [] if project_id is None else [row.project_id == project_id]
    something = (
        exists()
        .where(
            other.project_id == row.project_id,
            or_(
                other.components != literal_column("'[]'::jsonb"),
                and_(
                    other.excluded_scan_id == other.scan_id,
                    other.excluded != literal_column("'[]'::jsonb"),
                ),
            ),
        )
        .correlate_except(other)
    )
    state = evidence_state(row.project_id)
    return (
        delete(row)
        .where(*of_project, ~matching_on(row.project_id), ~something)
        .execution_options(synchronize_session=False),
        update(row)
        .where(*of_project, row.state != state)
        .values(state=state, updated_at=func.now())
        .execution_options(synchronize_session=False),
    )


__all__ = [
    "evidence_state",
    "follow_switch",
    "live_registration",
    "lock_project",
    "lock_registration",
    "matching_on",
    "why_off",
]
