# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The parts of the change-request gate that every policy writer shares (4-05b).

Unit 4-05a wrote them for the per-gate check policies
(``services.check_policy_service``). The existing write paths connected in
4-05b (``gate_policies`` PUT and DELETE, a not-applicable declaration, a
baseline key designation, replacement and revocation) use the same ones, so
the rule "what does a write do under ``policy_change_approval``" and the lock
order (the organization row first) are written once.

* :func:`lock_organization` takes ``organizations`` ``FOR UPDATE`` with a
  bounded wait. Every path that changes policy takes it first, so a direct
  write, a decision and a group move serialize instead of deadlocking.
* :func:`raise_revision` moves ``organizations.policy_revision`` by one in
  the caller's transaction. A Core UPDATE, so it adds no audit row: with
  ``policy_change_approval`` off the audit trail of an existing path stays
  exactly what it was before this unit, and the counter is bookkeeping.
* :func:`needs_request` and :func:`refuse_unless_requests_enabled` are the
  4-05a rules: ``off`` applies, ``loosening_only`` asks for a loosening,
  ``all`` asks for everything, and a request needs ``CHANGE_REQUESTS_ENABLED``.
"""

from __future__ import annotations

import uuid

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from models import Organization
from services.check_policy_service import (
    APPLIED,
    REQUESTED,
    CheckPolicyBusy,
    CheckPolicyForbidden,
    CheckPolicyNotFound,
    FieldLoosening,
    Judgment,
    WriteResult,
    _lock_organization,
    _needs_request,
    _refuse_unless_requests_enabled,
)
from services.check_policy_service import _administers as administers
from services.check_policy_service import _administers_every as administers_every
from services.check_policy_service import _judged_with as judged_with
from services.check_policy_service import _recheck_revision as recheck_revision

#: ``policy_change_approval`` value under which every existing path behaves
#: as it did before stage 4.
OFF = "off"


async def lock_organization(session: AsyncSession, organization_id: uuid.UUID) -> Organization:
    """The organization row, locked ``FOR UPDATE`` and read fresh."""
    return await _lock_organization(session, organization_id)


async def raise_revision(session: AsyncSession, organization_id: uuid.UUID) -> None:
    """``policy_revision`` plus one, without an audit row (see the module docstring)."""
    await session.execute(
        text("UPDATE organizations SET policy_revision = policy_revision + 1 WHERE id = :org"),
        {"org": organization_id},
    )


def needs_request(mode: str, loosening: bool) -> bool:
    return _needs_request(mode, loosening)


def refuse_unless_requests_enabled() -> None:
    _refuse_unless_requests_enabled()


__all__ = [
    "APPLIED",
    "OFF",
    "REQUESTED",
    "CheckPolicyBusy",
    "CheckPolicyForbidden",
    "CheckPolicyNotFound",
    "FieldLoosening",
    "Judgment",
    "WriteResult",
    "administers",
    "administers_every",
    "judged_with",
    "recheck_revision",
    "lock_organization",
    "needs_request",
    "raise_revision",
    "refuse_unless_requests_enabled",
]
