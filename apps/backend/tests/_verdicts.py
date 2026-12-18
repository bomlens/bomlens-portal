# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A verdict for a scan finding row a test made by hand (stage 2b-17).

Since migration 0117 a scan finding row (``vulnerability_findings``) holds no
verdict: a person's status, analysis, assignee, ticket and first detection
are on the identity row (``security_findings``) the row links to, which the
real persist path creates and links. A test that inserts scan rows directly
calls :func:`give_verdict` (async session) or :func:`give_verdict_sync` to do
what a scan save does for its scan (the link, a new pair's cutover time) and
to write the values, by the names the SCA API uses, to the row's identity
row. With no values it only links, which a write through the API needs.

Built on :mod:`services.sca_verdict_seed`, the seeds' own helper, so a test
and the demo data give a verdict the same way.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from models import SecurityFinding, VulnerabilityFinding
from services.sca_verdict_seed import link_seeded_scan, set_seeded_verdict


def give_verdict_sync(session: Session, finding: Any, **values: Any) -> uuid.UUID:
    """Link ``finding``'s scan and write ``values`` to its identity row;
    returns the identity row's id. Commits."""
    finding_id, scan_id = _ids(session, finding)
    link_seeded_scan(session, scan_id)
    identity = set_seeded_verdict(session, finding_id, **values)
    session.commit()
    return identity


async def give_verdict(session: AsyncSession, finding: Any, **values: Any) -> uuid.UUID:
    """:func:`give_verdict_sync` for an async session."""
    identity: uuid.UUID = await session.run_sync(lambda s: give_verdict_sync(s, finding, **values))
    return identity


def identity_of_sync(session: Session, finding: Any) -> SecurityFinding:
    """The identity row ``finding`` (a scan finding row or its id) links to,
    read fresh: where its verdict, assignment and ticket are."""
    finding_id, _scan = _ids(session, finding)
    identity = session.execute(
        select(SecurityFinding)
        .join(VulnerabilityFinding, VulnerabilityFinding.security_finding_id == SecurityFinding.id)
        .where(VulnerabilityFinding.id == finding_id)
        .execution_options(populate_existing=True)
    ).scalar_one()
    return identity


async def identity_of(session: AsyncSession, finding: Any) -> SecurityFinding:
    """:func:`identity_of_sync` for an async session."""
    identity: SecurityFinding = await session.run_sync(lambda s: identity_of_sync(s, finding))
    return identity


def _ids(session: Session, finding: Any) -> tuple[uuid.UUID, uuid.UUID]:
    if isinstance(finding, uuid.UUID):
        scan_id = session.execute(
            select(VulnerabilityFinding.scan_id).where(VulnerabilityFinding.id == finding)
        ).scalar_one()
        return finding, scan_id
    return finding.id, finding.scan_id


__all__ = ["give_verdict", "give_verdict_sync", "identity_of", "identity_of_sync"]
