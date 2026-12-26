# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Give seeded scan findings a verdict, where a verdict lives (stage 2b-17).

The demo and end-to-end seeds (``scripts/seed_demo.py``,
``scripts/seed_e2e_user.py``) insert scan finding rows
(``vulnerability_findings``) directly instead of persisting a scanner's
report. Until 0.31.0 they wrote a verdict onto those rows; migration 0117
dropped the columns, and a verdict lives on the finding layer's identity row
each scan row links to. :func:`link_seeded_scan` does what a scan save does
for those rows (the pair's judgment lock, a new pair's cutover time, the
link), and :func:`set_seeded_verdict` writes a verdict, an assignment or a
first detection to the identity row a scan row links to.

Seeding only: no audit row, no transition check, no approval. A person's
change goes through :mod:`services.sca_verdict`.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, literal, select, update
from sqlalchemy.orm import Session

from models import SecurityFinding, VulnerabilityFinding
from models.security_finding_vocab import (
    EPISODE_FIRST_DETECTED,
    INITIAL_STATUS,
    RESOLVED_STATUS,
)
from services.finding_episodes import SOURCE_SCAN, EpisodeEvent, record_episodes
from services.sca_identity_link import acquire_pair_lock, link_scan_findings
from services.sca_verdict import FINDING_COLUMN_OF, MOVED_SNAPSHOT_COLUMNS, verdict_token_bump
from services.sca_verdict_new_pair import start_finalized
from services.security_finding_sla import refresh_pair

#: The verdict columns a seed may set, by the names the SCA API uses.
SEEDABLE: frozenset[str] = frozenset(MOVED_SNAPSHOT_COLUMNS)


def link_seeded_scan(session: Session, scan_id: uuid.UUID) -> dict[uuid.UUID, uuid.UUID]:
    """Link every finding row of ``scan_id`` to its identity row, as a scan
    save does, and return ``{scan finding id: identity id}``. The caller
    commits."""
    lock = acquire_pair_lock(session, scan_id, defer_on_busy=False)
    if lock is None:
        return {}
    start_finalized(session, lock.project_id, lock.check_type)
    result = link_scan_findings(session, scan_uuid=scan_id, lock=lock)
    return dict(result.finding_ids)


def link_unlinked_scans(session: Session) -> int:
    """Link every scan that holds unlinked finding rows, oldest scan first
    (an identity row is first seen by the first scan that links it), and
    return how many scans were linked. The caller commits."""
    from models import Scan

    scan_ids = list(
        session.execute(
            select(Scan.id)
            .where(
                select(VulnerabilityFinding.id)
                .where(
                    VulnerabilityFinding.scan_id == Scan.id,
                    VulnerabilityFinding.security_finding_id.is_(None),
                )
                .exists()
            )
            .order_by(Scan.created_at, Scan.id)
        ).scalars()
    )
    for scan_id in scan_ids:
        link_seeded_scan(session, scan_id)
    return len(scan_ids)


def seed_sla_deadlines(session: Session, scan_ids: Sequence[uuid.UUID]) -> int:
    """Give the identity rows of ``scan_ids`` the SLA deadline a judged finding
    has, and return how many rows changed. A real scan's rows get it from the
    state calculation; without this the SLA cell of a seeded finding is empty.

    The state is the row's verdict, so what the screens show as its status does
    not change. A state written here goes into the finding episode record like
    any other (nothing while ``FINDING_HISTORY_ENABLED`` is off). Call after the
    seeded verdicts; the rows must be linked. The caller commits.

    A ``fixed`` verdict raises ``ValueError`` with nothing written: the product
    resolves such a row (``resolved_at``), and a status without it is a state no
    real finding has.
    """
    linked = select(VulnerabilityFinding.security_finding_id).where(
        VulnerabilityFinding.scan_id.in_(list(scan_ids))
    )
    fixed = session.execute(
        select(SecurityFinding.id)
        .where(
            SecurityFinding.id.in_(linked),
            SecurityFinding.status.is_(None),
            SecurityFinding.verdict_status == RESOLVED_STATUS,
        )
        .limit(1)
    ).first()
    if fixed is not None:
        raise ValueError(
            "a fixed verdict cannot be given a state here: the row would hold no resolution"
        )
    written = session.execute(
        update(SecurityFinding)
        .where(SecurityFinding.id.in_(linked), SecurityFinding.status.is_(None))
        .values(
            status=func.coalesce(
                SecurityFinding.verdict_status,
                literal(INITIAL_STATUS, SecurityFinding.status.type),
            ),
            sla_started_at=func.coalesce(
                SecurityFinding.first_detected_at, SecurityFinding.first_seen_at
            ),
        )
        .returning(
            SecurityFinding.id,
            SecurityFinding.project_id,
            SecurityFinding.check_type,
            SecurityFinding.sla_started_at,
        )
        .execution_options(synchronize_session=False)
    ).all()
    record_episodes(
        session,
        [
            EpisodeEvent(
                finding_id=row.id,
                # A row without a state was not open.
                was_open=False,
                source=SOURCE_SCAN,
                at=row.sla_started_at,
                cause=EPISODE_FIRST_DETECTED,
            )
            for row in written
        ],
    )
    today = datetime.now(tz=UTC).date()
    changed = 0
    pairs = {(row.project_id, row.check_type) for row in written}
    for project_id, check_type in sorted(pairs, key=str):
        changed += len(refresh_pair(session, project_id, check_type, today=today))
    return changed


def set_seeded_statuses(session: Session, statuses: Mapping[uuid.UUID, str]) -> None:
    """A person's verdict for many scan rows at once (``status`` and
    ``analysis_state`` alike), one statement per status; ``new`` is the
    default and writes nothing. The rows must be linked."""
    stamp = datetime.now(tz=UTC)
    by_status: dict[str, list[uuid.UUID]] = {}
    for snapshot_id, status in statuses.items():
        if status != "new":
            by_status.setdefault(status, []).append(snapshot_id)
    for status, ids in sorted(by_status.items()):
        for start in range(0, len(ids), 1000):
            linked = (
                select(VulnerabilityFinding.security_finding_id)
                .where(VulnerabilityFinding.id.in_(ids[start : start + 1000]))
                .scalar_subquery()
            )
            session.execute(
                update(SecurityFinding)
                .where(SecurityFinding.id.in_(linked))
                .values(
                    verdict_status=status,
                    analysis_state=status,
                    verdict_changed_at=verdict_token_bump(stamp),
                    updated_at=stamp,
                )
                .execution_options(synchronize_session=False)
            )


def set_seeded_verdict(
    session: Session,
    snapshot_id: uuid.UUID,
    *,
    now: datetime | None = None,
    **values: Any,
) -> uuid.UUID:
    """Write ``values`` (by the SCA API's names: ``status``,
    ``analysis_state``, ``due_on``, ``assignee_user_id``, ...) to the identity
    row ``snapshot_id`` links to, and return its id. ``status`` is a person's
    verdict (``verdict_status``); ``due_on`` the committed day. The scan row
    must be linked (:func:`link_seeded_scan`)."""
    unknown = set(values) - SEEDABLE
    if unknown:
        raise ValueError(f"not a verdict column: {sorted(unknown)}")
    finding_id = session.execute(
        select(VulnerabilityFinding.security_finding_id).where(
            VulnerabilityFinding.id == snapshot_id
        )
    ).scalar_one()
    if finding_id is None:
        raise ValueError(f"scan finding {snapshot_id} is not linked; link its scan first")
    stamp = now or datetime.now(tz=UTC)
    written = {FINDING_COLUMN_OF[name]: value for name, value in values.items()}
    if "verdict_status" in written:
        written.setdefault("analysis_state", written["verdict_status"])
    session.execute(
        update(SecurityFinding)
        .where(SecurityFinding.id == finding_id)
        .values(**written, verdict_changed_at=verdict_token_bump(stamp), updated_at=stamp)
        .execution_options(synchronize_session=False)
    )
    return finding_id


__all__ = [
    "SEEDABLE",
    "link_seeded_scan",
    "link_unlinked_scans",
    "set_seeded_statuses",
    "set_seeded_verdict",
]
