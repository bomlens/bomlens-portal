# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which scans the vulnerability rematch works through, and how far it is.

``tasks.vulnerability_rematch`` claims its batch here, and the admin health
panel and the metrics endpoint count the same scans, so what an operator reads
is what the beat does.

Two columns keep the queue moving without saying anything untrue:

* ``scans.last_rematched_at``: Trivy matched the scan again. Shown to users
  and in the ISO/IEC 18974 evidence, so only a completed match sets it.
* ``scans.rematch_attempted_at``: the beat had its turn with the scan,
  whatever came of it. The queue is ordered by it, so a scan that cannot be
  matched, keeps failing, or takes its worker down goes to the back of the
  queue instead of holding a place in every batch.

``scans.rematch_skip_reason`` says why the last turn did not end in a match.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from sqlalchemy import ColumnElement, Select, and_, case, exists, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session, aliased

from core.config import gate_verdicts_enabled, vuln_rematch_interval_hours
from models import Project, Scan
from models.scan import current_result_candidate
from services.gate_verdict_retention import scan_pinned_by_verdict
from services.ingested_sbom_store import sbom_ingest_path
from services.source_preservation_service import scan_source_tarball_path

#: The scan's SBOM file is not on disk. Looked for again on the scan's next
#: turn, since a restored backup or a remounted volume brings it back.
REASON_NO_STORED_SBOM: Final = "no_stored_sbom"
#: The preserved archive has no SBOM in it. A finished scan's archive does not
#: change, so the scan is not picked again.
REASON_NO_SBOM_IN_ARCHIVE: Final = "no_sbom_in_archive"
NO_SBOM_REASONS: Final = (REASON_NO_STORED_SBOM, REASON_NO_SBOM_IN_ARCHIVE)

#: Container scans keep no SBOM (their findings come from ``trivy image``), so
#: only a new scan refreshes them.
MATCHABLE_KINDS: Final = ("source", "sbom")

#: Scans one tick looks at while filling its batch. Each costs one ``stat``.
EXAMINE_LIMIT: Final = 20_000
_UPDATE_CHUNK: Final = 1_000

#: States :func:`rematch_state_counts` reports, all present even at zero.
STATE_CURRENT: Final = "current"
STATE_OVERDUE: Final = "overdue"
STATE_FAILING: Final = "failing"
STATE_NO_SBOM: Final = "no_sbom"
STATE_CONTAINER: Final = "container"
REMATCH_STATES: Final = (
    STATE_CURRENT,
    STATE_OVERDUE,
    STATE_FAILING,
    STATE_NO_SBOM,
    STATE_CONTAINER,
)


# ---------------------------------------------------------------------------
# Which scans
# ---------------------------------------------------------------------------


def _newest_of_its_branch() -> ColumnElement[bool]:
    """No newer result exists on the scan's branch (or, for a scan with no
    branch, among the project's scans with none).

    ``superseded_at`` does not say this for a scan without a branch or with a
    release label: those are never superseded by a plain newer scan.
    """
    newer = aliased(Scan)
    return ~exists(
        select(newer.id).where(
            newer.project_id == Scan.project_id,
            newer.status == "succeeded",
            newer.ref.is_not_distinct_from(Scan.ref),
            current_result_candidate(newer),
            or_(
                newer.created_at > Scan.created_at,
                and_(newer.created_at == Scan.created_at, newer.id > Scan.id),
            ),
        )
    )


def _live() -> ColumnElement[bool]:
    return and_(Scan.superseded_at.is_(None), current_result_candidate())


def live_result() -> ColumnElement[bool]:
    """The scan is a current result people should hear about.

    For a source scan the file system narrows this further: one archive is
    kept per project. The original of every upload is kept as long as its scan,
    so for uploads the branch's newest is asked for here. Without that, each
    earlier upload of a project would be matched and announced again.
    """
    return and_(_live(), or_(Scan.kind != "sbom", _newest_of_its_branch()))


def _selected(now: datetime) -> tuple[ColumnElement[bool], ...]:
    wanted = [live_result()]
    if gate_verdicts_enabled():
        # Unit 4-13: a scan a head gate verdict inside the repost window stands
        # on stays matched, so a new CVE reaches that verdict's re-evaluation
        # after the branch moved on.
        wanted.append(scan_pinned_by_verdict(now))
    return (
        Scan.status == "succeeded",
        Scan.kind.in_(MATCHABLE_KINDS),
        Project.archived_at.is_(None),
        or_(*wanted),
        Scan.rematch_skip_reason.is_distinct_from(REASON_NO_SBOM_IN_ARCHIVE),
    )


def _last_turn() -> ColumnElement[Any]:
    # ``last_rematched_at`` alone is set on scans matched before
    # ``rematch_attempted_at`` existed.
    return func.coalesce(Scan.rematch_attempted_at, Scan.last_rematched_at)


def is_live_result_stmt(scan_id: uuid.UUID) -> Select[tuple[bool]]:
    """Whether the scan is still a current result of a project in use."""
    return select(
        exists(
            select(Scan.id)
            .join(Project, Project.id == Scan.project_id)
            .where(Scan.id == scan_id, Project.archived_at.is_(None), live_result())
        )
    )


# ---------------------------------------------------------------------------
# Taking turns (sync, for the beat)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Claim:
    """One tick's turn."""

    #: Scans to match, oldest turn first, with the turn each had before.
    scans: list[tuple[uuid.UUID, datetime | None]]
    #: Scans looked at, and how many of them have no stored SBOM.
    checked: int
    without_sbom: int


def stored_sbom_path(kind: str, project_id: uuid.UUID, scan_id: uuid.UUID) -> Path:
    if kind == "sbom":
        return sbom_ingest_path(project_id, scan_id)
    return scan_source_tarball_path(project_id, scan_id)


def _has_stored_sbom(kind: str, project_id: uuid.UUID, scan_id: uuid.UUID) -> bool:
    """A ``stat`` only. Whether the archive holds an SBOM is found out by the
    task: reading a gzip archive's index means decompressing all of it."""
    try:
        return stored_sbom_path(kind, project_id, scan_id).is_file()
    except OSError:
        # A directory that cannot be read must not stop the whole tick. The
        # task tries the file and records what is wrong with it.
        return True


def claim_due(session: Session, *, cutoff: datetime, batch_size: int, now: datetime) -> Claim:
    """Take the next ``batch_size`` scans that can be matched.

    Scans without a stored SBOM are passed over without using up the batch.
    Both kinds get their turn recorded, the first before anything is sent, so
    that a scan whose worker dies is not first in line again. A scan another
    worker holds right now is left out. The caller commits.
    """
    last_turn = _last_turn()
    rows = session.execute(
        select(Scan.id, Scan.project_id, Scan.kind, last_turn)
        .join(Project, Project.id == Scan.project_id)
        .where(*_selected(now), or_(last_turn.is_(None), last_turn < cutoff))
        # A scan never tried counts from when it finished: its findings are as
        # old as that. Were it simply first, a busy installation's new scans
        # would keep the older ones waiting for good.
        .order_by(func.coalesce(last_turn, Scan.completed_at, Scan.created_at), Scan.id)
        .limit(EXAMINE_LIMIT)
    ).all()

    found: list[tuple[uuid.UUID, datetime | None]] = []
    missing: list[uuid.UUID] = []
    for scan_id, project_id, kind, previous in rows:
        if len(found) == batch_size:
            break
        if _has_stored_sbom(kind, project_id, scan_id):
            found.append((scan_id, previous))
        else:
            missing.append(scan_id)

    taken = _record_turn(session, [scan_id for scan_id, _ in found], rematch_attempted_at=now)
    _record_turn(
        session, missing, rematch_attempted_at=now, rematch_skip_reason=REASON_NO_STORED_SBOM
    )
    return Claim(
        scans=[entry for entry in found if entry[0] in taken],
        checked=len(found) + len(missing),
        without_sbom=len(missing),
    )


def release(session: Session, scan_id: uuid.UUID, previous: datetime | None) -> None:
    """Give back a turn whose task could not be sent. The caller commits."""
    _record_turn(session, [scan_id], rematch_attempted_at=previous)


def record_failed_turn(
    session: Session, scan_id: uuid.UUID, *, reason: str, now: datetime
) -> None:
    """Say why a scan's turn ended without a match. The caller commits."""
    _record_turn(
        session, [scan_id], rematch_attempted_at=now, rematch_skip_reason=reason[:64]
    )


def _record_turn(
    session: Session, scan_ids: Sequence[uuid.UUID], **values: Any
) -> set[uuid.UUID]:
    """Update the scans no other transaction holds; return which those were.

    A rematch holds its scan's row for as long as Trivy runs, and the beat
    must not wait for that.
    """
    updated: set[uuid.UUID] = set()
    for start in range(0, len(scan_ids), _UPDATE_CHUNK):
        free = (
            select(Scan.id)
            .where(Scan.id.in_(scan_ids[start : start + _UPDATE_CHUNK]))
            .with_for_update(skip_locked=True, key_share=True)
        )
        updated.update(
            session.scalars(
                update(Scan).where(Scan.id.in_(free)).values(**values).returning(Scan.id),
                execution_options={"synchronize_session": False},
            )
        )
    return updated


# ---------------------------------------------------------------------------
# How far it is (async, for the API process)
# ---------------------------------------------------------------------------


def overdue_after_hours() -> int:
    """Hours without a match after which a scan counts as behind: four
    intervals, a day at the least. The beat runs every six hours, so a scan's
    turn can come almost two intervals after its last one on a queue that keeps
    up."""
    return max(24, 4 * vuln_rematch_interval_hours())


async def rematch_state_counts(session: AsyncSession) -> dict[str, int]:
    """Current results by where they stand with the rematch.

    ``current`` and ``overdue`` scans can be matched again; ``failing`` ones
    are behind and their last turn failed. ``no_sbom`` and ``container`` ones
    are only refreshed by a new scan. One scan per branch is counted, so the
    older scans a project keeps do not add up.
    """
    behind = datetime.now(UTC) - timedelta(hours=overdue_after_hours())
    matched = func.coalesce(Scan.last_rematched_at, Scan.completed_at, Scan.created_at)
    state = case(
        (Scan.kind == "container", STATE_CONTAINER),
        (Scan.rematch_skip_reason.in_(NO_SBOM_REASONS), STATE_NO_SBOM),
        (matched >= behind, STATE_CURRENT),
        (Scan.rematch_skip_reason.is_not(None), STATE_FAILING),
        else_=STATE_OVERDUE,
    ).label("state")
    counts = dict.fromkeys(REMATCH_STATES, 0)
    rows = await session.execute(
        select(state, func.count())
        .select_from(Scan)
        .join(Project, Project.id == Scan.project_id)
        .where(
            Scan.status == "succeeded",
            Project.archived_at.is_(None),
            _live(),
            _newest_of_its_branch(),
        )
        .group_by(state)
    )
    for name, count in rows.all():
        counts[name] = int(count)
    return counts


__all__ = [
    "Claim",
    "MATCHABLE_KINDS",
    "NO_SBOM_REASONS",
    "REASON_NO_SBOM_IN_ARCHIVE",
    "REASON_NO_STORED_SBOM",
    "REMATCH_STATES",
    "claim_due",
    "is_live_result_stmt",
    "live_result",
    "overdue_after_hours",
    "record_failed_turn",
    "release",
    "rematch_state_counts",
    "stored_sbom_path",
]
