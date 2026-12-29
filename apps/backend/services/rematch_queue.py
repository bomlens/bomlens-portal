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

from sqlalchemy import ColumnElement, Select, and_, case, exists, func, or_, select, true, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session, aliased

from core.config import (
    gate_verdicts_enabled,
    scan_source_retention,
    trivy_db_bootstrap_on_start,
    vuln_rematch_interval_hours,
)
from integrations.trivy import trivy_db_downloaded_at, trivy_db_refresh_interval_hours
from models import Project, Scan
from models.scan import current_result_candidate
from services.bounded_reads import blocking_read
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

    For a source scan the file system narrows this further: only the archives
    of a project's latest scan and of its newest default branch scan are kept.
    The original of every upload is kept as long as its scan, so for uploads the
    branch's newest is asked for here. Without that, each earlier upload of a
    project would be matched and announced again.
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
    worker holds right now, or one an overlapping tick took since this one
    read the queue, is left out. The caller commits.
    """
    last_turn = _last_turn()
    due = or_(last_turn.is_(None), last_turn < cutoff)
    rows = session.execute(
        select(Scan.id, Scan.project_id, Scan.kind, last_turn)
        .join(Project, Project.id == Scan.project_id)
        .where(*_selected(now), due)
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

    taken = _record_turn(
        session, [scan_id for scan_id, _ in found], only_if=due, rematch_attempted_at=now
    )
    _record_turn(
        session,
        missing,
        only_if=due,
        rematch_attempted_at=now,
        rematch_skip_reason=REASON_NO_STORED_SBOM,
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
    session: Session,
    scan_ids: Sequence[uuid.UUID],
    *,
    only_if: ColumnElement[bool] | None = None,
    **values: Any,
) -> set[uuid.UUID]:
    """Update the scans no other transaction holds; return which those were.

    A rematch holds its scan's row for as long as Trivy runs, and the beat
    must not wait for that. ``only_if`` is checked on the row as it is when
    the lock is taken, not as an earlier query read it.
    """
    condition = true() if only_if is None else only_if
    updated: set[uuid.UUID] = set()
    for start in range(0, len(scan_ids), _UPDATE_CHUNK):
        free = (
            select(Scan.id)
            .where(Scan.id.in_(scan_ids[start : start + _UPDATE_CHUNK]), condition)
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


#: Hours the rematch has to get to every scan after the vulnerability database
#: was refreshed: 12 runs of the beat, 600 scans at the default batch size.
_CATCH_UP_HOURS: Final = 72
#: Trivy fetches a newer database by itself once its copy is a day old.
_TRIVY_SELF_REFRESH_HOURS: Final = 24
#: A local file of a few hundred bytes, unless its volume hangs.
_METADATA_SECONDS: Final = 2.0


def catch_up_hours() -> int:
    """Never less than a scan's own interval, which may be a week: until then
    the beat does not consider it due."""
    return max(_CATCH_UP_HOURS, vuln_rematch_interval_hours() + 24)


def behind_before(now: datetime, db_downloaded_at: datetime | None) -> datetime:
    """A scan last matched before this moment is behind.

    What a scan misses is a vulnerability database, not hours, so the line is
    the arrival of the current database once :func:`catch_up_hours` have
    passed since. While they have not, that database asks nothing of a scan
    yet, but the one before it may: a scan is behind then when it is older than
    the longest a queue that keeps up leaves it, one refresh plus the catch-up
    time. Otherwise a rematch that stopped would look fine again after every
    refresh.

    The same age is used when the arrival is not known (no database, metadata
    that cannot be read, a pod without the shared cache) or is in the future.
    """
    catch_up = timedelta(hours=catch_up_hours())
    refresh_every = (
        _TRIVY_SELF_REFRESH_HOURS
        if trivy_db_bootstrap_on_start()
        else trivy_db_refresh_interval_hours()
    )
    oldest = now - catch_up - timedelta(hours=refresh_every)
    if db_downloaded_at is None:
        return oldest
    if now - db_downloaded_at >= catch_up:
        return db_downloaded_at
    return min(db_downloaded_at, oldest)


def needs_attention(counts: dict[str, int]) -> bool:
    """Whether an operator should look at the rematch as a whole.

    Scans waiting too long for a turn are the queue's problem. A scan that had
    its turn and got no match is its own, so one of them, or a few among many,
    is only reported; when they are at least half, the cause is likely shared
    (Trivy, its database, the workers).
    """
    overdue, failing = counts[STATE_OVERDUE], counts[STATE_FAILING]
    return overdue > 0 or (failing > 1 and failing >= counts[STATE_CURRENT])


async def stored_sboms_lost(session: AsyncSession, counts: dict[str, int]) -> bool:
    """Whether nothing can be matched any more because the files are gone.

    No scan is behind then, so :func:`needs_attention` stays quiet. One scan
    without its file is ordinary: a project keeps the archives of its latest
    scan and of its newest default branch scan only. All of them at once is a
    volume that is not mounted or a restore without it. A source scan does not
    count where preservation is turned off, nor does an archive that never held
    an SBOM.
    """
    if not counts[STATE_NO_SBOM] or any(
        counts[state] for state in (STATE_CURRENT, STATE_OVERDUE, STATE_FAILING)
    ):
        return False
    kinds = MATCHABLE_KINDS if scan_source_retention() != "none" else ("sbom",)
    lost = (
        select(Scan.id)
        .join(Project, Project.id == Scan.project_id)
        .where(
            *_counted(),
            Scan.kind.in_(kinds),
            Scan.rematch_skip_reason == REASON_NO_STORED_SBOM,
        )
        .limit(1)
    )
    return (await session.scalar(lost)) is not None


async def lost_uploads(session: AsyncSession) -> int:
    """Newest uploads whose original is gone.

    An original is written when the upload is accepted and removed only with
    its scan row, so a current upload without one has lost it. A source scan
    is not counted: its archive may not have been kept (size cap, preservation
    off, one archive per project).
    """
    lost = await session.scalar(
        select(func.count())
        .select_from(Scan)
        .join(Project, Project.id == Scan.project_id)
        .where(
            *_counted(),
            Scan.kind == "sbom",
            Scan.rematch_skip_reason == REASON_NO_STORED_SBOM,
        )
    )
    return int(lost or 0)


def _counted() -> tuple[ColumnElement[bool], ...]:
    """One current result per branch, of the projects in use."""
    return (
        Scan.status == "succeeded",
        Project.archived_at.is_(None),
        _live(),
        _newest_of_its_branch(),
    )


async def rematch_state_counts(session: AsyncSession) -> dict[str, int]:
    """Current results by where they stand with the rematch.

    ``overdue`` and ``failing`` ones are behind (:func:`behind_before`); a
    failing one had a turn since its last match and nothing came of it, which
    covers a worker that died without a word. ``no_sbom`` and ``container``
    ones are only refreshed by a new scan. One scan per branch is counted, so
    the older scans a project keeps do not add up.
    """
    try:
        # In a thread: a volume that hangs must not stop the event loop.
        downloaded_at = await blocking_read(
            "rematch.trivy_db_downloaded_at", trivy_db_downloaded_at, seconds=_METADATA_SECONDS
        )
    except TimeoutError:
        downloaded_at = None
    behind = behind_before(datetime.now(UTC), downloaded_at)
    matched = func.coalesce(Scan.last_rematched_at, Scan.completed_at, Scan.created_at)
    state = case(
        (Scan.kind == "container", STATE_CONTAINER),
        (Scan.rematch_skip_reason.in_(NO_SBOM_REASONS), STATE_NO_SBOM),
        (matched >= behind, STATE_CURRENT),
        (Scan.rematch_attempted_at > matched, STATE_FAILING),
        else_=STATE_OVERDUE,
    ).label("state")
    counts = dict.fromkeys(REMATCH_STATES, 0)
    rows = await session.execute(
        select(state, func.count())
        .select_from(Scan)
        .join(Project, Project.id == Scan.project_id)
        .where(*_counted())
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
    "behind_before",
    "catch_up_hours",
    "claim_due",
    "is_live_result_stmt",
    "live_result",
    "lost_uploads",
    "needs_attention",
    "record_failed_turn",
    "release",
    "rematch_state_counts",
    "stored_sbom_path",
    "stored_sboms_lost",
]
