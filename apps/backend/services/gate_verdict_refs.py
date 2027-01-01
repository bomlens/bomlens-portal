# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which refs a commit is judged for (``gate_verdicts.asked_refs``).

A commit has one status and can be asked for as several refs. A verdict names each
of them, and the next one takes them over:

* a ref with a succeeded scan of the commit (:func:`services.source_match.evidence_key`)
  that the code host did not say was deleted since is *kept*;
* any other is judged for the request that names it, and the next request leaves it
  out unless it has such a scan by then, or one that is queued or running;
* one that was deleted since its last scan and request is left out of the next
  verdict, also of a re-evaluation;
* a request without a ref is kept as an entry without one.

A group admin can empty the list (:func:`cleared`).
"""

from __future__ import annotations

import uuid
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from sqlalchemy import String, cast, exists, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import load_only

from models import Project, Scan
from models.gate_verdict import MAX_ASKED_REFS, GateVerdict
from models.source_match import ORIGIN_BRANCH, SourceMatchDeletedRef
from services.gate_verdict_service import AskedEntry, full_ref, ref_key
from services.source_match import (
    default_branch_name,
    evidence_key,
    last_fetched_branch,
    scan_ref_of,
)
from services.source_match_gate import asked_key

#: The ref and origin that a scan and a deletion of the ref are recorded under.
_Key = tuple[str | None, str | None]


def _key(ref: str) -> _Key:
    name, origin = asked_key(*ref_key(ref))
    return name, origin


@dataclass(frozen=True)
class RefRecords:
    """What the portal has of some refs, for one commit."""

    #: The refs with a scan of the commit that was not followed by a deletion.
    scanned: frozenset[str] = frozenset()
    #: The refs deleted since their last scan of the commit and their last request.
    deleted: frozenset[str] = frozenset()
    #: The refs with a scan queued or running that can become one of the commit.
    pending: frozenset[str] = frozenset()


def _with_waiting(entries: Iterable[AskedEntry]) -> list[AskedEntry]:
    """``entries``, and after them the refs that had no room among them."""
    listed = [*entries]
    return [*listed, *(name for one in listed for name in one.waiting)]


async def _unnamed_scans(
    session: AsyncSession, project_id: uuid.UUID, commit_sha: str
) -> dict[str, datetime]:
    """The branches that a queued or running scan is of without naming one, with when
    the newest was created: the branch git gave it, else the project's default branch."""
    scans = await session.scalars(
        select(Scan)
        .options(
            load_only(
                Scan.kind,
                Scan.ref,
                Scan.scan_metadata,
                Scan.sha_source,
                Scan.fetched_branch,
                Scan.created_at,
                raiseload=True,
            )
        )
        .where(
            Scan.project_id == project_id,
            cast(Scan.status, String).in_(("queued", "running")),
            cast(Scan.kind, String) == "source",
            Scan.ref.is_(None),
            func.coalesce(Scan.scanned_sha, Scan.requested_sha, commit_sha) == commit_sha,
        )
    )
    found = [(evidence_key(scan), scan.created_at) for scan in scans]
    started = [(name, at) for (name, origin), at in found if origin == ORIGIN_BRANCH]
    if not started:
        return {}
    configured, fetched = (
        await session.execute(
            select(Project.default_branch, last_fetched_branch(project_id)).where(
                Project.id == project_id
            )
        )
    ).one()
    default = default_branch_name(configured, fetched)
    newest: dict[str, datetime] = {}
    for name, at in started:
        newest[name or default] = max(newest.get(name or default, at), at)
    return newest


async def ref_records(
    session: AsyncSession, project_id: uuid.UUID, commit_sha: str, asked: Iterable[AskedEntry]
) -> RefRecords:
    """:class:`RefRecords` of the refs of ``asked``."""
    asked_at: dict[str, datetime | None] = {}
    for one in _with_waiting(asked):
        if one.ref is not None:
            asked_at.setdefault(one.ref, one.asked_at)
    keys = {ref: _key(ref) for ref in asked_at}
    names = {name for name, _origin in keys.values() if name is not None}
    if not names:
        return RefRecords()
    scans = await session.scalars(
        select(Scan)
        .options(
            load_only(
                Scan.kind,
                Scan.ref,
                Scan.scan_metadata,
                Scan.sha_source,
                Scan.fetched_branch,
                Scan.created_at,
                raiseload=True,
            )
        )
        .where(
            Scan.project_id == project_id,
            cast(Scan.status, String) == "succeeded",
            Scan.scanned_sha == commit_sha,
            or_(Scan.ref.is_(None), Scan.ref.in_({scan_ref_of(name) for name in names})),
        )
    )
    newest: dict[_Key, datetime] = {}
    for scan in scans:
        key = evidence_key(scan)
        newest[key] = max(newest.get(key, scan.created_at), scan.created_at)
    gone = SourceMatchDeletedRef
    rows = await session.execute(
        select(gone.ref, gone.origin, gone.deleted_at).where(
            gone.project_id == project_id, gone.ref.in_(names)
        )
    )
    deletions: dict[_Key, datetime] = {(row.ref, row.origin): row.deleted_at for row in rows}
    # By the name alone: what git takes it for is not known before the fetch.
    started = await session.execute(
        select(Scan.ref, func.max(Scan.created_at))
        .where(
            Scan.project_id == project_id,
            cast(Scan.status, String).in_(("queued", "running")),
            Scan.ref.in_({scan_ref_of(name) for name in names}),
            func.coalesce(Scan.scanned_sha, Scan.requested_sha, commit_sha) == commit_sha,
        )
        .group_by(Scan.ref)
    )
    running: dict[str | None, datetime] = {name: at for name, at in started}
    unnamed = await _unnamed_scans(session, project_id, commit_sha)
    pending = set()
    for ref, of in keys.items():
        starts = [running.get(scan_ref_of(of[0]))]
        if of[0] is not None and of[1] == ORIGIN_BRANCH:
            starts.append(unnamed.get(of[0]))
        at = max((x for x in starts if x is not None), default=None)
        if at is not None and (of not in deletions or deletions[of] < at):
            pending.add(ref)
    scanned, deleted = set(), set()
    for ref, of in keys.items():
        scan_at, gone_at = newest.get(of), deletions.get(of)
        # As ``services.source_match_decisions.refuse_deleted_ref``: a ref made again
        # under the name counts from its first scan on.
        if scan_at is not None and (gone_at is None or gone_at < scan_at):
            scanned.add(ref)
        elif gone_at is not None and ref not in pending:
            # A record from before the ref asked is of an earlier one of the name.
            last = asked_at[ref]
            if last is None or last <= gone_at:
                deleted.add(ref)
    return RefRecords(frozenset(scanned), frozenset(deleted), frozenset(pending))


@dataclass(frozen=True)
class RefsToJudge:
    entries: tuple[AskedEntry, ...]
    #: What the asking ref is judged as: itself, or ``None`` when there is no room.
    ref: str | None
    #: The commit was asked for as more refs than are kept.
    more: bool = False
    #: The kept refs left out because they were deleted.
    deleted: tuple[str, ...] = ()


def refs_to_judge(
    before: Sequence[AskedEntry],
    more: bool,
    ref: str | None,
    records: RefRecords,
    now: datetime | None = None,
) -> RefsToJudge:
    """The refs of the verdict that ``ref`` asks for at ``now``, after one with
    ``before`` and ``more``, in the order they first asked."""
    entries: list[AskedEntry] = []
    for one in _with_waiting(before):
        at = now if one.ref == ref else one.asked_at
        if one.ref is None:
            if one.kept or ref is None:
                entries.append(AskedEntry(None, asked_at=at))
        elif one.ref not in records.deleted:
            kept = one.kept or one.ref in records.scanned
            if kept or one.ref in records.pending or one.ref == ref:
                entries.append(AskedEntry(one.ref, kept=kept, asked_at=at))
    if ref not in [one.ref for one in entries]:
        kept = ref is None or ref in records.scanned
        entries.append(AskedEntry(ref, kept=kept, asked_at=now))
    fitted, more = _fitted(entries, more)
    # Without room the entry without a ref is judged for it: without what was approved,
    # as a ref without a scan is.
    asked_as = ref if ref in [one.ref for one in fitted] else None
    deleted = tuple(
        one.ref for one in before if one.ref is not None and one.kept and one.ref in records.deleted
    )
    return RefsToJudge(tuple(fitted), asked_as, more, deleted)


def _fitted(entries: Sequence[AskedEntry], more: bool) -> tuple[list[AskedEntry], bool]:
    """``entries`` with at most ``MAX_ASKED_REFS`` refs, and whether there are more
    with a scan. Those without one give way, and the entry without a ref has their
    names."""
    kept = [one for one in entries if one.ref is not None and one.kept]
    others = [one for one in entries if one.ref is not None and not one.kept]
    room = max(MAX_ASKED_REFS - len(kept), 0)
    waiting = others[room:]
    more = more or len(kept) > MAX_ASKED_REFS or len(waiting) > MAX_ASKED_REFS
    listed = {one.ref for one in (*kept[:MAX_ASKED_REFS], *others[:room])}
    nameless = next((one for one in entries if one.ref is None), None)
    if nameless is None and (more or waiting):
        nameless = AskedEntry(None, kept=more)
        entries = [*entries, nameless]
    return [
        replace(one, waiting=tuple(waiting[:MAX_ASKED_REFS])) if one is nameless else one
        for one in entries
        if one is nameless or one.ref in listed
    ], more


def refs_left(
    before: Sequence[AskedEntry], more: bool, records: RefRecords
) -> tuple[list[AskedEntry], bool, tuple[str, ...]]:
    """The refs a re-evaluation judges, whether there are more, and those it leaves
    out because they were deleted. When nothing would be left, all stay."""
    left: list[AskedEntry] = []
    for one in before:
        if one.ref is None:
            waiting = tuple(name for name in one.waiting if name.ref not in records.deleted)
            if one.kept or waiting or not one.waiting:
                left.append(replace(one, waiting=waiting))
        elif one.ref not in records.deleted:
            left.append(replace(one, kept=one.kept or one.ref in records.scanned))
    if not left:
        return [*before], more, ()
    scanned = sum(name.ref in records.scanned for one in left for name in one.waiting)
    kept = sum(one.ref is not None and one.kept for one in left)
    more = more or (scanned > 0 and kept + scanned > MAX_ASKED_REFS)
    deleted = tuple(
        one.ref
        for one in _with_waiting(before)
        if one.ref is not None and one.ref in records.deleted
    )
    return left, more, deleted


def cleared() -> RefsToJudge:
    """An empty list. The commit is judged once without anything approved for a ref,
    until a request comes."""
    return RefsToJudge((AskedEntry(None, kept=False),), None)


def with_results(
    entries: Sequence[AskedEntry],
    states: dict[str | None, str],
    scans: dict[str | None, uuid.UUID | None] | None = None,
) -> list[AskedEntry]:
    """``entries`` with the status of each, and the scan it was judged on when
    ``scans`` has them."""
    return [
        replace(
            one,
            state=states[one.ref],
            scan_id=one.scan_id if scans is None else scans[one.ref],
        )
        for one in entries
    ]


def same_states(before: Collection[AskedEntry], after: Collection[AskedEntry]) -> bool:
    """Whether no ref has another status than was stored. A verdict of before they
    were stored has none to compare."""
    now = {one.ref: one.state for one in after}
    return all(one.state is None or one.state == now.get(one.ref) for one in before)


async def listed_with_others(session: AsyncSession, project_id: uuid.UUID, ref: str | None) -> bool:
    """Whether a verdict in force of the project names ``ref`` next to another ref, so
    that its deletion changes what the commit is judged for."""
    name = full_ref(ref)
    if name is None:
        return False
    row = GateVerdict
    entry: list[dict[str, Any]] = [{"ref": name}]
    waiting: list[dict[str, Any]] = [{"waiting": [entry[0]]}]
    return bool(
        await session.scalar(
            select(
                exists().where(
                    row.project_id == project_id,
                    row.is_head.is_(True),
                    row.asked_refs.is_not(None),
                    or_(row.asked_refs.contains(entry), row.asked_refs.contains(waiting)),
                    func.jsonb_array_length(row.asked_refs) > 1,
                )
            )
        )
    )


__all__ = [
    "RefRecords",
    "RefsToJudge",
    "cleared",
    "listed_with_others",
    "ref_records",
    "refs_left",
    "refs_to_judge",
    "same_states",
    "with_results",
]
