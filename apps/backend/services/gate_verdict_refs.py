# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which refs a commit is judged for (``gate_verdicts.asked_refs``).

A commit has one status and can be asked for as several refs. A verdict names each
of them, and the next one takes them over:

* a ref with a succeeded scan of the commit (:func:`services.source_match.evidence_key`)
  that the code host did not say was deleted since is *kept*;
* any other is judged for the request that names it, and the next request leaves it
  out unless it has such a scan by then;
* one that was deleted is left out of the next verdict, also of a re-evaluation;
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

from models import Scan
from models.gate_verdict import MAX_ASKED_REFS, GateVerdict
from models.source_match import SourceMatchDeletedRef
from services.gate_verdict_service import AskedEntry, full_ref, ref_key
from services.source_match import evidence_key, scan_ref_of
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
    #: The refs deleted since their last scan of the commit, or without one.
    deleted: frozenset[str] = frozenset()


async def ref_records(
    session: AsyncSession, project_id: uuid.UUID, commit_sha: str, refs: Iterable[str | None]
) -> RefRecords:
    """:class:`RefRecords` of ``refs``, full names."""
    keys = {ref: _key(ref) for ref in refs if ref is not None}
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
    # As ``services.source_match_decisions.refuse_deleted_ref``: a ref made again
    # under the name counts from its first scan on.
    deleted = {
        ref
        for ref, key in keys.items()
        if key in deletions and (key not in newest or deletions[key] >= newest[key])
    }
    return RefRecords(
        scanned=frozenset(ref for ref, key in keys.items() if key in newest and ref not in deleted),
        deleted=frozenset(deleted),
    )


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
    before: Sequence[AskedEntry], more: bool, ref: str | None, records: RefRecords
) -> RefsToJudge:
    """The refs of the verdict that ``ref`` asks for, after one with ``before`` and
    ``more``, in the order they first asked."""
    entries = [
        AskedEntry(one.ref)
        for one in before
        if (
            one.kept
            if one.ref is None
            else one.ref not in records.deleted and (one.kept or one.ref in records.scanned)
        )
    ]
    deleted = _deleted(before, records)
    listed = [one.ref for one in entries]
    if ref in listed:
        return RefsToJudge(tuple(entries), ref, more, deleted)
    kept = ref is None or ref in records.scanned
    if ref is not None and sum(one is not None for one in listed) >= MAX_ASKED_REFS:
        # The entry without a ref stands for it: for a further ref of the commit from
        # now on, for any other in this verdict alone. Both are judged alike, without
        # what was approved.
        more, ref = more or kept, None
        if None in listed:
            return RefsToJudge(tuple(entries), ref, more, deleted)
    entries.append(AskedEntry(ref, kept=kept))
    return RefsToJudge(tuple(entries), ref, more, deleted)


def refs_left(
    before: Sequence[AskedEntry], records: RefRecords
) -> tuple[list[AskedEntry], tuple[str, ...]]:
    """The refs a re-evaluation judges, and those it leaves out because they were
    deleted. When nothing would be left, all stay."""
    left = [one for one in before if one.ref not in records.deleted]
    return (left, _deleted(before, records)) if left else ([*before], ())


def _deleted(before: Sequence[AskedEntry], records: RefRecords) -> tuple[str, ...]:
    return tuple(
        one.ref for one in before if one.ref is not None and one.kept and one.ref in records.deleted
    )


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
    return bool(
        await session.scalar(
            select(
                exists().where(
                    row.project_id == project_id,
                    row.is_head.is_(True),
                    row.asked_refs.is_not(None),
                    row.asked_refs.contains(entry),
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
