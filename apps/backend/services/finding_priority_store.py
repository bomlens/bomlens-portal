# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Stored finding priorities (stage 3, unit 3-06, D3-1).

The priority of a finding (:mod:`services.finding_priority`, model p1) is
kept on its ``security_findings`` row in five derived columns (migration
0123) and recomputed when an input changes, so a list can page through
findings in priority order on an index (D3-1 measurement, 2026-12-19: 0.24 ms
a page against 45 to 79 ms computed at query time on 10,000 open findings).

What is stored
--------------
The service-independent base tier: exposure and environment ``unknown``
(revision 1 of the stage 3 plan). A service's tier is computed when it is
read, from the stored reason codes. The row holds:

* ``priority_tier``: the tier;
* ``priority_key``: one BIGINT that orders findings across tiers, ascending
  (:func:`encode_priority_key`);
* ``priority_reasons``: the reason codes, in rule order;
* ``priority_model``: the model version;
* ``priority_computed_at``: when this row's stored value last changed. A
  recompute that finds the same value writes nothing, not even this.

The inputs, per finding of one ``(project_id, check_type)`` pair:

* severity and ``secret_category`` from the row;
* KEV and EPSS from :func:`services.vulnerability_ref_resolution.
  load_vulnerability_inputs`: a CVE ref reads the KEV list and the
  catalogue, an alias (GHSA, distribution ids) or an empty ref is unknown;
* reachability and the fixed version from the snapshot rows of the
  portal's last scan that saw the finding (``portal_last_seen_scan_id``).
  Reachable when any such row is, unreachable when every one was analysed
  unreachable, unknown otherwise; a fix is available when any row names a
  fixed version and not available when none does. A finding no portal scan
  saw (an upload's) has both unknown.

Every row of the pair is computed, open or closed, so a finding a person
reopens has its value at once.

Locks and transactions
----------------------
A recompute holds the pair's judgment lock, the lock every writer of the
pair takes first (the SARIF ingest, the portal scan save, a verdict write),
and only then takes row locks, on the changed rows only, in id order. So it
never waits for a row in the opposite order to another writer. A caller that
already holds the lock (the ingest, the scan save, a verdict write) calls
:func:`recompute_pair` inside its transaction and commits with its own work;
the task path (:func:`recompute_pairs`) takes the lock itself with the
workers' bounded wait (``lock_timeout``) and commits each pair on its own,
so one busy or failing pair never holds the others. A pair whose wait runs
out is counted as busy and left to the next trigger or the daily backfill.

An archived project is read-only history: nothing recomputes it, and its
stored values stay as they were. The daily backfill brings a project that
is live again up to date.

Nothing here runs while ``PRIORITY_STORAGE_ENABLED`` is off
(:func:`core.config.priority_storage_enabled`): :func:`recompute_pair`
returns without reading, the enqueue helpers send nothing, the tasks return.

What a caller must not do: read these columns on the build gate path. A
tier moves with EPSS and the model; a scan-pinned gate verdict must not
(revision 1, D4-2; ``tests/unit/test_judgment_read_sites.py``).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import structlog
from sqlalchemy import (
    BigInteger,
    String,
    and_,
    cast,
    column,
    event,
    func,
    select,
    update,
    values,
)
from sqlalchemy.dialects.postgresql import ARRAY, UUID
from sqlalchemy.orm import Session

from core.config import priority_storage_enabled
from models import Project, SecurityFinding, VulnerabilityFinding
from models.security_finding_vocab import (
    PRIORITY_SEVERITY_ORDER,
    PRIORITY_TIER_VALUES,
)
from services.finding_priority import (
    EPSS_GROUP_BELOW_THRESHOLD,
    PriorityInputs,
    PriorityResult,
    compute_priority,
)
from services.vulnerability_ref_resolution import load_vulnerability_inputs

log = structlog.get_logger("services.finding_priority_store")

F = SecurityFinding
VF = VulnerabilityFinding

#: Rows per lock statement and per UPDATE statement.
BATCH_SIZE = 1000

# ---------------------------------------------------------------------------
# The key
# ---------------------------------------------------------------------------
#
# ``priority_key`` packs the tier and the in-tier sort key of
# :class:`services.finding_priority.PriorityResult` into one non-negative
# integer whose ascending order is the order of the tuple
# ``(tier position, *sort_key)``. Bit layout, most significant first:
#
#   bits 26-27  tier position in PRIORITY_TIER_VALUES (0 urgent .. 3 low)
#   bit  25     KEV (0 listed, 1 not or unknown)
#   bits 22-24  severity position in PRIORITY_SEVERITY_ORDER (0 critical .. 5 info)
#   bits 20-21  EPSS group (0 at or above the threshold, 1 missing, 2 below)
#   bits  0-19  EPSS score, highest first: 1,000,000 minus the score in
#               millionths (0 for a score of 1.0, 1,000,000 for 0 or none)
#
# 28 bits in all; the column is BIGINT so a later model can widen a field.
# A list appends ``first_seen_at`` and ``id`` as the last tie-breaks.

_SCORE_BITS = 20
_SCORE_MAX = 1_000_000  # < 2**20
_GROUP_SHIFT = _SCORE_BITS
_SEVERITY_SHIFT = _GROUP_SHIFT + 2
_KEV_SHIFT = _SEVERITY_SHIFT + 3
_TIER_SHIFT = _KEV_SHIFT + 1


def encode_priority_key(result: PriorityResult) -> int:
    """The stored ``priority_key`` of one result (layout above)."""
    kev, severity, group, negative_score = result.sort_key
    tier = PRIORITY_TIER_VALUES.index(result.tier)
    score = _SCORE_MAX + negative_score
    if not (
        0 <= tier < 4
        and kev in (0, 1)
        and 0 <= severity < len(PRIORITY_SEVERITY_ORDER) <= 8
        and 0 <= group <= EPSS_GROUP_BELOW_THRESHOLD < 4
        and 0 <= score <= _SCORE_MAX
    ):
        raise ValueError(f"sort key out of range: {result.tier} {result.sort_key}")
    return (
        (tier << _TIER_SHIFT)
        | (kev << _KEV_SHIFT)
        | (severity << _SEVERITY_SHIFT)
        | (group << _GROUP_SHIFT)
        | score
    )


def decode_priority_key(key: int) -> tuple[int, int, int, int, int]:
    """``(tier position, *sort_key)`` of a stored key; the inverse of
    :func:`encode_priority_key`."""
    return (
        (key >> _TIER_SHIFT) & 0b11,
        (key >> _KEV_SHIFT) & 0b1,
        (key >> _SEVERITY_SHIFT) & 0b111,
        (key >> _GROUP_SHIFT) & 0b11,
        (key & ((1 << _SCORE_BITS) - 1)) - _SCORE_MAX,
    )


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SnapshotFacts:
    """What the portal's last scan of a finding says about it."""

    reachable: bool | None
    fix_available: bool


def _snapshot_facts(
    session: Session, project_id: uuid.UUID, check_type: str, ids: Sequence[uuid.UUID] | None
) -> dict[uuid.UUID, SnapshotFacts]:
    """One statement: the snapshot rows of each finding's last portal scan."""
    any_reachable = func.bool_or(VF.reachable.is_(True))
    all_unreachable = func.bool_and(VF.reachable.is_(False))
    any_fix = func.bool_or(func.nullif(VF.fixed_version, "").is_not(None))
    query = (
        select(F.id, any_reachable, all_unreachable, any_fix)
        .join(VF, and_(VF.security_finding_id == F.id, VF.scan_id == F.portal_last_seen_scan_id))
        .where(F.project_id == project_id, F.check_type == check_type)
        .group_by(F.id)
    )
    if ids is not None:
        query = query.where(F.id.in_(ids))
    facts: dict[uuid.UUID, SnapshotFacts] = {}
    for finding_id, reachable, unreachable, fix in session.execute(query):
        facts[finding_id] = SnapshotFacts(
            reachable=True if reachable else (False if unreachable else None),
            fix_available=bool(fix),
        )
    return facts


def _float(value: Any) -> float | None:
    return None if value is None else float(value)


# ---------------------------------------------------------------------------
# Recompute
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StoredPriority:
    tier: str
    key: int
    reasons: tuple[str, ...]
    model: str


def stored_priority(result: PriorityResult) -> StoredPriority:
    return StoredPriority(
        tier=result.tier,
        key=encode_priority_key(result),
        reasons=result.reasons,
        model=result.model,
    )


@dataclass(frozen=True)
class PairRecompute:
    """What one recompute of a pair did."""

    #: ``recomputed``, or why nothing was read: ``disabled``, ``archived``
    #: (or the project is gone), ``no_rows`` (an empty id list).
    status: str
    rows: int = 0
    changed: int = 0


def recompute_pair(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    *,
    finding_ids: Sequence[uuid.UUID] | None = None,
    now: datetime | None = None,
) -> PairRecompute:
    """Recompute and store the priority of the pair's rows.

    The caller holds the pair's judgment lock and commits. ``finding_ids``
    narrows it to those rows of the pair; an empty list does nothing (it
    never widens to the pair). Rows whose stored value is the computed one
    are not written; the changed rows are locked in id order first. Writes
    the ``priority_*`` columns only: no person-owned column, no
    ``verdict_changed_at``, and ``updated_at`` is kept.
    """
    if not priority_storage_enabled():
        return PairRecompute("disabled")
    if finding_ids is not None and not finding_ids:
        return PairRecompute("no_rows")
    archived = session.execute(
        select(Project.archived_at.is_not(None)).where(Project.id == project_id)
    ).scalar_one_or_none()
    if archived is None or archived:
        return PairRecompute("archived")
    ids = sorted(set(finding_ids)) if finding_ids is not None else None

    query = (
        select(
            F.id,
            cast(F.severity, String),
            F.secret_category,
            F.vulnerability_ref,
            F.priority_tier,
            F.priority_key,
            F.priority_reasons,
            F.priority_model,
        )
        .where(F.project_id == project_id, F.check_type == check_type)
        .order_by(F.id)
    )
    if ids is not None:
        query = query.where(F.id.in_(ids))
    rows = session.execute(query).all()
    if not rows:
        return PairRecompute("recomputed")
    vulnerability = load_vulnerability_inputs(session, {row[3] for row in rows})
    snapshot = _snapshot_facts(session, project_id, check_type, ids)

    changed: list[tuple[uuid.UUID, StoredPriority]] = []
    for finding_id, severity, secret, ref, tier, key, reasons, model in rows:
        v = vulnerability[ref]
        facts = snapshot.get(finding_id)
        score, percentile = _float(v.epss_score), _float(v.epss_percentile)
        if score is None or percentile is None:
            score = percentile = None
        computed = stored_priority(
            compute_priority(
                PriorityInputs(
                    check_type=check_type,
                    severity=severity,
                    epss_score=score,
                    epss_percentile=percentile,
                    kev=v.kev,
                    secret=bool(secret),
                    reachable=facts.reachable if facts else None,
                    fix_available=facts.fix_available if facts else None,
                )
            )
        )
        stored = (tier, key, tuple(reasons) if reasons is not None else None, model)
        if stored != (computed.tier, computed.key, computed.reasons, computed.model):
            changed.append((finding_id, computed))

    if changed:
        _write(session, project_id, check_type, changed, now=now)
    log.info(
        "finding_priority.recomputed",
        project_id=str(project_id),
        check_type=check_type,
        rows=len(rows),
        changed=len(changed),
    )
    return PairRecompute("recomputed", rows=len(rows), changed=len(changed))


def _write(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    changed: list[tuple[uuid.UUID, StoredPriority]],
    *,
    now: datetime | None,
) -> None:
    """Lock the changed rows in id order, then write their priority columns."""
    moment: Any = now if now is not None else func.now()
    for start in range(0, len(changed), BATCH_SIZE):
        batch = changed[start : start + BATCH_SIZE]
        session.execute(
            select(F.id)
            .where(F.id.in_([finding_id for finding_id, _ in batch]))
            .order_by(F.id)
            .with_for_update()
        ).all()
        computed = values(
            column("id", UUID(as_uuid=True)),
            column("tier", String),
            column("key", BigInteger),
            column("reasons", ARRAY(String)),
            column("model", String),
            name="computed",
        ).data([(finding_id, p.tier, p.key, list(p.reasons), p.model) for finding_id, p in batch])
        session.execute(
            update(F)
            .where(
                F.id == computed.c.id,
                F.project_id == project_id,
                F.check_type == check_type,
            )
            .values(
                priority_tier=computed.c.tier,
                priority_key=computed.c.key,
                priority_reasons=cast(computed.c.reasons, ARRAY(String(32))),
                priority_model=computed.c.model,
                priority_computed_at=moment,
                # Derived columns: the row's own change time stays put
                # (the model's onupdate would move it otherwise).
                updated_at=F.updated_at,
            )
            .execution_options(synchronize_session=False)
        )


def recompute_in_transaction(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    *,
    finding_ids: Sequence[uuid.UUID] | None = None,
    cause: str,
) -> PairRecompute | None:
    """:func:`recompute_pair` for a writer that holds the pair's judgment
    lock (the ingest, the scan save, a verdict write), inside a savepoint.

    The writer's own change must not fail because its priority could not be
    stored: on any error the savepoint is rolled back, the error logged, and
    the pair handed to the recompute task after the writer commits (the
    daily backfill catches what that misses). ``None`` in that case.
    """
    if not priority_storage_enabled():
        return None
    savepoint = session.begin_nested()
    try:
        result = recompute_pair(session, project_id, check_type, finding_ids=finding_ids)
        savepoint.commit()
        return result
    except Exception as exc:  # noqa: BLE001 - the writer's change goes on
        savepoint.rollback()
        log.error(
            "finding_priority.inline_failed",
            project_id=str(project_id),
            check_type=check_type,
            cause=cause,
            error_type=type(exc).__name__,
        )
        request_recompute_after_commit(
            session, project_ids=[project_id], check_types=[check_type], cause=cause
        )
        return None


# ---------------------------------------------------------------------------
# The task path
# ---------------------------------------------------------------------------


@dataclass
class RecomputeSummary:
    pairs: int = 0
    rows: int = 0
    changed: int = 0
    skipped: int = 0
    busy: int = 0
    failed: int = 0
    busy_pairs: list[tuple[uuid.UUID, str]] = field(default_factory=list)

    def as_dict(self) -> dict[str, int]:
        return {
            "pairs": self.pairs,
            "rows": self.rows,
            "changed": self.changed,
            "skipped": self.skipped,
            "busy": self.busy,
            "failed": self.failed,
        }


def pairs_to_recompute(
    session: Session,
    *,
    project_ids: Iterable[uuid.UUID] | None = None,
    check_types: Iterable[str] | None = None,
    naming_a_vulnerability: bool = False,
) -> list[tuple[uuid.UUID, str]]:
    """The pairs of live projects with findings, in lock order (project id,
    then gate). ``naming_a_vulnerability`` keeps the pairs with a finding
    that names a vulnerability (the ones a KEV or EPSS change can move)."""
    query = (
        select(F.project_id, F.check_type)
        .join(Project, Project.id == F.project_id)
        .where(Project.archived_at.is_(None))
        .distinct()
    )
    if project_ids is not None:
        query = query.where(F.project_id.in_(list(project_ids)))
    if check_types is not None:
        query = query.where(F.check_type.in_(list(check_types)))
    if naming_a_vulnerability:
        query = query.where(F.vulnerability_ref.is_not(None))
    return sorted(session.execute(query).tuples(), key=lambda p: (str(p[0]), p[1]))


def recompute_pairs(pairs: Sequence[tuple[uuid.UUID, str]], *, cause: str) -> RecomputeSummary:
    """Recompute each pair in its own transaction under its judgment lock,
    with the workers' bounded wait. A busy or failing pair is counted and
    left to the next trigger or the daily backfill."""
    from core.db import sync_session_scope
    from services.finding_exception_expiry import _worker_lock, is_busy

    summary = RecomputeSummary()
    if not priority_storage_enabled():
        return summary
    for project_id, check_type in sorted(pairs, key=lambda p: (str(p[0]), p[1])):
        try:
            with sync_session_scope() as session:
                _worker_lock(session, project_id, check_type)
                result = recompute_pair(session, project_id, check_type)
                session.commit()
        except Exception as exc:  # noqa: BLE001 - one pair must not stop the rest
            if is_busy(exc):
                summary.busy += 1
                summary.busy_pairs.append((project_id, check_type))
                log.warning(
                    "finding_priority.recompute.busy",
                    project_id=str(project_id),
                    check_type=check_type,
                    cause=cause,
                )
                continue
            summary.failed += 1
            log.error(
                "finding_priority.recompute.failed",
                project_id=str(project_id),
                check_type=check_type,
                cause=cause,
                error_type=type(exc).__name__,
            )
            continue
        if result.status != "recomputed":
            summary.skipped += 1
            continue
        summary.pairs += 1
        summary.rows += result.rows
        summary.changed += result.changed
    log.info("finding_priority.recompute.done", cause=cause, **summary.as_dict())
    return summary


def request_recompute(
    *,
    project_ids: Iterable[uuid.UUID] | None = None,
    check_types: Iterable[str] | None = None,
    naming_a_vulnerability: bool = False,
    cause: str,
) -> None:
    """Send the recompute task now. Nothing while the setting is off. Never
    raises: a broker that is down leaves the pairs to the daily backfill."""
    if not priority_storage_enabled():
        return
    try:
        from tasks.finding_priority import enqueue_recompute

        enqueue_recompute(
            project_ids=sorted(str(p) for p in project_ids) if project_ids is not None else None,
            check_types=sorted(check_types) if check_types is not None else None,
            naming_a_vulnerability=naming_a_vulnerability,
            cause=cause,
        )
    except Exception:  # noqa: BLE001 - the daily backfill catches up
        log.warning("finding_priority.enqueue_failed", cause=cause, exc_info=True)


def request_recompute_after_commit(
    session: Session,
    *,
    project_ids: Iterable[uuid.UUID] | None = None,
    check_types: Iterable[str] | None = None,
    cause: str,
) -> None:
    """Send the recompute task once ``session``'s transaction commits, and
    only then (a rolled back change needs none)."""
    if not priority_storage_enabled():
        return
    projects = list(project_ids) if project_ids is not None else None
    gates = list(check_types) if check_types is not None else None

    def send(_session: Session) -> None:
        request_recompute(project_ids=projects, check_types=gates, cause=cause)

    event.listen(session, "after_commit", send, once=True)


__all__ = [
    "BATCH_SIZE",
    "PairRecompute",
    "RecomputeSummary",
    "SnapshotFacts",
    "StoredPriority",
    "decode_priority_key",
    "encode_priority_key",
    "pairs_to_recompute",
    "recompute_in_transaction",
    "recompute_pair",
    "recompute_pairs",
    "request_recompute",
    "request_recompute_after_commit",
    "stored_priority",
]
