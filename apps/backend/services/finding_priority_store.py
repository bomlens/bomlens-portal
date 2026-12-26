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
* reachability and the fixed version from the snapshot rows of one portal
  scan (:func:`_snapshot_facts`): the newest baseline scan that saw the
  finding (:mod:`services.baseline_scan`), so a scan of another branch does
  not change what the default branch's priorities stand on. For a finding no
  baseline scan saw, the portal's last scan that did
  (``portal_last_seen_scan_id``).
  Reachable when any such row is, unreachable when every one was analysed
  unreachable, unknown otherwise; a fix is available when any row names a
  fixed version and not available when none does. A finding no portal scan
  saw (an upload's) has both unknown;
* under model p2 only (``DEPLOYMENT_RECORDS_ENABLED``, unit 3-14), whether a
  scan of one of the project's current production deployment records saw
  the finding (:func:`services.deployment_records.deployed_finding_ids`).
  The model in force is :func:`current_priority_model`; a row stored under
  the other one counts as changed and is rewritten.

Every row of the pair is computed, open or closed, so a finding a person
reopens has its value at once.

Locks and transactions
----------------------
A recompute holds the pair's judgment lock, the lock the pair's writers
take first (the SARIF ingest, the portal scan save, a verdict write, a
status write, a baseline source switch), and only then takes row locks, on
the changed rows only, in id order. Against those writers it never waits
for a row in the opposite order.

One writer of finding rows does not take the pair lock: deleting a scan
(retention or by hand) sets ``portal_last_seen_scan_id`` to NULL on the
rows it was the last portal scan of (ON DELETE SET NULL), and so locks
those rows with no pair lock at all. A recompute can therefore wait on a
row such a delete holds, or deadlock with it. Both sides are bounded: an
inline recompute waits at most :data:`INLINE_LOCK_TIMEOUT_MS` for a row
and then hands the pair to the task, the task waits at most the workers'
``lock_timeout``, and the delete (``tasks.scan_retention``,
``services.scan_service.delete_scan``) tries once more after a deadlock.

A caller that already holds the lock calls :func:`recompute_in_transaction`
(the portal scan save, a verdict write, a status write) or, on a request
path, :func:`recompute_touched` (the ingest, a baseline source switch), so
the work runs in a savepoint of its transaction and commits with its own;
a failure there rolls back the savepoint only, and the pair goes to the
task once the writer's top-level transaction commits. The task path
(:func:`recompute_pairs`) takes the lock itself with the workers' bounded
wait (``lock_timeout``) and commits each pair on its own, so one busy or
failing pair never holds the others. A pair whose wait runs out is counted
as busy and left to the next trigger or the daily backfill.

An archived project is read-only history: nothing recomputes it, and its
stored values stay as they were. The daily backfill brings a project that
is live again up to date.

Whether a pair's stored tiers are up to date is itself stored
(:mod:`services.priority_debt`): a change that leaves them behind marks the
pair in its own transaction, and a recompute of the whole pair settles it.
A recompute of some rows does not; when the pair owed one already, it asks
the task for the whole pair.

Nothing here runs while ``PRIORITY_STORAGE_ENABLED`` is off
(:func:`core.config.priority_storage_enabled`): :func:`recompute_pair`
returns without reading, the enqueue helpers send nothing, the tasks return.

What a caller must not do: read these columns on the build gate path. A
tier moves with EPSS and the model; a scan-pinned gate verdict must not
(revision 1, D4-2; ``tests/unit/test_judgment_read_sites.py``). The one
reader is a policy's priority threshold (unit 4-23,
``services.gate_checks``); a recompute that moves a tier then asks for the
project's gate verdicts to be computed again.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import structlog
from sqlalchemy import (
    BigInteger,
    ColumnElement,
    String,
    and_,
    cast,
    column,
    event,
    func,
    or_,
    select,
    update,
    values,
)
from sqlalchemy.dialects.postgresql import ARRAY, UUID
from sqlalchemy.orm import Session

from core.config import (
    block_priority_enabled,
    gate_verdicts_enabled,
    priority_storage_enabled,
)
from models import Project, SecurityFinding, VulnerabilityFinding
from models.security_finding_vocab import (
    PRIORITY_MODEL_DEPLOYMENT,
    PRIORITY_SEVERITY_ORDER,
    PRIORITY_TIER_VALUES,
)
from services import priority_debt
from services.finding_priority import (
    EPSS_GROUP_BELOW_THRESHOLD,
    PriorityInputs,
    PriorityResult,
    compute_priority,
)
from services.priority_debt import current_priority_model
from services.vulnerability_ref_resolution import load_vulnerability_inputs

log = structlog.get_logger("services.finding_priority_store")

F = SecurityFinding
VF = VulnerabilityFinding

#: Rows per lock statement and per UPDATE statement.
BATCH_SIZE = 1000

#: How long a recompute inside a writer's transaction waits for one row lock
#: before it gives up and hands the pair to the task. The writer already
#: holds the pair lock, so the only rows it can wait on are held by a
#: session outside the pair's lock order; two seconds keeps the writer's own
#: request short and leaves the work to the task.
INLINE_LOCK_TIMEOUT_MS = 2000

#: The most rows a request-path writer recomputes inline
#: (:func:`recompute_touched`). Measured on PostgreSQL 16 (3-06 report):
#: 10,000 changed rows took 0.80 s under the pair lock, so 1,000 rows add
#: about 0.1 s to the writer's transaction, one write batch. More than that
#: goes to the task, which holds the pair lock in its own short transaction.
INLINE_ROW_LIMIT = 1000

LOCK_NOT_AVAILABLE_SQLSTATE = "55P03"
DEADLOCK_SQLSTATE = "40P01"

#: ``session.info`` key of the recompute requests waiting for the session's
#: top-level transaction to commit (:func:`request_recompute_after_commit`).
_PENDING_KEY = "finding_priority.pending"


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
    """Each finding's snapshot rows of the newest baseline scan that saw it,
    else of the last portal scan that did.

    Three reads instead of one statement: the last portal scan's rows, the
    newest baseline scan's rows, and, only for the findings those two leave
    open, the rows of the earlier baseline scans. In one statement PostgreSQL
    estimates one baseline scan and reads every row of each scan again per
    finding (13 s for 10,000 findings and 60 scans, with the pair's lock held).
    """
    pair = [F.project_id == project_id, F.check_type == check_type]
    if ids is not None:
        pair.append(F.id.in_(ids))
    baseline = priority_debt.baseline_scans(session, project_id, check_type)

    def read(*rows: ColumnElement[bool]) -> dict[uuid.UUID, SnapshotFacts]:
        """Per finding, from the newest baseline scan among ``rows``."""
        newest_first = func.array_position(cast(baseline, ARRAY(UUID(as_uuid=True))), VF.scan_id)
        query = (
            select(
                F.id,
                func.bool_or(VF.reachable.is_(True)),
                func.bool_and(VF.reachable.is_(False)),
                func.bool_or(func.nullif(VF.fixed_version, "").is_not(None)),
            )
            .join(VF, and_(VF.security_finding_id == F.id, *rows))
            .where(*pair)
            .group_by(F.id, VF.scan_id)
            .order_by(F.id, newest_first)
            .distinct(F.id)
        )
        return {
            finding_id: SnapshotFacts(
                reachable=True if reachable else (False if unreachable else None),
                fix_available=bool(fix),
            )
            for finding_id, reachable, unreachable, fix in session.execute(query)
        }

    facts = read(VF.scan_id == F.portal_last_seen_scan_id)
    if not baseline:
        return facts
    newest = read(VF.scan_id == baseline[0])
    facts.update(newest)

    # A finding a baseline scan saw last has that scan's facts already.
    seen_by_others = select(F.id).where(
        *pair,
        or_(F.portal_last_seen_scan_id.is_(None), F.portal_last_seen_scan_id.not_in(baseline)),
    )
    open_ids = [i for i in session.execute(seen_by_others).scalars() if i not in newest]
    if len(baseline) > 1:
        for start in range(0, len(open_ids), BATCH_SIZE):
            batch = open_ids[start : start + BATCH_SIZE]
            facts.update(read(VF.security_finding_id.in_(batch), VF.scan_id.in_(baseline[1:])))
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
    #: The pair still owes a computation of all its rows: this one did some
    #: of them, and another was due before it.
    owes: bool = False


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
    # Before any input is read: a change that commits from here on stays
    # ahead of the revision this computation settles.
    debt = priority_debt.read(session, project_id, check_type)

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
    in_force = current_priority_model()
    deployed: set[uuid.UUID] = set()
    if in_force == PRIORITY_MODEL_DEPLOYMENT:
        from services.deployment_records import deployed_finding_ids

        deployed = deployed_finding_ids(session, project_id, check_type, ids)

    changed: list[tuple[uuid.UUID, StoredPriority]] = []
    tier_moved = False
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
                    deployed_production=finding_id in deployed,
                ),
                model=in_force,
            )
        )
        stored = (tier, key, tuple(reasons) if reasons is not None else None, model)
        if stored != (computed.tier, computed.key, computed.reasons, computed.model):
            changed.append((finding_id, computed))
            tier_moved = tier_moved or tier != computed.tier

    if changed:
        _write(session, project_id, check_type, changed, now=now)
    if ids is None:
        priority_debt.settle(session, project_id, check_type, debt)
    # A gate that waited for this pair has its answer now, moved or not.
    if tier_moved or (ids is None and not debt.settled):
        _request_gate_reevaluation(session, project_id, check_type)
    log.info(
        "finding_priority.recomputed",
        project_id=str(project_id),
        check_type=check_type,
        rows=len(rows),
        changed=len(changed),
    )
    return PairRecompute(
        "recomputed",
        rows=len(rows),
        changed=len(changed),
        owes=ids is not None and not debt.settled,
    )


def _request_gate_reevaluation(session: Session, project_id: uuid.UUID, check_type: str) -> None:
    """A moved tier can move a gate that blocks by priority (unit 4-23): ask
    for the project's open verdicts to be computed again after the commit
    (unit 4-13). Nothing is read or sent unless both settings are on and
    some policy of the gate sets a priority threshold."""
    if not (block_priority_enabled() and gate_verdicts_enabled()):
        return
    from services.check_policy_service import any_priority_threshold
    from services.gate_verdict_triggers import request_reevaluation_after_commit

    if not any_priority_threshold(session, check_type):
        return
    request_reevaluation_after_commit(session, [project_id], cause="priority_recomputed")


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
    the pair marked as owing a computation (in the writer's transaction) and
    handed to the recompute task after the writer commits (the daily backfill
    catches what that misses). ``None`` in that case.
    """
    if not priority_storage_enabled():
        return None
    savepoint = session.begin_nested()
    try:
        # The writer may have restored its own (possibly unbounded) wait
        # after taking the pair lock, and a row outside its write can be held
        # by a session that does not take the pair lock (a scan delete's
        # ON DELETE SET NULL). Bound the row lock wait here; a timeout rolls
        # back this savepoint, and with it this setting.
        previous = session.execute(select(func.current_setting("lock_timeout"))).scalar_one()
        session.execute(
            select(func.set_config("lock_timeout", f"{INLINE_LOCK_TIMEOUT_MS}ms", True))
        )
        result = recompute_pair(session, project_id, check_type, finding_ids=finding_ids)
        session.execute(select(func.set_config("lock_timeout", str(previous), True)))
        savepoint.commit()
    except Exception as exc:  # noqa: BLE001 - the writer's change goes on
        savepoint.rollback()
        log.error(
            "finding_priority.inline_failed",
            project_id=str(project_id),
            check_type=check_type,
            cause=cause,
            error_type=type(exc).__name__,
            busy=_is_busy(exc),
        )
        _defer(session, project_id, check_type, cause=cause)
        return None
    if result.owes:
        request_recompute_after_commit(
            session, project_ids=[project_id], check_types=[check_type], cause=cause
        )
    return result


def _defer(session: Session, project_id: uuid.UUID, check_type: str, *, cause: str) -> None:
    """Leave the pair to the task: marked as owing a computation in the
    writer's transaction, asked for once it commits."""
    priority_debt.inputs_changed(session, [(project_id, check_type)])
    request_recompute_after_commit(
        session, project_ids=[project_id], check_types=[check_type], cause=cause
    )


def recompute_touched(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    finding_ids: Iterable[uuid.UUID],
    *,
    cause: str,
) -> PairRecompute | None:
    """The request-path form of :func:`recompute_in_transaction`: only the
    rows the writer touched, inline.

    The pair goes to the recompute task after the writer commits instead,
    with no inline work, when the pair has no stored value yet (its first
    computation is the whole pair, which is the backfill's work, not a
    request's) or when the writer touched more than
    :data:`INLINE_ROW_LIMIT` rows. ``None`` when nothing ran inline.
    """
    if not priority_storage_enabled():
        return None
    ids = sorted(set(finding_ids))
    if not ids:
        return None
    if len(ids) > INLINE_ROW_LIMIT or not _pair_has_stored_values(session, project_id, check_type):
        _defer(session, project_id, check_type, cause=cause)
        return None
    return recompute_in_transaction(session, project_id, check_type, finding_ids=ids, cause=cause)


def _pair_has_stored_values(session: Session, project_id: uuid.UUID, check_type: str) -> bool:
    return bool(
        session.execute(
            select(
                select(F.id)
                .where(
                    F.project_id == project_id,
                    F.check_type == check_type,
                    F.priority_key.is_not(None),
                )
                .exists()
            )
        ).scalar_one()
    )


def _sqlstate(exc: BaseException) -> str | None:
    return getattr(getattr(exc, "orig", None), "sqlstate", None) or getattr(
        getattr(exc, "orig", None), "pgcode", None
    )


def _is_busy(exc: BaseException) -> bool:
    return _sqlstate(exc) in {LOCK_NOT_AVAILABLE_SQLSTATE, DEADLOCK_SQLSTATE}


def is_deadlock(exc: BaseException) -> bool:
    """A PostgreSQL deadlock (``40P01``). A scan delete's cascade sets
    ``portal_last_seen_scan_id`` to NULL on finding rows without the pair's
    judgment lock, so it can meet a writer that holds that lock and those
    rows in the other order; the database picks one of the two to fail."""
    return _sqlstate(exc) == DEADLOCK_SQLSTATE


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
    #: Pairs not started because the deadline passed, in lock order.
    remaining: list[tuple[uuid.UUID, str]] = field(default_factory=list)

    def as_dict(self) -> dict[str, int]:
        return {
            "pairs": self.pairs,
            "rows": self.rows,
            "changed": self.changed,
            "skipped": self.skipped,
            "busy": self.busy,
            "failed": self.failed,
            "remaining": len(self.remaining),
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
    return sorted(session.execute(query).tuples(), key=pair_order)


def pair_order(pair: tuple[uuid.UUID, str]) -> tuple[str, str]:
    """The order pairs are locked and recomputed in, and the backfill's
    cursor order: project id as text, then gate."""
    return (str(pair[0]), pair[1])


def recompute_pairs(
    pairs: Sequence[tuple[uuid.UUID, str]],
    *,
    cause: str,
    deadline: float | None = None,
) -> RecomputeSummary:
    """Recompute each pair in its own transaction under its judgment lock,
    with the workers' bounded wait. A busy or failing pair is counted and
    left to the next trigger or the daily backfill.

    ``deadline`` (a :func:`time.monotonic` value): no pair but the first
    starts after it;
    the pairs not started are in ``summary.remaining``, in lock order, for
    the caller to send on. A Celery soft time limit is never counted as a
    failing pair: it propagates.
    """
    from celery.exceptions import SoftTimeLimitExceeded

    from core.db import sync_session_scope
    from services.finding_exception_expiry import _worker_lock, is_busy

    summary = RecomputeSummary()
    if not priority_storage_enabled():
        return summary
    ordered = sorted(pairs, key=pair_order)
    for index, (project_id, check_type) in enumerate(ordered):
        # The first pair always runs, so a chain of chunks always moves on.
        if deadline is not None and index > 0 and time.monotonic() >= deadline:
            summary.remaining = ordered[index:]
            break
        try:
            with sync_session_scope() as session:
                _worker_lock(session, project_id, check_type)
                result = recompute_pair(session, project_id, check_type)
                session.commit()
        except SoftTimeLimitExceeded:
            raise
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


def drop_facts_of_ended_scan(session: Session, scan_id: uuid.UUID) -> None:
    """Ask for the priorities again when a scan failed or was cancelled after
    its rows gave them facts. Called in the transaction that writes the ending,
    which the caller commits. A failure here never stops that commit.

    A save still open holds the scan row (the scope triggers read it ``FOR
    SHARE``), so the ending waits for it and sees its rows here."""
    session.flush()  # a failure of the ending itself is the caller's
    try:
        with session.begin_nested():
            pair = priority_debt.pair_of_dropped_baseline(session, scan_id)
            if pair is not None:
                priority_debt.inputs_changed(session, [pair])
    except Exception:  # noqa: BLE001 - see above
        log.warning("finding_priority.ended_scan_failed", scan_id=str(scan_id), exc_info=True)
        return
    if pair is not None:
        request_recompute_after_commit(
            session, project_ids=[pair[0]], check_types=[pair[1]], cause="scan_ended"
        )


def request_recompute_after_commit(
    session: Session,
    *,
    project_ids: Iterable[uuid.UUID] | None = None,
    check_types: Iterable[str] | None = None,
    cause: str,
) -> None:
    """Send the recompute task once ``session``'s top-level transaction
    commits, and only then.

    The request waits in a list kept on the session. A released savepoint
    is not that commit (``after_commit`` fires for a savepoint too, so it is
    told apart by the nested transaction still being open), and a rolled
    back or closed top-level transaction drops the list, so a later,
    unrelated commit on the same session never sends it.
    """
    if not priority_storage_enabled():
        return
    pending: list[dict[str, Any]] | None = session.info.get(_PENDING_KEY)
    if pending is None:
        pending = session.info[_PENDING_KEY] = []
        event.listen(session, "after_commit", _send_pending)
        event.listen(session, "after_rollback", _drop_pending)
        event.listen(session, "after_transaction_end", _drop_on_end)
    pending.append(
        {
            "project_ids": list(project_ids) if project_ids is not None else None,
            "check_types": list(check_types) if check_types is not None else None,
            "cause": cause,
        }
    )


def _send_pending(session: Session) -> None:
    if session.in_nested_transaction():
        return  # a savepoint was released; the transaction goes on
    pending: list[dict[str, Any]] = session.info.get(_PENDING_KEY) or []
    requests = list(pending)
    pending.clear()
    for request in requests:
        request_recompute(**request)


def _drop_pending(session: Session) -> None:
    if session.in_nested_transaction():
        return  # a savepoint rolled back; the transaction goes on
    pending = session.info.get(_PENDING_KEY)
    if pending:
        pending.clear()


def _drop_on_end(session: Session, transaction: Any) -> None:
    # A top-level transaction that ends without a commit (a close, an
    # error during commit) leaves nothing behind for the next one.
    if transaction.parent is None and not transaction.nested:
        pending = session.info.get(_PENDING_KEY)
        if pending:
            pending.clear()


__all__ = [
    "BATCH_SIZE",
    "DEADLOCK_SQLSTATE",
    "INLINE_LOCK_TIMEOUT_MS",
    "INLINE_ROW_LIMIT",
    "PairRecompute",
    "RecomputeSummary",
    "SnapshotFacts",
    "StoredPriority",
    "current_priority_model",
    "decode_priority_key",
    "encode_priority_key",
    "is_deadlock",
    "pair_order",
    "pairs_to_recompute",
    "recompute_in_transaction",
    "recompute_pair",
    "recompute_pairs",
    "recompute_touched",
    "request_recompute",
    "request_recompute_after_commit",
    "stored_priority",
]
