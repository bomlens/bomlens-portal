# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Whether the stored priority tiers of a ``(project, gate)`` pair are up to
date (stage 4, unit 4-23).

A gate with a priority threshold trusts a stored tier, so a tier an input
moved away from must not be read as one. The pair's row in
``security_check_judgment_states`` (migration 0139) says so:

* ``priority_inputs_revision`` goes up in the transaction of every change
  that can move a tier and does not store the new one itself
  (:func:`inputs_changed` and the functions built on it);
* ``priority_settled_revision`` is the revision the last computation of the
  whole pair started from, ``priority_settled_model`` the model it used
  (:func:`settle`).

The pair is settled while the two revisions and the model in force agree. No
row, a NULL, another revision or another model means it owes a computation,
and :func:`current_tier` reads every tier of it as NULL. So an installation
that never computed one, or that upgraded, owes one until the first.

Races. A computation reads the revision before any input and stores that
one, so a change that commits while it runs leaves the pair owing. The change
is an upsert: against a computation that is writing the pair's first row it
waits for the commit and raises the revision after it.

While ``PRIORITY_STORAGE_ENABLED`` is off no tier is stored, and a change
still raises the revision of a pair that was settled (an UPDATE; no row is
made, and one that owes already is not written again). That is what tells old
tiers from current ones after the setting is turned on again. No computation
runs then, so nothing can be missed for a pair with no settled row.

What clears it: a computation of the whole pair, from the task a change
requests, from the catch-up beat (``tasks.finding_priority``, every five
minutes while ``BLOCK_PRIORITY_ENABLED`` is on, :func:`owed_pairs`) or from
the daily pass. None of them runs while the worker is down, so the gate waits
until it is back; what bounds a build is the CI step's own wait. A
computation that fails or finds the pair busy leaves it owing.

Lock order: finding rows first, this row last. A computation and a scan
delete take them in that order, so every writer of the pair does: call these
after the transaction's last write to a finding row, and after its audit rows
(their foreign key waits for a move of the group, which marks pairs too).
One writer inserts the row first, the save that gives a new pair its verdict
layer (``services.sca_verdict_new_pair``): no finding of that pair names a
portal scan yet, so no delete can hold one.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import (
    ColumnElement,
    String,
    and_,
    any_,
    case,
    func,
    literal,
    or_,
    select,
    true,
    tuple_,
    update,
)
from sqlalchemy.dialects.postgresql import ARRAY, insert
from sqlalchemy.orm import Session

from core.config import deployment_priority_enabled, priority_storage_enabled
from models import Project, SecurityCheckJudgmentState, SecurityFinding
from models.security_check_vocab import CHECK_TYPE_VALUES
from models.security_finding_vocab import (
    PRIORITY_EPSS_PERCENTILE_THRESHOLD,
    PRIORITY_MODEL_DEPLOYMENT,
    PRIORITY_MODEL_VERSION,
)

J = SecurityCheckJudgmentState
F = SecurityFinding

#: Pairs per upsert statement.
_BATCH = 1000

Pair = tuple[uuid.UUID, str]


def current_priority_model() -> str:
    """The model every priority is computed with now: ``p2`` while
    ``DEPLOYMENT_RECORDS_ENABLED`` and ``SERVICES_ENABLED`` are both on (unit
    3-14), ``p1`` otherwise.

    A stored value of the other model is recomputed by the next trigger of
    its pair or the daily backfill; until then a reader shows its stored
    tier and computes no service tier from it (``services.
    finding_priority_read.for_service``), and a priority threshold does not
    judge by it (:func:`current_tier`).
    """
    return PRIORITY_MODEL_DEPLOYMENT if deployment_priority_enabled() else PRIORITY_MODEL_VERSION


# ---------------------------------------------------------------------------
# Read
# ---------------------------------------------------------------------------


def _same_revision() -> ColumnElement[bool]:
    return J.priority_settled_revision == J.priority_inputs_revision


def current_tier(finding: Any, project_id: uuid.UUID) -> ColumnElement[Any]:
    """``finding.priority_tier`` of a finding (or an alias of it) of
    ``project_id``, NULL while its pair owes a computation. One expression, so
    a counting statement reads the tiers and the debt in one snapshot."""
    settled = select(J.check_type).where(
        J.project_id == project_id,
        _same_revision(),
        J.priority_settled_model == current_priority_model(),
    )
    return case((finding.check_type.in_(settled), finding.priority_tier), else_=None)


@dataclass(frozen=True)
class Debt:
    """The pair's row as a computation found it before it read any input."""

    revision: int
    settled: bool


def read(session: Session, project_id: uuid.UUID, check_type: str) -> Debt:
    row = session.execute(
        select(
            J.priority_inputs_revision, J.priority_settled_revision, J.priority_settled_model
        ).where(J.project_id == project_id, J.check_type == check_type)
    ).one_or_none()
    if row is None:
        return Debt(revision=0, settled=False)
    return Debt(row[0], settled=row[1] == row[0] and row[2] == current_priority_model())


def owed_pairs(session: Session, limit: int) -> list[Pair]:
    """The pairs of live projects with findings that owe a computation, the
    one :func:`attempted` longest ago first and one never tried before it.
    A pair with no state row owes one as well."""
    gates = func.unnest(literal(sorted(CHECK_TYPE_VALUES), ARRAY(String)))
    gate = gates.table_valued("check_type", name="gate").render_derived()
    has_findings = (
        select(F.id).where(F.project_id == Project.id, F.check_type == gate.c.check_type).exists()
    )
    query = (
        select(Project.id, gate.c.check_type)
        .select_from(Project)
        .join(gate, true())
        .outerjoin(J, and_(J.project_id == Project.id, J.check_type == gate.c.check_type))
        .where(
            Project.archived_at.is_(None),
            or_(
                J.priority_settled_revision.is_distinct_from(J.priority_inputs_revision),
                J.priority_settled_model.is_distinct_from(current_priority_model()),
            ),
            has_findings,
        )
        .order_by(
            J.priority_attempted_at.asc().nulls_first(),
            J.updated_at.asc().nulls_first(),
            Project.id,
            gate.c.check_type,
        )
        .limit(limit)
    )
    return [(row[0], row[1]) for row in session.execute(query)]


# ---------------------------------------------------------------------------
# Write
# ---------------------------------------------------------------------------


def attempted(session: Session, project_id: uuid.UUID, check_type: str) -> None:
    """The catch-up is about to compute the pair. Committed before it starts,
    so a computation that fails, or takes the worker with it, still leaves
    the pair behind the others."""
    session.execute(
        insert(J)
        .values(project_id=project_id, check_type=check_type, priority_attempted_at=func.now())
        .on_conflict_do_update(
            index_elements=[J.project_id, J.check_type],
            set_={"priority_attempted_at": func.now()},
        )
    )


def settle(session: Session, project_id: uuid.UUID, check_type: str, debt: Debt) -> None:
    """Record that every tier of the pair was computed from the inputs of
    ``debt.revision``. A revision raised since then stays ahead of it."""
    if debt.settled:
        return
    done = {
        "priority_settled_revision": debt.revision,
        "priority_settled_model": current_priority_model(),
    }
    session.execute(
        insert(J)
        .values(project_id=project_id, check_type=check_type, **done)
        .on_conflict_do_update(
            index_elements=[J.project_id, J.check_type], set_={**done, "updated_at": func.now()}
        )
    )


def _unsettle(session: Session, *where: ColumnElement[bool]) -> None:
    """The form while stored priorities are off: settled rows only."""
    session.execute(
        update(J)
        .where(_same_revision(), *where)
        .values(priority_inputs_revision=J.priority_inputs_revision + 1)
        .execution_options(synchronize_session=False)
    )


def inputs_changed(session: Session, pairs: Collection[Pair]) -> None:
    """Make each pair owe a computation, in the caller's transaction."""
    ordered = sorted(set(pairs), key=lambda pair: (str(pair[0]), pair[1]))
    if not ordered:
        return
    if not priority_storage_enabled():
        _unsettle(session, tuple_(J.project_id, J.check_type).in_(ordered))
        return
    for start in range(0, len(ordered), _BATCH):
        session.execute(
            insert(J)
            .values(
                [
                    {"project_id": p, "check_type": c, "priority_inputs_revision": 1}
                    for p, c in ordered[start : start + _BATCH]
                ]
            )
            .on_conflict_do_update(
                index_elements=[J.project_id, J.check_type],
                set_={
                    "priority_inputs_revision": J.priority_inputs_revision + 1,
                    "updated_at": func.now(),
                },
            )
        )


def _pairs(session: Session, *where: ColumnElement[bool]) -> list[Pair]:
    query = select(F.project_id, F.check_type).where(*where).distinct()
    return [(row[0], row[1]) for row in session.execute(query)]


def project_inputs_changed(session: Session, project_ids: Iterable[uuid.UUID]) -> None:
    """Every pair with findings of these projects."""
    ids = sorted(set(project_ids))
    if not ids:
        return
    if not priority_storage_enabled():
        _unsettle(session, J.project_id.in_(ids))
        return
    inputs_changed(session, _pairs(session, F.project_id.in_(ids)))


def deployment_inputs_changed(session: Session, project_ids: Iterable[uuid.UUID]) -> None:
    """What the production deployment records of these projects name changed
    (unit 3-14). Only model p2 reads them, so under p1 only tiers computed
    with p2 are marked, for when it is in force again."""
    if deployment_priority_enabled():
        project_inputs_changed(session, project_ids)
    elif ids := sorted(set(project_ids)):
        _unsettle(
            session,
            J.project_id.in_(ids),
            J.priority_settled_model == PRIORITY_MODEL_DEPLOYMENT,
        )


def pairs_read_from(session: Session, scan_ids: Sequence[uuid.UUID]) -> list[Pair]:
    """The pairs whose findings take their reachability and fixed version
    from one of these scans (the last portal scan that saw them). Read before
    a scan is deleted: its foreign key empties the reference."""
    if not scan_ids:
        return []
    return _pairs(session, F.portal_last_seen_scan_id.in_(list(scan_ids)))


def vulnerabilities_changed(session: Session, cve_ids: Collection[str]) -> None:
    """The pairs with a finding naming one of these CVE ids, compared as
    ``services.vulnerability_ref_resolution`` reads a reference. While stored
    priorities are off, every settled pair."""
    if not cve_ids:
        return
    if not priority_storage_enabled():
        _unsettle(session)
        return
    named = func.upper(func.btrim(F.vulnerability_ref))
    wanted = literal(sorted({c.upper() for c in cve_ids}), ARRAY(String))
    inputs_changed(session, _pairs(session, named == any_(wanted)))


def epss_tier_input(percentile: Any) -> bool:
    """What a tier reads of an EPSS record: whether its percentile is at or
    above the threshold. The score itself only orders findings in a tier."""
    return percentile is not None and float(percentile) >= PRIORITY_EPSS_PERCENTILE_THRESHOLD


__all__ = [
    "Debt",
    "attempted",
    "current_priority_model",
    "current_tier",
    "deployment_inputs_changed",
    "epss_tier_input",
    "inputs_changed",
    "owed_pairs",
    "pairs_read_from",
    "project_inputs_changed",
    "read",
    "settle",
    "vulnerabilities_changed",
]
