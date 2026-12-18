# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The daily consistency check of the SCA verdict layers (stage 2b-10d).

Plan 4.3: the truth of a pair's verdict is in one place, the snapshot rows
before its cutover and the finding layer after, and the cutover, the reverse
sync (:mod:`services.sca_verdict_reverse_sync`) and live judgment keep it so.
This check counts, per pair ``(project, gate)`` of a package gate, the states
that say they did not. It reads and writes nothing in the database; the task
(:mod:`tasks.sca_verdict_consistency`) keeps its last result in Redis, where
the admin status (``GET /v1/admin/sca-verdict-cutover``) and the metric
``bomlens_portal_sca_verdict_consistency_defects`` read it.

The kinds (:data:`DEFECT_KINDS`), each zero on a healthy installation:

* ``unlinked_rows``: snapshot rows of a cut-over pair that link to no
  identity row. A cut-over pair never commits one (plan 4.3); one is a
  verdict nobody can read or write (2b-09a decision 3).
* ``identity_verdict_not_cut_over``: identity rows of a pair not cut over
  (never cut over, or moved back) that hold a person's verdict: a column only
  the cutover and the verdict accessor write (``verdict_status``,
  ``analysis_state``, ``analysis_source``, ``vex_origin``,
  ``committed_due_on``), or, on a row only the portal observes, any verdict,
  assignment or lifecycle (:func:`services.sca_verdict.carries_judgment`). The
  snapshot rows are the truth of such a pair; a second copy would win at the
  next cutover.
* ``open_conflicts``: package rule 2 merge conflicts of the pair still open
  (unit 2b-03): two decided identity rows the fingerprint recompute could not
  merge. Counted per pair from the recompute's audit rows, as its ``--check``
  counts them in total.
* ``old_kind_pending_approvals``: requests still waiting on a snapshot row of
  a cut-over pair (unit 2b-10b moves every one to the identity row at the
  cutover).
* ``unjudged_scans``: succeeded baseline scans of a cut-over pair the portal
  judges, with a unit target, completed after the cutover and more than
  :data:`JUDGMENT_GRACE` ago, whose run does not carry the portal's unit:
  live judgment never ran on them (it failed and rolled back, or the link
  that must come first ran out of retries, 2b-09a note N5). None while the
  finding workflow is off: live judgment does not run then.
* ``untargeted_rows``: identity rows the current run of an active portal unit
  shows that have no ``present`` (or ``held``) target in the unit: the
  judgment of that run did not land for them (a rematch skipped as
  ``hold_already_decided``, a failure).

A pair moved back by the reverse sync is counted as any pair not cut over:
nothing is stored per pair, so there is no baseline to reset.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final

import redis as _redis
import structlog
from sqlalchemy import String, and_, cast, func, not_, or_, select, true
from sqlalchemy.orm import Session

from core.config import redis_url, security_finding_states_enabled
from models import (
    AuditLog,
    Project,
    Scan,
    SecurityCheckJudgmentState,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingTarget,
    TransitionApproval,
    VulnerabilityFinding,
)
from models.security_finding_vocab import OBSERVED_BY_SARIF, PACKAGE_CHECK_TYPES
from services.baseline_scan import baseline_scan_condition
from services.portal_unit_key import unit_scan_target
from services.sca_identity_backfill import AUDIT_REASON as BACKFILL_AUDIT_REASON
from services.sca_identity_backfill import CONFLICT_EVENT
from services.sca_portal_judgment import TOOL_FAMILY
from services.sca_verdict import carries_judgment, scan_gate
from services.sca_verdict_reverse_sync import CUTOVER_ONLY_COLUMNS
from services.security_check_baseline_source import portal_judges

log = structlog.get_logger("services.sca_verdict_consistency")

VF = VulnerabilityFinding
F = SecurityFinding
J = SecurityCheckJudgmentState
TA = TransitionApproval
R = SecurityCheckRun
U = SecurityCheckUnit
T = SecurityFindingTarget

DEFECT_KINDS: Final = (
    "unlinked_rows",
    "identity_verdict_not_cut_over",
    "open_conflicts",
    "old_kind_pending_approvals",
    "unjudged_scans",
    "untargeted_rows",
)
#: How long a baseline scan may stay unjudged before it counts: the link task
#: retries for about two hours (2b-09a), and the check must not count a scan
#: whose judgment is still on its way.
JUDGMENT_GRACE: Final = timedelta(hours=6)
#: Pairs the stored result lists by name; the totals count every pair.
PAIRS_LISTED: Final = 200
#: Where the task keeps its last result, and for how long (a missed day or
#: two still shows the last one; a dead beat ends in no result, not an old
#: one forever).
REDIS_KEY: Final = "bomlens:sca_verdict_consistency:last"
REDIS_TTL_SECONDS: Final = 3 * 24 * 3600

PairKey = tuple[uuid.UUID, str]


@dataclass
class ConsistencyReport:
    checked_at: datetime
    #: Per pair with any defect: the count of each kind (every kind present).
    pairs: dict[PairKey, dict[str, int]] = field(default_factory=dict)

    def add(self, kind: str, counts: Iterable[tuple[uuid.UUID, str, int]]) -> None:
        for project_id, check_type, count in counts:
            if not count:
                continue
            entry = self.pairs.setdefault(
                (project_id, str(check_type)), dict.fromkeys(DEFECT_KINDS, 0)
            )
            entry[kind] += int(count)

    def totals(self) -> dict[str, dict[str, int]]:
        """``{check_type: {kind: count}}``, every package gate and kind
        present: the metric's bounded label set."""
        found = {gate: dict.fromkeys(DEFECT_KINDS, 0) for gate in PACKAGE_CHECK_TYPES}
        for (_, check_type), counts in self.pairs.items():
            gate = found.setdefault(check_type, dict.fromkeys(DEFECT_KINDS, 0))
            for kind, count in counts.items():
                gate[kind] += count
        return found

    def kind_totals(self) -> dict[str, int]:
        totals = dict.fromkeys(DEFECT_KINDS, 0)
        for counts in self.pairs.values():
            for kind, count in counts.items():
                totals[kind] += count
        return totals

    @property
    def clean(self) -> bool:
        return not self.pairs

    def to_json(self) -> str:
        listed = sorted(
            self.pairs.items(), key=lambda kv: (-sum(kv[1].values()), str(kv[0][0]), kv[0][1])
        )
        return json.dumps(
            {
                "checked_at": self.checked_at.isoformat(),
                "totals": self.totals(),
                "pairs_total": len(self.pairs),
                "pairs": [
                    {"project_id": str(pid), "check_type": gate, "counts": counts}
                    for (pid, gate), counts in listed[:PAIRS_LISTED]
                ],
            },
            sort_keys=True,
        )


@dataclass(frozen=True)
class StoredReport:
    """The task's last result as the admin status and the metric read it."""

    checked_at: datetime
    totals: dict[str, dict[str, int]]
    pairs_total: int
    pairs: list[dict[str, Any]]

    @classmethod
    def from_json(cls, text: str) -> StoredReport:
        """A gate or kind this release does not know (a result another
        version stored) is left out, so the admin API's closed vocabulary
        never meets it."""
        data = json.loads(text)
        return cls(
            checked_at=datetime.fromisoformat(data["checked_at"]),
            totals={
                gate: {kind: int(counts.get(kind, 0)) for kind in DEFECT_KINDS}
                for gate, counts in data["totals"].items()
                if gate in PACKAGE_CHECK_TYPES
            },
            pairs_total=int(data["pairs_total"]),
            pairs=[
                {
                    "project_id": pair["project_id"],
                    "check_type": pair["check_type"],
                    "counts": {kind: int(pair["counts"].get(kind, 0)) for kind in DEFECT_KINDS},
                }
                for pair in data["pairs"]
                if pair.get("check_type") in PACKAGE_CHECK_TYPES
            ],
        )

    def kind_totals(self) -> dict[str, int]:
        totals = dict.fromkeys(DEFECT_KINDS, 0)
        for counts in self.totals.values():
            for kind in DEFECT_KINDS:
                totals[kind] += counts.get(kind, 0)
        return totals


# ---------------------------------------------------------------------------
# The counts
# ---------------------------------------------------------------------------


def _projects(column: Any, project_ids: Iterable[uuid.UUID] | None) -> Any:
    return column.in_(list(project_ids)) if project_ids is not None else true()


def _cut_over_join(project: Any, gate: Any) -> Any:
    return and_(
        J.project_id == project, J.check_type == gate, J.sca_verdict_cutover_at.is_not(None)
    )


def unlinked_rows(
    session: Session, project_ids: Iterable[uuid.UUID] | None = None
) -> list[tuple[uuid.UUID, str, int]]:
    gate = scan_gate(Scan.kind)
    rows = session.execute(
        select(Scan.project_id, gate, func.count())
        .select_from(VF)
        .join(Scan, Scan.id == VF.scan_id)
        .join(J, _cut_over_join(Scan.project_id, gate))
        .where(VF.security_finding_id.is_(None), _projects(Scan.project_id, project_ids))
        .group_by(Scan.project_id, gate)
    ).all()
    return [(r[0], str(r[1]), int(r[2])) for r in rows]


def identity_verdict_not_cut_over(
    session: Session, project_ids: Iterable[uuid.UUID] | None = None
) -> list[tuple[uuid.UUID, str, int]]:
    cut_over = and_(
        J.project_id == F.project_id,
        J.check_type == F.check_type,
        J.sca_verdict_cutover_at.is_not(None),
    )
    held = or_(
        *(getattr(F, name).is_not(None) for name in CUTOVER_ONLY_COLUMNS),
        and_(not_(F.observed_by.contains([OBSERVED_BY_SARIF])), carries_judgment(F)),
    )
    rows = session.execute(
        select(F.project_id, F.check_type, func.count())
        .outerjoin(J, cut_over)
        .where(
            F.check_type.in_(PACKAGE_CHECK_TYPES),
            J.project_id.is_(None),
            held,
            _projects(F.project_id, project_ids),
        )
        .group_by(F.project_id, F.check_type)
    ).all()
    return [(r[0], str(r[1]), int(r[2])) for r in rows]


def open_conflicts(
    session: Session, project_ids: Iterable[uuid.UUID] | None = None
) -> list[tuple[uuid.UUID, str, int]]:
    """Open merge conflicts per pair: a conflict whose rows all still exist
    (as :func:`services.sca_identity_backfill.open_conflicts` counts them)."""
    statement = select(
        AuditLog.diff["project_id"].astext,
        AuditLog.diff["check_type"].astext,
        AuditLog.diff["finding_ids"],
    ).where(
        AuditLog.target_table == "security_findings",
        AuditLog.diff["reason"].astext == BACKFILL_AUDIT_REASON,
        AuditLog.diff["event"].astext == CONFLICT_EVENT,
    )
    if project_ids is not None:
        statement = statement.where(
            AuditLog.diff["project_id"].astext.in_([str(p) for p in project_ids])
        )
    groups: dict[PairKey, set[frozenset[str]]] = {}
    for project, gate, ids in session.execute(statement).all():
        if gate not in PACKAGE_CHECK_TYPES or not isinstance(ids, list) or not ids:
            continue
        try:
            key = (uuid.UUID(str(project)), str(gate))
            group = frozenset(str(uuid.UUID(str(i))) for i in ids)
        except (ValueError, TypeError, AttributeError):
            # An audit row edited by hand or written by another release: it
            # cannot name rows that exist, so it counts nothing.
            log.warning(
                "sca_verdict_consistency.malformed_conflict",
                project_id=str(project)[:64],
                check_type=str(gate)[:32],
            )
            continue
        groups.setdefault(key, set()).add(group)
    if not groups:
        return []
    named = sorted({uuid.UUID(i) for found in groups.values() for g in found for i in g})
    existing: set[str] = set()
    for start in range(0, len(named), 1000):
        existing.update(
            str(i)
            for i in session.execute(select(F.id).where(F.id.in_(named[start : start + 1000])))
            .scalars()
            .all()
        )
    return [
        (pid, gate, sum(1 for g in found if g <= existing))
        for (pid, gate), found in sorted(groups.items(), key=lambda kv: (str(kv[0][0]), kv[0][1]))
    ]


def old_kind_pending_approvals(
    session: Session, project_ids: Iterable[uuid.UUID] | None = None
) -> list[tuple[uuid.UUID, str, int]]:
    gate = scan_gate(Scan.kind)
    rows = session.execute(
        select(Scan.project_id, gate, func.count())
        .select_from(TA)
        .join(VF, VF.id == TA.finding_id)
        .join(Scan, Scan.id == VF.scan_id)
        .join(J, _cut_over_join(Scan.project_id, gate))
        .where(TA.state == "pending", _projects(Scan.project_id, project_ids))
        .group_by(Scan.project_id, gate)
    ).all()
    return [(r[0], str(r[1]), int(r[2])) for r in rows]


def unjudged_scans(
    session: Session,
    project_ids: Iterable[uuid.UUID] | None = None,
    *,
    now: datetime | None = None,
) -> list[tuple[uuid.UUID, str, int]]:
    if not security_finding_states_enabled():
        # Live judgment does not run with the finding workflow off (2b-09a);
        # a pair finalized while it was off (stage 2b-16b) is not a defect.
        return []
    gate = scan_gate(Scan.kind)
    settled = (now or datetime.now(tz=UTC)) - JUDGMENT_GRACE
    completed = func.coalesce(Scan.completed_at, Scan.created_at)
    candidates = session.execute(
        select(
            Scan.project_id,
            gate,
            cast(Scan.kind, String),
            Scan.scan_metadata,
            Scan.input_document["subject_key"].label("subject_key"),
        )
        .join(Project, Project.id == Scan.project_id)
        .join(J, _cut_over_join(Scan.project_id, gate))
        .outerjoin(R, R.scan_id == Scan.id)
        .where(
            Scan.status == "succeeded",
            gate.is_not(None),
            baseline_scan_condition(
                kind=Scan.kind,
                metadata=Scan.scan_metadata,
                scan_ref=Scan.ref,
                default_branch=Project.default_branch,
            ),
            completed >= J.sca_verdict_cutover_at,
            completed < settled,
            or_(R.id.is_(None), R.tool_family.is_distinct_from(TOOL_FAMILY)),
            _projects(Scan.project_id, project_ids),
        )
    ).all()
    counts: dict[PairKey, int] = {}
    judged: dict[PairKey, bool] = {}
    for project_id, check_type, kind, metadata, subject_key in candidates:
        pair = (project_id, str(check_type))
        if pair not in judged:
            # The pair's source in effect is the portal's own scan (D2b-22):
            # an upload's pair is judged by its uploads.
            judged[pair] = portal_judges(session, project_id, str(check_type))
        if not judged[pair]:
            continue
        document = {"subject_key": subject_key} if subject_key is not None else None
        if unit_scan_target(kind, scan_metadata=metadata, input_document=document) is None:
            # No unit target: the scan only observes, as live judgment has it.
            continue
        key = (project_id, str(check_type))
        counts[key] = counts.get(key, 0) + 1
    return [(pid, gate_, count) for (pid, gate_), count in counts.items()]


def untargeted_rows(
    session: Session, project_ids: Iterable[uuid.UUID] | None = None
) -> list[tuple[uuid.UUID, str, int]]:
    landed = (
        select(T.id)
        .where(
            T.unit_id == U.id,
            T.finding_id == VF.security_finding_id,
            T.state.in_(("present", "held")),
        )
        .exists()
    )
    rows = session.execute(
        select(U.project_id, U.check_type, func.count(func.distinct(VF.security_finding_id)))
        .select_from(U)
        .join(J, _cut_over_join(U.project_id, U.check_type))
        .join(R, R.id == U.current_run_id)
        .join(VF, VF.scan_id == R.scan_id)
        .where(
            U.tool_family == TOOL_FAMILY,
            U.retired_at.is_(None),
            VF.security_finding_id.is_not(None),
            ~landed,
            _projects(U.project_id, project_ids),
        )
        .group_by(U.project_id, U.check_type)
    ).all()
    return [(r[0], str(r[1]), int(r[2])) for r in rows]


def check_consistency(
    session: Session,
    project_ids: Iterable[uuid.UUID] | None = None,
    *,
    now: datetime | None = None,
) -> ConsistencyReport:
    """Every count of the module docstring, read-only. ``project_ids``
    narrows it (the reverse sync script's ``--check``)."""
    ids = list(project_ids) if project_ids is not None else None
    report = ConsistencyReport(checked_at=now or datetime.now(tz=UTC))
    report.add("unlinked_rows", unlinked_rows(session, ids))
    report.add("identity_verdict_not_cut_over", identity_verdict_not_cut_over(session, ids))
    report.add("open_conflicts", open_conflicts(session, ids))
    report.add("old_kind_pending_approvals", old_kind_pending_approvals(session, ids))
    report.add("unjudged_scans", unjudged_scans(session, ids, now=report.checked_at))
    report.add("untargeted_rows", untargeted_rows(session, ids))
    return report


# ---------------------------------------------------------------------------
# The stored result
# ---------------------------------------------------------------------------


#: How long a Redis call of the check may wait (as ``core.login_throttle``):
#: a Redis that drops packets must not hold up the admin status or a scrape.
REDIS_SOCKET_TIMEOUT_SECONDS: Final = 1.0


def _client() -> Any:
    return _redis.Redis.from_url(
        redis_url(),
        decode_responses=True,
        socket_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
        socket_connect_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
    )


def store_report(report: ConsistencyReport) -> None:
    client = _client()
    try:
        client.set(REDIS_KEY, report.to_json(), ex=REDIS_TTL_SECONDS)
    finally:
        client.close()


def load_report() -> StoredReport | None:
    """The last stored result, None when there is none (never run, expired,
    or Redis unreachable: logged)."""
    try:
        client = _client()
        try:
            text = client.get(REDIS_KEY)
        finally:
            client.close()
    except Exception as exc:  # noqa: BLE001 - the readers show "unknown"
        log.warning("sca_verdict_consistency.unavailable", error=str(exc)[:200])
        return None
    if not text:
        return None
    try:
        return StoredReport.from_json(str(text))
    except (ValueError, KeyError, TypeError) as exc:
        log.warning("sca_verdict_consistency.unreadable", error=str(exc)[:200])
        return None


def describe(report: ConsistencyReport) -> Mapping[str, Any]:
    """The log line of a check."""
    return {
        "pairs_with_defects": len(report.pairs),
        **{f"defects_{kind}": count for kind, count in report.kind_totals().items()},
    }


__all__ = [
    "ConsistencyReport",
    "DEFECT_KINDS",
    "JUDGMENT_GRACE",
    "PAIRS_LISTED",
    "REDIS_KEY",
    "StoredReport",
    "check_consistency",
    "describe",
    "identity_verdict_not_cut_over",
    "load_report",
    "old_kind_pending_approvals",
    "open_conflicts",
    "store_report",
    "unjudged_scans",
    "unlinked_rows",
    "untargeted_rows",
]
