# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Package rule 2 for stored findings, and the links a save left (unit 2b-03).

Two data steps of stage 2b, run by the beat
:mod:`tasks.sca_identity_backfill` and by
``python -m scripts.sca_identity_backfill``. Both are idempotent: a second
pass finds nothing to do. No schema changes here (CLAUDE.md section 6).

1. Fingerprint recompute. Package findings stored under package rule 1
   (``fingerprint_basis = package`` and ``fingerprint_version`` 1) move to
   rule 2 (:func:`integrations.sarif.fingerprint.normalize_purl`: the rpm
   epoch kept, separators inside a part encoded), so an upload and a portal
   scan of the same package meet on one row and two packages never share
   one. Per ``(project_id, check_type)`` pair, in one transaction under the
   pair's judgment lock, so no upload of the pair runs between the old and
   the new form. The upload ingest runs the same step for its own pair
   before it writes (:func:`recompute_pair_if_pending`).

   * A row an upload has seen gets the value its latest upload would get now,
     from the raw purl it kept (``raw_inputs.purl``). A row whose raw purl
     is missing (too large to keep) or does not lead back to the stored value
     keeps its fingerprint (``no_raw_input``).
   * A row only the portal has seen gets the identity its linked snapshot
     rows have now. One with no linked row keeps its fingerprint.
   * Rows that now share a fingerprint are merged (the merge rule below).
   * A snapshot row whose identity is now another row is linked again, by
     linking its scan again (:func:`services.sca_identity_link.link_scan_findings`).

2. Link backfill. Snapshot rows still unlinked (a link task that ran out of
   retries, rows from before unit 2b-02) are linked scan by scan through the
   2b-02 link service, with the scan's own time as the observation time.

The merge rule (recorded in the stage 2b plan, section 13). The rows that
meet on one fingerprint are folded into one survivor. A row is *anchored*
when it must keep its id: an upload has seen it (its occurrences and
observation columns are the upload's), it carries a judgment
(:func:`services.sca_verdict.carries_judgment`), or a decision record, a
target or an occurrence names it (:data:`MERGE_BLOCKING_FOREIGN_KEYS`). The
survivor is the one anchored row, so the judged row keeps its id, its state
and every audit row written under that id. With no anchored row the row
already at the fingerprint survives, else the earliest seen. Every other
row is a portal-only row with nothing but observations: its snapshot rows
are linked to the survivor, the survivor takes ``portal`` into
``observed_by``, the earlier ``first_seen_at`` and the later portal
observation, and the row is deleted. Two anchored rows are never merged:
the group is left as it is, counted as a conflict and reported by
``--check`` (it cannot arise from rule 1 rows, because rule 2 only splits
what rule 1 joined).

Audit: one ``update`` row per changed fingerprint and per merge, one
``delete`` row per merged-away row, up to :data:`AUDIT_ROWS_PER_PAIR` per
pair; a summary row per pair carries the counts and the rows left out.
"""

from __future__ import annotations

import math
import secrets
import time
import uuid
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import structlog
from sqlalchemy import column, delete, exists, func, or_, select, update
from sqlalchemy import values as sql_values
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from sqlalchemy.types import String

from core.db import sync_session_scope
from integrations.sarif.fingerprint import (
    BASIS_PACKAGE,
    PACKAGE_FINGERPRINT_VERSION,
    PACKAGE_KIND_PURL,
    PACKAGE_VALUE_MAX,
    normalize_purl,
    normalize_purl_v1,
    package_fingerprint,
)
from integrations.sarif.text import bound_identity
from models import (
    FindingException,
    Scan,
    SecurityCheckResult,
    SecurityFinding,
    SecurityFindingTarget,
    TransitionApproval,
    VulnerabilityFinding,
)
from models.security_finding_vocab import OBSERVED_BY_PORTAL, OBSERVED_BY_SARIF
from services.sca_identity_link import (
    BUSY_SQLSTATES,
    PairLock,
    ScanIdentityLinkBusy,
    identities_of,
    link_scan_findings,
)
from services.sca_verdict import carries_judgment

log = structlog.get_logger("services.sca_identity_backfill")

#: Rows per statement.
BATCH_SIZE = 1000
#: Scans read per query of the link backfill.
SCAN_BATCH = 100
#: How long the backfill waits for a pair's judgment lock before it leaves the
#: pair or scan to the next pass.
LOCK_TIMEOUT_SECONDS = 2
#: Per-change audit rows written for one pair; the summary row counts the rest.
AUDIT_ROWS_PER_PAIR = 500
AUDIT_REASON = "fingerprint_recompute"

#: Every FK into ``security_findings`` and what a merge does with it.
#: ``tests/integration/test_sca_identity_backfill.py`` holds the union equal to
#: ``pg_constraint``, so a new FK fails it until it is placed here.
#: Moved: the merged-away row's references are pointed at the survivor.
MERGE_MOVED_FOREIGN_KEYS: frozenset[str] = frozenset({"fk_vulnerability_findings_security_finding"})
#: Blocking: a row any of these names is anchored and never merged away.
MERGE_BLOCKING_FOREIGN_KEYS: frozenset[str] = frozenset(
    {
        "fk_security_check_results_finding",
        "fk_security_finding_targets_finding",
        "fk_finding_exceptions_security_finding",
        "transition_approvals_security_finding_id_fkey",
    }
)

F = SecurityFinding
VF = VulnerabilityFinding


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------


@dataclass
class PairRecompute:
    """What one pair's recompute did."""

    rows: int = 0
    #: Rows whose fingerprint moved (in place or into a survivor).
    changed: int = 0
    #: Rows folded into another row and deleted.
    merged: int = 0
    #: Rows that kept their fingerprint because their input is gone.
    no_raw_input: int = 0
    #: Groups of anchored rows left unmerged.
    conflicts: int = 0
    #: Scans linked again because a snapshot row's identity moved.
    relinked_scans: int = 0
    audit_rows_omitted: int = 0

    def as_dict(self) -> dict[str, int]:
        return dict(self.__dict__)


@dataclass
class BackfillSummary:
    pairs_recomputed: int = 0
    rows_recomputed: int = 0
    fingerprints_changed: int = 0
    rows_merged: int = 0
    no_raw_input: int = 0
    conflicts: int = 0
    relinked_scans: int = 0
    scans_linked: int = 0
    rows_linked: int = 0
    #: Linked rows whose purl could not be read: identified by the ``ref``
    #: fallback (D2b-1), reported as the plan asks.
    fallback_rows: int = 0
    #: Pairs or scans whose lock was busy; the next pass takes them.
    busy: int = 0
    failed: int = 0
    unfinished: bool = False
    _attempted_scans: set[uuid.UUID] = field(default_factory=set, repr=False)

    def as_dict(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if not k.startswith("_")}


# ---------------------------------------------------------------------------
# The new value of one row
# ---------------------------------------------------------------------------


def _bounded(value: str) -> str:
    return bound_identity(value, PACKAGE_VALUE_MAX)


def recomputed_upload_purl(stored: str | None, raw_inputs: Any) -> str | None:
    """The ``package_purl`` an upload row gets under package rule 2, or ``None``.

    The row keeps the raw purl of its latest upload (``raw_inputs.purl``): a
    string, or the rule's list when the rule named several. Which value the
    upload stored is found by writing each raw purl as rule 1 did: the one
    that gives the stored value, or the joined list when the upload could not
    choose (``ambiguous_purl``). ``None`` when there is no raw purl or none
    leads back to the stored value.
    """
    if not stored or not isinstance(raw_inputs, dict):
        return None
    raw = raw_inputs.get("purl")
    candidates = [raw] if isinstance(raw, str) else raw if isinstance(raw, list) else []
    by_v1: dict[str, str] = {}
    for candidate in candidates:
        if not isinstance(candidate, str):
            continue
        parsed = normalize_purl_v1(candidate)
        if parsed is not None:
            by_v1.setdefault(parsed[0], candidate)
    for canonical, candidate in by_v1.items():
        if _bounded(canonical) == stored:
            new = normalize_purl(candidate)
            return _bounded(new[0]) if new is not None else None
    if len(by_v1) > 1 and _bounded(",".join(sorted(by_v1))) == stored:
        joined: dict[str, None] = {}
        for candidate in candidates:
            new = normalize_purl(candidate) if isinstance(candidate, str) else None
            if new is not None:
                joined.setdefault(new[0])
        return _bounded(",".join(sorted(joined)))
    return None


@dataclass
class _Row:
    id: uuid.UUID
    fingerprint: str
    package_purl: str | None
    package_ref: str | None
    vulnerability_ref: str | None
    observed_by: list[str]
    first_seen_at: datetime
    portal_last_seen_at: datetime | None
    portal_last_seen_scan_id: uuid.UUID | None
    pending: bool
    anchored: bool
    raw_inputs: Any = None
    target: str = ""
    target_purl: str | None = None
    target_ref: str | None = None

    @property
    def upload_seen(self) -> bool:
        return OBSERVED_BY_SARIF in self.observed_by


def _anchored_condition() -> Any:
    """Rows a merge never removes (module docstring)."""
    named = [
        exists(select(SecurityCheckResult.id).where(SecurityCheckResult.finding_id == F.id)),
        exists(select(SecurityFindingTarget.id).where(SecurityFindingTarget.finding_id == F.id)),
        exists(select(FindingException.id).where(FindingException.security_finding_id == F.id)),
        exists(select(TransitionApproval.id).where(TransitionApproval.security_finding_id == F.id)),
    ]
    # An exception applied to the row, whatever its last day: the evidence of
    # a decision, as for retention.
    excepted = F.active_exception_id.is_not(None)
    return or_(F.observed_by.contains([OBSERVED_BY_SARIF]), carries_judgment(F), excepted, *named)


def _load(session: Session, condition: Any) -> list[_Row]:
    pending = (F.fingerprint_basis == BASIS_PACKAGE) & (
        F.fingerprint_version < PACKAGE_FINGERPRINT_VERSION
    )
    rows = session.execute(
        select(
            F.id,
            F.fingerprint,
            F.package_purl,
            F.package_ref,
            F.vulnerability_ref,
            F.observed_by,
            F.first_seen_at,
            F.portal_last_seen_at,
            F.portal_last_seen_scan_id,
            pending.label("pending"),
            _anchored_condition().label("anchored"),
            F.raw_inputs,
        )
        .where(condition)
        .order_by(F.id)
    ).all()
    loaded = []
    for row in rows:
        item = _Row(
            id=row.id,
            fingerprint=row.fingerprint,
            package_purl=row.package_purl,
            package_ref=row.package_ref,
            vulnerability_ref=row.vulnerability_ref,
            observed_by=list(row.observed_by or []),
            first_seen_at=row.first_seen_at,
            portal_last_seen_at=row.portal_last_seen_at,
            portal_last_seen_scan_id=row.portal_last_seen_scan_id,
            pending=bool(row.pending),
            anchored=bool(row.anchored),
            raw_inputs=row.raw_inputs,
            target=row.fingerprint,
            target_purl=row.package_purl,
            target_ref=row.package_ref,
        )
        loaded.append(item)
    return loaded


def _snapshot_links(
    session: Session, finding_ids: Sequence[uuid.UUID]
) -> list[tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, str | None]]:
    """Distinct ``(finding, scan, component version, vulnerability, reported
    purl)`` of the snapshot rows linked to ``finding_ids``."""
    reported = VF.analysis_response["PkgIdentifier"]["PURL"].astext
    found: list[tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, str | None]] = []
    for start in range(0, len(finding_ids), BATCH_SIZE):
        batch = list(finding_ids[start : start + BATCH_SIZE])
        found.extend(
            (row[0], row[1], row[2], row[3], row[4])
            for row in session.execute(
                select(
                    VF.security_finding_id,
                    VF.scan_id,
                    VF.component_version_id,
                    VF.vulnerability_id,
                    reported,
                )
                .where(VF.security_finding_id.in_(batch))
                .distinct()
            ).all()
        )
    return found


# ---------------------------------------------------------------------------
# One pair
# ---------------------------------------------------------------------------


def pair_pending(session: Session, project_id: uuid.UUID, check_type: str) -> bool:
    """Whether the pair still has a package row under rule 1."""
    return bool(
        session.execute(
            select(
                exists().where(
                    F.project_id == project_id,
                    F.check_type == check_type,
                    F.fingerprint_basis == BASIS_PACKAGE,
                    F.fingerprint_version < PACKAGE_FINGERPRINT_VERSION,
                )
            )
        ).scalar()
    )


class _Audit:
    def __init__(self, project_id: uuid.UUID, check_type: str, audit: Any) -> None:
        self.project_id = project_id
        self.check_type = check_type
        self.audit = audit
        self.written = 0
        self.omitted = 0

    def add(self, action: str, target_id: uuid.UUID, diff: dict[str, Any]) -> None:
        if self.written >= AUDIT_ROWS_PER_PAIR:
            self.omitted += 1
            return
        self.written += 1
        self.audit.add(
            action,
            "security_findings",
            target_id,
            {
                "reason": AUDIT_REASON,
                "project_id": self.project_id,
                "check_type": self.check_type,
                **diff,
            },
        )


def _choose_targets(
    session: Session, check_type: str, rows: list[_Row], result: PairRecompute
) -> set[uuid.UUID]:
    """Set each pending row's target. Returns the scans to link again.

    The snapshot rows of a rule 2 row were linked by the rule 2 link and are
    not read again."""
    portal_seen = [row for row in rows if row.pending and OBSERVED_BY_PORTAL in row.observed_by]
    links = _snapshot_links(session, [row.id for row in portal_seen])
    identities = identities_of(session, check_type, [(x[2], x[3], x[4]) for x in links])
    by_finding: dict[uuid.UUID, list[tuple[uuid.UUID, str]]] = {}
    for finding_id, scan_id, version_id, vulnerability_id, reported in links:
        identity = identities.get((version_id, vulnerability_id, reported))
        if identity is not None:
            by_finding.setdefault(finding_id, []).append((scan_id, identity.fingerprint))
    portal_values = {
        identity.fingerprint: (identity.package_purl, identity.package_ref)
        for identity in identities.values()
    }
    for row in rows:
        if not row.pending:
            continue
        result.rows += 1
        if row.upload_seen:
            if row.package_purl is None:
                # Trivy's ``name@version`` reference: rule 2 does not touch it.
                continue
            purl = recomputed_upload_purl(row.package_purl, row.raw_inputs)
            if purl is None:
                result.no_raw_input += 1
                continue
            row.target_purl, row.target_ref = purl, None
            row.target = package_fingerprint(
                check_type, PACKAGE_KIND_PURL, purl, row.vulnerability_ref or ""
            )
            continue
        seen = Counter(fingerprint for _, fingerprint in by_finding.get(row.id, []))
        if not seen:
            result.no_raw_input += 1
            continue
        # The identity most of its snapshot rows have now; its own when it is
        # one of them, so a split moves as few links as possible.
        target = (
            row.fingerprint
            if row.fingerprint in seen
            else sorted(seen.items(), key=lambda item: (-item[1], item[0]))[0][0]
        )
        row.target = target
        row.target_purl, row.target_ref = portal_values[target]
    final = {row.id: row.target for row in rows}
    relink: set[uuid.UUID] = set()
    for finding_id, items in by_finding.items():
        for scan_id, fingerprint in items:
            if fingerprint != final.get(finding_id):
                relink.add(scan_id)
    return relink


def _survivor(group: list[_Row]) -> _Row | None:
    """The row a group keeps (module docstring), ``None`` for a conflict."""
    anchored = [row for row in group if row.anchored]
    if len(anchored) > 1:
        return None
    if anchored:
        return anchored[0]
    staying = [row for row in group if row.fingerprint == row.target]
    if staying:
        return staying[0]
    return min(group, key=lambda row: (row.first_seen_at, str(row.id)))


def _merge(session: Session, survivor: _Row, loser: _Row, audit: _Audit) -> None:
    session.execute(
        update(VF)
        .where(VF.security_finding_id == loser.id)
        .values(security_finding_id=survivor.id),
        execution_options={"synchronize_session": False},
    )
    newer = loser.portal_last_seen_at is not None and (
        survivor.portal_last_seen_at is None
        or loser.portal_last_seen_at > survivor.portal_last_seen_at
    )
    observed = list(dict.fromkeys([*survivor.observed_by, *loser.observed_by]))
    values: dict[str, Any] = {
        "observed_by": observed,
        "first_seen_at": min(survivor.first_seen_at, loser.first_seen_at),
        "updated_at": func.now(),
    }
    if newer:
        values["portal_last_seen_at"] = loser.portal_last_seen_at
        values["portal_last_seen_scan_id"] = loser.portal_last_seen_scan_id
    session.execute(
        update(F).where(F.id == survivor.id).values(**values),
        execution_options={"synchronize_session": False},
    )
    survivor.observed_by = observed
    survivor.first_seen_at = values["first_seen_at"]
    if newer:
        survivor.portal_last_seen_at = loser.portal_last_seen_at
        survivor.portal_last_seen_scan_id = loser.portal_last_seen_scan_id
    session.execute(
        delete(F).where(F.id == loser.id), execution_options={"synchronize_session": False}
    )
    audit.add(
        "update",
        survivor.id,
        {"event": "merged", "merged_finding_id": loser.id, "fingerprint": survivor.target},
    )
    audit.add(
        "delete",
        loser.id,
        {
            "event": "merged_into",
            "survivor_finding_id": survivor.id,
            "previous_fingerprint": loser.fingerprint,
            "observed_by": loser.observed_by,
        },
    )


def _move(session: Session, rows: list[_Row], check_type: str, audit: _Audit) -> None:
    """Give each row its target fingerprint. Through a unique temporary value
    first: a row may move to where another row moves away from."""
    moving = [row for row in rows if row.target != row.fingerprint]
    if not moving:
        return
    temporary = {row.id: secrets.token_hex(32) for row in moving}
    for stage in ("temporary", "final"):
        for start in range(0, len(moving), BATCH_SIZE):
            batch = moving[start : start + BATCH_SIZE]
            data = [
                (
                    row.id,
                    temporary[row.id] if stage == "temporary" else row.target,
                    row.target_purl,
                    row.target_ref,
                )
                for row in batch
            ]
            pairs = sql_values(
                column("finding_id", PG_UUID(as_uuid=True)),
                column("fingerprint", String(64)),
                column("package_purl", String(1024)),
                column("package_ref", String(1024)),
                name="moved",
            ).data(data)
            session.execute(
                update(F)
                .where(F.id == pairs.c.finding_id)
                .values(
                    fingerprint=pairs.c.fingerprint,
                    package_purl=pairs.c.package_purl,
                    package_ref=pairs.c.package_ref,
                    updated_at=func.now(),
                ),
                execution_options={"synchronize_session": False},
            )
            # The occurrences carry the fingerprint and package of their
            # finding (one fingerprint is one package value).
            result = SecurityCheckResult
            session.execute(
                update(result)
                .where(result.finding_id == pairs.c.finding_id)
                .values(
                    fingerprint=pairs.c.fingerprint,
                    fingerprint_version=PACKAGE_FINGERPRINT_VERSION,
                    package_purl=pairs.c.package_purl,
                    package_ref=pairs.c.package_ref,
                ),
                execution_options={"synchronize_session": False},
            )
    for row in moving:
        audit.add(
            "update",
            row.id,
            {
                "event": "fingerprint_changed",
                "previous_fingerprint": row.fingerprint,
                "fingerprint": row.target,
                "previous_package_purl": row.package_purl,
                "package_purl": row.target_purl,
            },
        )


def recompute_pair(
    session: Session, project_id: uuid.UUID, check_type: str, audit_batch: Any
) -> PairRecompute:
    """Move the pair's rule 1 package rows to rule 2 (module docstring).

    The caller holds the pair's judgment lock, writes ``audit_batch`` and
    commits. Rows already under rule 2 take part only as merge partners.
    """
    result = PairRecompute()
    if not pair_pending(session, project_id, check_type):
        return result
    audit = _Audit(project_id, check_type, audit_batch)
    rows = _load(session, (F.project_id == project_id) & (F.check_type == check_type))
    relink = _choose_targets(session, check_type, rows, result)

    groups: dict[str, list[_Row]] = {}
    for row in rows:
        groups.setdefault(row.target, []).append(row)
    merges: list[tuple[_Row, _Row]] = []
    conflicts: list[list[_Row]] = []
    for _target, group in sorted(groups.items()):
        if len(group) == 1:
            continue
        survivor = _survivor(group)
        if survivor is None:
            conflicts.append(group)
            continue
        merges.extend((survivor, loser) for loser in group if loser is not survivor)
    if conflicts:
        # Anchored rows meeting (module docstring). Nothing of the pair is
        # written: its rule 1 rows stay pending and ``--check`` reports it.
        result.conflicts = len(conflicts)
        for group in conflicts:
            log.error(
                "sca_identity_backfill.merge_conflict",
                project_id=str(project_id),
                check_type=check_type,
                finding_ids=[str(row.id) for row in group],
            )
            audit.add(
                "update",
                group[0].id,
                {"event": "merge_conflict", "finding_ids": [row.id for row in group]},
            )
        result.relinked_scans = 0
        result.audit_rows_omitted = audit.omitted
        return result

    merged_away = {loser.id for _, loser in merges}
    for survivor, loser in merges:
        _merge(session, survivor, loser, audit)
    result.merged = len(merges)
    result.changed = sum(
        1 for row in rows if row.target != row.fingerprint or row.id in merged_away
    )
    # Merged-away rows are gone, so the targets of the rows left are unique.
    kept = [row for row in rows if row.id not in merged_away]
    _move(session, kept, check_type, audit)
    pending_ids = [row.id for row in kept if row.pending]
    for start in range(0, len(pending_ids), BATCH_SIZE):
        session.execute(
            update(F)
            .where(F.id.in_(pending_ids[start : start + BATCH_SIZE]))
            .values(fingerprint_version=PACKAGE_FINGERPRINT_VERSION),
            execution_options={"synchronize_session": False},
        )
    for scan_id in sorted(relink):
        lock = PairLock(scan_id, project_id, check_type, "held")
        link_scan_findings(
            session, scan_uuid=scan_id, lock=lock, observed_at=_scan_time(session, scan_id)
        )
    result.relinked_scans = len(relink)
    result.audit_rows_omitted = audit.omitted
    audit_batch.add(
        "update",
        "security_check_judgment_states",
        f"{project_id}:{check_type}",
        {"reason": AUDIT_REASON, "event": "pair_recomputed", **result.as_dict()},
    )
    return result


def recompute_pair_if_pending(session: Session, project_id: uuid.UUID, check_type: str) -> None:
    """The upload ingest's call, under the lock it already holds: its pair
    moves to rule 2 before the upload writes rule 2 fingerprints."""
    if not pair_pending(session, project_id, check_type):
        return
    from services.security_finding_ingest import AuditBatch, team_of

    audit = AuditBatch(team_of(session, project_id))
    outcome = recompute_pair(session, project_id, check_type, audit)
    audit.flush(session)
    log.info(
        "sca_identity_backfill.pair_recomputed",
        project_id=str(project_id),
        check_type=check_type,
        trigger="upload",
        **outcome.as_dict(),
    )


def _scan_time(session: Session, scan_id: uuid.UUID) -> datetime | None:
    return session.execute(
        select(func.coalesce(Scan.completed_at, Scan.started_at)).where(Scan.id == scan_id)
    ).scalar_one_or_none()


# ---------------------------------------------------------------------------
# Passes
# ---------------------------------------------------------------------------


def pending_pairs(session: Session) -> list[tuple[uuid.UUID, str]]:
    rows = session.execute(
        select(F.project_id, F.check_type)
        .where(
            F.fingerprint_basis == BASIS_PACKAGE,
            F.fingerprint_version < PACKAGE_FINGERPRINT_VERSION,
        )
        .distinct()
    ).all()
    return sorted((row[0], row[1]) for row in rows)


def unlinked_scans(
    session: Session, *, limit: int, skip: set[uuid.UUID] | None = None
) -> list[uuid.UUID]:
    statement = (
        select(VF.scan_id)
        .where(VF.security_finding_id.is_(None))
        .distinct()
        .order_by(VF.scan_id)
        .limit(limit)
    )
    if skip:
        statement = statement.where(VF.scan_id.not_in(sorted(skip)))
    return list(session.execute(statement).scalars())


def remaining(session: Session) -> dict[str, int]:
    """What ``--check`` reports: pairs still under rule 1 and unlinked rows."""
    unlinked = session.execute(
        select(func.count()).where(VF.security_finding_id.is_(None))
    ).scalar_one()
    return {"pending_pairs": len(pending_pairs(session)), "unlinked_rows": int(unlinked)}


def _is_busy(exc: BaseException) -> bool:
    if isinstance(exc, ScanIdentityLinkBusy):
        return True
    orig = getattr(exc, "orig", None)
    code = getattr(orig, "pgcode", None) or getattr(orig, "sqlstate", None)
    return code in BUSY_SQLSTATES


def _recompute_one(project_id: uuid.UUID, check_type: str) -> PairRecompute:
    from services.security_check_ingest_service import (
        _JUDGMENT_LOCK_SQL,
        _judgment_lock_params,
    )
    from services.security_finding_ingest import AuditBatch, team_of

    with sync_session_scope() as session:
        session.execute(
            select(func.set_config("lock_timeout", f"{LOCK_TIMEOUT_SECONDS * 1000}ms", True))
        )
        session.execute(_JUDGMENT_LOCK_SQL, _judgment_lock_params(project_id, check_type))
        audit = AuditBatch(team_of(session, project_id))
        outcome = recompute_pair(session, project_id, check_type, audit)
        audit.flush(session)
        session.commit()
    return outcome


def _link_one(scan_id: uuid.UUID) -> tuple[int, int]:
    with sync_session_scope() as session:
        observed_at = _scan_time(session, scan_id)
        outcome = link_scan_findings(
            session,
            scan_uuid=scan_id,
            defer_on_busy=False,
            lock_timeout_seconds=LOCK_TIMEOUT_SECONDS,
            observed_at=observed_at,
        )
        session.commit()
    return outcome.linked, outcome.fallback


def run_backfill(
    *,
    budget_seconds: float = math.inf,
    reraise: tuple[type[BaseException], ...] = (),
    clock: Callable[[], float] = time.monotonic,
) -> BackfillSummary:
    """One pass: the recompute of every pending pair, then the link backfill.

    A busy pair or scan is left to the next pass; a failure is logged and
    counted and the pass goes on. ``reraise`` names exceptions that must end
    the pass (the task's time limit).
    """
    summary = BackfillSummary()
    deadline = clock() + budget_seconds

    def out_of_time() -> bool:
        if clock() >= deadline:
            summary.unfinished = True
            return True
        return False

    with sync_session_scope() as session:
        pairs = pending_pairs(session)
    for project_id, check_type in pairs:
        if out_of_time():
            return summary
        try:
            outcome = _recompute_one(project_id, check_type)
        except reraise:
            raise
        except Exception as exc:  # noqa: BLE001 - counted, the pass goes on
            if _is_busy(exc):
                summary.busy += 1
                continue
            summary.failed += 1
            log.error(
                "sca_identity_backfill.recompute_failed",
                project_id=str(project_id),
                check_type=check_type,
                error_type=type(exc).__name__,
            )
            continue
        summary.pairs_recomputed += 1
        summary.rows_recomputed += outcome.rows
        summary.fingerprints_changed += outcome.changed
        summary.rows_merged += outcome.merged
        summary.no_raw_input += outcome.no_raw_input
        summary.conflicts += outcome.conflicts
        summary.relinked_scans += outcome.relinked_scans
        log.info(
            "sca_identity_backfill.pair_recomputed",
            project_id=str(project_id),
            check_type=check_type,
            trigger="backfill",
            **outcome.as_dict(),
        )

    attempted = summary._attempted_scans
    while not out_of_time():
        with sync_session_scope() as session:
            scans = unlinked_scans(session, limit=SCAN_BATCH, skip=attempted)
        if not scans:
            break
        for scan_id in scans:
            if out_of_time():
                return summary
            attempted.add(scan_id)
            try:
                linked, fallback = _link_one(scan_id)
            except reraise:
                raise
            except Exception as exc:  # noqa: BLE001 - counted, the pass goes on
                if _is_busy(exc) or (isinstance(exc, DBAPIError) and _is_busy(exc)):
                    summary.busy += 1
                    continue
                summary.failed += 1
                log.error(
                    "sca_identity_backfill.link_failed",
                    scan_id=str(scan_id),
                    error_type=type(exc).__name__,
                )
                continue
            summary.scans_linked += 1
            summary.rows_linked += linked
            summary.fallback_rows += fallback
    return summary


__all__ = [
    "AUDIT_REASON",
    "AUDIT_ROWS_PER_PAIR",
    "BackfillSummary",
    "MERGE_BLOCKING_FOREIGN_KEYS",
    "MERGE_MOVED_FOREIGN_KEYS",
    "PairRecompute",
    "pair_pending",
    "pending_pairs",
    "recompute_pair",
    "recompute_pair_if_pending",
    "recomputed_upload_purl",
    "remaining",
    "run_backfill",
    "unlinked_scans",
]
