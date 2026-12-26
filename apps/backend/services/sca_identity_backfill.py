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
   * A snapshot row whose identity is now another existing row is pointed at
     it, row by row, up to :data:`INLINE_RELINK_CAP` rows. A row whose
     identity has no row yet (rule 1 merged two identities) needs the link's
     upsert: its scan is linked again by the 2b-02 link task after the
     commit, or by the beat itself up to :data:`RELINK_SCAN_CAP` scans. The
     upload path never links a whole scan under its lock.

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
observation, and the row is deleted.

Two anchored rows are never merged (a conflict). Rule 1 rows can meet so:
``pkg:rpm/rocky/bash@5.1?epoch=1`` and ``pkg:rpm/rocky/bash@1:5.1`` are two
rows under rule 1 and one value under rule 2. Decided after the security
review of 2b-03: the other groups of the pair are applied; the conflicting
rows keep their fingerprints and are marked done with the rest, so the pair
is not recomputed again and the conflict's audit row (event
:data:`CONFLICT_EVENT`) and ERROR log line are written once. ``--check``
counts a conflict as open while every row its audit row names still exists
(:func:`open_conflicts`; an audit row removed by audit retention closes it).
The next upload of such a package meets the row already at the rule 2 value,
and the other row is no longer seen; what to do with that pair of rows is
unit 2b-10a's.

Audit: one ``update`` row per changed fingerprint and per merge, one
``delete`` row per merged-away row, up to :data:`AUDIT_ROWS_PER_PAIR` per
pair; a summary row per pair carries the counts and the rows left out.
"""

from __future__ import annotations

import math
import re
import secrets
import time
import uuid
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import structlog
from sqlalchemy import column, delete, event, exists, func, or_, select, update
from sqlalchemy import values as sql_values
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Session
from sqlalchemy.types import DateTime, String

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
from integrations.sarif.text import bound_identity, scrub_path_urls
from models import (
    AuditLog,
    FindingException,
    Scan,
    SecurityCheckResult,
    SecurityFinding,
    SecurityFindingTarget,
    TransitionApproval,
    VulnerabilityFinding,
)
from models.security_finding_vocab import OBSERVED_BY_PORTAL, OBSERVED_BY_SARIF
from services.finding_priority_store import request_recompute_after_commit
from services.priority_debt import inputs_changed
from services.sca_identity_link import (
    BUSY_SQLSTATES,
    PairLock,
    ScanIdentityLinkBusy,
    _scan_scope,
    identities_of,
    link_scan_findings,
)
from services.sca_verdict import carries_judgment
from services.security_check_baseline_source import cut_over_condition

log = structlog.get_logger("services.sca_identity_backfill")

#: Rows per statement.
BATCH_SIZE = 1000
#: Scans read per query of the link backfill.
SCAN_BATCH = 100
#: How long the backfill waits for a pair's judgment lock before it leaves the
#: pair or scan to the next pass.
LOCK_TIMEOUT_SECONDS = 2
#: Snapshot rows a recompute points at their new identity row itself; more
#: than this and their scans go to the link task (security review of 2b-03).
INLINE_RELINK_CAP = 5000
#: Scans the beat links again in the pair's transaction; the rest go to the
#: link task. The upload path links none itself.
RELINK_SCAN_CAP = 20
#: Per-change audit rows written for one pair; the summary row counts the rest.
AUDIT_ROWS_PER_PAIR = 500
#: A cut-over pair must not commit unlinked rows (plan 4.3), so its scans are
#: linked again in the recompute's own transaction, under the judgment lock.
#: At most this many scans and this many seconds of linking; past either the
#: recompute is refused (:class:`CutOverRelinkTooLarge`) and rolled back,
#: instead of holding the lock for as long as the pair is large (2b-03 hand-off
#: to 2b-10a). The cutover recomputes a pending pair before it cuts it over,
#: so a cut-over pair is not expected to be pending at all.
CUT_OVER_RELINK_SCAN_CAP = 100
CUT_OVER_RELINK_SECONDS = 30.0
AUDIT_REASON = "fingerprint_recompute"
#: The ``event`` of the audit row a conflict leaves, which ``--check`` reads.
CONFLICT_EVENT = "merge_conflict"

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
_SLASHES = re.compile(r"/{2,}")
_ANY_USERINFO = re.compile(r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{1,31}:/)(?!/)[^/?#\s]+@")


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
    #: Snapshot rows pointed at their new identity row in this transaction.
    relinked_rows: int = 0
    #: Scans whose rows need an identity row that does not exist yet, or more
    #: rows than :data:`INLINE_RELINK_CAP`: linked again by the link task
    #: after the commit (or, from the beat, here up to :data:`RELINK_SCAN_CAP`).
    relinked_scans: int = 0
    deferred_scans: int = 0
    audit_rows_omitted: int = 0

    @property
    def moved_priorities(self) -> bool:
        """Merged and relinked findings read other snapshot rows (unit 4-23)."""
        return bool(
            self.changed or self.relinked_rows or self.relinked_scans or self.deferred_scans
        )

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
    relinked_rows: int = 0
    relinked_scans: int = 0
    deferred_scans: int = 0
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


def _audit_purl(value: str | None) -> str | None:
    return None if value is None else scrub_path_urls(value)


def _collapsed(value: str) -> str:
    """Compared without URL userinfo and with ``//`` read as ``/``. Rule 1
    stored a one-slash URL's userinfo (``pkg:generic/https://u:p@h/x``), so
    the stored side is scrubbed too, and the recompute replaces it."""
    return _SLASHES.sub("/", scrub_path_urls(value))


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
    # Rule 1 may have kept a userinfo the one-slash rule cannot tell from a
    # version without the ``//`` it dropped (``x:/tok@h``); the stored side
    # is also compared with every such userinfo removed. Both sides come
    # from the same row, so the looser match cannot meet another package.
    stored_keys = {_collapsed(stored), _ANY_USERINFO.sub(r"\1", _collapsed(stored))}
    # A raw purl that held URL userinfo is kept decoded without it
    # (``scrub_purl_input``), so reading it again drops the empty segment of
    # its ``//``; the stored value kept both slashes. Rule 2 reads the kept raw
    # purl as it reads the received one (security review of 2b-03).
    for canonical, candidate in by_v1.items():
        if _collapsed(_bounded(canonical)) in stored_keys:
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


_Link = tuple[uuid.UUID, uuid.UUID, uuid.UUID, str]


def _choose_targets(
    session: Session, check_type: str, rows: list[_Row], result: PairRecompute
) -> dict[uuid.UUID, list[_Link]]:
    """Set each pending row's target. Returns, per portal-seen pending row,
    its snapshot rows as ``(scan, component version, vulnerability, the
    fingerprint they have now)``.

    The snapshot rows of a rule 2 row were linked by the rule 2 link and are
    not read again."""
    portal_seen = [row for row in rows if row.pending and OBSERVED_BY_PORTAL in row.observed_by]
    links = _snapshot_links(session, [row.id for row in portal_seen])
    identities = identities_of(session, check_type, [(x[2], x[3], x[4]) for x in links])
    by_finding: dict[uuid.UUID, list[_Link]] = {}
    for finding_id, scan_id, version_id, vulnerability_id, reported in links:
        identity = identities.get((version_id, vulnerability_id, reported))
        if identity is not None:
            by_finding.setdefault(finding_id, []).append(
                (scan_id, version_id, vulnerability_id, identity.fingerprint)
            )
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
        seen = Counter(link[3] for link in by_finding.get(row.id, []))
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
    return by_finding


def _plan_groups(
    rows: list[_Row],
) -> tuple[list[tuple[_Row, _Row]], list[list[_Row]]]:
    """The merges, and the groups of anchored rows that meet (conflicts).

    A conflicting row keeps its fingerprint, which another row may be moving
    to, so the grouping runs again until nothing changes; each round only
    sends rows back to the unique fingerprints they hold."""
    conflicts: dict[frozenset[uuid.UUID], list[_Row]] = {}
    while True:
        groups: dict[str, list[_Row]] = {}
        for row in rows:
            groups.setdefault(row.target, []).append(row)
        merges: list[tuple[_Row, _Row]] = []
        reset = False
        for _target, group in sorted(groups.items()):
            if len(group) == 1:
                continue
            survivor = _survivor(group)
            if survivor is None:
                conflicts.setdefault(frozenset(row.id for row in group), group)
                for row in group:
                    if row.target != row.fingerprint:
                        row.target, row.target_purl, row.target_ref = (
                            row.fingerprint,
                            row.package_purl,
                            row.package_ref,
                        )
                        reset = True
                continue
            merges.extend((survivor, loser) for loser in group if loser is not survivor)
        if not reset:
            return merges, list(conflicts.values())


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


def _merge_all(session: Session, merges: list[tuple[_Row, _Row]], audit: _Audit) -> None:
    """Fold each loser into its survivor, a batch of statements at a time."""
    for survivor, loser in merges:
        newer = loser.portal_last_seen_at is not None and (
            survivor.portal_last_seen_at is None
            or loser.portal_last_seen_at > survivor.portal_last_seen_at
        )
        survivor.observed_by = list(dict.fromkeys([*survivor.observed_by, *loser.observed_by]))
        survivor.first_seen_at = min(survivor.first_seen_at, loser.first_seen_at)
        if newer:
            survivor.portal_last_seen_at = loser.portal_last_seen_at
            survivor.portal_last_seen_scan_id = loser.portal_last_seen_scan_id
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
    for start in range(0, len(merges), BATCH_SIZE):
        batch = merges[start : start + BATCH_SIZE]
        moved = sql_values(
            column("loser_id", PG_UUID(as_uuid=True)),
            column("survivor_id", PG_UUID(as_uuid=True)),
            name="merged",
        ).data([(loser.id, survivor.id) for survivor, loser in batch])
        session.execute(
            update(VF)
            .where(VF.security_finding_id == moved.c.loser_id)
            .values(security_finding_id=moved.c.survivor_id),
            execution_options={"synchronize_session": False},
        )
    survivors = list({survivor.id: survivor for survivor, _ in merges}.values())
    for start in range(0, len(survivors), BATCH_SIZE):
        batch_rows = survivors[start : start + BATCH_SIZE]
        kept = sql_values(
            column("finding_id", PG_UUID(as_uuid=True)),
            column("observed_by", ARRAY(String(16))),
            column("first_seen_at", DateTime(timezone=True)),
            column("portal_last_seen_at", DateTime(timezone=True)),
            column("portal_last_seen_scan_id", PG_UUID(as_uuid=True)),
            name="kept",
        ).data(
            [
                (
                    row.id,
                    row.observed_by,
                    row.first_seen_at,
                    row.portal_last_seen_at,
                    row.portal_last_seen_scan_id,
                )
                for row in batch_rows
            ]
        )
        session.execute(
            update(F)
            .where(F.id == kept.c.finding_id)
            .values(
                observed_by=kept.c.observed_by,
                first_seen_at=kept.c.first_seen_at,
                portal_last_seen_at=kept.c.portal_last_seen_at,
                portal_last_seen_scan_id=kept.c.portal_last_seen_scan_id,
                updated_at=func.now(),
            ),
            execution_options={"synchronize_session": False},
        )
    losers = [loser.id for _, loser in merges]
    for start in range(0, len(losers), BATCH_SIZE):
        session.execute(
            delete(F).where(F.id.in_(losers[start : start + BATCH_SIZE])),
            execution_options={"synchronize_session": False},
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
                # Rule 1 stored a one-slash URL's userinfo; audit rows are
                # kept and exported, so no purl enters one unscrubbed.
                "previous_package_purl": _audit_purl(row.package_purl),
                "package_purl": _audit_purl(row.target_purl),
            },
        )


def recompute_pair(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    audit_batch: Any,
    *,
    link_scans_here: bool = True,
) -> PairRecompute:
    """Move the pair's rule 1 package rows to rule 2 (module docstring).

    The caller holds the pair's judgment lock, writes ``audit_batch``, marks
    the pair's priorities when ``moved_priorities`` says so
    (``services.priority_debt.inputs_changed``, after its last write to a
    finding row) and commits. Rows already under rule 2 take part only as
    merge partners.
    """
    result = PairRecompute()
    if not pair_pending(session, project_id, check_type):
        return result
    audit = _Audit(project_id, check_type, audit_batch)
    rows = _load(session, (F.project_id == project_id) & (F.check_type == check_type))
    links = _choose_targets(session, check_type, rows, result)
    merges, conflicts = _plan_groups(rows)

    # Conflicts (module docstring): the rows keep their fingerprints and are
    # marked done with the rest, so the pair is not recomputed again and the
    # audit row and the log line are written once. ``--check`` counts them.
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
            sorted(row.id for row in group)[0],
            {"event": CONFLICT_EVENT, "finding_ids": sorted(row.id for row in group)},
        )

    merged_into = {loser.id: survivor for survivor, loser in merges}
    _merge_all(session, merges, audit)
    result.merged = len(merges)
    result.changed = sum(
        1 for row in rows if row.target != row.fingerprint or row.id in merged_into
    )
    # Merged-away rows are gone, so the targets of the rows left are unique.
    kept = [row for row in rows if row.id not in merged_into]
    _move(session, kept, check_type, audit)
    pending_ids = [row.id for row in kept if row.pending]
    for start in range(0, len(pending_ids), BATCH_SIZE):
        session.execute(
            update(F)
            .where(F.id.in_(pending_ids[start : start + BATCH_SIZE]))
            .values(fingerprint_version=PACKAGE_FINGERPRINT_VERSION),
            execution_options={"synchronize_session": False},
        )
    _relink(
        session,
        project_id=project_id,
        check_type=check_type,
        rows=rows,
        merged_into=merged_into,
        links=links,
        result=result,
        link_scans_here=link_scans_here,
    )
    if result.moved_priorities:
        request_recompute_after_commit(
            session, project_ids=[project_id], check_types=[check_type], cause="identity_recompute"
        )
    result.audit_rows_omitted = audit.omitted
    audit_batch.add(
        "update",
        "security_check_judgment_states",
        f"{project_id}:{check_type}",
        {"reason": AUDIT_REASON, "event": "pair_recomputed", **result.as_dict()},
    )
    return result


def _relink(
    session: Session,
    *,
    project_id: uuid.UUID,
    check_type: str,
    rows: list[_Row],
    merged_into: dict[uuid.UUID, _Row],
    links: dict[uuid.UUID, list[_Link]],
    result: PairRecompute,
    link_scans_here: bool,
) -> None:
    """Point each snapshot row whose identity moved at its identity row.

    Only the rows that changed are updated, by scan, component version and
    vulnerability, never a whole scan under the lock. A row whose identity
    has no row yet (an identity rule 1 merged splits) needs the link's
    upsert: its scan is linked again by the link task after the commit, or
    from the beat here, up to :data:`RELINK_SCAN_CAP` scans. The rows handed
    to the task are unlinked here, so the beat's link backfill finds them if
    the task never runs.
    """
    final = {row.id: (merged_into.get(row.id) or row).target for row in rows}
    wanted: list[tuple[uuid.UUID, uuid.UUID, uuid.UUID, str]] = []
    for finding_id, items in links.items():
        for scan_id, version_id, vulnerability_id, fingerprint in items:
            if fingerprint != final.get(finding_id):
                wanted.append((scan_id, version_id, vulnerability_id, fingerprint))
    if not wanted:
        return
    targets = {fingerprint for *_, fingerprint in wanted}
    ids: dict[str, uuid.UUID] = {}
    ordered = sorted(targets)
    for start in range(0, len(ordered), BATCH_SIZE):
        ids.update(
            (fingerprint, finding_id)
            for finding_id, fingerprint in session.execute(
                select(F.id, F.fingerprint).where(
                    F.project_id == project_id,
                    F.check_type == check_type,
                    F.fingerprint.in_(ordered[start : start + BATCH_SIZE]),
                )
            ).all()
        )
    direct = [item for item in wanted if item[3] in ids]
    later = {item[0] for item in wanted if item[3] not in ids}
    if len(direct) > INLINE_RELINK_CAP:
        later |= {item[0] for item in direct}
        direct = []
    of_project = select(Scan.id).where(Scan.project_id == project_id)
    for start in range(0, len(direct), BATCH_SIZE):
        batch = [
            (scan_id, version_id, vulnerability_id, ids[fingerprint])
            for scan_id, version_id, vulnerability_id, fingerprint in direct[
                start : start + BATCH_SIZE
            ]
        ]
        pairs = sql_values(
            column("scan_id", PG_UUID(as_uuid=True)),
            column("version_id", PG_UUID(as_uuid=True)),
            column("vulnerability_id", PG_UUID(as_uuid=True)),
            column("finding_id", PG_UUID(as_uuid=True)),
            name="relinked",
        ).data(batch)
        moved = session.execute(
            update(VF)
            .where(
                VF.scan_id == pairs.c.scan_id,
                VF.component_version_id == pairs.c.version_id,
                VF.vulnerability_id == pairs.c.vulnerability_id,
                # Only this project's scans, whatever the ids say.
                VF.scan_id.in_(of_project),
                VF.security_finding_id.is_distinct_from(pairs.c.finding_id),
            )
            .values(security_finding_id=pairs.c.finding_id),
            execution_options={"synchronize_session": False},
        )
        result.relinked_rows += moved.rowcount or 0
    # A cut-over pair must not commit unlinked rows (plan 4.3, L3): its scans
    # are linked here, within the bounds of CUT_OVER_RELINK_SCAN_CAP and
    # CUT_OVER_RELINK_SECONDS, or the recompute is refused.
    cut_over = bool(session.execute(select(cut_over_condition(project_id, check_type))).scalar())
    if cut_over and len(later) > CUT_OVER_RELINK_SCAN_CAP:
        raise CutOverRelinkTooLarge(
            f"{project_id}:{check_type} would link {len(later)} scans again under its lock"
        )
    started = time.monotonic()
    deferred: set[uuid.UUID] = set()
    for scan_id in sorted(later):
        if cut_over and time.monotonic() - started > CUT_OVER_RELINK_SECONDS:
            raise CutOverRelinkTooLarge(
                f"{project_id}:{check_type} linking scans again took over "
                f"{CUT_OVER_RELINK_SECONDS} seconds under its lock"
            )
        here = cut_over or (link_scans_here and result.relinked_scans < RELINK_SCAN_CAP)
        if here and _scan_scope(session, scan_id) == (project_id, check_type):
            lock = PairLock(scan_id, project_id, check_type, "held")
            link_scan_findings(
                session,
                scan_uuid=scan_id,
                lock=lock,
                observed_at=_scan_time(session, scan_id),
                priorities=False,
            )
            result.relinked_scans += 1
        else:
            deferred.add(scan_id)
    # The rows handed to the link task are unlinked in this transaction: if
    # the task is never sent or gives up, the beat's link backfill (which
    # looks for unlinked rows) links them, instead of their staying on the
    # old identity in a pair no longer pending (security re-review of 2b-03).
    # An unlinked row reads as ``new`` until then, as before any link.
    handed = [item[:3] for item in wanted if item[0] in deferred]
    for start in range(0, len(handed), BATCH_SIZE):
        rows_of = sql_values(
            column("scan_id", PG_UUID(as_uuid=True)),
            column("version_id", PG_UUID(as_uuid=True)),
            column("vulnerability_id", PG_UUID(as_uuid=True)),
            name="handed",
        ).data(handed[start : start + BATCH_SIZE])
        session.execute(
            update(VF)
            .where(
                VF.scan_id == rows_of.c.scan_id,
                VF.component_version_id == rows_of.c.version_id,
                VF.vulnerability_id == rows_of.c.vulnerability_id,
                VF.scan_id.in_(of_project),
            )
            .values(security_finding_id=None),
            execution_options={"synchronize_session": False},
        )
    for scan_id in sorted(deferred):
        _link_after_commit(session, scan_id)
        result.deferred_scans += 1


class CutOverRelinkTooLarge(RuntimeError):
    """A recompute of a cut-over pair would link more scans, or for longer,
    than :data:`CUT_OVER_RELINK_SCAN_CAP` and :data:`CUT_OVER_RELINK_SECONDS`
    allow under the judgment lock. Nothing is written: the caller rolls back."""


def recompute_pair_if_pending(session: Session, project_id: uuid.UUID, check_type: str) -> bool:
    """The upload ingest's call, under the lock it already holds: its pair
    moves to rule 2 before the upload writes rule 2 fingerprints. Returns
    ``moved_priorities``: the caller marks the pair once it wrote its own
    findings."""
    if not pair_pending(session, project_id, check_type):
        return False
    from services.security_finding_ingest import AuditBatch, team_of

    audit = AuditBatch(team_of(session, project_id))
    # Under an upload's lock: no scan is linked again here (the link task
    # does it after the commit).
    outcome = recompute_pair(session, project_id, check_type, audit, link_scans_here=False)
    audit.flush(session)
    log.info(
        "sca_identity_backfill.pair_recomputed",
        project_id=str(project_id),
        check_type=check_type,
        trigger="upload",
        **outcome.as_dict(),
    )
    return outcome.moved_priorities


def _link_after_commit(session: Session, scan_id: uuid.UUID) -> None:
    """The 2b-02 link task for ``scan_id`` once this transaction commits."""

    def send(_session: Session) -> None:
        try:
            from tasks.sca_identity_link import enqueue_link

            enqueue_link(scan_id)
        except Exception:  # noqa: BLE001 - broker down; the beat links the rows
            log.warning("sca_identity_backfill.enqueue_failed", scan_id=str(scan_id), exc_info=True)

    event.listen(session, "after_commit", send, once=True)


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


def open_conflicts(session: Session) -> int:
    """Conflicts whose rows all still exist (module docstring)."""
    rows = session.execute(
        select(AuditLog.diff).where(
            AuditLog.target_table == "security_findings",
            AuditLog.diff["reason"].astext == AUDIT_REASON,
            AuditLog.diff["event"].astext == CONFLICT_EVENT,
        )
    ).scalars()
    groups: set[frozenset[str]] = set()
    for diff in rows:
        ids = (diff or {}).get("finding_ids")
        if not isinstance(ids, list) or not ids:
            continue
        try:
            groups.add(frozenset(str(uuid.UUID(str(i))) for i in ids))
        except ValueError:
            # As in sca_verdict_consistency: a row edited by hand names no rows
            # that exist, so it counts nothing and stops nothing.
            log.warning("sca_identity_backfill.malformed_conflict")
    if not groups:
        return 0
    named = sorted({uuid.UUID(i) for group in groups for i in group})
    existing: set[str] = set()
    for start in range(0, len(named), BATCH_SIZE):
        existing.update(
            str(i)
            for i in session.execute(
                select(F.id).where(F.id.in_(named[start : start + BATCH_SIZE]))
            ).scalars()
        )
    return sum(1 for group in groups if group <= existing)


def remaining(session: Session) -> dict[str, int]:
    """What ``--check`` reports: pairs still under rule 1, unlinked rows and
    open conflicts."""
    unlinked = session.execute(
        select(func.count()).where(VF.security_finding_id.is_(None))
    ).scalar_one()
    return {
        "pending_pairs": len(pending_pairs(session)),
        "unlinked_rows": int(unlinked),
        "open_conflicts": open_conflicts(session),
    }


#: Passes in a row that found a pair's or a scan's lock busy, in this worker
#: process (best effort: a restart or another worker starts again at 0).
_BUSY_STREAKS: dict[tuple[Any, ...], int] = {}


def _note_busy(key: tuple[Any, ...]) -> None:
    streak = _BUSY_STREAKS[key] = _BUSY_STREAKS.get(key, 0) + 1
    log.warning(
        "sca_identity_backfill.busy",
        subject=key[0],
        subject_id=":".join(str(part) for part in key[1:]),
        consecutive_busy=streak,
    )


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
        if outcome.moved_priorities:
            inputs_changed(session, [(project_id, check_type)])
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
                _note_busy(("pair", project_id, check_type))
                continue
            summary.failed += 1
            log.error(
                "sca_identity_backfill.recompute_failed",
                project_id=str(project_id),
                check_type=check_type,
                error_type=type(exc).__name__,
            )
            continue
        _BUSY_STREAKS.pop(("pair", project_id, check_type), None)
        summary.pairs_recomputed += 1
        summary.rows_recomputed += outcome.rows
        summary.fingerprints_changed += outcome.changed
        summary.rows_merged += outcome.merged
        summary.no_raw_input += outcome.no_raw_input
        summary.conflicts += outcome.conflicts
        summary.relinked_rows += outcome.relinked_rows
        summary.relinked_scans += outcome.relinked_scans
        summary.deferred_scans += outcome.deferred_scans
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
                if _is_busy(exc):
                    summary.busy += 1
                    _note_busy(("scan", scan_id))
                    continue
                summary.failed += 1
                log.error(
                    "sca_identity_backfill.link_failed",
                    scan_id=str(scan_id),
                    error_type=type(exc).__name__,
                )
                continue
            _BUSY_STREAKS.pop(("scan", scan_id), None)
            summary.scans_linked += 1
            summary.rows_linked += linked
            summary.fallback_rows += fallback
    return summary


__all__ = [
    "AUDIT_REASON",
    "AUDIT_ROWS_PER_PAIR",
    "BackfillSummary",
    "CONFLICT_EVENT",
    "CUT_OVER_RELINK_SCAN_CAP",
    "CUT_OVER_RELINK_SECONDS",
    "CutOverRelinkTooLarge",
    "INLINE_RELINK_CAP",
    "RELINK_SCAN_CAP",
    "MERGE_BLOCKING_FOREIGN_KEYS",
    "MERGE_MOVED_FOREIGN_KEYS",
    "PairRecompute",
    "open_conflicts",
    "pair_pending",
    "pending_pairs",
    "recompute_pair",
    "recompute_pair_if_pending",
    "recomputed_upload_purl",
    "remaining",
    "run_backfill",
    "unlinked_scans",
]
