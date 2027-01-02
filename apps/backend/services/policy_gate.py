# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Policy gate service — Phase 5 PR #17.

The build-blocking decision the CI pipeline asks the portal to make. Given a
project, the service:

  1. Looks up the most recent ``status='succeeded'`` scan.
  2. Counts critical CVEs that are still open (``status NOT IN
     ('not_affected', 'fixed', 'false_positive')``). The status is read
     through the verdict accessor in ``scan_pinned`` mode (``_gate_verdict``):
     the scan's own verdict, never the automatic resolution of the finding
     layer.
  3. Counts component_versions that carry at least one license with
     ``category='forbidden'``.
  4. Optionally counts open findings whose CVE carries an EPSS score at or
     above ``GATE_EPSS_THRESHOLD`` (see below).
  5. Returns ``gate='fail'`` if any of these counts is positive,
     ``gate='pass'`` otherwise.

EPSS gate (opt-in, env-driven)
------------------------------
``GATE_EPSS_THRESHOLD`` is read at evaluation time (CLAUDE.md core rule #11,
no module-level caching). When **unset or unparseable**, the EPSS condition is
disabled and the gate behaves EXACTLY as before — ``epss_gate_count`` is 0 and
``epss_threshold`` is None, so the critical/forbidden contract is byte-for-byte
preserved. When set to a float in [0, 1], the service counts open findings
(same "open" status set as the critical-CVE rule) whose CVE has
``epss_score >= threshold`` (NULL EPSS excluded), and a positive count fails
the gate. Dynamic per-policy thresholds are v2.2; today this is env-only.

Dynamic license policy (opt-in per team/org, v2.2 Track C — c2)
--------------------------------------------------------------
When the project's owning team has an EFFECTIVE, ENABLED license policy
(``services.license_policy_service.get_applied_policies``: team > org-default >
none), the forbidden-license count is computed DYNAMICALLY: each component's
license expression is re-classified through the policy
(overrides / exceptions / compound-operator strategy / unknown posture) by the
hardened compound-SPDX evaluator (``services.license_expression``), and the gate
counts distinct components whose expression resolves to ``forbidden`` —
INSTEAD of the static ``licenses.category == 'forbidden'`` stored at scan time.

When there is NO effective policy (none authored, or disabled at every scope),
the forbidden-license count is computed by the original SQL path against the
PERSISTED ``licenses.category``: the no-policy behaviour is **byte-for-byte
identical** to the pre-c2 contract (the golden ``test_policy_gate`` cases prove
this — they create no policy and must stay green). ``GateResult``'s shape is
unchanged; ``forbidden_license_count`` simply reflects the dynamic count when a
policy is active.

A project that has never had a successful scan returns ``gate='pass'`` with
``scan_id=None``: we deliberately do not block builds for "no signal" because
the first PR a team opens against a brand-new project would otherwise fail
before a scan has even been requested. Operators who want stricter behaviour
can add a separate "must have a scan" gate in their CI.

Authorization
-------------
This module is **purely** a DB read — auth/IDOR checks happen in the router
layer that calls into it. Keeping the service auth-free makes it trivially
testable and allows future internal callers (Celery tasks computing gate
deltas for notifications) to reuse it without faking a CurrentUser.

Logging
-------
Every ``evaluate_gate`` call emits one ``policy_gate.evaluated`` log line carrying
``project_id``, ``gate``, ``critical_cve_count``, ``forbidden_license_count``,
and ``scan_id``. No PII or credential material flows through this surface,
so no masking is required — but we still avoid logging the project name or
git URL, which the team may consider sensitive.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import Callable, Collection, Hashable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Literal, NamedTuple

import structlog
from sqlalchemy import (
    ARRAY,
    Boolean,
    Select,
    String,
    and_,
    case,
    cast,
    column,
    func,
    literal,
    not_,
    or_,
    select,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement
from sqlalchemy.sql.selectable import Subquery

from core.config import dependency_scope_excluded_enabled
from models import (
    ComponentDependencyEdge,
    ComponentVersion,
    KevSyncState,
    LicenseFinding,
    Project,
    Scan,
    ScanComponent,
    VulnerabilityFinding,
)
from models import (
    License as LicenseModel,
)
from models import (
    Vulnerability as VulnerabilityModel,
)
from services import sbom_completeness, scan_outcome
from services.dependency_scope import excluded_component_version_ids_by_scan, not_excluded
from services.epss_gate_outcome import (
    EPSS_MISSING_ALLOW,
    EPSS_NO_DATA,
    EPSS_NOT_CONFIGURED,
    EPSS_ON_MISSING_DATA_VALUES,
    classify_epss_gate_outcome,
    epss_gate_blocks,
)
from services.gate_axis_outcome import (
    AXIS_NO_DATA,
    AXIS_NOT_CONFIGURED,
    ON_MISSING_ALLOW,
    ON_MISSING_DATA_VALUES,
    axis_blocks,
    classify_axis_outcome,
)
from services.gate_policy_service import resolve_for_projects
from services.license_expression import (
    ExpressionParseError,
    combine_categories,
    evaluate_expression,
    fold_expression,
    is_spdx_exception,
    license_ids,
)
from services.license_policy_service import (
    AppliedPolicy,
    JudgingPolicy,
    effective_category,
    get_applied_policies,
    has_exception,
)
from services.malicious import malicious_catalog
from services.sca_verdict import verdict_view
from services.scan_resolution import gate_fallback_scan_id, latest_succeeded_scan_id
from services.source_match_gate import (
    EvidenceVerdict,
    LibraryFacts,
    MatchRecord,
    batches,
    blocking_clause,
    judge,
    left_out_for,
    load_facts,
    load_records,
    matched_scans,
    note,
)

log = structlog.get_logger("policy_gate.service")

GateOutcome = Literal["pass", "fail"]

# Vulnerability finding statuses that mean the finding is no longer
# actionable from a release-gating perspective. ``suppressed`` is NOT in
# this set: a suppressed critical CVE is still open work for the team.
_CLOSED_FINDING_STATUSES: tuple[str, ...] = ("not_affected", "fixed", "false_positive")


def _gate_verdict() -> Subquery:
    """The verdict of each snapshot row as the gate reads it (stage 2b, unit
    2b-06): the verdict accessor in ``scan_pinned`` mode.

    A gate answers for one scan. Until the pair is cut over that is the
    snapshot row's own status, as it has always been. After, it is a
    person's verdict on the linked finding identity (``new`` when nobody
    decided, and for a row not linked), never the lifecycle: the default
    branch moving off a vulnerable version must not let a pull request or
    release branch that still carries it through (D2b-18). A person's
    ``not_affected`` on the identity applies to every scan of the package,
    past ones included (D2b-12). The applied exception
    (``security_findings.active_exception_id``) is not read: exceptions do
    not release the build gate before stage 4 (D2b-13).

    Join it on ``verdict.c.vulnerability_finding_id == VulnerabilityFinding.id``
    and filter with :func:`_open`.
    """
    return verdict_view("scan_pinned", name="gate_verdict")


def _open(verdict: Subquery) -> ColumnElement[bool]:
    """The gate's open condition on :func:`_gate_verdict`. The view's status
    is never NULL, so ``NOT IN`` cannot drop a row.

    In ``scan_pinned`` mode this is ``sca_verdict.package_open_condition``,
    whose open set is the complement of :data:`_CLOSED_FINDING_STATUSES`
    (``tests/unit/test_sca_verdict_contract.py``) and whose ``suppressed``
    test on ``resolved_at`` is always true here. The single ``NOT IN`` is
    kept because the two-branch condition evaluates the view's status twice
    and doubled the gate's query time on a 10,000-finding scan."""
    return cast(verdict.c.status, String).notin_(_CLOSED_FINDING_STATUSES)


def gate_verdict_view() -> Subquery:
    """:func:`_gate_verdict`, for the per-gate checks (``services.gate_checks``,
    unit 4-08), so the SCA check counts the rows this gate counts and no
    second definition of the gate's verdict can drift from this one."""
    return _gate_verdict()


def gate_open_condition(verdict: Subquery) -> ColumnElement[bool]:
    """:func:`_open`, for the same reader as :func:`gate_verdict_view`."""
    return _open(verdict)


@dataclass(frozen=True)
class GateResult:
    """Verdict computed by :func:`evaluate_gate`.

    ``frozen=True`` so the result cannot be mutated after construction —
    this matters for callers that want to share the dataclass between the
    HTTP response and the SCA-comment builder without defensive copies.
    """

    gate: GateOutcome
    reason: str | None
    critical_cve_count: int
    forbidden_license_count: int
    project_id: uuid.UUID
    scan_id: uuid.UUID | None
    evaluated_at: datetime
    # EPSS gate (opt-in). When ``epss_threshold`` is None the EPSS condition
    # was disabled (env unset/unparseable) and ``epss_gate_count`` is 0 — the
    # legacy critical/forbidden contract is unchanged. Defaults keep every
    # existing keyword-construction call site (and pickled/old callers) valid.
    epss_gate_count: int = 0
    epss_threshold: float | None = None
    # Reachability surfacing (v2.3 r2). ``reachable_critical_cve_count`` is a
    # SUBSET of ``critical_cve_count``: open critical findings that an analyser
    # has additionally proven REACHABLE (``reachable IS TRUE``). It is a priority
    # signal the gate result / SCA comment surface so a reviewer can see "of the
    # N blocking criticals, M sit on a real call path" — it does NOT, by itself,
    # change the pass/fail verdict. ``reachable_gate_enforced`` reflects whether
    # the opt-in ``GATE_REACHABLE_CRITICAL_ONLY`` mode was active for this
    # evaluation (default False → legacy behaviour, see ``evaluate_gate``).
    # Defaults keep every existing keyword-construction call site valid.
    reachable_critical_cve_count: int = 0
    reachable_gate_enforced: bool = False
    # Whether the opt-in relaxation ACTUALLY took effect for this evaluation.
    # ``reachable_gate_enforced`` only reflects that the env flag was SET; the
    # relaxation additionally requires the scan's open criticals to have been
    # reachability-analysed (see ``evaluate_gate`` safe-by-default fallback). On a
    # non-Go / un-analysed scan ``reachable_gate_enforced`` is True but
    # ``reachable_relaxation_applied`` is False — the gate ran at full strength.
    # Consumers (SCA comment) use this to render an accurate advisory.
    reachable_relaxation_applied: bool = False
    # Known-malicious components on this scan (#26). Blocks regardless of
    # severity: a malicious package has no honest version to upgrade to, so the
    # response is removal plus credential rotation. ``malicious_gate_enforced``
    # records whether the axis was active, so a consumer can tell "none found"
    # from "not checked" — the same NULL-vs-clear distinction the column carries.
    malicious_component_count: int = 0
    malicious_gate_enforced: bool = True
    #: False when this scan's components were never evaluated — a count of 0
    #: then means "not checked", not "nothing found".
    malicious_scan_assessed: bool = False
    #: What the evaluated scan's SBOM contained (``services.scan_outcome``).
    #: A gate that passes on a scan which found no components at all passed
    #: because there was nothing to judge, and a CI log that does not say so
    #: reads as an all-clear. ``None`` on a scan predating the capture.
    component_outcome: str | None = None
    # ER43: what the EPSS axis was able to judge, and the policy that decided
    # what to do when it judged nothing. ``epss_gate_count`` is 0 both when
    # nothing scored above the threshold and when nothing was scored at all,
    # and only ``epss_outcome`` separates those. Defaults keep every existing
    # keyword-construction call site valid and describe the legacy behaviour:
    # no threshold configured, and an undecided axis lets the build through.
    epss_outcome: str = EPSS_NOT_CONFIGURED
    epss_on_missing_data: str = EPSS_MISSING_ALLOW

    # ER29 KEV axis. `kev_gate_count` is 0 both when nothing is known-exploited
    # and when the catalog was never synced; `kev_outcome` separates those.
    # Defaults leave every deployment that has not opted in exactly as it was.
    kev_gate_count: int = 0
    kev_gate_enabled: bool = False
    kev_outcome: str = AXIS_NOT_CONFIGURED
    kev_on_missing_data: str = ON_MISSING_ALLOW

    # ER29 end-of-life axis, same shape.
    eol_gate_count: int = 0
    eol_gate_enabled: bool = False
    eol_outcome: str = AXIS_NOT_CONFIGURED
    eol_on_missing_data: str = ON_MISSING_ALLOW

    # U3-D incomplete-scan axis. Off unless ``GATE_INCOMPLETE_SCAN_ENABLED``. A scan
    # that quietly lost part of its result reads as a clean pass, because every
    # count the gate reads is smaller for the same reason.
    incomplete_scan_gate_enabled: bool = False
    incomplete_scan_outcome: str = AXIS_NOT_CONFIGURED
    incomplete_scan_basis: str | None = None
    incomplete_scan_on_unknown: str = ON_MISSING_ALLOW

    #: Components with a judged finding or forbidden license that was left out
    #: because the engine marked them ``scope: excluded``. ``None`` while
    #: ``DEPENDENCY_SCOPE_EXCLUDED_ENABLED`` is off.
    excluded_component_count: int | None = None

    #: The verdict on what an earlier source match found, for a scan whose own is
    #: not confirmed or does not count one of those (``services.source_match_gate``).
    #: None for every other scan. Not behind a setting of the gate: it is the
    #: matching that is switched on.
    source_match: EvidenceVerdict | None = None
    #: Libraries only a source match found that are past end of life. They do not
    #: block. Zero while the end-of-life axis is off.
    matched_eol_count: int = 0


# The latest-succeeded-scan resolver was PROMOTED to ``services.scan_resolution``
# so the build gate and every current-state display reader (overview / vuln list
# / license / obligation / source tree) share ONE definition and cannot drift
# (see that module's docstring for the bug this prevents). ``_latest_succeeded_scan_id``
# is kept as a thin re-export so existing in-tree callers / tests keep working.
_latest_succeeded_scan_id = latest_succeeded_scan_id


def _recorded_component_outcome(metadata: dict[str, Any]) -> str | None:
    """``scan_metadata['component_outcome']`` of an evaluated scan.

    ``None`` for a scan written before the capture existed, which the
    consumer must render as "unknown" rather than as either answer.
    """
    recorded = metadata.get(scan_outcome.METADATA_KEY)
    return str(recorded) if recorded in scan_outcome.COMPONENT_OUTCOME_VALUES else None


async def _scan_records(
    session: AsyncSession, scan_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, tuple[str | None, dict[str, Any]]]:
    """``(kind, scan_metadata)`` of each scan."""
    rows = await session.execute(
        select(Scan.id, Scan.kind, Scan.scan_metadata).where(Scan.id == func.any(_ids(scan_ids)))
    )
    return {scan_id: (kind, metadata or {}) for scan_id, kind, metadata in rows}


async def _scans_with_a_graph(
    session: AsyncSession, scan_ids: Collection[uuid.UUID]
) -> frozenset[uuid.UUID]:
    """Those of ``scan_ids`` with at least one dependency edge. Completeness
    asks only whether there is a graph, so nothing is counted: one scan can
    hold tens of thousands of edges."""
    asked = func.unnest(_ids(scan_ids)).table_valued(
        column("scan_id", PG_UUID(as_uuid=True)), name="asked"
    ).render_derived()
    rows = await session.execute(
        select(asked.c.scan_id).where(
            select(literal(1))
            .select_from(ComponentDependencyEdge)
            .where(ComponentDependencyEdge.scan_id == asked.c.scan_id)
            .exists()
        )
    )
    return frozenset(rows.scalars())


def _completeness(
    kind: str | None, metadata: dict[str, Any], *, components: int, has_graph: bool
) -> sbom_completeness.Completeness:
    """The completeness verdict for an evaluated scan, by the SBOM export's rules.

    The gate adds one thing the export does not state: packages vulnerability
    matching left out.
    """
    verdict = sbom_completeness.assess(
        scan_kind=kind,
        metadata=metadata,
        component_count=components,
        # Only whether there are any is read.
        edge_count=int(has_graph),
    )
    return sbom_completeness.with_matching_gap(verdict, metadata)


def incomplete_scan_blocks(outcome: str, on_unknown: str) -> bool:
    """Whether an incomplete-scan verdict fails the build.

    ``incomplete`` always does when the axis is on. ``unknown`` does only when the
    operator asked (``GATE_INCOMPLETE_SCAN_ON_UNKNOWN=block``): a scan that cannot
    vouch for itself is the ordinary state for an uploaded SBOM or a scan from before
    the stage record, and failing those by default would break builds that are fine.
    """
    if outcome == sbom_completeness.INCOMPLETE:
        return True
    return outcome == sbom_completeness.UNKNOWN and on_unknown != ON_MISSING_ALLOW


@dataclass(frozen=True)
class VerdictCounts:
    """Every count the gate takes over a scan's findings by their verdict,
    from one statement (:func:`_verdict_counts`).

    One statement is one snapshot. Under READ COMMITTED each statement sees
    what was committed before it started, so counts taken in separate
    statements could straddle a commit (a rematch of the scan, the pair's
    cutover, a verdict write) and describe no state the scan was ever in: a
    critical count from before a rematch and an EPSS count from after it
    passed a scan that fails in both (unit 2b-13a).

    Every count is over the scan's OPEN findings by the gate's verdict
    (:func:`_open` on :func:`_gate_verdict`).

    The critical breakdown:

    * ``critical``: every open critical (the legacy blocking population).
    * ``critical_reachable``: ``reachable IS TRUE`` (an analyser proved a call
      path).
    * ``critical_analysed``: ``reachable IS NOT NULL``. The reachable-only
      relaxation applies only when this is above 0, that is when the scan's
      ecosystem was actually analysed (Go only today), so the gate never
      relaxes on a scan nobody analysed.
    * ``critical_unreachable``: ``reachable IS FALSE``, the only findings the
      relaxation suppresses. NULL (not analysed) is never suppressed.

    Invariant: ``critical_reachable + critical_unreachable ==
    critical_analysed <= critical``.

    EPSS (0 when no threshold is set): ``epss_above`` is the open findings
    whose CVE has ``epss_score >= threshold`` (a NULL score never trips it);
    ``epss_open`` and ``epss_scored`` are the open findings and how many of
    them carry a score, which tell "nothing above the threshold" from
    "nothing scored" (``services.epss_gate_outcome``).

    KEV (0 when the axis is off): ``kev_listed`` is the open findings whose
    CVE is in the CISA KEV catalog; ``kev_open`` and ``kev_reconciled`` are
    the open findings and how many have been through a successful KEV sync
    (the vulnerability row was created no later than ``kev_sync_state.
    last_synced_at``; none when the catalog never synced). ``kev`` is NOT
    NULL and defaults to false, so only the sync time can say whether a row
    was ever checked: a CVE first seen this morning has not been, and
    without this the gate would call it clean.
    """

    critical: int
    critical_reachable: int
    critical_analysed: int
    critical_unreachable: int
    epss_above: int = 0
    epss_open: int = 0
    epss_scored: int = 0
    kev_listed: int = 0
    kev_open: int = 0
    kev_reconciled: int = 0


def _count_columns(epss_threshold: Any, *, epss: bool, kev: bool) -> list[ColumnElement[int]]:
    """The columns of :class:`VerdictCounts`, in order. ``epss_threshold`` is
    a value, or a column holding each scan's own (NULL trips nothing)."""
    vuln = VulnerabilityModel
    finding = VulnerabilityFinding
    is_critical = cast(vuln.severity, String) == "critical"

    def count_where(condition: ColumnElement[bool]) -> ColumnElement[int]:
        return func.count().filter(condition)

    columns: list[ColumnElement[int]] = [
        count_where(is_critical),
        count_where(and_(is_critical, finding.reachable.is_(True))),
        count_where(and_(is_critical, finding.reachable.isnot(None))),
        count_where(and_(is_critical, finding.reachable.is_(False))),
    ]
    if epss:
        columns += [
            count_where(vuln.epss_score >= epss_threshold),
            func.count(),
            func.count(vuln.epss_score),
        ]
    if kev:
        last_synced_at = select(KevSyncState.last_synced_at).limit(1).scalar_subquery()
        columns += [
            count_where(vuln.kev.is_(True)),
            func.count(),
            count_where(vuln.created_at <= last_synced_at),
        ]
    return columns


def _counted_rows(stmt: Select[Any], *, only_critical: bool) -> Select[Any]:
    """The open findings the gate judges, with their vulnerability."""
    verdict = _gate_verdict()
    vuln = VulnerabilityModel
    finding = VulnerabilityFinding
    stmt = (
        stmt.select_from(finding)
        .join(verdict, verdict.c.vulnerability_finding_id == finding.id)
        .join(vuln, vuln.id == finding.vulnerability_id)
        .where(_open(verdict))
        .where(*not_excluded(finding.scan_id, finding.component_version_id))
    )
    if only_critical:
        stmt = stmt.where(cast(vuln.severity, String) == "critical")
    return stmt


def _to_counts(values: Iterable[Any], *, epss: bool, kev: bool) -> VerdictCounts:
    row = [int(value) for value in values]
    counts = VerdictCounts(*row[:4])
    rest = row[4:]
    if epss:
        counts = replace(counts, epss_above=rest[0], epss_open=rest[1], epss_scored=rest[2])
        rest = rest[3:]
    if kev:
        counts = replace(counts, kev_listed=rest[0], kev_open=rest[1], kev_reconciled=rest[2])
    return counts


async def _verdict_counts(
    session: AsyncSession,
    scan_id: uuid.UUID,
    *,
    epss_threshold: float | None,
    kev: bool,
) -> VerdictCounts:
    """Every count of :class:`VerdictCounts` for ``scan_id``, in ONE
    statement over one read of the verdict view (conditional aggregation).

    The EPSS columns are asked for only with a threshold and the KEV ones
    only with the axis on. With neither, only critical rows are read, as the
    gate did before either axis existed. The KEV sync time is a scalar
    subquery of the same statement, so it belongs to the same snapshot.
    """
    epss = epss_threshold is not None
    stmt = _counted_rows(
        select(*_count_columns(epss_threshold, epss=epss, kev=kev)),
        only_critical=not epss and not kev,
    ).where(VulnerabilityFinding.scan_id == scan_id)
    return _to_counts((await session.execute(stmt)).one(), epss=epss, kev=kev)


async def _verdict_counts_by_scan(
    session: AsyncSession, thresholds: Mapping[uuid.UUID, float | None], *, kev: bool
) -> dict[uuid.UUID, VerdictCounts]:
    """:func:`_verdict_counts` for several scans, each with its own EPSS
    threshold, in one statement. It has the same columns over the same rows,
    grouped by scan; :func:`_verdict_counts` stays apart only so that the
    common call, one scan, keeps its plain lookup by scan id."""
    epss = any(threshold is not None for threshold in thresholds.values())
    judged = judged_scans({scan_id: (value, False) for scan_id, value in thresholds.items()})
    stmt = (
        _counted_rows(
            select(
                VulnerabilityFinding.scan_id,
                *_count_columns(judged.c.epss_threshold, epss=epss, kev=kev),
            ),
            only_critical=not epss and not kev,
        )
        .join(judged, judged.c.scan_id == VulnerabilityFinding.scan_id)
        .group_by(VulnerabilityFinding.scan_id)
    )
    # A scan with no open finding has no row.
    counts = dict.fromkeys(thresholds, VerdictCounts(0, 0, 0, 0))
    for scan_id, *values in (await session.execute(stmt)).all():
        found = _to_counts(values, epss=epss, kev=kev)
        if thresholds[scan_id] is None:
            # Counted because another scan of the call has a threshold.
            found = replace(found, epss_above=0, epss_open=0, epss_scored=0)
        counts[scan_id] = found
    return counts


def _ids(values: Collection[uuid.UUID]) -> Any:
    """Ids as one array: a portfolio can hold more of them than a statement
    may have parameters."""
    return literal(list(values), ARRAY(PG_UUID(as_uuid=True)))


def judged_scans(settings: Mapping[uuid.UUID, tuple[float | None, bool]]) -> Any:
    """The scans of one call as a table: ``scan_id``, and what each is judged
    with, ``epss_threshold`` (NULL for none) and ``relax`` (whether the
    reachable-only relaxation applies to it)."""
    score = VulnerabilityModel.epss_score.type
    return (
        func.unnest(
            _ids(settings),
            literal([threshold for threshold, _ in settings.values()], ARRAY(score)),
            literal([relax for _, relax in settings.values()], ARRAY(Boolean)),
        )
        .table_valued(
            column("scan_id", PG_UUID(as_uuid=True)),
            column("epss_threshold", score),
            column("relax", Boolean),
            name="judged_scans",
        )
        .render_derived()
    )


def _resolve_reachable_critical_only() -> bool:
    """Read the opt-in ``GATE_REACHABLE_CRITICAL_ONLY`` flag at evaluation time.

    Default OFF (returns False) → the critical-CVE gate condition is unchanged:
    ANY open critical CVE blocks, regardless of reachability. This preserves the
    legacy contract byte-for-byte (the golden ``test_policy_gate`` cases author
    no reachability and must stay green).

    When set to a truthy value (``1``/``true``/``yes``/``on``, case-insensitive)
    the critical condition is RELAXED: open critical findings the analyser PROVED
    UNREACHABLE (``reachable IS FALSE``) no longer block the build. This is a
    deliberate relaxation an operator opts into ("don't fail my build for a
    critical CVE that isn't on a real call path"), so it is gated behind an
    explicit env flag and never silently enabled. Read inside the function per
    CLAUDE.md core rule #11.

    SAFE-BY-DEFAULT FALLBACK (security review fix-first, Medium #1)
    ----------------------------------------------------------------
    This flag is GLOBAL but reachability is currently a Go-only signal. On a
    non-Go scan every finding is ``reachable IS NULL`` (never analysed). A naive
    "block only reachable-TRUE" relaxation would then yield an EMPTY blocking set
    on those scans — silently DISABLING the gate for whole ecosystems. To prevent
    that foot-gun, the actual relaxation in :func:`evaluate_gate` applies ONLY when
    the scan's open criticals were actually reachability-analysed (at least one
    ``reachable IS NOT NULL``); otherwise the gate falls back to the full legacy
    blocking population. And even when it applies, ONLY proven-unreachable
    (``reachable IS FALSE``) criticals are excluded — NULL (not analysed) stays
    BLOCKING, so an unanalysed finding is never silently treated as unreachable.
    See :class:`VerdictCounts` and ``evaluate_gate``.

    Important: this flag never STRENGTHENS the gate — it can only shrink the set
    of blocking criticals, and only by removing PROVEN-unreachable findings on a
    scan that was actually analysed. With it off, behaviour is identical to
    before r2.
    """
    raw = os.getenv("GATE_REACHABLE_CRITICAL_ONLY")
    if raw is None:
        return False
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _resolve_gate_malicious_enabled() -> bool:
    """Read ``GATE_MALICIOUS_ENABLED`` at evaluation time (core rule #11).

    Defaults to ON, unlike the EPSS and reachability knobs. Those tune how
    strictly an existing signal is read; this one decides whether an active
    attack blocks the build. Shipping it off by default would mean a package
    published to steal the build's credentials passes CI until someone opts in.

    Only the exact falsy tokens disable, matching ``MALICIOUS_ENABLED``.
    """
    return os.getenv("GATE_MALICIOUS_ENABLED", "true").strip().lower() not in {
        "false",
        "0",
        "no",
    }


def _resolve_epss_threshold() -> float | None:
    """Read ``GATE_EPSS_THRESHOLD`` at evaluation time, or None if disabled.

    Returns None when the env var is unset, empty, unparseable, or outside the
    closed [0, 1] EPSS range. Returning None disables the EPSS condition and
    preserves the legacy gate behaviour exactly — a misconfigured threshold
    must never silently *relax* the gate, but it also must never crash the
    build-gate evaluation, so we fail safe to "EPSS disabled" and log a
    warning. Read inside the function per CLAUDE.md core rule #11.
    """
    raw = os.getenv("GATE_EPSS_THRESHOLD")
    if raw is None or raw.strip() == "":
        return None
    try:
        value = float(raw)
    except (TypeError, ValueError):
        log.warning("policy_gate.epss_threshold_unparseable", env_var="GATE_EPSS_THRESHOLD")
        return None
    if not (0.0 <= value <= 1.0):
        log.warning("policy_gate.epss_threshold_out_of_range", env_var="GATE_EPSS_THRESHOLD")
        return None
    return value


def _resolve_epss_on_missing_data() -> str:
    """Read ``GATE_EPSS_ON_MISSING_DATA`` at evaluation time (rule #11).

    Defaults to ``allow`` and falls back to it for any unrecognised value: a
    typo in a gate policy must never make builds start failing, and it must
    never silently relax anything either, which ``allow`` (the historical
    behaviour) satisfies on both counts. The setting's name is logged, not the
    value, so the operator can see it was not applied rather than concluding
    the option does nothing.
    """
    raw = (os.getenv("GATE_EPSS_ON_MISSING_DATA") or "").strip().lower()
    if not raw:
        return EPSS_MISSING_ALLOW
    if raw not in EPSS_ON_MISSING_DATA_VALUES:
        log.warning(
            "policy_gate.epss_on_missing_data_unrecognised", env_var="GATE_EPSS_ON_MISSING_DATA"
        )
        return EPSS_MISSING_ALLOW
    return raw


def _resolve_axis_enabled(env_name: str) -> bool:
    """Read an opt-in axis switch at evaluation time (rule #11).

    Off unless explicitly turned on. Switching an axis on changes which builds
    fail, so it is never inferred from the presence of data.
    """
    return (os.getenv(env_name) or "").strip().lower() in {"1", "true", "yes", "on"}


def _resolve_axis_on_missing_data(env_name: str) -> str:
    """Read an axis's undecided-data policy at evaluation time (rule #11).

    Same fallback reasoning as ``_resolve_epss_on_missing_data``: an
    unrecognised value falls back to ``allow`` (the historical behaviour) and the
    setting is named in the log, so a typo neither starts failing builds nor silently relaxes
    anything without saying so.
    """
    raw = (os.getenv(env_name) or "").strip().lower()
    if not raw:
        return ON_MISSING_ALLOW
    if raw not in ON_MISSING_DATA_VALUES:
        log.warning("policy_gate.axis_on_missing_data_unrecognised", env_var=env_name)
        return ON_MISSING_ALLOW
    return raw


@dataclass(frozen=True)
class _ComponentTallies:
    """What the gate reads off a scan's component rows.

    ``versions`` and ``malicious_assessed`` are distinct component versions.
    ``malicious_assessed`` exists so the gate can tell "nothing malicious"
    from "nobody looked". Both produce a count of zero, and only one of them
    is reassuring. Rows predating the feature, scans persisted with
    ``MALICIOUS_ENABLED=false`` and scans whose snapshot failed to load all
    land in the second case.

    ``eol`` is the components whose release line is past end of life, and
    ``eol_known`` those with a real answer. ``eol_state`` is three-valued and
    only two of them are answers: ``eol`` and ``supported`` come from a
    catalog match, while ``unknown`` means endoflife.date has no entry for
    this product. A NULL ``eol_evaluated_at`` means the row was never looked
    at. ``partial`` is therefore the ordinary state here, not a fault: the
    catalog is a curated set of runtimes and frameworks, so most application
    dependencies will never have an entry. That is exactly why ``block``
    fires on ``no_data`` alone (see ``services.gate_axis_outcome``).
    """

    components: int = 0
    versions: int = 0
    malicious_assessed: int = 0
    eol: int = 0
    eol_known: int = 0
    #: Those past end of life that only a source match found and nobody has
    #: reviewed; not in ``eol``.
    eol_matched: int = 0


async def _component_tallies(
    session: AsyncSession,
    scan_ids: Collection[uuid.UUID],
    matched: Collection[uuid.UUID] = (),
) -> dict[uuid.UUID, _ComponentTallies]:
    """:class:`_ComponentTallies` per scan; a scan without components is not
    in the answer.

    The malicious columns read the catalog rather than a findings table,
    because that signal deliberately creates no finding: a malicious package
    is removed and the build's credentials rotated, not patched, so putting
    it on the severity axis would prescribe the wrong action. What is flagged
    comes from :func:`load_flagged_purls_batch` instead of from here: that
    predicate is the only reason the partial index exists, and hauling every
    component of a large scan into Python has a cost the axis does not need
    to pay.

    ``matched`` are the scans with a source match. What it found does not count as
    past end of life there, unless a person has said that it is that library
    (``reviewed``, :mod:`tasks.source_match_result`).
    """
    version = ComponentVersion
    past = version.eol_state == "eol"
    eol: list[ColumnElement[int]]
    if matched:
        # The cheap condition first: the JSON is read for few rows.
        only_matched = and_(
            past,
            ScanComponent.scan_id == func.any(_ids(matched)),
            func.coalesce(ScanComponent.raw_data["source"].astext, "") == "scanoss",
            func.coalesce(ScanComponent.raw_data["reviewed"].astext, "") != "true",
        )
        eol = [func.count().filter(past, not_(only_matched)), func.count().filter(only_matched)]
    else:
        eol = [func.count().filter(past), literal(0)]
    rows = await session.execute(
        select(
            ScanComponent.scan_id,
            func.count(),
            func.count(func.distinct(ScanComponent.component_version_id)),
            func.count(
                func.distinct(
                    case((version.malicious_state.is_not(None), ScanComponent.component_version_id))
                )
            ),
            eol[0],
            func.count().filter(
                version.eol_evaluated_at.isnot(None), version.eol_state.in_(("eol", "supported"))
            ),
            eol[1],
        )
        .select_from(ScanComponent)
        .join(version, version.id == ScanComponent.component_version_id)
        .where(ScanComponent.scan_id == func.any(_ids(scan_ids)))
        .group_by(ScanComponent.scan_id)
    )
    return {scan_id: _ComponentTallies(*(int(n) for n in counts)) for scan_id, *counts in rows}


async def _static_forbidden_counts(
    session: AsyncSession, scan_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, int]:
    """Count the component_versions of each scan that carry a forbidden license.

    STATIC (no-policy) path: counts against the PERSISTED
    ``licenses.category == 'forbidden'`` stored at scan time. This is the
    byte-for-byte legacy contract; the golden ``test_policy_gate`` cases pin it.

    A single component_version may have several license_findings rows
    (declared + concluded + detected, multiple files, ...). We collapse to
    DISTINCT ``component_version_id`` so the count answers "how many
    components in this build are blocked", not "how many license rows".
    """
    if not scan_ids:
        return {}
    rows = await session.execute(
        select(
            LicenseFinding.scan_id,
            func.count(func.distinct(LicenseFinding.component_version_id)),
        )
        .select_from(LicenseFinding)
        .join(LicenseModel, LicenseModel.id == LicenseFinding.license_id)
        .where(LicenseFinding.scan_id == func.any(_ids(scan_ids)))
        .where(cast(LicenseModel.category, String) == "forbidden")
        .where(*not_excluded(LicenseFinding.scan_id, LicenseFinding.component_version_id))
        .group_by(LicenseFinding.scan_id)
    )
    return {scan_id: int(count) for scan_id, count in rows}


def active_malicious_waivers(policy: JudgingPolicy | None, now: datetime) -> frozenset[str]:
    """Base purls waived by *policy* and not yet expired.

    An entry without a parseable ``expires_at`` is ignored rather than treated
    as permanent: the schema requires the field, so a row missing it reached
    the column some other way and the conservative reading of a malformed
    waiver is "no waiver".
    """
    if policy is None:
        return frozenset()
    entries = policy.malicious_exceptions
    if not isinstance(entries, list):
        # JSONB holds whatever was written to it. A shape we cannot read is
        # not a reason to fail every gate read for this team, and it is not a
        # reason to honour waivers we cannot parse either — so: no waivers.
        log.warning("policy_gate.malicious_exceptions_malformed", policy_id=str(policy.id))
        return frozenset()
    waived: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        purl = entry.get("component_purl")
        raw_expiry = entry.get("expires_at")
        if not isinstance(purl, str) or not purl:
            continue
        if not isinstance(raw_expiry, str):
            continue
        try:
            expires = datetime.fromisoformat(raw_expiry.replace("Z", "+00:00"))
        except ValueError:
            continue
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        if expires > now:
            waived.add(malicious_catalog.base_purl(purl))
    return frozenset(waived)


def _blocking_malicious(purls: list[str], waived: frozenset[str]) -> int:
    """How many of the flagged ``purls`` no waiver covers.

    A waiver exists because the alternative is worse: an upstream false
    positive would otherwise stop every build until the advisory is retracted,
    which takes days. It buys time to challenge the advisory (nothing more),
    so it is bounded by a mandatory expiry and it only affects this count. The
    component keeps its badge everywhere else.

    Waivers are matched on the BASE purl (version stripped), because an
    advisory that names a package names it across the versions it applies to;
    asking an operator to waive each version separately during an incident
    would be the wrong ergonomics.
    """
    return sum(1 for purl in purls if malicious_catalog.base_purl(purl) not in waived)


def _static_default_for(spdx_id: str) -> str:
    """Return the static-catalog category for a SINGLE simple SPDX id.

    Lazily imports ``tasks.scan_source._LICENSE_CATEGORY_DEFAULTS`` so the heavy
    Celery scan-pipeline module is NOT pulled into the gate's import graph on the
    common (no-policy) path — this lookup only runs when a policy is active. A
    catalog-miss returns ``"unknown"`` so the policy's unknown-posture applies.
    """
    from tasks.scan_source import _LICENSE_CATEGORY_DEFAULTS

    return _LICENSE_CATEGORY_DEFAULTS.get(spdx_id, "unknown")


def _make_policy_resolver(
    policy: JudgingPolicy, component_purl: str | None = None
) -> Callable[[str], str]:
    """Build a single-id resolver that applies *policy* then the static catalog.

    The returned callable is passed to
    :func:`services.license_expression.evaluate_expression` as ``resolve_id``: it
    receives ONE operand token and returns its category. It reuses c1's pure
    :func:`services.license_policy_service.effective_category` (override >
    exception > static catalog > unknown posture) so the single-id semantics are
    shared and cannot drift.

    c3: ``component_purl`` is threaded through so a **component-scoped** exception
    ("waive this exact component") is honoured. Org/team-wide exceptions apply
    regardless; a component-scoped one applies only when its purl matches.
    """

    def _resolve(spdx_id: str) -> str:
        return effective_category(
            spdx_id,
            policy,
            _static_default_for(spdx_id),
            component_purl=component_purl,
        )

    return _resolve


async def _load_scan_license_rows(
    session: AsyncSession,
    scan_id: uuid.UUID,
) -> list[tuple[uuid.UUID, str | None, str | None]]:
    """Batch-load DISTINCT ``(component_version_id, spdx_id, purl)`` for a scan.

    One query — avoids the N+1 of re-fetching each component's license. The
    DISTINCT collapses the (declared/concluded/detected, multi-file) duplicate
    finding rows the static SQL also collapses, so the dynamic count is computed
    over the same logical set. ``spdx_id`` may be NULL (ORT custom LicenseRef-*),
    which the evaluator treats as an empty/unknown expression. ``purl`` is the
    component's ``purl_with_version`` — carried so a component-scoped exception
    (c3) can be matched against the exact component being evaluated.
    """
    stmt = (
        select(
            LicenseFinding.component_version_id,
            LicenseModel.spdx_id,
            ComponentVersion.purl_with_version,
        )
        .select_from(LicenseFinding)
        .join(LicenseModel, LicenseModel.id == LicenseFinding.license_id)
        .join(
            ComponentVersion,
            ComponentVersion.id == LicenseFinding.component_version_id,
        )
        .where(LicenseFinding.scan_id == scan_id)
        .distinct()
    )
    result = await session.execute(stmt)
    return [(row[0], row[1], row[2]) for row in result.all()]


@dataclass(frozen=True)
class ComponentPolicyVerdict:
    """The policy category a scan component's license resolves to.

    ``category`` is the worst (most restrictive) verdict across all of the
    component's license expressions under the effective policy; ``spdx_id`` is
    the expression that produced it (for the SBOM annotation's ``value``). One
    verdict per ``component_version_id``.
    """

    category: str
    spdx_id: str | None


# Category precedence — a component with several license rows takes its worst
# verdict, mirroring the classifier's "most restrictive wins" posture. Exported
# so the SBOM-profile static path (services.sbom_export) folds identically; a
# second copy there would be the "same vocabulary in two places" drift class.
CATEGORY_RANK: dict[str, int] = {
    "forbidden": 3,
    "conditional": 2,
    "unknown": 1,
    "allowed": 0,
}


def _categorize_license_rows[K: Hashable](
    rows: list[tuple[K, str | None, str | None]],
    policy: JudgingPolicy,
) -> dict[K, ComponentPolicyVerdict]:
    """Resolve already-loaded ``(component_version_id, spdx_id, purl)`` rows.

    Pure CPU over rows the caller already fetched, split out of
    :func:`compute_component_policy_categories` so a caller that has
    batch-loaded rows for SEVERAL scans in one query (see
    :func:`load_scan_license_rows_batch`) can run this per scan without an
    extra round trip per scan. Behaviour is identical to the code this
    replaced: same memoised cache, same worst-verdict-per-component reduction.
    """
    strategy = dict(policy.compound_operator_strategy or {})
    unknown_posture = policy.unknown_license_category

    # Memoise per distinct (expression, purl) — the same license string recurs
    # across many components, and the purl only changes the verdict for the rare
    # component-scoped exception, so the cache still collapses the common case.
    cache: dict[tuple[str | None, str | None], str] = {}
    verdicts: dict[K, ComponentPolicyVerdict] = {}

    for cv_id, expression, purl in rows:
        key = (expression, purl)
        if key in cache:
            category = cache[key]
        else:
            resolver = _make_policy_resolver(policy, component_purl=purl)
            category = evaluate_expression(
                expression,
                resolve_id=resolver,
                strategy=strategy,
                unknown_category=unknown_posture,
            ).category
            cache[key] = category
        prior = verdicts.get(cv_id)
        if prior is None or CATEGORY_RANK.get(category, 0) > CATEGORY_RANK.get(prior.category, 0):
            verdicts[cv_id] = ComponentPolicyVerdict(category=category, spdx_id=expression)

    return verdicts


async def stored_license_categories(
    session: AsyncSession, licenses: Collection[str]
) -> dict[str, str]:
    """The category each license is judged by where no policy is in force: the
    one stored with it, else the catalog's."""
    from tasks.scan_source import _classify_license_category

    if not licenses:
        return {}
    rows = await session.execute(
        select(LicenseModel.spdx_id, cast(LicenseModel.category, String)).where(
            LicenseModel.spdx_id == func.any(cast(list(licenses), ARRAY(String)))
        )
    )
    stored = {str(spdx_id): str(category) for spdx_id, category in rows}
    return {name: stored.get(name) or _classify_license_category(name) for name in licenses}


def forbidden_pairs(
    pairs: Collection[tuple[str, str]],
    policy: JudgingPolicy | None,
    stored: Mapping[str, str],
) -> frozenset[tuple[str, str]]:
    """Those of the ``(license, purl)`` pairs that are forbidden now, by the rule
    a scan's own components are judged by. ``stored`` is
    :func:`stored_license_categories`."""
    if policy is None:
        return frozenset(pair for pair in pairs if stored[pair[0]] == "forbidden")
    if _without_policy(policy):
        rows = [(pair, *pair, stored[pair[0]]) for pair in pairs]
        verdicts = _categorize_stored_rows(rows, policy)
    else:
        verdicts = _categorize_license_rows([(pair, *pair) for pair in pairs], policy)
    return frozenset(pair for pair, v in verdicts.items() if v.category == "forbidden")


def _without_policy(policy: JudgingPolicy) -> bool:
    """Whether *policy* is only exceptions: the group is under no policy."""
    return isinstance(policy, AppliedPolicy) and not policy.has_policy


#: component_version_id, spdx_id, purl, the stored category
type _StoredRow[K: Hashable] = tuple[K, str | None, str | None, str]


async def _load_stored_rows(
    session: AsyncSession, scan_ids: Collection[uuid.UUID], *conditions: ColumnElement[bool]
) -> dict[uuid.UUID, list[_StoredRow[uuid.UUID]]]:
    """The license rows of each scan with ``licenses.category``."""
    grouped: dict[uuid.UUID, list[_StoredRow[uuid.UUID]]] = {}
    if not scan_ids:
        return grouped
    for scan_id, cv_id, spdx_id, purl, category in await session.execute(
        select(
            LicenseFinding.scan_id,
            LicenseFinding.component_version_id,
            LicenseModel.spdx_id,
            ComponentVersion.purl_with_version,
            cast(LicenseModel.category, String),
        )
        .select_from(LicenseFinding)
        .join(LicenseModel, LicenseModel.id == LicenseFinding.license_id)
        .join(ComponentVersion, ComponentVersion.id == LicenseFinding.component_version_id)
        .where(LicenseFinding.scan_id == func.any(_ids(scan_ids)))
        .where(*conditions)
        .distinct()
    ):
        grouped.setdefault(scan_id, []).append((cv_id, spdx_id, purl, str(category)))
    return grouped


def _categorize_stored_rows[K: Hashable](
    rows: Iterable[_StoredRow[K]], policy: JudgingPolicy
) -> dict[K, ComponentPolicyVerdict]:
    """The worst verdict per component where only exceptions apply."""
    verdicts: dict[K, ComponentPolicyVerdict] = {}
    for key, expression, purl, stored in rows:
        category = stored if expression is None else _with_exceptions(
            expression, purl, stored, policy
        )
        prior = verdicts.get(key)
        if prior is None or CATEGORY_RANK.get(category, 0) > CATEGORY_RANK.get(prior.category, 0):
            verdicts[key] = ComponentPolicyVerdict(category=category, spdx_id=expression)
    return verdicts


def _with_exceptions(expression: str, purl: str | None, stored: str, policy: JudgingPolicy) -> str:
    """The category of a license that is stored as *stored*, under exceptions only.

    It is the stored one unless a part of the expression has an exception. Then the
    expression is read again with that part allowed, and the result counts only when
    it is less strict: an exception never adds a finding. A part the catalog does not
    know has the stored category. So has every other part when the catalog reads the
    whole as less strict than it is stored: it does not say which part made it so. An
    expression that cannot be read keeps its category.

    An SPDX exception after ``WITH``, such as ``Classpath-exception-2.0``, is no
    license and has no category of its own, unless the license before it does not
    explain the stored one. Any other name there counts as a license.

    Where parts that all apply are stored as unknown, an unknown one among them
    keeps the whole unknown.
    """
    excepted: set[str] = set()

    def rank(category: str) -> int:
        return CATEGORY_RANK.get(category, 0)

    strategy = dict(policy.compound_operator_strategy)

    def known(category: str) -> str:
        return stored if category == "unknown" else category

    type Part = tuple[str, bool]  # its category, and whether it is an SPDX exception

    def combine(left: Part, right: Part, operator: str) -> Part:
        if operator == "WITH" and right[1] and right[0] == "unknown":
            return left[0], False
        sides = known(left[0]), known(right[0])
        if operator != "OR" and "unknown" in sides and "forbidden" not in sides:
            return "unknown", False
        return combine_categories(*sides, operator, strategy), False

    def read(resolve: Callable[[str], str]) -> str | None:
        def part(name: str) -> Part:
            return resolve(name), is_spdx_exception(name)

        try:
            return known(fold_expression(expression, resolve_id=part, combine=combine)[0])
        except ExpressionParseError:
            return None

    def by_catalog(spdx_id: str) -> str:
        if has_exception(spdx_id, policy, purl):
            excepted.add(spdx_id)
        return _static_default_for(spdx_id)

    whole = read(by_catalog)
    if whole is None or not excepted:
        return stored
    explained = rank(whole) >= rank(stored)

    def without_excepted(spdx_id: str) -> str:
        if spdx_id in excepted:
            return "allowed"
        return by_catalog(spdx_id) if explained else stored

    rest = read(without_excepted)
    return rest if rest is not None and rank(rest) < rank(stored) else stored


class ExceptionLicenses(NamedTuple):
    """The single licenses that make a forbidden license expression forbidden."""

    names: tuple[str, ...]
    #: Those of them for which an exception alone is enough. None when two or more
    #: are needed together.
    sufficient: tuple[str, ...]


def _without_exceptions(policy: JudgingPolicy | None) -> AppliedPolicy:
    return AppliedPolicy(
        id=None,
        has_policy=policy is not None and not _without_policy(policy),
        category_overrides=(policy.category_overrides or {}) if policy else {},
        license_exceptions=(),
        malicious_exceptions=(),
        unknown_license_category=policy.unknown_license_category if policy else "conditional",
        compound_operator_strategy=(policy.compound_operator_strategy or {}) if policy else {},
    )


def no_exception_reason(
    expression: str | None, stored: str, policy: JudgingPolicy | None
) -> Literal["unreadable", "not_forbidden"] | None:
    """Why no exception can be offered for a license stored as *stored*, where one
    would be expected.

    ``unreadable``: it is forbidden and its name cannot be read. A policy judges
    such a name by ``unknown_license_category`` alone, not by an override either.
    ``not_forbidden``: it is stored as forbidden, but the policy in force does not
    forbid it.
    """
    name = expression or ""
    if license_ids(name) and (stored != "forbidden" or exception_licenses(name, stored, policy)[0]):
        return None
    if forbidden_pairs([(name, "")], _without_exceptions(policy), {name: stored}):
        return "unreadable"
    return "not_forbidden" if stored == "forbidden" else None


def exception_licenses(
    expression: str, stored: str, policy: JudgingPolicy | None
) -> ExceptionLicenses:
    """What an exception can be for so that *expression*, stored as *stored*, stops
    being forbidden. The exceptions of *policy* are left out: a name that has one
    stays, so that it can be removed.

    A single license is its own answer. None when the policy does not forbid the
    expression as a whole, and none for a name that cannot be read: it is judged
    without looking for an exception.
    """
    ids = license_ids(expression)
    if ids in ((), (expression,)):
        return ExceptionLicenses(ids, ids)
    bare = _without_exceptions(policy)
    ruled = bare.has_policy
    strategy = dict(bare.compound_operator_strategy)

    def forbidden_with(names: Iterable[str]) -> bool:
        judged = replace(bare, license_exceptions=[{"spdx_id": name} for name in names])
        pair = (expression, "")
        return pair in forbidden_pairs([pair], judged, {expression: stored})

    if not forbidden_with(()):
        return ExceptionLicenses((), ())

    type Part = tuple[str, tuple[str, ...], bool]

    def blamed(resolve: Callable[[str], str]) -> tuple[str, tuple[str, ...]]:
        """The category, and the names a forbidden one comes from. It reads the
        parts as :func:`_with_exceptions` does where no policy applies."""

        def known(category: str) -> str:
            return stored if category == "unknown" and not ruled else category

        def leaf(name: str) -> Part:
            category = resolve(name)
            forbidden = known(category) == "forbidden"
            return category, (name,) if forbidden else (), is_spdx_exception(name)

        def join(left: Part, right: Part, operator: str) -> Part:
            if operator == "WITH" and right[2] and right[0] == "unknown":
                return left[0], left[1], False
            category = combine_categories(known(left[0]), known(right[0]), operator, strategy)
            return category, left[1] + right[1] if category == "forbidden" else (), False

        category, names, _ = fold_expression(expression, resolve_id=leaf, combine=join)
        return known(category), names

    category, names = blamed(_make_policy_resolver(bare) if ruled else _static_default_for)
    if category != "forbidden":
        # The catalog does not say which part made it so, and each one counts.
        category, names = blamed(lambda _name: stored)
    names = tuple(dict.fromkeys(names))
    return ExceptionLicenses(names, tuple(n for n in names if not forbidden_with([n])))


async def compute_component_policy_categories(
    session: AsyncSession,
    scan_id: uuid.UUID,
    policy: JudgingPolicy,
) -> dict[uuid.UUID, ComponentPolicyVerdict]:
    """Resolve every scan component's license to its policy category.

    Re-classifies each component's stored license expression through the policy
    (overrides / exceptions / compound-operator strategy / unknown posture) via
    the hardened compound-SPDX evaluator, keeping the WORST verdict per DISTINCT
    ``component_version_id``. Shared by the build gate's forbidden count and the
    C3 policy-annotated / policy-filtered SBOM export.

    Performance: one batched query loads the (cv, expression) pairs; the
    evaluation is pure CPU over a memoised cache so a license shared by many
    components is classified once. The evaluator is hardened against adversarial
    expressions (length/depth/token bounds; un-parseable → the policy's unknown
    posture), so a hostile SBOM can never hang or crash the gate.

    Single-scan only: a caller resolving several scans at once (the dashboard
    action queue, across a policy-enabled team's whole portfolio) should use
    :func:`load_scan_license_rows_batch` plus :func:`_categorize_license_rows`
    directly instead of calling this once per scan, which is the N+1 that
    function replaced.
    """
    if _without_policy(policy):
        stored = await _load_stored_rows(session, [scan_id])
        return _categorize_stored_rows(stored.get(scan_id, []), policy)
    rows = await _load_scan_license_rows(session, scan_id)
    return _categorize_license_rows(rows, policy)


async def load_scan_license_rows_batch(
    session: AsyncSession,
    scan_ids: list[uuid.UUID],
) -> dict[uuid.UUID, list[tuple[uuid.UUID, str | None, str | None]]]:
    """Batch-load DISTINCT ``(component_version_id, spdx_id, purl)`` for MANY scans.

    One query for the whole batch, grouped by ``scan_id`` in Python afterwards.
    This is the multi-scan sibling of :func:`_load_scan_license_rows`, which
    the SBOM export reads one scan with. The gate judges a whole portfolio in
    one call for the dashboard's blocked list, and a query per scan there was
    exactly the N+1 this function exists to avoid. Components left out of the
    verdict (``services.dependency_scope``) are not in the answer.

    Callers are responsible for scoping ``scan_ids`` to what the caller may
    see; this function does not itself re-check project or team visibility,
    matching the single-scan sibling.
    """
    if not scan_ids:
        return {}
    stmt = (
        select(
            LicenseFinding.scan_id,
            LicenseFinding.component_version_id,
            LicenseModel.spdx_id,
            ComponentVersion.purl_with_version,
        )
        .select_from(LicenseFinding)
        .join(LicenseModel, LicenseModel.id == LicenseFinding.license_id)
        .join(
            ComponentVersion,
            ComponentVersion.id == LicenseFinding.component_version_id,
        )
        .where(LicenseFinding.scan_id == func.any(_ids(scan_ids)))
        .where(*not_excluded(LicenseFinding.scan_id, LicenseFinding.component_version_id))
        .distinct()
    )
    result = await session.execute(stmt)
    grouped: dict[uuid.UUID, list[tuple[uuid.UUID, str | None, str | None]]] = {}
    for scan_id, cv_id, spdx_id, purl in result.all():
        grouped.setdefault(scan_id, []).append((cv_id, spdx_id, purl))
    return grouped


async def load_flagged_purls_batch(
    session: AsyncSession,
    scan_ids: list[uuid.UUID],
) -> dict[uuid.UUID, list[str]]:
    """Batch-load flagged component purls for MANY scans in one round trip.

    The purls come back rather than a count because the caller subtracts
    policy waivers before counting. Rides the partial index on flagged rows.
    One query for every scan asked about, for the reason
    :func:`load_scan_license_rows_batch` gives, and with the same visibility
    caveat: callers scope ``scan_ids`` before calling.
    """
    if not scan_ids:
        return {}
    stmt = (
        select(ScanComponent.scan_id, ComponentVersion.purl_with_version)
        .select_from(ScanComponent)
        .join(
            ComponentVersion,
            ComponentVersion.id == ScanComponent.component_version_id,
        )
        .where(ScanComponent.scan_id == func.any(_ids(scan_ids)))
        .where(ComponentVersion.malicious_state == "flagged")
        .distinct()
    )
    result = await session.execute(stmt)
    grouped: dict[uuid.UUID, list[str]] = {}
    for scan_id, purl in result.all():
        grouped.setdefault(scan_id, []).append(purl)
    return grouped


async def applied_license_policies(
    session: AsyncSession, project_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, JudgingPolicy | None]:
    """The EFFECTIVE, ENABLED license policy of each project (team >
    org-default > none), None for a project that is gone."""
    rows = await session.execute(
        select(Project.id, Project.team_id).where(Project.id == func.any(_ids(project_ids)))
    )
    teams = {project_id: team_id for project_id, team_id in rows}
    policies = await get_applied_policies(session, set(teams.values()))
    return {
        project_id: policies[teams[project_id]] if project_id in teams else None
        for project_id in project_ids
    }


async def _forbidden_license_counts(
    session: AsyncSession, policies: Mapping[uuid.UUID, JudgingPolicy | None]
) -> dict[uuid.UUID, int]:
    """Forbidden-license count per scan, dynamic under the scan's effective
    policy, else static.

    The re-classification is per-scan CPU work over a memoised cache; its rows
    are loaded with one query for every scan that needs them.
    """
    counts = await _static_forbidden_counts(
        session, [scan_id for scan_id, policy in policies.items() if policy is None]
    )
    judged = {scan_id: policy for scan_id, policy in policies.items() if policy is not None}
    excepted = {scan_id: policy for scan_id, policy in judged.items() if _without_policy(policy)}
    # Only a forbidden license can count: an exception makes none.
    stored = await _load_stored_rows(
        session,
        list(excepted),
        cast(LicenseModel.category, String) == "forbidden",
        *not_excluded(LicenseFinding.scan_id, LicenseFinding.component_version_id),
    )
    for scan_id, policy in excepted.items():
        verdicts = _categorize_stored_rows(stored.get(scan_id, []), policy)
        counts[scan_id] = sum(1 for v in verdicts.values() if v.category == "forbidden")
    ruled = {scan_id: policy for scan_id, policy in judged.items() if scan_id not in excepted}
    rows = await load_scan_license_rows_batch(session, list(ruled))
    for scan_id, policy in ruled.items():
        verdicts = _categorize_license_rows(rows.get(scan_id, []), policy)
        counts[scan_id] = sum(1 for v in verdicts.values() if v.category == "forbidden")
    return counts


async def left_out_component_version_ids(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    scan_id: uuid.UUID,
    excluded: frozenset[uuid.UUID],
    epss_threshold: float | None,
    kev: bool,
) -> set[uuid.UUID]:
    """Those of ``excluded`` with an open finding that meets the EPSS or KEV
    condition, or a forbidden license.

    For the per-gate SCA check (``services.gate_checks``), which replaces the
    severity clause and so leaves the critical findings to itself."""
    policies = await applied_license_policies(session, [project_id])
    left_out = await _left_out_by_scan(
        session,
        {scan_id: excluded},
        judged_with={scan_id: (epss_threshold, False)},
        kev=kev,
        policies={scan_id: policies[project_id]},
        criticals=False,
    )
    return left_out[scan_id]


async def _left_out_by_scan(
    session: AsyncSession,
    excluded: Mapping[uuid.UUID, frozenset[uuid.UUID]],
    *,
    judged_with: Mapping[uuid.UUID, tuple[float | None, bool]],
    kev: bool,
    policies: Mapping[uuid.UUID, JudgingPolicy | None],
    criticals: bool,
) -> dict[uuid.UUID, set[uuid.UUID]]:
    """Per scan, the ``excluded`` components the exclusion actually took
    something away from: an open finding one of the verdict conditions reads
    (a critical one only with ``criticals``), or a forbidden license under the
    same static or team policy. ``judged_with`` as :func:`judged_scans`."""
    left_out: dict[uuid.UUID, set[uuid.UUID]] = {scan_id: set() for scan_id in excluded}
    if not excluded:
        return left_out
    components = _ids(frozenset().union(*excluded.values()))

    def keep(rows: Iterable[Any]) -> None:
        # Left out of one scan says nothing about another that has it too.
        for scan_id, component_version_id in rows:
            if component_version_id in excluded[scan_id]:
                left_out[scan_id].add(component_version_id)

    vuln = VulnerabilityModel
    finding = VulnerabilityFinding
    judged = judged_scans({scan_id: judged_with[scan_id] for scan_id in excluded})
    reasons: list[ColumnElement[bool]] = []
    if criticals:
        reasons.append(
            and_(
                cast(vuln.severity, String) == "critical",
                or_(~judged.c.relax, finding.reachable.isnot(False)),
            )
        )
    if any(judged_with[scan_id][0] is not None for scan_id in excluded):
        reasons.append(vuln.epss_score >= judged.c.epss_threshold)
    if kev:
        reasons.append(vuln.kev.is_(True))
    if reasons:
        verdict = _gate_verdict()
        keep(
            await session.execute(
                select(finding.scan_id, finding.component_version_id)
                .select_from(finding)
                .join(verdict, verdict.c.vulnerability_finding_id == finding.id)
                .join(vuln, vuln.id == finding.vulnerability_id)
                .join(judged, judged.c.scan_id == finding.scan_id)
                .where(_open(verdict))
                .where(finding.component_version_id == func.any(components))
                .where(or_(*reasons))
                .distinct()
            )
        )

    unruled = [scan_id for scan_id in excluded if policies[scan_id] is None]
    if unruled:
        keep(
            await session.execute(
                select(LicenseFinding.scan_id, LicenseFinding.component_version_id)
                .join(LicenseModel, LicenseModel.id == LicenseFinding.license_id)
                .where(LicenseFinding.scan_id == func.any(_ids(unruled)))
                .where(LicenseFinding.component_version_id == func.any(components))
                .where(cast(LicenseModel.category, String) == "forbidden")
                .distinct()
            )
        )
    judged_by = {scan_id: policy for scan_id, policy in policies.items() if policy is not None}
    excepted = [s for s in excluded if s in judged_by and _without_policy(judged_by[s])]
    stored = await _load_stored_rows(
        session,
        excepted,
        cast(LicenseModel.category, String) == "forbidden",
        LicenseFinding.component_version_id == func.any(components),
    )
    for scan_id in excepted:
        found = _categorize_stored_rows(stored.get(scan_id, []), judged_by[scan_id])
        keep((scan_id, cv_id) for cv_id, v in found.items() if v.category == "forbidden")
    ruled = [s for s in excluded if s in judged_by and s not in excepted]
    if ruled:
        by_scan: dict[uuid.UUID, list[tuple[uuid.UUID, str | None, str | None]]] = {}
        for scan_id, *row in await session.execute(
            select(
                LicenseFinding.scan_id,
                LicenseFinding.component_version_id,
                LicenseModel.spdx_id,
                ComponentVersion.purl_with_version,
            )
            .select_from(LicenseFinding)
            .join(LicenseModel, LicenseModel.id == LicenseFinding.license_id)
            .join(ComponentVersion, ComponentVersion.id == LicenseFinding.component_version_id)
            .where(LicenseFinding.scan_id == func.any(_ids(ruled)))
            .where(LicenseFinding.component_version_id == func.any(components))
            .distinct()
        ):
            by_scan.setdefault(scan_id, []).append((row[0], row[1], row[2]))
        for scan_id in ruled:
            verdicts = _categorize_license_rows(by_scan.get(scan_id, []), judged_by[scan_id])
            keep((scan_id, cv_id) for cv_id, v in verdicts.items() if v.category == "forbidden")
    return left_out


def critical_clause(critical_cve_count: int, reachable_critical_only: bool) -> str:
    """The critical clause of ``reason``, which always comes first. Shared
    with ``services.gate_checks.reflect_exceptions`` (unit 4-24), which
    rewrites only this clause."""
    noun = "reachable critical" if reachable_critical_only else "critical"
    return f"{critical_cve_count} {noun} {'CVE' if critical_cve_count == 1 else 'CVEs'} detected"


def _build_reason(
    critical_cve_count: int,
    forbidden_license_count: int,
    epss_gate_count: int = 0,
    epss_threshold: float | None = None,
    malicious_component_count: int = 0,
    *,
    reachable_critical_only: bool = False,
    epss_blocked: bool = False,
    kev_gate_count: int = 0,
    kev_blocked: bool = False,
    eol_gate_count: int = 0,
    eol_blocked: bool = False,
    incomplete_scan_blocked: bool = False,
    incomplete_scan_outcome: str = AXIS_NOT_CONFIGURED,
    incomplete_scan_basis: str | None = None,
    source_match: EvidenceVerdict | None = None,
) -> str | None:
    """Compose the human-readable ``reason`` field. ``None`` on pass.

    The EPSS clause is appended only when the EPSS gate is active
    (``epss_threshold`` is not None) AND at least one finding tripped it, so a
    disabled or passing EPSS gate leaves the legacy reason text untouched.

    ``reachable_critical_only`` only changes the WORDING of the critical clause
    (it reads "reachable critical CVE(s)" so the reviewer knows the count was
    narrowed to reachable findings). The counting is done by the caller; with the
    flag off the legacy "critical CVE(s) detected" wording is byte-for-byte
    preserved.
    """
    parts: list[str] = []
    if critical_cve_count > 0:
        parts.append(critical_clause(critical_cve_count, reachable_critical_only))
    if forbidden_license_count > 0:
        parts.append(
            f"{forbidden_license_count} forbidden-licensed "
            f"{'component' if forbidden_license_count == 1 else 'components'} detected",
        )
    if epss_threshold is not None and epss_gate_count > 0:
        parts.append(
            f"{epss_gate_count} open "
            f"{'CVE' if epss_gate_count == 1 else 'CVEs'} with EPSS >= {epss_threshold:g}",
        )
    if epss_blocked:
        # Worded as what happened rather than as a count: there is no count to
        # give. The reader's action is to get EPSS data in, not to fix a CVE.
        parts.append(
            f"the EPSS >= {epss_threshold:g} gate could not be evaluated "
            "because no open finding on this scan has an EPSS score"
        )
    if kev_gate_count > 0:
        # Named for what it is rather than by severity: these are being
        # exploited now, which is a different argument for patching than "this
        # scores 9.8".
        parts.append(
            f"{kev_gate_count} open "
            f"{'CVE' if kev_gate_count == 1 else 'CVEs'} listed as known-exploited (CISA KEV)",
        )
    if kev_blocked:
        parts.append(
            "the known-exploited (KEV) gate could not be evaluated because the "
            "KEV catalog has never been synced on this deployment"
        )
    if eol_gate_count > 0:
        parts.append(
            f"{eol_gate_count} "
            f"{'component' if eol_gate_count == 1 else 'components'} past end of life",
        )
    if eol_blocked:
        parts.append(
            "the end-of-life gate could not be evaluated because no component "
            "on this scan has been checked against the lifecycle catalog"
        )
    if incomplete_scan_blocked:
        detail = f" ({incomplete_scan_basis})" if incomplete_scan_basis else ""
        if incomplete_scan_outcome == sbom_completeness.INCOMPLETE:
            parts.append(
                f"the scan is incomplete{detail}: components, dependencies or "
                "vulnerability matches may be missing, so the counts above understate "
                "the risk"
            )
        else:
            parts.append(
                f"the scan's completeness could not be established{detail}, and "
                "GATE_INCOMPLETE_SCAN_ON_UNKNOWN is set to block"
            )
    if malicious_component_count > 0:
        # Worded as an instruction, not a count: an upgrade is the wrong move
        # here and the reason line is often all a CI reader sees.
        parts.append(
            f"{malicious_component_count} known-malicious "
            f"{'package' if malicious_component_count == 1 else 'packages'} "
            f"detected — remove and rotate exposed credentials",
        )
    if source_match is not None and source_match.blocking:
        parts.append(blocking_clause(source_match))
    if not parts:
        return None
    return "; ".join(parts)


@dataclass(frozen=True)
class _Settings:
    """What one project is judged with, policy first and environment second."""

    epss_threshold: float | None
    #: Opt-in reachable-only critical mode (default OFF: legacy behaviour).
    reachable_critical_only: bool
    #: #26: on by default; see the resolver for why this one differs.
    malicious_gate_enabled: bool


@dataclass(frozen=True)
class _Axes:
    """The deployment-wide settings, read once per call (core rule 11)."""

    epss_on_missing_data: str
    kev: bool
    kev_on_missing_data: str
    eol: bool
    eol_on_missing_data: str
    incomplete_scan: bool
    incomplete_scan_on_unknown: str


def _read_axes() -> _Axes:
    return _Axes(
        epss_on_missing_data=_resolve_epss_on_missing_data(),
        kev=_resolve_axis_enabled("GATE_KEV_ENABLED"),
        kev_on_missing_data=_resolve_axis_on_missing_data("GATE_KEV_ON_MISSING_DATA"),
        eol=_resolve_axis_enabled("GATE_EOL_ENABLED"),
        eol_on_missing_data=_resolve_axis_on_missing_data("GATE_EOL_ON_MISSING_DATA"),
        incomplete_scan=_resolve_axis_enabled("GATE_INCOMPLETE_SCAN_ENABLED"),
        incomplete_scan_on_unknown=_resolve_axis_on_missing_data("GATE_INCOMPLETE_SCAN_ON_UNKNOWN"),
    )


async def _settings_of(
    session: AsyncSession, project_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, _Settings]:
    """An organization or team may have written a policy row. Fields it left
    NULL fall through to the environment, so a deployment with no rows
    evaluates exactly as it did before the table existed. This is the one
    place the two sources meet."""
    policies = await resolve_for_projects(session, project_ids)
    read: dict[str, Any] = {}

    def fallback(resolver: Callable[[], Any]) -> Any:
        # Once per call, and only when some project needs it: a resolver
        # warns about a value it cannot read.
        if resolver.__name__ not in read:
            read[resolver.__name__] = resolver()
        return read[resolver.__name__]

    return {
        project_id: _Settings(
            epss_threshold=(
                policy.epss_threshold
                if policy.epss_threshold is not None
                else fallback(_resolve_epss_threshold)
            ),
            reachable_critical_only=(
                policy.reachable_critical_only
                if policy.reachable_critical_only is not None
                else fallback(_resolve_reachable_critical_only)
            ),
            malicious_gate_enabled=(
                policy.malicious_blocks
                if policy.malicious_blocks is not None
                else fallback(_resolve_gate_malicious_enabled)
            ),
        )
        for project_id, policy in policies.items()
    }


@dataclass(frozen=True)
class Judging:
    """What one project is judged with, for a reader that compares two states of
    a scan (``services.source_match_effect``)."""

    epss_threshold: float | None
    epss_on_missing_data: str
    kev: bool
    kev_on_missing_data: str
    eol: bool
    reachable_critical_only: bool
    malicious_gate_enabled: bool
    policy: JudgingPolicy | None


async def judging_of(session: AsyncSession, project_id: uuid.UUID) -> Judging:
    settings = (await _settings_of(session, [project_id]))[project_id]
    axes = _read_axes()
    return Judging(
        epss_threshold=settings.epss_threshold,
        epss_on_missing_data=axes.epss_on_missing_data,
        kev=axes.kev,
        kev_on_missing_data=axes.kev_on_missing_data,
        eol=axes.eol,
        reachable_critical_only=settings.reachable_critical_only,
        malicious_gate_enabled=settings.malicious_gate_enabled,
        policy=(await applied_license_policies(session, [project_id]))[project_id],
    )


@dataclass(frozen=True)
class _ScanInputs:
    """Everything the verdict on one scan is decided from, besides settings."""

    counts: VerdictCounts
    forbidden_license_count: int
    components: _ComponentTallies
    flagged_purls: list[str]
    waived_purls: frozenset[str]
    #: Components left out; None while the exclusion is switched off.
    left_out: int | None
    #: None while the incomplete-scan axis is off.
    completeness: sbom_completeness.Completeness | None
    component_outcome: str | None
    source_match: EvidenceVerdict | None = None
    #: Libraries past end of life that only a match found, in the scan or in
    #: the evidence it is judged on.
    matched_eol: int = 0


@dataclass(frozen=True)
class _Evaluation:
    result: GateResult
    #: None when there was no scan to judge.
    inputs: _ScanInputs | None = None


async def _source_matches(
    session: AsyncSession,
    stored_bytes: Mapping[uuid.UUID, int],
    policies: Mapping[uuid.UUID, JudgingPolicy | None],
    malicious_blocks: Collection[uuid.UUID],
    now: datetime,
    *,
    without_approvals: bool = False,
) -> tuple[dict[uuid.UUID, EvidenceVerdict], dict[uuid.UUID, int]]:
    """How each scan is judged on what an earlier source match found, and how many
    of those libraries are past end of life.

    ``stored_bytes`` are the scans to look at (``matched_scans``). They are judged
    a batch at a time and their evidence is let go in between. No statement is run
    for a portfolio in which every match was confirmed and counted."""
    judged: dict[uuid.UUID, EvidenceVerdict] = {}
    past: dict[uuid.UUID, int] = {}
    for batch in batches(stored_bytes):
        records = await load_records(session, batch, without_approvals=without_approvals)
        facts = await load_facts(session, list(records.values()))
        pairs, unjudged = await asyncio.to_thread(_license_pairs, records, policies)
        stored = await stored_license_categories(session, unjudged)
        # Off the event loop: thousands of license expressions can take a while.
        verdicts, ended = await asyncio.to_thread(
            _judge_matches, records, pairs, facts, stored, policies, malicious_blocks, now
        )
        judged.update(verdicts)
        past.update(ended)
    return judged, past


def _license_pairs(
    records: Mapping[uuid.UUID, MatchRecord], policies: Mapping[uuid.UUID, JudgingPolicy | None]
) -> tuple[dict[uuid.UUID, set[tuple[str, str]]], set[str]]:
    """The ``(license, purl)`` pairs of each scan, and the licenses whose stored
    category is needed: no policy judges them, or only exceptions do."""
    pairs = {
        scan_id: {
            (name, purl)
            for given, purl in record.license_pairs
            # Each license of an expression too: an exception is for one of them.
            for name in (given, *license_ids(given))
        }
        for scan_id, record in records.items()
    }
    return pairs, {
        name
        for scan_id, own in pairs.items()
        if (policy := policies[scan_id]) is None or _without_policy(policy)
        for name, _ in own
    }


def _judge_matches(
    records: Mapping[uuid.UUID, MatchRecord],
    pairs: Mapping[uuid.UUID, set[tuple[str, str]]],
    facts: LibraryFacts,
    stored: Mapping[str, str],
    policies: Mapping[uuid.UUID, JudgingPolicy | None],
    malicious_blocks: Collection[uuid.UUID],
    now: datetime,
) -> tuple[dict[uuid.UUID, EvidenceVerdict], dict[uuid.UUID, int]]:
    """:func:`_source_matches` of one batch. No I/O."""
    # Projects of one group share a policy, and mostly the libraries too. By the
    # object, not its ``id``: groups under one stored policy have it in common, and
    # each can have exceptions of its own beside it.
    together: dict[int, tuple[JudgingPolicy | None, set[tuple[str, str]]]] = {}
    for scan_id, own in pairs.items():
        policy = policies[scan_id]
        together.setdefault(id(policy), (policy, set()))[1].update(own)
    forbidden = {
        key: forbidden_pairs(own, policy, stored) for key, (policy, own) in together.items()
    }

    judged: dict[uuid.UUID, EvidenceVerdict] = {}
    past: dict[uuid.UUID, int] = {}
    for scan_id, record in records.items():
        policy = policies[scan_id]
        match = judge(
            record,
            facts,
            forbidden=forbidden[id(policy)],
            malicious_blocks=scan_id in malicious_blocks,
            waived=active_malicious_waivers(policy, now) if facts.malicious else (),
        )
        if match is not None:
            judged[scan_id] = match
        # A declared component is not known by the match alone: the scan counts it.
        past[scan_id] = sum(
            item["purl"] in facts.end_of_life and not item.get("declared")
            for item in record.components
        )
    return judged, past


async def _load_inputs(
    session: AsyncSession,
    scans: Mapping[uuid.UUID, uuid.UUID],
    settings: Mapping[uuid.UUID, _Settings],
    axes: _Axes,
    now: datetime,
    *,
    without_approvals: bool = False,
) -> dict[uuid.UUID, _ScanInputs]:
    """The inputs of each project's scan. The number of statements does not
    depend on how many projects there are."""
    scan_ids = list(scans.values())
    thresholds = {scans[p]: settings[p].epss_threshold for p in scans}
    # Every count over the findings' verdicts in one statement, so they all
    # describe one committed state of the scan (unit 2b-13a). The EPSS and
    # KEV columns are asked for only when their axis is on.
    if len(scan_ids) == 1:
        ((only, threshold),) = thresholds.items()
        counts = {
            only: await _verdict_counts(session, only, epss_threshold=threshold, kev=axes.kev)
        }
    else:
        counts = await _verdict_counts_by_scan(session, thresholds, kev=axes.kev)

    by_project = await applied_license_policies(session, scans)
    policies = {scans[p]: by_project[p] for p in scans}
    forbidden = await _forbidden_license_counts(session, policies)

    with_match, stored_bytes = await matched_scans(session, scan_ids)
    malicious = [scans[p] for p in scans if settings[p].malicious_gate_enabled]
    matches, matched_eol = await _source_matches(
        session,
        stored_bytes,
        policies,
        set(malicious),
        now,
        without_approvals=without_approvals,
    )
    components: dict[uuid.UUID, _ComponentTallies] = {}
    if malicious or axes.eol or axes.incomplete_scan:
        components = await _component_tallies(
            session, scan_ids, matched=with_match if axes.eol else ()
        )
    flagged = await load_flagged_purls_batch(session, malicious)
    records = await _scan_records(session, scan_ids)
    graphs = await _scans_with_a_graph(session, scan_ids) if axes.incomplete_scan else frozenset()

    left_out: dict[uuid.UUID, set[uuid.UUID]] | None = None
    if dependency_scope_excluded_enabled():
        left_out = await _left_out_by_scan(
            session,
            await excluded_component_version_ids_by_scan(session, scan_ids),
            judged_with={
                scans[p]: (
                    settings[p].epss_threshold,
                    _relaxation_applies(settings[p], counts[scans[p]]),
                )
                for p in scans
            },
            kev=axes.kev,
            policies=policies,
            criticals=True,
        )

    inputs: dict[uuid.UUID, _ScanInputs] = {}
    for project_id, scan_id in scans.items():
        kind, metadata = records.get(scan_id, (None, {}))
        tallies = components.get(scan_id, _ComponentTallies())
        purls = flagged.get(scan_id, [])
        inputs[project_id] = _ScanInputs(
            counts=counts[scan_id],
            forbidden_license_count=forbidden.get(scan_id, 0),
            components=tallies,
            flagged_purls=purls,
            waived_purls=(
                active_malicious_waivers(policies[scan_id], now) if purls else frozenset()
            ),
            left_out=None if left_out is None else len(left_out.get(scan_id, ())),
            completeness=(
                _completeness(
                    kind,
                    metadata,
                    components=tallies.components,
                    has_graph=scan_id in graphs,
                )
                if axes.incomplete_scan
                else None
            ),
            component_outcome=_recorded_component_outcome(metadata),
            source_match=matches.get(scan_id),
            matched_eol=(tallies.eol_matched + matched_eol.get(scan_id, 0)) if axes.eol else 0,
        )
    return inputs


def _relaxation_applies(settings: _Settings, counts: VerdictCounts) -> bool:
    """Opt-in (flag on) with SAFE-BY-DEFAULT FALLBACK: the relaxation applies
    ONLY when this scan's open criticals were actually reachability-analysed
    (``counts.critical_analysed > 0``: true on Go scans, false on never-analysed
    ecosystems like a pure-npm/PyPI scan whose findings are all NULL). When it
    applies, we exclude ONLY proven-unreachable (``reachable IS FALSE``)
    criticals; NULL (not analysed) stays blocking. When it does NOT apply
    (analysed == 0), we fall back to the full legacy blocking population so the
    gate is never silently disabled on an un-analysed ecosystem."""
    return settings.reachable_critical_only and counts.critical_analysed > 0


def _no_scan_result(
    project_id: uuid.UUID, settings: _Settings, evaluated_at: datetime
) -> GateResult:
    """No signal: we explicitly pass. See module docstring. The EPSS threshold
    is still in the answer, so callers can render "EPSS gate: 0.5 (no
    signal)" consistently."""
    return GateResult(
        gate="pass",
        reason=None,
        critical_cve_count=0,
        forbidden_license_count=0,
        project_id=project_id,
        scan_id=None,
        evaluated_at=evaluated_at,
        epss_threshold=settings.epss_threshold,
        reachable_gate_enforced=settings.reachable_critical_only,
        # Nothing was evaluated because nothing was scanned. Claiming the
        # axis was enforced here would be the same lie as reporting a
        # clean result for an unexamined scan.
        malicious_gate_enforced=False,
    )


def _decide(
    project_id: uuid.UUID,
    scan_id: uuid.UUID,
    settings: _Settings,
    axes: _Axes,
    inputs: _ScanInputs,
    evaluated_at: datetime,
) -> GateResult:
    """The verdict, out of what was read. No I/O, and nothing here knows
    whether other projects were judged in the same call."""
    counts = inputs.counts

    # ER43: what the EPSS count means when it is 0.
    epss_outcome = EPSS_NOT_CONFIGURED
    if settings.epss_threshold is not None:
        epss_outcome = classify_epss_gate_outcome(
            threshold=settings.epss_threshold,
            open_findings=counts.epss_open,
            findings_with_score=counts.epss_scored,
        )
    # ER29 KEV and end-of-life axes, same shape. Like EPSS, a count alone
    # cannot say whether the catalog was ever consulted.
    kev_outcome = eol_outcome = AXIS_NOT_CONFIGURED
    if axes.kev:
        kev_outcome = classify_axis_outcome(
            configured=True, candidates=counts.kev_open, with_data=counts.kev_reconciled
        )
    if axes.eol:
        eol_outcome = classify_axis_outcome(
            configured=True,
            candidates=inputs.components.components,
            with_data=inputs.components.eol_known,
        )
    eol_gate_count = inputs.components.eol if axes.eol else 0
    # U3-D incomplete-scan axis, same opt-in shape.
    incomplete_scan_outcome = AXIS_NOT_CONFIGURED
    incomplete_scan_basis: str | None = None
    if inputs.completeness is not None:
        incomplete_scan_outcome = inputs.completeness.assemblies
        incomplete_scan_basis = inputs.completeness.basis

    malicious_component_count = 0
    malicious_scan_assessed = False
    if settings.malicious_gate_enabled:
        malicious_component_count = _blocking_malicious(inputs.flagged_purls, inputs.waived_purls)
        # Every component, not merely one. The persist hook disables its
        # evaluator on the first exception and leaves the rest of the scan
        # unstamped, so a partially evaluated scan is the realistic failure,
        # and `assessed > 0` would call that "assessed" and report a clean
        # zero for the 4,998 rows nobody looked at. An empty scan satisfies
        # this trivially, which is correct: there was nothing to examine.
        malicious_scan_assessed = (
            inputs.components.malicious_assessed == inputs.components.versions
        )

    # The critical count that DRIVES the verdict. By default every open
    # critical blocks. total - unreachable == (reachable + null): NULL is kept
    # conservatively.
    relaxation_applies = _relaxation_applies(settings, counts)
    blocking_critical_count = counts.critical - (
        counts.critical_unreachable if relaxation_applies else 0
    )

    # Reason wording reflects the narrowed population only when the relaxation is
    # actually in effect for this scan (analysed). On the safe-fallback path the
    # legacy "critical" wording is preserved: the operator turned the flag on but
    # it had no effect, so we must not claim "reachable critical".
    reason = _build_reason(
        blocking_critical_count,
        inputs.forbidden_license_count,
        counts.epss_above,
        settings.epss_threshold,
        malicious_component_count,
        reachable_critical_only=relaxation_applies,
        epss_blocked=epss_gate_blocks(epss_outcome, axes.epss_on_missing_data),
        kev_gate_count=counts.kev_listed,
        kev_blocked=axis_blocks(kev_outcome, axes.kev_on_missing_data),
        eol_gate_count=eol_gate_count,
        eol_blocked=axis_blocks(eol_outcome, axes.eol_on_missing_data),
        incomplete_scan_blocked=axes.incomplete_scan
        and incomplete_scan_blocks(incomplete_scan_outcome, axes.incomplete_scan_on_unknown),
        incomplete_scan_outcome=incomplete_scan_outcome,
        incomplete_scan_basis=incomplete_scan_basis,
        source_match=inputs.source_match,
    )
    gate: GateOutcome = "fail" if reason is not None else "pass"

    # Said on a pass too: that is where leaving something out changes the answer.
    notes: list[str] = []
    if inputs.source_match is not None and not inputs.source_match.blocking:
        notes.append(note(inputs.source_match))
    if inputs.matched_eol:
        notes.append(
            f"{inputs.matched_eol} "
            f"{'library' if inputs.matched_eol == 1 else 'libraries'} found by source matching "
            f"{'is' if inputs.matched_eol == 1 else 'are'} past end of life, which does not "
            "block before a review"
        )
    if inputs.left_out:
        notes.append(
            f"{inputs.left_out} scope-excluded "
            f"{'component' if inputs.left_out == 1 else 'components'} "
            "left out of this verdict"
        )
    if notes:
        reason = "; ".join(([] if reason is None else [reason]) + notes)

    return GateResult(
        gate=gate,
        reason=reason,
        excluded_component_count=inputs.left_out,
        # ``critical_cve_count`` reflects the count the gate ACTED ON so existing
        # consumers (SCA comment, CI) read a count consistent with the verdict.
        # The full population is recoverable as reachable + (the rest); the
        # always-present ``reachable_critical_cve_count`` is the subset signal.
        critical_cve_count=blocking_critical_count,
        forbidden_license_count=inputs.forbidden_license_count,
        project_id=project_id,
        scan_id=scan_id,
        evaluated_at=evaluated_at,
        epss_gate_count=counts.epss_above,
        kev_gate_count=counts.kev_listed,
        kev_gate_enabled=axes.kev,
        kev_outcome=kev_outcome,
        kev_on_missing_data=axes.kev_on_missing_data,
        eol_gate_count=eol_gate_count,
        eol_gate_enabled=axes.eol,
        eol_outcome=eol_outcome,
        eol_on_missing_data=axes.eol_on_missing_data,
        incomplete_scan_gate_enabled=axes.incomplete_scan,
        incomplete_scan_outcome=incomplete_scan_outcome,
        incomplete_scan_basis=incomplete_scan_basis,
        incomplete_scan_on_unknown=axes.incomplete_scan_on_unknown,
        epss_threshold=settings.epss_threshold,
        reachable_critical_cve_count=counts.critical_reachable,
        reachable_gate_enforced=settings.reachable_critical_only,
        reachable_relaxation_applied=relaxation_applies,
        malicious_component_count=malicious_component_count,
        malicious_gate_enforced=settings.malicious_gate_enabled,
        malicious_scan_assessed=malicious_scan_assessed,
        # The scan's own record of what it found. A pass on a scan with zero
        # components is not a clean bill of health, and the CI consumer needs
        # the difference in the payload rather than having to infer it from
        # counts that are all 0 for both reasons.
        component_outcome=inputs.component_outcome,
        epss_outcome=epss_outcome,
        epss_on_missing_data=axes.epss_on_missing_data,
        source_match=inputs.source_match,
        matched_eol_count=inputs.matched_eol,
    )


async def _evaluate(
    session: AsyncSession,
    scans: Mapping[uuid.UUID, uuid.UUID | None],
    *,
    without_approvals: bool = False,
) -> dict[uuid.UUID, _Evaluation]:
    """Judge each project on the scan given for it (None: it has none)."""
    if not scans:
        return {}
    evaluated_at = datetime.now(tz=UTC)
    settings = await _settings_of(session, scans)
    scanned = {p: scan_id for p, scan_id in scans.items() if scan_id is not None}
    evaluations = {
        p: _Evaluation(_no_scan_result(p, settings[p], evaluated_at))
        for p in scans
        if p not in scanned
    }
    if scanned:
        axes = _read_axes()
        inputs = await _load_inputs(
            session, scanned, settings, axes, evaluated_at, without_approvals=without_approvals
        )
        for p, scan_id in scanned.items():
            result = _decide(p, scan_id, settings[p], axes, inputs[p], evaluated_at)
            evaluations[p] = _Evaluation(result, inputs[p])
    return evaluations


def _log_evaluation(evaluation: _Evaluation) -> None:
    """The log lines of one :func:`evaluate_gate` call."""
    result, inputs = evaluation.result, evaluation.inputs
    if inputs is None:
        log.info(
            "policy_gate.evaluated",
            project_id=str(result.project_id),
            gate=result.gate,
            scan_id=None,
            critical_cve_count=0,
            forbidden_license_count=0,
            epss_gate_count=0,
            epss_threshold=result.epss_threshold,
            reachable_critical_cve_count=0,
            reachable_gate_enforced=result.reachable_gate_enforced,
            reachable_relaxation_applied=False,
            malicious_component_count=0,
            malicious_gate_enforced=False,
            malicious_scan_assessed=False,
            reason=None,
        )
        return
    counts = inputs.counts
    judged = {"project_id": str(result.project_id), "scan_id": str(result.scan_id)}
    if result.epss_outcome == EPSS_NO_DATA:
        # The operator asked this axis to block and it judged nothing.
        # Worth a WARNING whichever way the policy resolves: under
        # ``allow`` the build passed on an axis that never ran, and under
        # ``block`` the operator needs the reason the build went red.
        log.warning(
            "policy_gate.epss_no_data",
            **judged,
            epss_threshold=result.epss_threshold,
            open_findings=counts.epss_open,
            on_missing_data=result.epss_on_missing_data,
        )
    if result.kev_outcome == AXIS_NO_DATA:
        log.warning(
            "policy_gate.kev_no_data",
            **judged,
            open_findings=counts.kev_open,
            on_missing_data=result.kev_on_missing_data,
        )
    if result.eol_outcome == AXIS_NO_DATA:
        log.warning(
            "policy_gate.eol_no_data",
            **judged,
            components=inputs.components.components,
            on_missing_data=result.eol_on_missing_data,
        )
    if result.incomplete_scan_gate_enabled and (
        result.incomplete_scan_outcome != sbom_completeness.COMPLETE
    ):
        log.warning(
            "policy_gate.incomplete_scan",
            **judged,
            outcome=result.incomplete_scan_outcome,
            basis=result.incomplete_scan_basis,
            on_unknown=result.incomplete_scan_on_unknown,
        )
    if result.critical_cve_count < counts.critical:
        # The relaxation actually SUPPRESSED at least one otherwise-blocking
        # critical. The gate verdict was softened from what the legacy gate
        # would have produced, so this is WARNING, not INFO.
        log.warning(
            "policy_gate.reachable_relaxation_suppressed_criticals",
            **judged,
            all_critical_cve_count=counts.critical,
            blocking_critical_count=result.critical_cve_count,
            unreachable_critical_count=counts.critical_unreachable,
            reachable_critical_cve_count=counts.critical_reachable,
            analysed_critical_count=counts.critical_analysed,
        )
    if inputs.left_out:
        log.info(
            "policy_gate.scope_excluded", scan_id=str(result.scan_id), count=inputs.left_out
        )
    log.info(
        "policy_gate.evaluated",
        **judged,
        gate=result.gate,
        epss_outcome=result.epss_outcome,
        critical_cve_count=result.critical_cve_count,
        all_critical_cve_count=counts.critical,
        reachable_critical_cve_count=counts.critical_reachable,
        analysed_critical_count=counts.critical_analysed,
        unreachable_critical_count=counts.critical_unreachable,
        reachable_gate_enforced=result.reachable_gate_enforced,
        reachable_relaxation_applied=result.reachable_relaxation_applied,
        forbidden_license_count=result.forbidden_license_count,
        epss_gate_count=result.epss_gate_count,
        epss_threshold=result.epss_threshold,
        malicious_component_count=result.malicious_component_count,
        malicious_gate_enforced=result.malicious_gate_enforced,
        malicious_scan_assessed=result.malicious_scan_assessed,
        component_outcome=result.component_outcome,
        source_match=None if result.source_match is None else result.source_match.reason,
        source_match_blocking=(
            0 if result.source_match is None else result.source_match.blocking_count
        ),
        reason=result.reason,
    )


async def evaluate_gate(
    session: AsyncSession,
    project_id: uuid.UUID,
    *,
    scan_id: uuid.UUID | None = None,
    ref: str | None = None,
    origin: str | None = None,
    without_approvals: bool = False,
) -> GateResult:
    """Compute the build-gate verdict for ``project_id``.

    The function is a pure read against the live session: no auth check
    happens here. Callers (HTTP routers, Celery tasks) are responsible for
    asserting team access before invoking it.

    ``scan_id`` (feature #28) optionally pins the verdict to a SPECIFIC
    pre-resolved succeeded scan instead of the project's latest succeeded scan.
    The CALLER is responsible for validating that the scan belongs to this
    project and is succeeded (the HTTP layer does so via
    :func:`services.scan_resolution.resolve_snapshot_scan_id` before calling).
    When ``None`` (the default, used by CI's "latest verdict" contract) the
    latest succeeded scan is resolved here exactly as before.

    ``ref`` scopes that internal resolution to one branch, and must be passed
    whenever the caller resolved with a ref of its own. The caller's ``None``
    means "not pinned", but a ref that has never had a succeeded scan also
    resolves to ``None``. Without this parameter the two collapse and the gate
    would answer a branch-scoped request with the main line's findings, which is
    the exact confusion the ref anchor exists to prevent.

    ``without_approvals`` judges the libraries a source match review took out of
    the scan as if nothing had been approved about them. So does an ``origin`` of
    ``ref`` (``services.source_match_gate.origin_named``) that says it is a branch
    where they were approved for a tag of its name, or the other way round.
    """
    if scan_id is None:
        scan_id = await _latest_succeeded_scan_id(session, project_id, ref=ref)
        if scan_id is None and ref is not None:
            # Unit 4-06: a ref whose only succeeded scans pin older commits is
            # judged on the newest of them rather than passed with no signal.
            scan_id = await gate_fallback_scan_id(session, project_id, ref)
    if scan_id is not None and not without_approvals:
        without_approvals = await left_out_for(session, scan_id, ref, origin)
    evaluation = (
        await _evaluate(session, {project_id: scan_id}, without_approvals=without_approvals)
    )[project_id]
    _log_evaluation(evaluation)
    return evaluation.result


async def evaluate_gates(
    session: AsyncSession, scans: Mapping[uuid.UUID, uuid.UUID | None]
) -> dict[uuid.UUID, GateResult]:
    """:func:`evaluate_gate` for several projects, each on the scan given for
    it (None for a project without one), in a number of statements that does
    not grow with them. The same code decides both, and what one project gets
    does not depend on which others are asked about.

    As there, the caller answers for access, and for each scan being a
    succeeded one of its project. Nothing is logged per project: a dashboard
    read would write a line for every project of the portfolio.
    """
    return {p: e.result for p, e in (await _evaluate(session, scans)).items()}


__all__ = [
    "GateOutcome",
    "GateResult",
    "Judging",
    "active_malicious_waivers",
    "critical_clause",
    "evaluate_gate",
    "evaluate_gates",
    "forbidden_pairs",
    "gate_open_condition",
    "gate_verdict_view",
    "judged_scans",
    "judging_of",
    "load_flagged_purls_batch",
    "load_scan_license_rows_batch",
    "stored_license_categories",
]
