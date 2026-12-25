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
(``services.license_policy_service.get_effective_policy``: team > org-default >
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
Every evaluation emits a single ``policy_gate.evaluated`` log line carrying
``project_id``, ``gate``, ``critical_cve_count``, ``forbidden_license_count``,
and ``scan_id``. No PII or credential material flows through this surface,
so no masking is required — but we still avoid logging the project name or
git URL, which the team may consider sensitive.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Literal

import structlog
from sqlalchemy import String, and_, case, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement
from sqlalchemy.sql.selectable import Subquery

from core.config import dependency_scope_excluded_enabled
from models import (
    ComponentDependencyEdge,
    ComponentVersion,
    KevSyncState,
    LicenseFinding,
    LicensePolicy,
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
from services.dependency_scope import excluded_component_version_ids, not_excluded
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
from services.gate_policy_service import resolve_for_project
from services.license_expression import evaluate_expression
from services.license_policy_service import effective_category, get_effective_policy
from services.malicious import malicious_catalog
from services.sca_verdict import verdict_view
from services.scan_resolution import gate_fallback_scan_id, latest_succeeded_scan_id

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


# The latest-succeeded-scan resolver was PROMOTED to ``services.scan_resolution``
# so the build gate and every current-state display reader (overview / vuln list
# / license / obligation / source tree) share ONE definition and cannot drift
# (see that module's docstring for the bug this prevents). ``_latest_succeeded_scan_id``
# is kept as a thin re-export so existing in-tree callers / tests keep working.
_latest_succeeded_scan_id = latest_succeeded_scan_id


async def _resolve_component_outcome(session: AsyncSession, *, scan_id: uuid.UUID) -> str | None:
    """Read ``scan_metadata['component_outcome']`` off the evaluated scan.

    Returns ``None`` for a scan written before the capture existed, which the
    consumer must render as "unknown" rather than as either answer.
    """
    row = await session.execute(select(Scan.scan_metadata).where(Scan.id == scan_id))
    metadata = row.scalar_one_or_none() or {}
    recorded = metadata.get(scan_outcome.METADATA_KEY)
    return str(recorded) if recorded in scan_outcome.COMPONENT_OUTCOME_VALUES else None


async def _resolve_incomplete_scan(
    session: AsyncSession, *, scan_id: uuid.UUID, excluded_count: int = 0
) -> sbom_completeness.Completeness:
    """The completeness verdict for the evaluated scan, by the SBOM export's rules.

    The gate adds one thing the export does not state: packages vulnerability
    matching left out. Only queried when the axis is switched on.
    """
    row = (
        await session.execute(select(Scan.kind, Scan.scan_metadata).where(Scan.id == scan_id))
    ).one_or_none()
    kind, metadata = (row[0], row[1]) if row is not None else (None, None)
    components = (
        await session.execute(
            select(func.count()).select_from(ScanComponent).where(ScanComponent.scan_id == scan_id)
        )
    ).scalar_one()
    edges = (
        await session.execute(
            select(func.count())
            .select_from(ComponentDependencyEdge)
            .where(ComponentDependencyEdge.scan_id == scan_id)
        )
    ).scalar_one()
    verdict = sbom_completeness.assess(
        scan_kind=kind,
        metadata=metadata,
        component_count=int(components),
        edge_count=int(edges),
        excluded_count=excluded_count,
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
    verdict = _gate_verdict()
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
    if epss_threshold is not None:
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
    stmt = (
        select(*columns)
        .select_from(finding)
        .join(verdict, verdict.c.vulnerability_finding_id == finding.id)
        .join(vuln, vuln.id == finding.vulnerability_id)
        .where(finding.scan_id == scan_id)
        .where(_open(verdict))
        .where(*not_excluded(finding.scan_id, finding.component_version_id))
    )
    if epss_threshold is None and not kev:
        stmt = stmt.where(is_critical)
    row = [int(value) for value in (await session.execute(stmt)).one()]
    counts = VerdictCounts(*row[:4])
    rest = row[4:]
    if epss_threshold is not None:
        counts = replace(counts, epss_above=rest[0], epss_open=rest[1], epss_scored=rest[2])
        rest = rest[3:]
    if kev:
        counts = replace(counts, kev_listed=rest[0], kev_open=rest[1], kev_reconciled=rest[2])
    return counts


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
        log.warning("policy_gate.epss_threshold_unparseable", raw=raw)
        return None
    if not (0.0 <= value <= 1.0):
        log.warning("policy_gate.epss_threshold_out_of_range", value=value)
        return None
    return value


def _resolve_epss_on_missing_data() -> str:
    """Read ``GATE_EPSS_ON_MISSING_DATA`` at evaluation time (rule #11).

    Defaults to ``allow`` and falls back to it for any unrecognised value: a
    typo in a gate policy must never make builds start failing, and it must
    never silently relax anything either, which ``allow`` (the historical
    behaviour) satisfies on both counts. The unrecognised value is logged so
    the operator can see their setting was not applied rather than concluding
    the option does nothing.
    """
    raw = (os.getenv("GATE_EPSS_ON_MISSING_DATA") or "").strip().lower()
    if not raw:
        return EPSS_MISSING_ALLOW
    if raw not in EPSS_ON_MISSING_DATA_VALUES:
        log.warning("policy_gate.epss_on_missing_data_unrecognised", raw=raw)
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
    unrecognised value falls back to ``allow`` (the historical behaviour) and is
    logged, so a typo neither starts failing builds nor silently relaxes
    anything without saying so.
    """
    raw = (os.getenv(env_name) or "").strip().lower()
    if not raw:
        return ON_MISSING_ALLOW
    if raw not in ON_MISSING_DATA_VALUES:
        log.warning("policy_gate.axis_on_missing_data_unrecognised", env=env_name, raw=raw)
        return ON_MISSING_ALLOW
    return raw


async def _count_eol_components(
    session: AsyncSession,
    scan_id: uuid.UUID,
) -> int:
    """Component versions on ``scan_id`` whose release line is past end of life."""
    stmt = (
        select(func.count())
        .select_from(ScanComponent)
        .join(
            ComponentVersion,
            ComponentVersion.id == ScanComponent.component_version_id,
        )
        .where(ScanComponent.scan_id == scan_id)
        .where(ComponentVersion.eol_state == "eol")
    )
    return int((await session.execute(stmt)).scalar_one())


async def _count_eol_coverage(
    session: AsyncSession,
    scan_id: uuid.UUID,
) -> tuple[int, int]:
    """``(components on the scan, how many have a real end-of-life answer)``.

    ``eol_state`` is three-valued and only two of them are answers: ``eol`` and
    ``supported`` come from a catalog match, while ``unknown`` means
    endoflife.date has no entry for this product. A NULL ``eol_evaluated_at``
    means the row was never looked at.

    ``partial`` is therefore the ordinary state here, not a fault: the catalog
    is a curated set of runtimes and frameworks, so most application
    dependencies will never have an entry. That is exactly why ``block`` fires
    on ``no_data`` alone (see ``services.gate_axis_outcome``).
    """
    stmt = (
        select(
            func.count(),
            func.count(
                case(
                    (
                        (ComponentVersion.eol_evaluated_at.isnot(None))
                        & (ComponentVersion.eol_state.in_(("eol", "supported"))),
                        1,
                    ),
                    else_=None,
                )
            ),
        )
        .select_from(ScanComponent)
        .join(
            ComponentVersion,
            ComponentVersion.id == ScanComponent.component_version_id,
        )
        .where(ScanComponent.scan_id == scan_id)
    )
    row = (await session.execute(stmt)).one()
    return int(row[0]), int(row[1])


async def _count_forbidden_license_components(
    session: AsyncSession,
    scan_id: uuid.UUID,
) -> int:
    """Count component_versions on ``scan_id`` that carry a forbidden license.

    STATIC (no-policy) path — counts against the PERSISTED
    ``licenses.category == 'forbidden'`` stored at scan time. This is the
    byte-for-byte legacy contract; the golden ``test_policy_gate`` cases pin it.

    A single component_version may have several license_findings rows
    (declared + concluded + detected, multiple files, ...). We collapse to
    DISTINCT ``component_version_id`` so the count answers "how many
    components in this build are blocked", not "how many license rows".
    """
    stmt = (
        select(func.count(func.distinct(LicenseFinding.component_version_id)))
        .select_from(LicenseFinding)
        .join(LicenseModel, LicenseModel.id == LicenseFinding.license_id)
        .where(LicenseFinding.scan_id == scan_id)
        .where(cast(LicenseModel.category, String) == "forbidden")
        .where(*not_excluded(LicenseFinding.scan_id, LicenseFinding.component_version_id))
    )
    result = await session.execute(stmt)
    return int(result.scalar_one())


@dataclass(frozen=True)
class _MaliciousScanCounts:
    """What the scan's catalog rows say about malicious packages.

    ``assessed`` exists so the gate can tell "nothing malicious" from "nobody
    looked". Both produce a count of zero, and only one of them is reassuring.
    Rows predating the feature, scans persisted with ``MALICIOUS_ENABLED=false``
    and scans whose snapshot failed to load all land in the second case.
    """

    flagged_purls: list[str]
    assessed: int
    total: int


async def _malicious_scan_counts(
    session: AsyncSession,
    scan_id: uuid.UUID,
) -> _MaliciousScanCounts:
    """Versioned purls of the components on ``scan_id`` the snapshot flags (#26).

    Reads the catalog column rather than a findings table, because this signal
    deliberately creates no finding: a malicious package is removed and the
    build's credentials rotated, not patched, so putting it on the severity
    axis would prescribe the wrong action. That makes the shape here match the
    project overview's rollup rather than the licence axis beside it.

    Only ``flagged`` counts. A row that was never assessed is NULL and a row
    the snapshot did not list is ``clear``; neither blocks, but they mean
    different things and the gate must not read the first as the second.

    Two statements rather than one. Reading every component to derive the
    tallies would drop the ``malicious_state = 'flagged'`` predicate, and that
    predicate is the only reason the partial index exists — a projects page,
    a release snapshot and a PR comment each evaluate the gate, so hauling
    every component of a large scan into Python has a cost the axis does not
    need to pay. The tallies come from one conditional aggregate row; the
    purls come from an indexed lookup over the flagged minority.

    The purls come back rather than a count because the caller subtracts
    policy waivers before counting.
    """
    tallies = (
        await session.execute(
            select(
                func.count(func.distinct(ScanComponent.component_version_id)),
                func.count(
                    func.distinct(
                        case(
                            (
                                ComponentVersion.malicious_state.is_not(None),
                                ScanComponent.component_version_id,
                            ),
                        )
                    )
                ),
            )
            .select_from(ScanComponent)
            .join(
                ComponentVersion,
                ComponentVersion.id == ScanComponent.component_version_id,
            )
            .where(ScanComponent.scan_id == scan_id)
        )
    ).one()
    total, assessed = int(tallies[0]), int(tallies[1])

    return _MaliciousScanCounts(
        flagged_purls=await _flagged_purls_for_scan(session, scan_id),
        assessed=assessed,
        total=total,
    )


async def _flagged_purls_for_scan(
    session: AsyncSession,
    scan_id: uuid.UUID,
) -> list[str]:
    """Versioned purls the snapshot flags on ``scan_id``.

    Split out because the action queue needs the same list to subtract its
    waivers, and a second implementation there is exactly what the gate-parity
    test exists to prevent. Rides the partial index.
    """
    rows = (
        await session.execute(
            select(ComponentVersion.purl_with_version)
            .select_from(ScanComponent)
            .join(
                ComponentVersion,
                ComponentVersion.id == ScanComponent.component_version_id,
            )
            .where(ScanComponent.scan_id == scan_id)
            .where(ComponentVersion.malicious_state == "flagged")
            .distinct()
        )
    ).scalars()
    return list(rows)


def _active_malicious_waivers(policy: LicensePolicy | None, now: datetime) -> frozenset[str]:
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


async def _resolve_malicious_count(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    scan_id: uuid.UUID,
    now: datetime,
) -> tuple[int, _MaliciousScanCounts]:
    """Blocking malicious count plus the raw scan tallies behind it.

    A waiver exists because the alternative is worse: an upstream false
    positive would otherwise stop every build until the advisory is retracted,
    which takes days. It buys time to challenge the advisory — nothing more —
    so it is bounded by a mandatory expiry and it only affects this count. The
    component keeps its badge everywhere else.

    Waivers are matched on the BASE purl (version stripped), because an
    advisory that names a package names it across the versions it applies to;
    asking an operator to waive each version separately during an incident
    would be the wrong ergonomics.
    """
    counts = await _malicious_scan_counts(session, scan_id)
    if not counts.flagged_purls:
        return 0, counts

    team_id = await _team_id_for_project(session, project_id)
    policy = await get_effective_policy(session, team_id=team_id) if team_id is not None else None
    waived = _active_malicious_waivers(policy, now)
    if not waived:
        return len(counts.flagged_purls), counts
    blocking = sum(
        1 for purl in counts.flagged_purls if malicious_catalog.base_purl(purl) not in waived
    )
    return blocking, counts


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
    policy: LicensePolicy, component_purl: str | None = None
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


def _categorize_license_rows(
    rows: list[tuple[uuid.UUID, str | None, str | None]],
    policy: LicensePolicy,
) -> dict[uuid.UUID, ComponentPolicyVerdict]:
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
    verdicts: dict[uuid.UUID, ComponentPolicyVerdict] = {}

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


async def compute_component_policy_categories(
    session: AsyncSession,
    scan_id: uuid.UUID,
    policy: LicensePolicy,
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
    rows = await _load_scan_license_rows(session, scan_id)
    return _categorize_license_rows(rows, policy)


async def load_scan_license_rows_batch(
    session: AsyncSession,
    scan_ids: list[uuid.UUID],
) -> dict[uuid.UUID, list[tuple[uuid.UUID, str | None, str | None]]]:
    """Batch-load DISTINCT ``(component_version_id, spdx_id, purl)`` for MANY scans.

    One query for the whole batch, grouped by ``scan_id`` in Python afterwards.
    This is the multi-scan sibling of :func:`_load_scan_license_rows`, which
    stays scan-at-a-time because :func:`evaluate_gate` only ever needs one
    scan's rows. The dashboard action queue needs the dynamic forbidden-license
    count for every scan in a policy-enabled team at once
    (``services.action_queue_service``), and a query per scan there was
    exactly the N+1 this function exists to avoid.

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
        .where(LicenseFinding.scan_id.in_(scan_ids))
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

    Multi-scan sibling of :func:`_flagged_purls_for_scan`, for the same reason
    :func:`load_scan_license_rows_batch` exists: the dashboard action queue
    needs every policy-enabled team's waiver-eligible scans at once, and a
    query per scan is the N+1 this avoids. Same visibility caveat as that
    function: callers scope ``scan_ids`` before calling.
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
        .where(ScanComponent.scan_id.in_(scan_ids))
        .where(ComponentVersion.malicious_state == "flagged")
        .distinct()
    )
    result = await session.execute(stmt)
    grouped: dict[uuid.UUID, list[str]] = {}
    for scan_id, purl in result.all():
        grouped.setdefault(scan_id, []).append(purl)
    return grouped


async def _count_forbidden_license_components_dynamic(
    session: AsyncSession,
    scan_id: uuid.UUID,
    policy: LicensePolicy,
) -> int:
    """Count components whose license resolves to ``forbidden`` under *policy*.

    Thin wrapper over :func:`compute_component_policy_categories` — the build
    gate only needs the forbidden count, but the per-component verdict map is
    the reusable primitive (C3 SBOM profiles consume the same computation).
    """
    verdicts = await compute_component_policy_categories(session, scan_id, policy)
    # Filtered here, not in the shared computation: the SBOM export profiles
    # read it too and must keep judging excluded components.
    excluded = await excluded_component_version_ids(session, scan_id)
    return sum(
        1
        for cv_id, v in verdicts.items()
        if v.category == "forbidden" and cv_id not in excluded
    )


async def _team_id_for_project(
    session: AsyncSession,
    project_id: uuid.UUID,
) -> uuid.UUID | None:
    """Return the owning ``team_id`` for *project_id*, or None if it is gone."""
    return (
        await session.execute(select(Project.team_id).where(Project.id == project_id))
    ).scalar_one_or_none()


async def _resolve_forbidden_license_count(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    scan_id: uuid.UUID,
) -> int:
    """Forbidden-license count, dynamic under an effective policy else static.

    Looks up the project's owning team and resolves its EFFECTIVE, ENABLED
    license policy ONCE (team > org-default > none). When a policy applies the
    count is computed dynamically through the compound-SPDX evaluator; otherwise
    it falls back to the original static SQL path — which is byte-for-byte the
    pre-c2 contract (no policy lookups change the result, only an extra cheap
    SELECT of the project's team_id and the policy rows happens, and a missing
    project / no policy yields the identical static count).
    """
    team_id = await _team_id_for_project(session, project_id)
    if team_id is None:
        # Project vanished mid-evaluation (or a synthetic id): no team → no
        # policy → static path. Defensive; evaluate_gate already found a scan.
        return await _count_forbidden_license_components(session, scan_id)

    policy = await get_effective_policy(session, team_id=team_id)
    if policy is None:
        # No enabled policy at any scope → byte-identical legacy static path.
        return await _count_forbidden_license_components(session, scan_id)

    return await _count_forbidden_license_components_dynamic(session, scan_id, policy)


async def _count_left_out(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    scan_id: uuid.UUID,
    epss_threshold: float | None,
    kev: bool,
    relaxation_applies: bool,
) -> int:
    """Components the exclusion actually took something away from.

    Counts a component with an open finding one of the verdict conditions reads,
    or a forbidden license under the same static or team policy.
    """
    excluded = await excluded_component_version_ids(session, scan_id)
    if not excluded:
        return 0
    vuln = VulnerabilityModel
    critical = cast(vuln.severity, String) == "critical"
    if relaxation_applies:
        critical = and_(critical, VulnerabilityFinding.reachable.isnot(False))
    left_out = await left_out_component_version_ids(
        session,
        project_id=project_id,
        scan_id=scan_id,
        excluded=excluded,
        epss_threshold=epss_threshold,
        kev=kev,
        also=(critical,),
    )
    return len(left_out)


async def left_out_component_version_ids(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    scan_id: uuid.UUID,
    excluded: frozenset[uuid.UUID],
    epss_threshold: float | None,
    kev: bool,
    also: tuple[ColumnElement[bool], ...] = (),
) -> set[uuid.UUID]:
    """Those of ``excluded`` with an open finding that meets the EPSS or KEV
    condition (or one of ``also``), or a forbidden license.

    Shared with the per-gate SCA check (``services.gate_checks``), which
    replaces the severity clause and so passes no ``also``."""
    verdict = _gate_verdict()
    vuln = VulnerabilityModel
    finding = VulnerabilityFinding
    judged: list[ColumnElement[bool]] = list(also)
    if epss_threshold is not None:
        judged.append(vuln.epss_score >= epss_threshold)
    if kev:
        judged.append(vuln.kev.is_(True))
    left_out: set[uuid.UUID] = set()
    if judged:
        rows = await session.execute(
            select(finding.component_version_id)
            .select_from(finding)
            .join(verdict, verdict.c.vulnerability_finding_id == finding.id)
            .join(vuln, vuln.id == finding.vulnerability_id)
            .where(finding.scan_id == scan_id)
            .where(_open(verdict))
            .where(finding.component_version_id.in_(excluded))
            .where(or_(*judged))
            .distinct()
        )
        left_out.update(rows.scalars())

    team_id = await _team_id_for_project(session, project_id)
    policy = None if team_id is None else await get_effective_policy(session, team_id=team_id)
    if policy is None:
        rows = await session.execute(
            select(LicenseFinding.component_version_id)
            .join(LicenseModel, LicenseModel.id == LicenseFinding.license_id)
            .where(LicenseFinding.scan_id == scan_id)
            .where(LicenseFinding.component_version_id.in_(excluded))
            .where(cast(LicenseModel.category, String) == "forbidden")
        )
        left_out.update(rows.scalars())
    else:
        verdicts = await compute_component_policy_categories(session, scan_id, policy)
        left_out.update(
            cv_id for cv_id in excluded & verdicts.keys() if verdicts[cv_id].category == "forbidden"
        )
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
    if not parts:
        return None
    return "; ".join(parts)


async def evaluate_gate(
    session: AsyncSession,
    project_id: uuid.UUID,
    *,
    scan_id: uuid.UUID | None = None,
    ref: str | None = None,
) -> GateResult:
    """Compute the build-gate verdict for ``project_id``.

    The function is a pure read against the live session — no auth check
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
    resolves to ``None`` — without this parameter the two collapse and the gate
    would answer a branch-scoped request with the main line's findings, which is
    the exact confusion the ref anchor exists to prevent.
    """
    if scan_id is None:
        scan_id = await _latest_succeeded_scan_id(session, project_id, ref=ref)
        if scan_id is None and ref is not None:
            # Unit 4-06: a ref whose only succeeded scans pin older commits is
            # judged on the newest of them rather than passed with no signal.
            scan_id = await gate_fallback_scan_id(session, project_id, ref)
    evaluated_at = datetime.now(tz=UTC)

    # Read the EPSS threshold once per evaluation (None when the gate is
    # disabled). We surface it in the result meta even on the no-scan path so
    # callers can render "EPSS gate: 0.5 (no signal)" consistently.
    # An organization or team may have written a policy row. Fields it left
    # NULL fall through to the resolvers below, so a deployment with no rows
    # evaluates exactly as it did before the table existed. This is the one
    # place the two sources meet.
    policy = await resolve_for_project(session, project_id)

    epss_threshold = (
        policy.epss_threshold if policy.epss_threshold is not None else _resolve_epss_threshold()
    )
    # Opt-in reachable-only critical mode (default OFF → legacy behaviour).
    reachable_critical_only = (
        policy.reachable_critical_only
        if policy.reachable_critical_only is not None
        else _resolve_reachable_critical_only()
    )
    # #26 — on by default; see the resolver for why this one differs.
    malicious_gate_enabled = (
        policy.malicious_blocks
        if policy.malicious_blocks is not None
        else _resolve_gate_malicious_enabled()
    )

    if scan_id is None:
        # No signal: we explicitly pass. See module docstring.
        result = GateResult(
            gate="pass",
            reason=None,
            critical_cve_count=0,
            forbidden_license_count=0,
            project_id=project_id,
            scan_id=None,
            evaluated_at=evaluated_at,
            epss_gate_count=0,
            epss_threshold=epss_threshold,
            reachable_critical_cve_count=0,
            reachable_gate_enforced=reachable_critical_only,
            # No scan → nothing analysed → the relaxation can never have applied.
            reachable_relaxation_applied=False,
            malicious_component_count=0,
            # Nothing was evaluated because nothing was scanned. Claiming the
            # axis was enforced here would be the same lie as reporting a
            # clean result for an unexamined scan.
            malicious_gate_enforced=False,
            malicious_scan_assessed=False,
        )
        log.info(
            "policy_gate.evaluated",
            project_id=str(project_id),
            gate=result.gate,
            scan_id=None,
            critical_cve_count=0,
            forbidden_license_count=0,
            epss_gate_count=0,
            epss_threshold=epss_threshold,
            reachable_critical_cve_count=0,
            reachable_gate_enforced=reachable_critical_only,
            reachable_relaxation_applied=False,
            malicious_component_count=0,
            malicious_gate_enforced=False,
            malicious_scan_assessed=False,
            reason=None,
        )
        return result

    # ER29 KEV axis. Like EPSS, its count alone cannot say whether the
    # catalog was ever synced, so the coverage pair comes with it.
    kev_gate_enabled = _resolve_axis_enabled("GATE_KEV_ENABLED")
    kev_on_missing_data = _resolve_axis_on_missing_data("GATE_KEV_ON_MISSING_DATA")
    # Every count over the findings' verdicts in one statement, so they all
    # describe one committed state of the scan (unit 2b-13a). The EPSS and
    # KEV columns are asked for only when their axis is on.
    counts = await _verdict_counts(
        session, scan_id, epss_threshold=epss_threshold, kev=kev_gate_enabled
    )
    all_critical_cve_count = counts.critical
    # Always surfaced (subset signal), independent of the opt-in mode.
    reachable_critical_cve_count = counts.critical_reachable
    forbidden_license_count = await _resolve_forbidden_license_count(
        session, project_id=project_id, scan_id=scan_id
    )
    epss_gate_count = counts.epss_above
    # ER43: what that count means when it is 0.
    epss_on_missing_data = _resolve_epss_on_missing_data()
    if epss_threshold is None:
        epss_outcome = EPSS_NOT_CONFIGURED
    else:
        epss_outcome = classify_epss_gate_outcome(
            threshold=epss_threshold,
            open_findings=counts.epss_open,
            findings_with_score=counts.epss_scored,
        )
        if epss_outcome == EPSS_NO_DATA:
            # The operator asked this axis to block and it judged nothing.
            # Worth a WARNING whichever way the policy resolves: under
            # ``allow`` the build passed on an axis that never ran, and under
            # ``block`` the operator needs the reason the build went red.
            log.warning(
                "policy_gate.epss_no_data",
                project_id=str(project_id),
                scan_id=str(scan_id),
                epss_threshold=epss_threshold,
                open_findings=counts.epss_open,
                on_missing_data=epss_on_missing_data,
            )
    kev_gate_count = counts.kev_listed
    kev_outcome = AXIS_NOT_CONFIGURED
    if kev_gate_enabled:
        kev_outcome = classify_axis_outcome(
            configured=True,
            candidates=counts.kev_open,
            with_data=counts.kev_reconciled,
        )
        if kev_outcome == AXIS_NO_DATA:
            log.warning(
                "policy_gate.kev_no_data",
                project_id=str(project_id),
                scan_id=str(scan_id),
                open_findings=counts.kev_open,
                on_missing_data=kev_on_missing_data,
            )

    # ER29 end-of-life axis, same shape.
    eol_gate_enabled = _resolve_axis_enabled("GATE_EOL_ENABLED")
    eol_on_missing_data = _resolve_axis_on_missing_data("GATE_EOL_ON_MISSING_DATA")
    eol_gate_count = 0
    eol_outcome = AXIS_NOT_CONFIGURED
    if eol_gate_enabled:
        eol_gate_count = await _count_eol_components(session, scan_id)
        eol_candidates, eol_known = await _count_eol_coverage(session, scan_id)
        eol_outcome = classify_axis_outcome(
            configured=True,
            candidates=eol_candidates,
            with_data=eol_known,
        )
        if eol_outcome == AXIS_NO_DATA:
            log.warning(
                "policy_gate.eol_no_data",
                project_id=str(project_id),
                scan_id=str(scan_id),
                components=eol_candidates,
                on_missing_data=eol_on_missing_data,
            )

    # U3-D incomplete-scan axis, same opt-in shape.
    incomplete_scan_gate_enabled = _resolve_axis_enabled("GATE_INCOMPLETE_SCAN_ENABLED")
    incomplete_scan_on_unknown = _resolve_axis_on_missing_data("GATE_INCOMPLETE_SCAN_ON_UNKNOWN")
    incomplete_scan_outcome = AXIS_NOT_CONFIGURED
    incomplete_scan_basis: str | None = None
    if incomplete_scan_gate_enabled:
        completeness = await _resolve_incomplete_scan(session, scan_id=scan_id)
        incomplete_scan_outcome = completeness.assemblies
        incomplete_scan_basis = completeness.basis
        if incomplete_scan_outcome != sbom_completeness.COMPLETE:
            log.warning(
                "policy_gate.incomplete_scan",
                project_id=str(project_id),
                scan_id=str(scan_id),
                outcome=incomplete_scan_outcome,
                basis=incomplete_scan_basis,
                on_unknown=incomplete_scan_on_unknown,
            )

    if malicious_gate_enabled:
        malicious_component_count, malicious_counts = await _resolve_malicious_count(
            session, project_id=project_id, scan_id=scan_id, now=evaluated_at
        )
        # Every component, not merely one. The persist hook disables its
        # evaluator on the first exception and leaves the rest of the scan
        # unstamped, so a partially evaluated scan is the realistic failure —
        # and `assessed > 0` would call that "assessed" and report a clean
        # zero for the 4,998 rows nobody looked at. An empty scan satisfies
        # this trivially, which is correct: there was nothing to examine.
        malicious_scan_assessed = malicious_counts.assessed == malicious_counts.total
    else:
        malicious_component_count = 0
        malicious_scan_assessed = False

    # The critical count that DRIVES the verdict.
    #
    # Default (flag off): every open critical blocks — identical to the pre-r2
    # contract.
    #
    # Opt-in (flag on) with SAFE-BY-DEFAULT FALLBACK: the relaxation applies ONLY
    # when this scan's open criticals were actually reachability-analysed
    # (``counts.critical_analysed > 0``: true on Go scans, false on never-analysed
    # ecosystems like a pure-npm/PyPI scan whose findings are all NULL). When it
    # applies, we exclude ONLY proven-unreachable (``reachable IS FALSE``)
    # criticals; NULL (not analysed) stays blocking. When it does NOT apply
    # (analysed == 0), we fall back to the full legacy blocking population so the
    # gate is never silently disabled on an un-analysed ecosystem.
    relaxation_applies = reachable_critical_only and counts.critical_analysed > 0
    if relaxation_applies:
        # total - unreachable == (reachable + null). NULL kept conservatively.
        blocking_critical_count = all_critical_cve_count - counts.critical_unreachable
    else:
        blocking_critical_count = all_critical_cve_count

    # The relaxation actually SUPPRESSED at least one otherwise-blocking critical.
    # This is an operational signal (the gate verdict was softened from what the
    # legacy gate would have produced), so it is WARNING, not INFO.
    relaxation_suppressed = (
        relaxation_applies
        and all_critical_cve_count > 0
        and blocking_critical_count < all_critical_cve_count
    )
    if relaxation_suppressed:
        log.warning(
            "policy_gate.reachable_relaxation_suppressed_criticals",
            project_id=str(project_id),
            scan_id=str(scan_id),
            all_critical_cve_count=all_critical_cve_count,
            blocking_critical_count=blocking_critical_count,
            unreachable_critical_count=counts.critical_unreachable,
            reachable_critical_cve_count=reachable_critical_cve_count,
            analysed_critical_count=counts.critical_analysed,
        )

    # Reason wording reflects the narrowed population only when the relaxation is
    # actually in effect for this scan (analysed). On the safe-fallback path the
    # legacy "critical" wording is preserved — the operator turned the flag on but
    # it had no effect, so we must not claim "reachable critical".
    reason = _build_reason(
        blocking_critical_count,
        forbidden_license_count,
        epss_gate_count,
        epss_threshold,
        malicious_component_count,
        reachable_critical_only=relaxation_applies,
        epss_blocked=epss_gate_blocks(epss_outcome, epss_on_missing_data),
        kev_gate_count=kev_gate_count,
        kev_blocked=axis_blocks(kev_outcome, kev_on_missing_data),
        eol_gate_count=eol_gate_count,
        eol_blocked=axis_blocks(eol_outcome, eol_on_missing_data),
        incomplete_scan_blocked=incomplete_scan_gate_enabled
        and incomplete_scan_blocks(incomplete_scan_outcome, incomplete_scan_on_unknown),
        incomplete_scan_outcome=incomplete_scan_outcome,
        incomplete_scan_basis=incomplete_scan_basis,
    )
    gate: GateOutcome = "fail" if reason is not None else "pass"

    # Said on a pass too: that is where leaving something out changes the answer.
    excluded_component_count: int | None = None
    if dependency_scope_excluded_enabled():
        excluded_component_count = await _count_left_out(
            session,
            project_id=project_id,
            scan_id=scan_id,
            epss_threshold=epss_threshold,
            kev=kev_gate_enabled,
            relaxation_applies=relaxation_applies,
        )
        if excluded_component_count:
            log.info(
                "policy_gate.scope_excluded",
                scan_id=str(scan_id),
                count=excluded_component_count,
            )
            note = (
                f"{excluded_component_count} scope-excluded "
                f"{'component' if excluded_component_count == 1 else 'components'} "
                "left out of this verdict"
            )
            reason = note if reason is None else f"{reason}; {note}"

    # Read the scan's own record of what it found. A pass on a scan with zero
    # components is not a clean bill of health, and the CI consumer needs the
    # difference in the payload rather than having to infer it from counts that
    # are all 0 for both reasons.
    component_outcome = await _resolve_component_outcome(session, scan_id=scan_id)

    result = GateResult(
        gate=gate,
        reason=reason,
        excluded_component_count=excluded_component_count,
        # ``critical_cve_count`` reflects the count the gate ACTED ON so existing
        # consumers (SCA comment, CI) read a count consistent with the verdict.
        # The full population is recoverable as reachable + (the rest); the
        # always-present ``reachable_critical_cve_count`` is the subset signal.
        critical_cve_count=blocking_critical_count,
        forbidden_license_count=forbidden_license_count,
        project_id=project_id,
        scan_id=scan_id,
        evaluated_at=evaluated_at,
        epss_gate_count=epss_gate_count,
        kev_gate_count=kev_gate_count,
        kev_gate_enabled=kev_gate_enabled,
        kev_outcome=kev_outcome,
        kev_on_missing_data=kev_on_missing_data,
        eol_gate_count=eol_gate_count,
        eol_gate_enabled=eol_gate_enabled,
        eol_outcome=eol_outcome,
        eol_on_missing_data=eol_on_missing_data,
        incomplete_scan_gate_enabled=incomplete_scan_gate_enabled,
        incomplete_scan_outcome=incomplete_scan_outcome,
        incomplete_scan_basis=incomplete_scan_basis,
        incomplete_scan_on_unknown=incomplete_scan_on_unknown,
        epss_threshold=epss_threshold,
        reachable_critical_cve_count=reachable_critical_cve_count,
        reachable_gate_enforced=reachable_critical_only,
        reachable_relaxation_applied=relaxation_applies,
        malicious_component_count=malicious_component_count,
        malicious_gate_enforced=malicious_gate_enabled,
        malicious_scan_assessed=malicious_scan_assessed,
        component_outcome=component_outcome,
        epss_outcome=epss_outcome,
        epss_on_missing_data=epss_on_missing_data,
    )
    log.info(
        "policy_gate.evaluated",
        project_id=str(project_id),
        gate=result.gate,
        scan_id=str(scan_id),
        epss_outcome=epss_outcome,
        critical_cve_count=blocking_critical_count,
        all_critical_cve_count=all_critical_cve_count,
        reachable_critical_cve_count=reachable_critical_cve_count,
        analysed_critical_count=counts.critical_analysed,
        unreachable_critical_count=counts.critical_unreachable,
        reachable_gate_enforced=reachable_critical_only,
        reachable_relaxation_applied=relaxation_applies,
        forbidden_license_count=forbidden_license_count,
        epss_gate_count=epss_gate_count,
        epss_threshold=epss_threshold,
        malicious_component_count=malicious_component_count,
        malicious_gate_enforced=malicious_gate_enabled,
        malicious_scan_assessed=malicious_scan_assessed,
        component_outcome=component_outcome,
        reason=reason,
    )
    return result


__all__ = [
    "GateOutcome",
    "GateResult",
    "critical_clause",
    "evaluate_gate",
    "gate_open_condition",
    "gate_verdict_view",
    "load_flagged_purls_batch",
    "load_scan_license_rows_batch",
]
