# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Per-gate results for one commit or scan (DevSecOps stage 4, unit 4-08).

:func:`evaluate_checks` answers, for each of the six gates, one of
:data:`CHECK_STATES` with the counts by severity it rests on, the effective
policy (``services.security_check_policy``) and where it came from, the scan
or runs it read, and how many findings an exception released. It only reads.
``GET /v1/projects/{id}/gate-result`` returns it as ``checks`` while
``GATE_CHECKS_ENABLED`` is on (unit 4-09), and :func:`overall_verdict` folds
it into ``overall``. Nothing here changes ``evaluate_gate`` or the ``gate``
its callers already return (D4-10).

SCA. The portal's own scan is the evidence. The check takes
``evaluate_gate``'s result for that scan and replaces only its critical
clause by the gate's policy: the open findings at or above
``block_severity`` (``critical`` by default, which is the critical clause),
minus those an exception releases. Every other blocker of ``evaluate_gate``
stays as it is and is not released by an exception: forbidden licences,
EPSS, KEV, end of life, incomplete scans and malicious packages
(:func:`sca_blockers`). The reachable-only relaxation applies to the
critical rows exactly when ``evaluate_gate`` applied it. With no exception
and the default policy the check fails exactly when ``evaluate_gate``
fails, a property the tests hold.

A commit names the scan whose worker-verified ``scanned_sha`` is that commit
(D4-1); a scan the caller names that scanned another commit, or none, is
``baseline_sha_mismatch``. When several scans have the commit, that of the
ref the caller names comes first (:func:`_scan_of_commit`), since a decision
about a source match is approved for one ref. With neither, the project's current scan, as for
``evaluate_gate``; but no scan is ``no_run`` here, never the no-signal pass.

Upload gates (secret detection, SAST, container, IaC, DAST). The evidence is
the SARIF runs reported for the commit (``sha_source`` ``caller``: the CI
says which commit it scanned, D4-1). Per scan target the newest usable run
counts: completed, the tool ran, and the document had results. A newer
upload of a target replaces an older one for the same commit; the protected
verdict key must decide that before an upload gate enforces (4-11). A
target with runs but none usable and none in flight makes the gate
``no_run`` (``runs_failed``) even when another target passed; a violation
still wins. A truncated run that counted more results at or above the
block severity than it stored (rows a person closed or an exception
released still count as stored) is ``no_run`` (``evidence_truncated``),
never a pass; one that stored all of them is judged on them.

Counting is per occurrence of the counted runs: the severity recorded on the
occurrence for that run (a later run of another commit may have changed the
finding's), and an exception judged on the occurrence's own rule and path
(``security_finding_read_service.gate_occurrence_released``, from the
approved exceptions in force today, so one past its last day or revoked
releases nothing whatever the recorded column says). Then each finding once,
at its most severe occurrence no exception released. Tool-suppressed
occurrences and findings a person closed (:data:`HUMAN_CLOSED_STATUSES`, or
the person's verdict on a container finding) are not counted. Without a
commit (none given and the scan recorded none) an upload gate is ``no_run``
with reason ``commit_unknown``.

Priority threshold (unit 4-23). While ``BLOCK_PRIORITY_ENABLED`` is on and
the policy resolves a ``block_priority``, a finding also counts against the
gate when the stored priority of its identity (``security_findings.
priority_tier``, stage 3 unit 3-06) is at or above that tier: a finding
blocks when either threshold says so. ``blocking_count`` adds those findings
as ``priority_blocking_count``; ``counts`` stay by severity. A finding whose
priority cannot be read is never taken for one below the threshold: while
such a finding is left (``priority_unjudged_count``) and nothing else blocks,
the gate does not pass. It is ``processing`` with reason ``priority_pending``
while stored priorities are on: the recompute task owes the value, or, for
an SCA row not linked to its finding identity yet, the link does and then the
recompute. A stored value is not relied on either while the project and gate
owe a computation, because something it is computed from changed since
(``services.priority_debt``). It is missing evidence (``no_run``, so the policy's
``missing_run_mode`` decides) with reason ``priority_unavailable`` while they
are off (``PRIORITY_STORAGE_ENABLED``) and nothing will compute it.
Exceptions release these findings as they release any. A truncated run is
then missing evidence whenever it counted more results than it stored, since
a result left out has no priority to read.
This is the one place a gate reads a priority, and only the tier column
(``tests/unit/test_judgment_read_sites.py`` holds that). A stored priority
moves when its inputs move (EPSS, KEV, services), so with a threshold set
the answer for the same commit can change between two calls; the verdict
recorded for a commit (unit 4-10) keeps the answer given then. With the
switch off, or no threshold, the statements and the answer are those of
unit 4-08.

A declaration that a gate does not apply (``project_security_check_settings.
not_applicable``) wins over any run. SCA and secret detection cannot be
declared (D1-15).

Container and DAST are computed and returned; their commit status stays
``observe`` (D4-3), as does every upload gate's until a protected verdict key
exists (stage 3 plan, revision 1): ``observe_only_for_commit_status``.

Snapshot. Every read runs in one REPEATABLE READ, READ ONLY transaction that
this function opens and ends with a rollback (unit 2b-13a: separate
statements under READ COMMITTED can each see a different commit). The
caller's session must therefore have no transaction open: end it (commit or
rollback) after the access checks, as the PR comment route does. Loaded
objects are expired by the rollback.

It does not authorise. Callers check the caller's access to the project
first, and a ``scan_id`` of another project raises
:class:`ChecksScanNotFound`, which a route answers as 404.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import AsyncIterator, Iterable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime
from typing import Any, Literal

import structlog
from sqlalchemy import (
    String,
    and_,
    bindparam,
    case,
    cast,
    false,
    func,
    literal,
    or_,
    select,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased
from sqlalchemy.sql.elements import ColumnElement

from core.config import block_priority_enabled, priority_storage_enabled
from models import (
    Component,
    ComponentVersion,
    Project,
    ProjectSecurityCheckSetting,
    Scan,
    SecurityCheckResult,
    SecurityCheckRun,
    SecurityFinding,
    VulnerabilityFinding,
)
from models import Vulnerability as VulnerabilityModel
from models.scan import COMMIT_SHA_PATTERN, VULN_SEVERITY_VALUES
from models.security_check_vocab import CHECK_POLICY_BLOCK_PRIORITY_VALUES, CHECK_TYPE_VALUES
from models.security_finding_vocab import HUMAN_CLOSED_STATUSES, PACKAGE_CHECK_TYPES
from models.source_match import MATCH_VERIFIED, SourceMatchResult
from services.dependency_scope import excluded_component_version_ids, not_excluded
from services.epss_gate_outcome import epss_gate_blocks
from services.gate_axis_outcome import axis_blocks
from services.policy_gate import (
    GateResult,
    critical_clause,
    evaluate_gate,
    gate_open_condition,
    gate_verdict_view,
    incomplete_scan_blocks,
    judged_scans,
    left_out_component_version_ids,
)
from services.priority_debt import current_tier
from services.scan_resolution import latest_succeeded_scan_id
from services.security_check_policy import ResolvedCheckPolicy, resolve_check_policies
from services.security_finding_read_service import (
    GateExceptionCandidate,
    gate_exception_candidates,
    gate_exception_in_force,
    gate_exception_in_force_id,
    gate_occurrence_released,
    gate_occurrence_releasing_ids,
)
from services.source_match_gate import (
    SOURCE_MATCH_UNVERIFIED,
    VerdictState,
    approvals_left_out,
    approved_in,
    approved_key,
    asked_key,
    left_out_for,
)

log = structlog.get_logger("services.gate_checks")

CheckState = Literal[
    "pass", "violation", "no_run", "processing", "not_applicable", "baseline_sha_mismatch"
]
CHECK_STATES: tuple[str, ...] = (
    "pass",
    "violation",
    "no_run",
    "processing",
    "not_applicable",
    "baseline_sha_mismatch",
)
CheckVerdict = Literal["pass", "fail", "pending"]

SCA = "sca"
#: Gates judged on SARIF uploads, in :data:`CHECK_TYPE_VALUES` order.
UPLOAD_CHECK_TYPES: tuple[str, ...] = tuple(t for t in CHECK_TYPE_VALUES if t != SCA)

#: ``sha_source`` of an upload gate: the commit is what the CI reported (D4-1).
SHA_SOURCE_CALLER = "caller"

#: Why a result has no evidence, or what limits it (``CheckResult.reason``).
REASON_COMMIT_UNKNOWN = "commit_unknown"
REASON_RUNS_FAILED = "runs_failed"
REASON_EVIDENCE_TRUNCATED = "evidence_truncated"
#: SCA: findings or licenses of components the engine marked ``scope:
#: excluded`` were left out (``CheckResult.excluded_component_count``). Said
#: beside the state, not instead of it.
REASON_SCOPE_EXCLUDED = "scope_excluded"
#: SCA: the commit was asked for as more refs than a verdict keeps, so not every one
#: of them has been judged (``CheckResult.blocked_by``).
REASON_TOO_MANY_REFS = "too_many_refs"
#: Unit 4-23, a gate with a priority threshold: a finding that could count by
#: its priority has none stored yet, and the recompute task will store one.
REASON_PRIORITY_PENDING = "priority_pending"
#: The same, but nothing will store one: stored priorities are switched off.
REASON_PRIORITY_UNAVAILABLE = "priority_unavailable"

#: The person's verdicts that close a container finding (its verdict is
#: ``verdict_status`` since 0117; ``suppressed`` stays open on a package
#: gate, as for SCA).
PACKAGE_HUMAN_CLOSED_VERDICTS: tuple[str, ...] = ("not_affected", "false_positive")

#: ``unknown`` severity counts as ``medium`` against a block severity: not
#: knowing is not nothing (the stage 3-08 rule), and only a policy that
#: blocks at ``medium`` or below sees it.
_SEVERITY_AS: Mapping[str, str] = {"unknown": "medium"}
_RANK: Mapping[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_COMMIT_SHA = re.compile(COMMIT_SHA_PATTERN)
_SCAN_IN_FLIGHT = ("queued", "running")
_RUN_IN_FLIGHT = ("queued", "processing")


class ChecksScanNotFound(LookupError):
    """``scan_id`` is not a succeeded scan of the project. A route answers it
    as 404 without saying which (existence hiding, as for
    ``scan_resolution.SnapshotScanNotFound``)."""


class SnapshotNotFresh(RuntimeError):
    """The session already has a transaction open; the snapshot must be its
    first statement."""


@dataclass(frozen=True)
class SeverityCounts:
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    unknown: int = 0

    @classmethod
    def of(cls, by_severity: Mapping[str, int]) -> SeverityCounts:
        return cls(**{s: int(by_severity.get(s, 0)) for s in VULN_SEVERITY_VALUES})

    @property
    def total(self) -> int:
        return sum(getattr(self, s) for s in VULN_SEVERITY_VALUES)

    def at_or_above(self, block_severity: str) -> int:
        return sum(
            getattr(self, s) for s in VULN_SEVERITY_VALUES if counts_against(s, block_severity)
        )


def counts_against(severity: str, block_severity: str) -> bool:
    """Whether a finding of ``severity`` counts against a gate blocking at
    ``block_severity`` (``unknown`` as ``medium``)."""
    return _RANK[_SEVERITY_AS.get(severity, severity)] <= _RANK[block_severity]


def priority_counts_against(tier: str | None, block_priority: str | None) -> bool:
    """Whether a finding whose stored priority is ``tier`` counts against a
    gate with the priority threshold ``block_priority`` (unit 4-23). A
    finding with no stored priority, or a gate with no threshold, never
    counts this way; :func:`_unjudged` keeps the first from passing."""
    if tier is None or block_priority is None:
        return False
    order = CHECK_POLICY_BLOCK_PRIORITY_VALUES  # urgent first, as the CHECK lists it
    return tier in order and order.index(tier) <= order.index(block_priority)


def priority_threshold(policy: ResolvedCheckPolicy) -> str | None:
    """The priority threshold a gate counts with: the policy's
    ``block_priority`` while ``BLOCK_PRIORITY_ENABLED`` is on, else None."""
    return policy.block_priority if block_priority_enabled() else None


#: One counted group of findings: severity, whether an exception released
#: them, their stored priority (None when not read or not stored), count.
_CountRow = tuple[str, bool, str | None, int]


def _priority_only(
    rows: Iterable[_CountRow], block_severity: str, block_priority: str | None
) -> int:
    """Findings no exception released that count against the gate by their
    stored priority while their severity is below ``block_severity``: what
    the priority threshold adds to ``blocking_count``."""
    return sum(
        count
        for severity, excepted, tier, count in rows
        if not excepted
        and not counts_against(severity, block_severity)
        and priority_counts_against(tier, block_priority)
    )


def _unjudged(rows: Iterable[_CountRow], block_severity: str, block_priority: str | None) -> int:
    """Findings the priority threshold could not judge: no exception released
    them, their severity is below ``block_severity``, and no priority that
    can be relied on is stored. With stored priorities off a tier still
    stored is as old as the switch: one at or above the threshold counts
    (:func:`_priority_only`), one below it proves nothing."""
    if block_priority is None:
        return 0
    computing = priority_storage_enabled()
    return sum(
        count
        for severity, excepted, tier, count in rows
        if not excepted
        and not counts_against(severity, block_severity)
        and not priority_counts_against(tier, block_priority)
        and (tier is None or not computing)
    )


def _unjudged_state(count: int) -> tuple[CheckState, str] | None:
    """The state and reason of a gate nothing blocks while ``count`` findings
    are unjudged; None when there are none."""
    if not count:
        return None
    if priority_storage_enabled():
        return "processing", REASON_PRIORITY_PENDING
    return "no_run", REASON_PRIORITY_UNAVAILABLE


def _tier_to_judge(finding: Any, project_id: uuid.UUID) -> ColumnElement[Any]:
    """The stored priority of ``finding`` a threshold may judge by. While
    stored priorities are on, NULL when the project and gate owe a
    computation of them (:mod:`services.priority_debt`): the tier may be from
    before a change. While they are off, the tier as it is:
    :func:`_unjudged` already relies on none below the threshold then."""
    if priority_storage_enabled():
        return current_tier(finding, project_id)
    tier: ColumnElement[Any] = finding.priority_tier.expression
    return tier


def tier_to_judge(finding: Any, project_id: uuid.UUID) -> ColumnElement[Any]:
    """:func:`_tier_to_judge`, for the reader of :func:`open_rows`."""
    return _tier_to_judge(finding, project_id)


def _counted_tiers(block_priority: str) -> list[str]:
    return [
        t for t in CHECK_POLICY_BLOCK_PRIORITY_VALUES if priority_counts_against(t, block_priority)
    ]


def _counted_condition(
    severity: ColumnElement[str], tier: Any, block_severity: str, block_priority: str | None
) -> ColumnElement[bool]:
    """``counts_against`` or ``priority_counts_against`` in SQL. Without a
    priority threshold it is the severity condition alone."""
    by_severity = severity.in_(
        [s for s in VULN_SEVERITY_VALUES if counts_against(s, block_severity)]
    )
    if block_priority is None:
        return by_severity
    return or_(by_severity, tier.in_(_counted_tiers(block_priority)))


@dataclass(frozen=True)
class CheckResult:
    check_type: str
    state: CheckState
    #: What the state means for a gate that blocks: ``no_run`` follows the
    #: policy's ``missing_run_mode``. Whether it blocks is the policy's
    #: ``enforcement_mode`` (and the commit status's cap), not this field.
    verdict: CheckVerdict
    policy: ResolvedCheckPolicy
    #: Open findings left after closed and excepted ones, by severity.
    counts: SeverityCounts = field(default_factory=SeverityCounts)
    #: Open findings an exception released, by severity.
    excepted_counts: SeverityCounts = field(default_factory=SeverityCounts)
    #: Findings that count against the gate: ``counts`` at or above the
    #: policy's ``block_severity``, plus ``priority_blocking_count``.
    blocking_count: int = 0
    #: Findings below ``block_severity`` whose stored priority is at or above
    #: the policy's ``block_priority`` (unit 4-23); 0 while
    #: ``BLOCK_PRIORITY_ENABLED`` is off or no threshold applies.
    priority_blocking_count: int = 0
    #: Findings below ``block_severity`` no exception released whose priority
    #: could not be read, so the threshold could not judge them (unit 4-23).
    #: The gate passes only when this is 0.
    priority_unjudged_count: int = 0
    commit_sha: str | None = None
    sha_source: str | None = None
    scan_id: uuid.UUID | None = None
    run_ids: tuple[uuid.UUID, ...] = ()
    reason: str | None = None
    #: SCA: the ``evaluate_gate`` blockers other than the severity clause.
    blocked_by: tuple[str, ...] = ()
    #: A counted run hit the storage cap: the counts may be low.
    evidence_truncated: bool = False
    #: SCA: the legacy result for the same scan, from the same snapshot.
    gate_result: GateResult | None = None
    #: The exceptions that released the findings of ``excepted_counts``
    #: (unit 4-13: recorded on the gate verdict), sorted.
    exception_ids: tuple[uuid.UUID, ...] = ()
    #: SCA: components the scope exclusion took a finding or forbidden license
    #: of, that would have counted here. None when there is none, which is
    #: always so while ``DEPENDENCY_SCOPE_EXCLUDED_ENABLED`` is off.
    excluded_component_count: int | None = None

    @property
    def reason_codes(self) -> list[str]:
        """What the API answers and the verdict stores."""
        codes = [self.reason] if self.reason is not None else []
        if self.evidence_truncated and REASON_EVIDENCE_TRUNCATED not in codes:
            codes.append(REASON_EVIDENCE_TRUNCATED)
        codes.extend(self.blocked_by)
        if self.excluded_component_count:
            codes.append(REASON_SCOPE_EXCLUDED)
        return codes

    @property
    def source_match_state(self) -> VerdictState | None:
        """SCA: which libraries of an earlier source match were judged, and why."""
        match = None if self.gate_result is None else self.gate_result.source_match
        return None if match is None else match.state

    @property
    def excepted_count(self) -> int:
        return self.excepted_counts.total

    @property
    def observe_only_for_commit_status(self) -> bool:
        return self.policy.commit_status_observe_reason is not None


@dataclass(frozen=True)
class AskedRef:
    """One ref a commit is judged for, as :func:`evaluate_checks` takes it, and the
    scan to judge it on when the caller names one."""

    ref: str | None = None
    origin: str | None = None
    scan_id: uuid.UUID | None = None


@dataclass(frozen=True)
class ChecksEvaluation:
    project_id: uuid.UUID
    #: The commit asked for, normalised; None when none was given.
    commit_sha: str | None
    scan_id: uuid.UUID | None
    evaluated_at: datetime
    checks: tuple[CheckResult, ...]

    def check(self, check_type: str) -> CheckResult:
        return next(c for c in self.checks if c.check_type == check_type)


def normalize_commit_sha(commit_sha: str | None) -> str | None:
    """Lowercase full hex (40 or 64), as stored; ``ValueError`` otherwise."""
    if commit_sha is None:
        return None
    value = commit_sha.strip().lower()
    if not _COMMIT_SHA.match(value):
        raise ValueError("commit_sha must be a full 40 or 64 character hex commit id")
    return value


def verdict_of(state: CheckState, missing_run_mode: str) -> CheckVerdict:
    if state in ("pass", "not_applicable"):
        return "pass"
    if state == "processing":
        return "pending"
    if state == "no_run":
        return "fail" if missing_run_mode == "failed" else "pending"
    return "fail"


Overall = Literal["pass", "fail", "pending"]


def overall_verdict(checks: Iterable[CheckResult]) -> Overall:
    """The build's answer from its gates (unit 4-09). Only gates whose
    ``enforcement_mode`` is ``block`` decide: one that fails makes it
    ``fail``, else one pending makes it ``pending``, else ``pass``. A
    ``warn`` or ``observe`` gate never changes it, whatever its verdict. No
    blocking gate at all is ``pass``."""
    deciding = [c.verdict for c in checks if c.policy.enforcement_mode == "block"]
    if "fail" in deciding:
        return "fail"
    if "pending" in deciding:
        return "pending"
    return "pass"


def sca_blockers(result: GateResult) -> tuple[str, ...]:
    """The ``evaluate_gate`` blockers other than its critical clause, by
    code. The conditions are ``policy_gate._build_reason``'s, read off the
    result; ``tests/unit/test_gate_checks.py`` holds the two together."""
    blockers: list[str] = []
    if result.forbidden_license_count > 0:
        blockers.append("forbidden_license")
    epss_counted = result.epss_threshold is not None and result.epss_gate_count > 0
    if epss_counted or epss_gate_blocks(result.epss_outcome, result.epss_on_missing_data):
        blockers.append("epss")
    if result.kev_gate_count > 0 or axis_blocks(result.kev_outcome, result.kev_on_missing_data):
        blockers.append("kev")
    if result.eol_gate_count > 0 or axis_blocks(result.eol_outcome, result.eol_on_missing_data):
        blockers.append("eol")
    if result.incomplete_scan_gate_enabled and incomplete_scan_blocks(
        result.incomplete_scan_outcome, result.incomplete_scan_on_unknown
    ):
        blockers.append("incomplete_scan")
    if result.malicious_component_count > 0:
        blockers.append("malicious")
    if result.source_match is not None and result.source_match.blocking:
        blockers.append(SOURCE_MATCH_UNVERIFIED)
    return tuple(blockers)


# ---------------------------------------------------------------------------
# SCA
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _ScaScan:
    state: CheckState | None
    scan_id: uuid.UUID | None = None
    scanned_sha: str | None = None
    sha_source: str | None = None
    #: What was approved for its source match does not count (:func:`_scan_of_commit`).
    without_approvals: bool = False


async def _scan_row(session: AsyncSession, scan_id: uuid.UUID) -> Any:
    return (
        await session.execute(
            select(Scan.id, Scan.scanned_sha, Scan.sha_source).where(Scan.id == scan_id)
        )
    ).one()


async def _scan_of_commit(
    session: AsyncSession,
    project_id: uuid.UUID,
    commit_sha: str,
    ref: str | None,
    origin: str | None,
) -> tuple[uuid.UUID | None, bool]:
    """The scan a commit is judged on, and whether to judge it as if nothing had been
    approved for its source match.

    An approval is for one ref, and several can hold the commit. So where a scan of
    it has something approved, the newest of ``ref`` is taken if its match is
    confirmed, and else the newest. What was approved for another ref does not count. A branch and
    a tag can have one name, so without ``origin`` nothing approved counts. For every
    other project it is the newest scan."""
    approved = func.coalesce(approved_in(SourceMatchResult), False)
    of_ref = false() if ref is None else func.coalesce(Scan.ref == ref, False)
    of_key = func.coalesce(
        approved_key(SourceMatchResult) == literal(asked_key(ref, origin), JSONB), False
    )
    # By the name: a scan says its origin only with something approved. One of a tag
    # with the branch's name is judged without that.
    newest = (Scan.created_at.desc(), Scan.completed_at.desc(), Scan.id.desc())
    named = and_(
        func.bool_or(approved).over(),
        of_ref,
        func.row_number().over(partition_by=of_ref, order_by=newest) == 1,
        func.coalesce(SourceMatchResult.status == MATCH_VERIFIED, False),
    )
    row = (
        await session.execute(
            select(Scan.id, and_(approved, ~of_key))
            .outerjoin(SourceMatchResult, SourceMatchResult.scan_id == Scan.id)
            .where(
                Scan.project_id == project_id,
                cast(Scan.status, String) == "succeeded",
                Scan.scanned_sha == commit_sha,
            )
            .order_by(case((named, 0), else_=1), *newest)
            .limit(1)
        )
    ).one_or_none()
    return (None, False) if row is None else (row[0], bool(row[1]))


async def newest_scan_of_commit(
    session: AsyncSession, project_id: uuid.UUID, commit_sha: str
) -> uuid.UUID | None:
    """The newest succeeded scan whose worker-verified ``scanned_sha`` is
    ``commit_sha``: the only scan of that commit a caller without a ref may pin (unit 4-09), and
    but for :func:`_scan_of_commit` the one the SCA gate judges it on (D4-1)."""
    return (
        await session.execute(
            select(Scan.id)
            .where(
                Scan.project_id == project_id,
                cast(Scan.status, String) == "succeeded",
                Scan.scanned_sha == commit_sha,
            )
            .order_by(Scan.created_at.desc(), Scan.completed_at.desc(), Scan.id.desc())
            .limit(1)
        )
    ).scalar_one_or_none()


async def _resolve_sca_scan(
    session: AsyncSession,
    project_id: uuid.UUID,
    commit_sha: str | None,
    scan_id: uuid.UUID | None,
    ref: str | None = None,
    origin: str | None = None,
) -> _ScaScan:
    if scan_id is not None:
        row = (
            await session.execute(
                select(
                    Scan.id,
                    Scan.scanned_sha,
                    Scan.sha_source,
                    func.coalesce(approved_in(SourceMatchResult), False).label("approved"),
                    approved_key(SourceMatchResult).label("approved_key"),
                )
                .outerjoin(SourceMatchResult, SourceMatchResult.scan_id == Scan.id)
                .where(
                    Scan.id == scan_id,
                    Scan.project_id == project_id,
                    cast(Scan.status, String) == "succeeded",
                )
            )
        ).one_or_none()
        if row is None:
            raise ChecksScanNotFound(f"scan {scan_id} is not a succeeded scan of the project")
        mismatch = commit_sha is not None and row.scanned_sha != commit_sha
        return _ScaScan(
            "baseline_sha_mismatch" if mismatch else None,
            row.id,
            row.scanned_sha,
            row.sha_source,
            without_approvals=approvals_left_out(
                row.approved, row.approved_key, ref, origin, commit=commit_sha is not None
            ),
        )
    if commit_sha is not None:
        newest, without_approvals = await _scan_of_commit(
            session, project_id, commit_sha, ref, origin
        )
        if newest is not None:
            found = await _scan_row(session, newest)
            return _ScaScan(
                None, found.id, found.scanned_sha, found.sha_source, without_approvals
            )
        in_flight = (
            await session.execute(
                select(Scan.id)
                .where(
                    Scan.project_id == project_id,
                    cast(Scan.status, String).in_(_SCAN_IN_FLIGHT),
                    Scan.requested_sha == commit_sha,
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        return _ScaScan("processing" if in_flight is not None else "no_run")
    current = await latest_succeeded_scan_id(session, project_id, ref=ref)
    if current is None:
        return _ScaScan("no_run")
    latest = await _scan_row(session, current)
    return _ScaScan(
        None,
        latest.id,
        latest.scanned_sha,
        latest.sha_source,
        await left_out_for(session, latest.id, ref, origin),
    )


async def _sca_counts(
    session: AsyncSession,
    project_id: uuid.UUID,
    scan_id: uuid.UUID,
    *,
    relax_unreachable_criticals: bool,
    current_scan: bool,
    with_priority: bool = False,
) -> tuple[list[_CountRow], tuple[uuid.UUID, ...]]:
    """Open findings of the scan by the gate's verdict, by severity and
    whether an exception releases them, and with ``with_priority`` by the
    stored priority of the finding's identity (unit 4-23); and the ids of
    the exceptions that released any. One statement for both: a severity
    has one row per exception, which the readers add up.

    The exception is the one recorded on the finding's identity. A
    ``path_pattern`` exception was matched on the identity's latest
    location, which comes from the current scan; the scan's own rows keep no
    path. So for an older scan the caller names, path exceptions release
    nothing (finding and rule exceptions still do)."""
    identity = aliased(SecurityFinding, name="sca_identity")
    released_by = gate_exception_in_force_id(identity, path_patterns=current_scan)
    severity = cast(VulnerabilityModel.severity, String)
    groups: list[ColumnElement[Any]] = [severity, released_by.label("exception_id")]
    if with_priority:
        groups.append(_tier_to_judge(identity, project_id))
    stmt = _sca_open_rows(
        select(*groups, func.count()), scan_id, identity, relax_unreachable_criticals
    ).group_by(*groups)
    rows = (await session.execute(stmt)).all()
    released = {row[1] for row in rows if row[1] is not None}
    counts = [_count_row((row[0], row[1] is not None, *row[2:])) for row in rows]
    return counts, tuple(sorted(released, key=str))


def _sca_open_rows(stmt: Any, scan_id: Any, identity: Any, relax: Any) -> Any:
    """The rows the check counts: :func:`_sca_gate_rows` without the
    scope-excluded components."""
    finding = VulnerabilityFinding
    return _sca_gate_rows(stmt, scan_id, identity, relax).where(
        *not_excluded(finding.scan_id, finding.component_version_id)
    )


def open_rows(stmt: Any, scan_id: uuid.UUID, identity: Any) -> Any:
    """``stmt`` over every row the SCA check and the gate count, before the
    reachable-only relaxation (``services.source_match_effect``)."""
    return _sca_open_rows(stmt, scan_id, identity, False)


def _sca_gate_rows(stmt: Any, scan_id: Any, identity: Any, relax: Any) -> Any:
    """The scan's open rows by the gate's verdict, joined to their identity.
    ``scan_id`` and ``relax`` are values, or columns of a table of scans."""
    verdict = gate_verdict_view()
    finding = VulnerabilityFinding
    stmt = (
        stmt.select_from(finding)
        .join(verdict, verdict.c.vulnerability_finding_id == finding.id)
        .join(VulnerabilityModel, VulnerabilityModel.id == finding.vulnerability_id)
        .outerjoin(identity, identity.id == verdict.c.security_finding_id)
        .where(finding.scan_id == scan_id)
        .where(gate_open_condition(verdict))
    )
    if relax is not False:
        # evaluate_gate's reachable-only relaxation, on the same rows.
        severity = cast(VulnerabilityModel.severity, String)
        relaxed = and_(severity == "critical", finding.reachable.is_(False))
        stmt = stmt.where(~relaxed if relax is True else ~and_(relax, relaxed))
    return stmt


async def _sca_left_out(
    session: AsyncSession,
    project_id: uuid.UUID,
    scan_id: uuid.UUID,
    gate: GateResult,
    *,
    block_severity: str,
    block_priority: str | None,
    current_scan: bool,
) -> int | None:
    """How many components the scope exclusion took something from that this
    check would have counted: a finding at or above ``block_severity`` or the
    priority threshold ``block_priority`` (unit 4-23) that no exception
    releases, or what :func:`sca_blockers` reads from excluded rows
    (EPSS, KEV, forbidden license). None for none."""
    excluded = await excluded_component_version_ids(session, scan_id)
    if not excluded:
        return None
    identity = aliased(SecurityFinding, name="sca_identity")
    severity = cast(VulnerabilityModel.severity, String)
    released = case(
        (gate_exception_in_force(identity, path_patterns=current_scan), True), else_=False
    )
    tier = _tier_to_judge(identity, project_id) if block_priority is not None else None
    finding = VulnerabilityFinding
    stmt = (
        _sca_gate_rows(
            select(finding.component_version_id),
            scan_id,
            identity,
            gate.reachable_relaxation_applied,
        )
        .where(
            finding.component_version_id.in_(excluded),
            _counted_condition(severity, tier, block_severity, block_priority),
            released.is_(False),
        )
        .distinct()
    )
    left_out = set((await session.execute(stmt)).scalars())
    left_out |= await left_out_component_version_ids(
        session,
        project_id=project_id,
        scan_id=scan_id,
        excluded=excluded,
        epss_threshold=gate.epss_threshold,
        kev=gate.kev_gate_enabled,
    )
    return len(left_out) or None


def _count_row(row: Sequence[Any]) -> _CountRow:
    """A result row of a counting statement, with or without the priority."""
    if len(row) == 4:
        return (row[0], bool(row[1]), row[2], int(row[3]))
    return (row[0], bool(row[1]), None, int(row[2]))


def _split(rows: Iterable[_CountRow]) -> tuple[SeverityCounts, SeverityCounts]:
    kept: dict[str, int] = {}
    released: dict[str, int] = {}
    for severity, excepted, _tier, count in rows:
        target = released if excepted else kept
        target[severity] = target.get(severity, 0) + int(count)
    return SeverityCounts.of(kept), SeverityCounts.of(released)


async def _sca_check(
    session: AsyncSession,
    project_id: uuid.UUID,
    policy: ResolvedCheckPolicy,
    resolved: _ScaScan,
    evaluated: GateResult | None = None,
) -> CheckResult:
    base: dict[str, Any] = {
        "check_type": SCA,
        "policy": policy,
        "scan_id": resolved.scan_id,
        "commit_sha": resolved.scanned_sha,
        "sha_source": resolved.sha_source,
    }
    if resolved.state is not None:
        return CheckResult(
            state=resolved.state,
            verdict=verdict_of(resolved.state, policy.missing_run_mode),
            **base,
        )
    assert resolved.scan_id is not None
    without_approvals = resolved.without_approvals
    if (
        evaluated is not None
        and evaluated.scan_id == resolved.scan_id
        and not without_approvals
    ):
        gate = evaluated
    else:
        gate = await evaluate_gate(
            session, project_id, scan_id=resolved.scan_id, without_approvals=without_approvals
        )
    current = await latest_succeeded_scan_id(session, project_id)
    threshold = priority_threshold(policy)
    rows_read = {
        "relax_unreachable_criticals": gate.reachable_relaxation_applied,
        "current_scan": resolved.scan_id == current,
    }
    rows, exception_ids = await _sca_counts(
        session, project_id, resolved.scan_id, with_priority=threshold is not None, **rows_read
    )
    counts, excepted = _split(rows)
    by_priority = _priority_only(rows, policy.block_severity, threshold)
    unjudged = _unjudged(rows, policy.block_severity, threshold)
    blocking = counts.at_or_above(policy.block_severity) + by_priority
    blockers = sca_blockers(gate)
    left_out = await _sca_left_out(
        session,
        project_id,
        resolved.scan_id,
        gate,
        block_severity=policy.block_severity,
        block_priority=threshold,
        current_scan=resolved.scan_id == current,
    )
    state: CheckState
    if blocking > 0 or blockers:
        state, reason = "violation", None
    else:
        state, reason = _unjudged_state(unjudged) or ("pass", None)
    return CheckResult(
        state=state,
        reason=reason,
        verdict=verdict_of(state, policy.missing_run_mode),
        counts=counts,
        excepted_counts=excepted,
        blocking_count=blocking,
        priority_blocking_count=by_priority,
        priority_unjudged_count=unjudged,
        blocked_by=blockers,
        gate_result=gate,
        exception_ids=exception_ids,
        excluded_component_count=left_out,
        **base,
    )


def excepted_and_held(
    identity: Any,
    *,
    epss_threshold: Any,
    kev: bool,
    path_patterns: bool,
    today: date | None,
) -> tuple[ColumnElement[bool], ColumnElement[bool]]:
    """For an open row of a scan, ``identity`` the finding it is linked to
    and the vulnerability joined: whether an exception in force
    covers it, and whether the EPSS or KEV rule fails the gate on it all the
    same. No exception releases those rules, so a finding is released when
    the first holds and the second does not. ``epss_threshold`` is a value
    (None for no rule) or a column holding each scan's own."""
    held: list[ColumnElement[bool]] = []
    if epss_threshold is not None:
        above = VulnerabilityModel.epss_score >= epss_threshold
        held.append(func.coalesce(above, False))
    if kev:
        held.append(VulnerabilityModel.kev.is_(True))
    excepted = gate_exception_in_force(identity, today=today, path_patterns=path_patterns)
    return excepted, or_(false(), *held)


@dataclass(frozen=True)
class CurrentScan:
    """The project's current scan, looked up by the caller in the snapshot
    it judges several scans in. Give the same object for each of them: it
    also keeps the statement :func:`reflect_exceptions` runs per scan, whose
    construction costs several times its execution."""

    scan_id: uuid.UUID | None
    statements: dict[tuple[Any, ...], Any] = field(default_factory=dict, compare=False, repr=False)


def _reflection_stmt(
    scan_id: Any,
    *leading: Any,
    epss_threshold: Any,
    kev: bool,
    relax: Any,
    path_patterns: bool,
    today: date,
) -> Any:
    """The open critical rows of ``scan_id``: all of them, the released, the
    released and reachable, and the ones that have an exception but stay
    blocked. ``leading`` columns come first."""
    identity = aliased(SecurityFinding, name="sca_identity")
    severity = cast(VulnerabilityModel.severity, String)
    excepted, held = excepted_and_held(
        identity,
        epss_threshold=epss_threshold,
        kev=kev,
        path_patterns=path_patterns,
        today=today,
    )
    released_row = and_(excepted, ~held)
    return _sca_open_rows(
        select(
            *leading,
            func.count(),
            func.count().filter(released_row),
            func.count().filter(and_(released_row, VulnerabilityFinding.reachable.is_(True))),
            func.count().filter(and_(excepted, held)),
        ),
        scan_id,
        identity,
        relax,
    ).where(severity == "critical")


async def reflect_exceptions(
    session: AsyncSession,
    project_id: uuid.UUID,
    result: GateResult,
    *,
    today: date | None = None,
    current: CurrentScan | None = None,
) -> GateResult:
    """``result`` with its critical clause counted as the SCA check counts it
    (unit 4-24, D4-10, where ``services.stated_gate`` asks for it).

    The open critical rows ``evaluate_gate`` counted (with its reachable-only
    relaxation when it applied) that an exception in force releases leave
    ``critical_cve_count`` and, for those proven reachable,
    ``reachable_critical_cve_count``. The exception rule is the SCA check's
    (:func:`_sca_counts`): a ``path_pattern`` exception releases only on the
    project's current scan. ``gate`` then fails only when a critical is left
    or another blocker of :func:`sca_blockers` holds; no exception releases
    those. ``reason`` gets the new critical clause and says how many were
    released. No critical has an exception, or none was counted: ``result``
    as it is.

    An excepted critical the EPSS or KEV rule still fails the gate on is not
    released (:func:`excepted_and_held`): it stays in the counts, as it stays
    in the PR comment and the SARIF document, and ``reason`` says so. The
    verdict is ``fail`` either way. The SCA check, which counts severity
    apart from those rules, leaves it out of its counts.

    One statement counts the open critical rows and the released ones among
    them. If the open ones are not the number ``evaluate_gate`` counted (the
    two would then not be about the same rows: a write in between, or a
    condition such as the scope exclusion on one side only), nothing is
    subtracted and ``result`` stays, so ``fail`` never turns into ``pass`` on
    a finding ``evaluate_gate`` did not count.

    Which scan is current and the counts are two reads, so call it inside
    :func:`checks_snapshot`, together with the ``evaluate_gate`` call that
    made ``result``: a scan finishing in between could otherwise renew a
    ``path_pattern`` exception for a finding of ``result``'s older scan.
    ``today`` is the UTC date exceptions are judged on; give the same one to
    :func:`released_finding_ids`. ``current`` is looked up when not given."""
    if result.scan_id is None or result.critical_cve_count == 0:
        return result
    if current is None:
        current = CurrentScan(await latest_succeeded_scan_id(session, project_id))
    path_patterns = result.scan_id == current.scan_id
    day = today if today is not None else datetime.now(tz=UTC).date()
    # Everything the statement is built from except the scan, which is bound.
    key = (
        result.epss_threshold,
        result.kev_gate_enabled,
        result.reachable_relaxation_applied,
        path_patterns,
        day,
    )
    stmt = current.statements.get(key)
    if stmt is None:
        stmt = _reflection_stmt(
            bindparam("scan_id", type_=VulnerabilityFinding.scan_id.type),
            epss_threshold=result.epss_threshold,
            kev=result.kev_gate_enabled,
            relax=result.reachable_relaxation_applied,
            path_patterns=path_patterns,
            today=day,
        )
        current.statements[key] = stmt
    row = (await session.execute(stmt, {"scan_id": result.scan_id})).one()
    return _reflected(project_id, result, row)


async def reflect_exceptions_on_current_scans(
    session: AsyncSession, results: Mapping[uuid.UUID, GateResult], *, today: date
) -> dict[uuid.UUID, GateResult]:
    """:func:`reflect_exceptions` for several projects, in one statement.

    Every result has to be about its project's current scan, looked up by the
    caller once: that is what lets a ``path_pattern`` exception release here.
    Each scan is read with the EPSS threshold and the relaxation of its own
    result, so what one project gets does not depend on the others."""
    reflected = dict(results)
    judged = {
        result.scan_id: project_id
        for project_id, result in results.items()
        if result.scan_id is not None and result.critical_cve_count > 0
    }
    if not judged:
        return reflected
    scans = judged_scans(
        {
            scan_id: (results[p].epss_threshold, results[p].reachable_relaxation_applied)
            for scan_id, p in judged.items()
        }
    )
    stmt = _reflection_stmt(
        scans.c.scan_id,
        scans.c.scan_id,
        epss_threshold=scans.c.epss_threshold,
        # A setting of the deployment, the same in every result.
        kev=any(result.kev_gate_enabled for result in results.values()),
        relax=scans.c.relax,
        path_patterns=True,
        today=today,
    ).group_by(scans.c.scan_id)
    # A scan whose criticals are gone by now has no row, and a count of 0
    # does not match either: its result stays as it is.
    rows: dict[uuid.UUID, Sequence[Any]] = dict.fromkeys(judged, (0, 0, 0, 0))
    for scan_id, *counts in await session.execute(stmt):
        rows[scan_id] = tuple(counts)
    for scan_id, project_id in judged.items():
        reflected[project_id] = _reflected(project_id, results[project_id], rows[scan_id])
    return reflected


def _reflected(project_id: uuid.UUID, result: GateResult, row: Sequence[Any]) -> GateResult:
    """``result`` with the counts of its :func:`_reflection_stmt` row applied."""
    counted, released, released_reachable, still_held = (int(v) for v in row)
    if counted != result.critical_cve_count:
        log.warning(
            "policy_gate.exceptions_not_reflected",
            project_id=str(project_id),
            scan_id=str(result.scan_id),
            gate_criticals=result.critical_cve_count,
            check_criticals=counted,
        )
        return result
    if released == 0 and still_held == 0:
        return result
    critical = result.critical_cve_count - released
    relaxed = result.reachable_relaxation_applied
    rest = (result.reason or "").removeprefix(critical_clause(result.critical_cve_count, relaxed))
    parts = [critical_clause(critical, relaxed)] if critical > 0 else []
    if rest.removeprefix("; "):
        parts.append(rest.removeprefix("; "))
    if released:
        parts.append(
            f"{released} critical {'CVE' if released == 1 else 'CVEs'} released by an exception"
        )
    if still_held:
        parts.append(
            "1 critical CVE has an exception but EPSS or KEV still blocks it"
            if still_held == 1
            else f"{still_held} critical CVEs have an exception but EPSS or KEV still blocks them"
        )
    blocked = critical > 0 or bool(sca_blockers(result))
    log.info(
        "policy_gate.exceptions_reflected",
        project_id=str(project_id),
        scan_id=str(result.scan_id),
        released=released,
        still_held=still_held,
        gate_before=result.gate,
        gate=("fail" if blocked else "pass"),
    )
    return replace(
        result,
        gate="fail" if blocked else "pass",
        reason="; ".join(parts),
        critical_cve_count=critical,
        reachable_critical_cve_count=result.reachable_critical_cve_count - released_reachable,
    )


async def released_finding_ids(
    session: AsyncSession,
    project_id: uuid.UUID,
    result: GateResult,
    reflected: GateResult,
    *,
    today: date | None = None,
) -> frozenset[uuid.UUID]:
    """The findings ``reflected`` (:func:`reflect_exceptions` of ``result``)
    stopped counting, for the surfaces that list findings beside the verdict:
    the PR comment and the SARIF document (unit Q1-13a).

    The rows and the exception rule are those of :func:`reflect_exceptions`,
    so where it subtracted nothing nothing is named here. Call it in the
    snapshot the two results were read in, with the same ``today``."""
    if reflected is result or result.scan_id is None:
        return frozenset()
    current = await latest_succeeded_scan_id(session, project_id)
    identity = aliased(SecurityFinding, name="sca_identity")
    excepted, held = excepted_and_held(
        identity,
        epss_threshold=result.epss_threshold,
        kev=result.kev_gate_enabled,
        path_patterns=result.scan_id == current,
        today=today,
    )
    stmt = _sca_open_rows(
        select(VulnerabilityFinding.id),
        result.scan_id,
        identity,
        result.reachable_relaxation_applied,
    ).where(cast(VulnerabilityModel.severity, String) == "critical", excepted, ~held)
    return frozenset((await session.execute(stmt)).scalars())


# ---------------------------------------------------------------------------
# Upload gates
# ---------------------------------------------------------------------------


#: ``security_check_runs`` per-severity count columns, by severity.
_RUN_COUNT_COLUMNS: Mapping[str, str] = {s: f"{s}_count" for s in VULN_SEVERITY_VALUES}

#: Normalizer reason codes that leave a completed run without evidence: the
#: tool did not run, or the document had no results array (``normalizer``
#: records ``results_missing``; zero results is not "nothing found" then).
UNUSABLE_RUN_REASONS: tuple[str, ...] = ("tool_execution_failed", "results_missing")


@dataclass(frozen=True)
class _RunRow:
    id: uuid.UUID
    check_type: str
    scan_target: str
    processing_status: str
    tool_execution_failed: bool
    truncated: bool
    received_at: datetime
    baseline_ineligible_reasons: tuple[str, ...] = ()
    #: The run's own counts of what it stored, by severity (not suppressed).
    severity_counts: SeverityCounts = field(default_factory=SeverityCounts)

    @property
    def usable(self) -> bool:
        return (
            self.processing_status == "completed"
            and not self.tool_execution_failed
            and not set(self.baseline_ineligible_reasons) & set(UNUSABLE_RUN_REASONS)
        )


@dataclass(frozen=True)
class _Evidence:
    """What the runs of one gate for the commit say before counting."""

    counted: tuple[_RunRow, ...]
    in_flight: bool
    #: A target with runs on the commit has no usable run and none in flight.
    failed_target: bool


def choose_runs(runs: Sequence[_RunRow]) -> _Evidence:
    """Per scan target, the newest usable run (completed, the tool ran, the
    document had results); whether a run newer than that (or any, for a
    target without one) is still being processed; and whether some target
    has neither, which another target's success must not hide."""
    by_target: dict[str, list[_RunRow]] = {}
    for run in runs:
        by_target.setdefault(run.scan_target, []).append(run)
    counted: list[_RunRow] = []
    in_flight = False
    failed_target = False
    for target_runs in by_target.values():
        ordered = sorted(target_runs, key=lambda r: (r.received_at, str(r.id)), reverse=True)
        usable = next((r for r in ordered if r.usable), None)
        if usable is not None:
            counted.append(usable)
        floor = (usable.received_at, str(usable.id)) if usable is not None else None
        newer = [
            r
            for r in ordered
            if r.processing_status in _RUN_IN_FLIGHT
            and (floor is None or (r.received_at, str(r.id)) > floor)
        ]
        in_flight = in_flight or bool(newer)
        failed_target = failed_target or (usable is None and not newer)
    return _Evidence(tuple(sorted(counted, key=lambda r: str(r.id))), in_flight, failed_target)


async def _upload_runs(
    session: AsyncSession, project_id: uuid.UUID, commit_sha: str
) -> dict[str, list[_RunRow]]:
    R = SecurityCheckRun
    count_columns = [getattr(R, _RUN_COUNT_COLUMNS[s]) for s in VULN_SEVERITY_VALUES]
    rows = (
        await session.execute(
            select(
                R.id,
                R.check_type,
                R.scan_target,
                R.processing_status,
                R.tool_execution_failed,
                R.truncated,
                R.received_at,
                R.baseline_ineligible_reasons,
                *count_columns,
            ).where(
                R.project_id == project_id,
                R.commit_sha == commit_sha,
                R.source == "sarif_upload",
                R.check_type.in_(UPLOAD_CHECK_TYPES),
            )
        )
    ).all()
    by_type: dict[str, list[_RunRow]] = {}
    for row in rows:
        by_type.setdefault(row.check_type, []).append(
            _RunRow(
                id=row[0],
                check_type=row[1],
                scan_target=row[2],
                processing_status=row[3],
                tool_execution_failed=row[4],
                truncated=row[5],
                received_at=row[6],
                baseline_ineligible_reasons=tuple(row[7] or ()),
                severity_counts=SeverityCounts.of(
                    dict(zip(VULN_SEVERITY_VALUES, row[8:], strict=True))
                ),
            )
        )
    return by_type


def _human_closed(finding: Any) -> ColumnElement[bool]:
    return case(
        (
            finding.check_type.in_(PACKAGE_CHECK_TYPES),
            func.coalesce(cast(finding.verdict_status, String), "").in_(
                PACKAGE_HUMAN_CLOSED_VERDICTS
            ),
        ),
        else_=func.coalesce(cast(finding.status, String), "").in_(HUMAN_CLOSED_STATUSES),
    )


#: Worst first, for "the most severe occurrence": ``unknown`` sits with
#: ``medium`` (as against a block severity), above ``low``.
WORST_FIRST: tuple[str, ...] = ("critical", "high", "medium", "unknown", "low", "info")


def _rank(severity: Any) -> ColumnElement[int]:
    return case(*[(severity == s, i) for i, s in enumerate(WORST_FIRST)], else_=len(WORST_FIRST))


async def _upload_counts(
    session: AsyncSession,
    project_id: uuid.UUID,
    run_ids: Sequence[uuid.UUID],
    candidates: Sequence[GateExceptionCandidate],
    with_priority: bool = False,
) -> dict[str, list[_CountRow]]:
    """Findings of the runs by gate and severity, each finding once: those
    no exception releases and those one does, and with ``with_priority`` by
    the finding's stored priority (unit 4-23). One statement.

    Each occurrence of a counted run is judged on its own: its severity is
    the one recorded on the occurrence for that run (a later run of another
    commit may have changed the finding's), and an exception is judged on
    the occurrence's rule and path (``gate_occurrence_released``). Then per
    finding: it is kept at the most severe occurrence no exception released,
    or, when every occurrence was released, counted as excepted at the most
    severe. Tool-suppressed occurrences and findings a person closed are not
    counted."""
    if not run_ids:
        return {}
    per_finding = _per_finding(project_id, run_ids, candidates, with_priority)
    groups = [per_finding.c.check_type, per_finding.c.rank, per_finding.c.excepted]
    if with_priority:
        groups.append(per_finding.c.tier)
    stmt = select(*groups, func.count()).group_by(*groups)
    grouped: dict[str, list[_CountRow]] = {}
    for check_type, rank, *rest in (await session.execute(stmt)).all():
        grouped.setdefault(check_type, []).append(_count_row((WORST_FIRST[rank], *rest)))
    return grouped


def _per_finding(
    project_id: uuid.UUID,
    run_ids: Sequence[uuid.UUID],
    candidates: Sequence[GateExceptionCandidate],
    with_priority: bool = False,
) -> Any:
    """One row per finding of the runs: its gate, the rank it counts at,
    whether every occurrence was released (see :func:`_upload_counts`) and,
    with ``with_priority``, its stored priority (``tier``)."""
    occurrence = SecurityCheckResult
    released = gate_occurrence_released(
        candidates, rule_id=occurrence.rule_id, location_uri=occurrence.location_uri
    )
    # Without a priority threshold the statement is the one before unit 4-23.
    tier_column = (
        [_tier_to_judge(SecurityFinding, project_id).label("tier")] if with_priority else []
    )
    judged = (
        select(
            occurrence.finding_id.label("finding_id"),
            occurrence.check_type.label("check_type"),
            _rank(cast(occurrence.severity, String)).label("rank"),
            case((released, True), else_=False).label("released"),
            *tier_column,
        )
        .join(SecurityFinding, SecurityFinding.id == occurrence.finding_id)
        .where(*_counted_occurrences(project_id, run_ids))
        .subquery("judged_occurrences")
    )
    kept_rank = func.min(judged.c.rank).filter(judged.c.released.is_(False))
    # The priority is the finding's, so grouping by it keeps one row per finding.
    finding_tier = [judged.c.tier] if with_priority else []
    return (
        select(
            judged.c.finding_id,
            judged.c.check_type,
            func.coalesce(kept_rank, func.min(judged.c.rank)).label("rank"),
            (kept_rank.is_(None)).label("excepted"),
            *finding_tier,
        )
        .group_by(judged.c.finding_id, judged.c.check_type, *finding_tier)
        .subquery("per_finding")
    )


def _counted_occurrences(
    project_id: uuid.UUID, run_ids: Sequence[uuid.UUID]
) -> tuple[ColumnElement[bool], ...]:
    occurrence = SecurityCheckResult
    return (
        occurrence.project_id == project_id,
        occurrence.run_id.in_(list(run_ids)),
        occurrence.tool_suppressed.is_(False),
        SecurityFinding.project_id == project_id,
        ~_human_closed(SecurityFinding),
    )


async def _upload_exception_ids(
    session: AsyncSession,
    project_id: uuid.UUID,
    run_ids: Sequence[uuid.UUID],
    candidates: Sequence[GateExceptionCandidate],
) -> dict[str, tuple[uuid.UUID, ...]]:
    """By gate, the exceptions that released the findings
    :func:`_upload_counts` counts as excepted (every occurrence released):
    each exception that releases one of their occurrences. One statement."""
    if not run_ids or not candidates:
        return {}
    occurrence = SecurityCheckResult
    judged = (
        select(
            occurrence.finding_id.label("finding_id"),
            occurrence.check_type.label("check_type"),
            gate_occurrence_releasing_ids(
                candidates, rule_id=occurrence.rule_id, location_uri=occurrence.location_uri
            ).label("released_by"),
        )
        .join(SecurityFinding, SecurityFinding.id == occurrence.finding_id)
        .where(*_counted_occurrences(project_id, run_ids))
        .subquery("judged_releases")
    )
    excepted = (
        select(judged.c.finding_id, judged.c.check_type)
        .group_by(judged.c.finding_id, judged.c.check_type)
        .having(func.bool_and(func.cardinality(judged.c.released_by) > 0))
        .subquery("excepted_findings")
    )
    ids = (
        select(judged.c.check_type, func.unnest(judged.c.released_by).label("exception_id"))
        .join(
            excepted,
            and_(
                excepted.c.finding_id == judged.c.finding_id,
                excepted.c.check_type == judged.c.check_type,
            ),
        )
        .subquery("releases")
    )
    found: dict[str, set[uuid.UUID]] = {}
    for check_type, exception_id in (
        await session.execute(select(ids.c.check_type, ids.c.exception_id).distinct())
    ).all():
        found.setdefault(check_type, set()).add(exception_id)
    return {t: tuple(sorted(v, key=str)) for t, v in found.items()}


async def _stored_counts(
    session: AsyncSession, project_id: uuid.UUID, run_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, SeverityCounts]:
    """What each run stored, by severity, before anything is taken out: the
    SARIF results its kept occurrence rows stand for (``occurrence_count``:
    results merged into one fingerprint), tool-suppressed rows aside. The
    basis of the run's own severity counts, so a truncated run is missing
    evidence only where it counted more than it stored. One statement."""
    if not run_ids:
        return {}
    occurrence = SecurityCheckResult
    severity = cast(occurrence.severity, String)
    rows = (
        await session.execute(
            select(occurrence.run_id, severity, func.sum(occurrence.occurrence_count))
            .where(
                occurrence.project_id == project_id,
                occurrence.run_id.in_(list(run_ids)),
                occurrence.tool_suppressed.is_(False),
            )
            .group_by(occurrence.run_id, severity)
        )
    ).all()
    by_run: dict[uuid.UUID, dict[str, int]] = {}
    for run_id, sev, count in rows:
        by_run.setdefault(run_id, {})[sev] = int(count)
    return {run_id: SeverityCounts.of(counts) for run_id, counts in by_run.items()}


# ---------------------------------------------------------------------------
# The findings behind the counts (unit 4-19)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Violation:
    """One finding that counts against a failing gate. ``title`` holds
    values from scan reports; whoever renders it cleans it. ``priority`` is
    set when the finding counts by its stored priority alone, its severity
    being below the gate's ``block_severity`` (unit 4-23)."""

    check_type: str
    severity: str
    title: str
    priority: str | None = None


def _priority_shown(severity: str, tier: Sequence[Any], block_severity: str) -> str | None:
    """``Violation.priority``: the tier (read only with a threshold set) of a
    finding its severity alone would not count."""
    return str(tier[0]) if tier and not counts_against(severity, block_severity) else None


async def _sca_violations(
    session: AsyncSession, project_id: uuid.UUID, check: CheckResult, limit: int
) -> list[Violation]:
    """The worst findings behind the SCA count, on the same rows and the same
    rule as :func:`_sca_counts` (:func:`_sca_open_rows`)."""
    if check.scan_id is None or check.gate_result is None:
        return []
    current = check.scan_id == await latest_succeeded_scan_id(session, project_id)
    identity = aliased(SecurityFinding, name="sca_identity")
    vuln = VulnerabilityModel
    finding = VulnerabilityFinding
    severity = cast(vuln.severity, String)
    threshold = priority_threshold(check.policy)
    tier = _tier_to_judge(identity, project_id) if threshold is not None else None
    tier_column = [tier] if tier is not None else []
    excepted = case((gate_exception_in_force(identity, path_patterns=current), True), else_=False)
    stmt = (
        _sca_open_rows(
            select(
                severity, vuln.external_id, Component.name, ComponentVersion.version, *tier_column
            ),
            check.scan_id,
            identity,
            check.gate_result.reachable_relaxation_applied,
        )
        .join(ComponentVersion, ComponentVersion.id == finding.component_version_id)
        .join(Component, Component.id == ComponentVersion.component_id)
        .where(
            _counted_condition(severity, tier, check.policy.block_severity, threshold),
            excepted.is_(False),
        )
        .order_by(_rank(severity), vuln.external_id, Component.name, finding.id)
        .limit(limit)
    )
    return [
        Violation(
            SCA,
            sev,
            f"{external_id} {name}@{version}",
            _priority_shown(sev, tier, check.policy.block_severity),
        )
        for sev, external_id, name, version, *tier in (await session.execute(stmt)).all()
    ]


async def _upload_violations(
    session: AsyncSession, project_id: uuid.UUID, check: CheckResult, limit: int
) -> list[Violation]:
    if not check.run_ids:
        return []
    candidates = await gate_exception_candidates(session, project_id, [check.check_type])
    per_finding = _per_finding(project_id, check.run_ids, candidates)
    block_severity = check.policy.block_severity
    threshold = priority_threshold(check.policy)
    counted: ColumnElement[bool] = per_finding.c.rank.in_(
        [i for i, severity in enumerate(WORST_FIRST) if counts_against(severity, block_severity)]
    )
    F = SecurityFinding
    tier_column: list[ColumnElement[Any]] = []
    if threshold is not None:
        stored = _tier_to_judge(F, project_id)
        tier_column = [stored]
        counted = or_(counted, stored.in_(_counted_tiers(threshold)))
    stmt = (
        select(
            per_finding.c.rank,
            F.rule_id,
            F.location_uri,
            F.start_line,
            F.package_purl,
            *tier_column,
        )
        .join(F, F.id == per_finding.c.finding_id)
        .where(
            per_finding.c.check_type == check.check_type,
            per_finding.c.excepted.is_(False),
            counted,
        )
        .order_by(per_finding.c.rank, F.rule_id, F.location_uri, F.start_line, F.id)
        .limit(limit)
    )
    found: list[Violation] = []
    for rank, rule_id, location, line, purl, *tier in (await session.execute(stmt)).all():
        severity = WORST_FIRST[rank]
        where = f"{location}:{line}" if location and line else location or purl or ""
        found.append(
            Violation(
                check.check_type,
                severity,
                f"{rule_id} {where}".strip(),
                _priority_shown(severity, tier, block_severity),
            )
        )
    return found


async def top_violations(
    session: AsyncSession,
    project_id: uuid.UUID,
    checks: Sequence[CheckResult],
    *,
    limit: int,
) -> tuple[tuple[Violation, ...], int]:
    """The ``limit`` most severe findings counting against the failing gates,
    gates that block the commit status first within a severity, and how many
    more there are. Read in the caller's snapshot."""
    failing = [c for c in checks if c.state == "violation" and c.blocking_count > 0]
    found: list[tuple[int, int, str, Violation]] = []
    for check in failing:
        read = _sca_violations if check.check_type == SCA else _upload_violations
        blocks = 0 if check.policy.commit_status_enforcement_mode == "block" else 1
        found.extend(
            (WORST_FIRST.index(v.severity), blocks, v.check_type, v)
            for v in await read(session, project_id, check, limit)
        )
    # Stable: within a gate and severity the order the database cut by stays.
    found.sort(key=lambda item: item[:3])
    shown = tuple(item[3] for item in found[: max(limit, 0)])
    total = sum(c.blocking_count for c in failing)
    return shown, max(total - len(shown), 0)


async def _not_applicable(session: AsyncSession, project_id: uuid.UUID) -> frozenset[str]:
    S = ProjectSecurityCheckSetting
    rows = await session.execute(
        select(S.check_type).where(S.project_id == project_id, S.not_applicable.is_(True))
    )
    return frozenset(rows.scalars())


async def _upload_checks(
    session: AsyncSession,
    project_id: uuid.UUID,
    policies: Mapping[str, ResolvedCheckPolicy],
    commit_sha: str | None,
) -> list[CheckResult]:
    declared = await _not_applicable(session, project_id)
    runs = await _upload_runs(session, project_id, commit_sha) if commit_sha else {}
    evidence = {t: choose_runs(runs.get(t, [])) for t in UPLOAD_CHECK_TYPES}
    judged = [t for t in UPLOAD_CHECK_TYPES if t not in declared]
    run_ids = [r.id for t in judged for r in evidence[t].counted]
    candidates = await gate_exception_candidates(session, project_id, judged) if run_ids else ()
    thresholds = {t: priority_threshold(policies[t]) for t in UPLOAD_CHECK_TYPES}
    counts = await _upload_counts(
        session,
        project_id,
        run_ids,
        candidates,
        with_priority=any(thresholds[t] is not None for t in judged),
    )
    released_by = (
        await _upload_exception_ids(session, project_id, run_ids, candidates)
        if any(excepted for rows in counts.values() for _sev, excepted, _tier, _n in rows)
        else {}
    )
    truncated_ids = [r.id for t in judged for r in evidence[t].counted if r.truncated]
    stored = await _stored_counts(session, project_id, truncated_ids)

    results: list[CheckResult] = []
    for check_type in UPLOAD_CHECK_TYPES:
        policy = policies[check_type]
        base: dict[str, Any] = {
            "check_type": check_type,
            "policy": policy,
            "commit_sha": commit_sha,
            "sha_source": SHA_SOURCE_CALLER if commit_sha else None,
        }
        if check_type in declared:
            results.append(CheckResult(state="not_applicable", verdict="pass", **base))
            continue
        found = evidence[check_type]
        rows = counts.get(check_type, [])
        kept, released = _split(rows)
        threshold = thresholds[check_type]
        by_priority = _priority_only(rows, policy.block_severity, threshold)
        unjudged = _unjudged(rows, policy.block_severity, threshold)
        blocking = kept.at_or_above(policy.block_severity) + by_priority
        truncated = [r for r in found.counted if r.truncated]
        state, reason = _upload_state(
            blocking=blocking,
            found=found,
            commit_known=commit_sha is not None,
            truncated_blocks=any(
                _truncation_hides_blocking(
                    r.severity_counts,
                    stored.get(r.id, SeverityCounts()),
                    policy.block_severity,
                    threshold,
                )
                for r in truncated
            ),
            unjudged=unjudged,
        )
        results.append(
            CheckResult(
                state=state,
                verdict=verdict_of(state, policy.missing_run_mode),
                counts=kept,
                excepted_counts=released,
                blocking_count=blocking,
                priority_blocking_count=by_priority,
                priority_unjudged_count=unjudged,
                run_ids=tuple(r.id for r in found.counted),
                reason=reason,
                evidence_truncated=bool(truncated),
                exception_ids=released_by.get(check_type, ()) if released.total else (),
                **base,
            )
        )
    return results


def _truncation_hides_blocking(
    counted: SeverityCounts,
    stored: SeverityCounts,
    block_severity: str,
    block_priority: str | None,
) -> bool:
    """Whether a truncated run may have left out a result that would count.

    By severity: it counted more results at or above ``block_severity``
    than it stored. With a priority threshold (unit 4-23) any result left
    out may count, since a result that was not stored has no priority to
    read and a raise rule can lift a low severity to any tier: then it is
    enough that it counted more results than it stored at all."""
    if block_priority is not None:
        return counted.total > stored.total
    return counted.at_or_above(block_severity) > stored.at_or_above(block_severity)


def _upload_state(
    *,
    blocking: int,
    found: _Evidence,
    commit_known: bool,
    truncated_blocks: bool,
    unjudged: int = 0,
) -> tuple[CheckState, str | None]:
    """An upload gate's state, in this order: a violation found wins; then a
    target that failed (another target's success does not hide it); then a
    truncated run that counted more blocking results than it stored; then
    findings whose priority nothing will compute; then a run still being
    processed; then findings whose priority is still to be computed; then a
    pass when something was counted. Otherwise no run."""
    open_priority = _unjudged_state(unjudged)
    if blocking > 0:
        return "violation", None
    if found.failed_target:
        return "no_run", REASON_RUNS_FAILED
    if truncated_blocks:
        return "no_run", REASON_EVIDENCE_TRUNCATED
    if open_priority is not None and open_priority[0] == "no_run":
        return open_priority
    if found.in_flight:
        return "processing", None
    if open_priority is not None:
        return open_priority
    if found.counted:
        return "pass", None
    return "no_run", None if commit_known else REASON_COMMIT_UNKNOWN


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


async def _evaluate(
    session: AsyncSession,
    project_id: uuid.UUID,
    commit_sha: str | None,
    scan_id: uuid.UUID | None,
    ref: str | None,
    origin: str | None,
    evaluated: GateResult | None,
) -> tuple[CheckResult, ...]:
    policies = await resolve_check_policies(session, project_id)
    resolved = await _resolve_sca_scan(session, project_id, commit_sha, scan_id, ref, origin)
    sca = await _sca_check(session, project_id, policies[SCA], resolved, evaluated)
    # Without a commit asked for, the upload gates read the commit the
    # scan's worker verified, if it recorded one.
    upload_commit = commit_sha if commit_sha is not None else resolved.scanned_sha
    uploads = await _upload_checks(session, project_id, policies, upload_commit)
    by_type = {c.check_type: c for c in [sca, *uploads]}
    return tuple(by_type[t] for t in CHECK_TYPE_VALUES)


async def evaluate_checks(
    session: AsyncSession,
    project: Project | uuid.UUID,
    *,
    commit_sha: str | None = None,
    scan_id: uuid.UUID | None = None,
    ref: str | None = None,
    origin: str | None = None,
) -> ChecksEvaluation:
    """Every gate's result for ``project`` at ``commit_sha`` or ``scan_id``
    (both: the scan must have scanned that commit), in one read-only
    REPEATABLE READ snapshot. See the module docstring.

    ``ref`` (normalised) matters when neither is given: the SCA scan
    is then that ref's current result instead of the project's, and a ref
    with none is ``no_run`` (no other branch's scan stands in). With a commit
    alone it matters where something was approved for a scan of it
    (:func:`_scan_of_commit`), which counts only with the ``origin`` of ``ref``
    (``services.source_match_gate.origin_named``)."""
    project_id = project.id if isinstance(project, Project) else project
    commit = normalize_commit_sha(commit_sha)
    async with checks_snapshot(session):
        return await evaluate_checks_in_snapshot(
            session, project_id, commit_sha=commit, scan_id=scan_id, ref=ref, origin=origin
        )


@asynccontextmanager
async def checks_snapshot(session: AsyncSession) -> AsyncIterator[None]:
    """One REPEATABLE READ, READ ONLY transaction on ``session``, ended
    with a rollback. Every read inside it sees the same committed state.

    The isolation level can only be chosen before a transaction's first
    statement, so a session with a transaction open is refused
    (:class:`SnapshotNotFresh`): the caller ends it first. Loaded objects
    are expired by the rollback."""
    if session.in_transaction():
        raise SnapshotNotFresh(
            "the checks snapshot must be the session's first statement: end its transaction first"
        )
    await session.connection(
        execution_options={"isolation_level": "REPEATABLE READ", "postgresql_readonly": True}
    )
    # Compiling the counting statements (JIT) takes longer than running them.
    # For this transaction only.
    await session.execute(select(func.set_config("jit", "off", True)))
    try:
        yield
    finally:
        await session.rollback()


async def evaluate_checks_in_snapshot(
    session: AsyncSession,
    project_id: uuid.UUID,
    *,
    commit_sha: str | None = None,
    scan_id: uuid.UUID | None = None,
    ref: str | None = None,
    origin: str | None = None,
    evaluated: GateResult | None = None,
) -> ChecksEvaluation:
    """:func:`evaluate_checks` inside a :func:`checks_snapshot` the caller
    holds, so it can read other things (the legacy gate, which scan may be
    pinned) from the same snapshot. ``commit_sha`` must be normalised.
    ``evaluated`` is what ``evaluate_gate`` answered for the project in this
    snapshot, for a caller that asked already: it is not asked again when it
    is about the scan judged here. Never a result with exceptions reflected."""
    assert session.in_transaction(), "call inside checks_snapshot"
    commit = commit_sha
    evaluated_at = datetime.now(tz=UTC)
    checks = await _evaluate(session, project_id, commit, scan_id, ref, origin, evaluated)
    log.info(
        "gate_checks.evaluated",
        project_id=str(project_id),
        commit_sha=commit,
        scan_id=str(scan_id) if scan_id else None,
        states={c.check_type: c.state for c in checks},
    )
    return ChecksEvaluation(
        project_id=project_id,
        commit_sha=commit,
        scan_id=scan_id,
        evaluated_at=evaluated_at,
        checks=checks,
    )


async def evaluate_refs_in_snapshot(
    session: AsyncSession,
    project_id: uuid.UUID,
    *,
    commit_sha: str,
    asked: Sequence[AskedRef],
) -> list[ChecksEvaluation]:
    """:func:`evaluate_checks_in_snapshot` of one commit for each of ``asked``, in
    that order. Only the SCA gate depends on the ref, and it is judged once for all
    refs that come to the same scan with the same approvals: for every commit
    without an approval, once."""
    assert session.in_transaction(), "call inside checks_snapshot"
    evaluated_at = datetime.now(tz=UTC)
    policies = await resolve_check_policies(session, project_id)
    judged: dict[_ScaScan, CheckResult] = {}
    results: list[CheckResult] = []
    for one in asked:
        resolved = await _resolve_sca_scan(
            session, project_id, commit_sha, one.scan_id, one.ref, one.origin
        )
        if resolved not in judged:
            judged[resolved] = await _sca_check(session, project_id, policies[SCA], resolved)
        results.append(judged[resolved])
    uploads = await _upload_checks(session, project_id, policies, commit_sha)
    evaluations = []
    for one, sca in zip(asked, results, strict=True):
        by_type = {c.check_type: c for c in [sca, *uploads]}
        evaluations.append(
            ChecksEvaluation(
                project_id=project_id,
                commit_sha=commit_sha,
                scan_id=one.scan_id,
                evaluated_at=evaluated_at,
                checks=tuple(by_type[t] for t in CHECK_TYPE_VALUES),
            )
        )
    log.info(
        "gate_checks.evaluated_for_refs",
        project_id=str(project_id),
        commit_sha=commit_sha,
        refs=len(asked),
        states=[result.state for result in results],
    )
    return evaluations


def not_every_ref(evaluation: ChecksEvaluation) -> ChecksEvaluation:
    """``evaluation`` for a commit that was asked for as more refs than are kept. The
    SCA gate does not pass: what it finds on the others is not known."""
    return replace(
        evaluation,
        checks=tuple(
            replace(
                check,
                state="violation",
                verdict="fail",
                blocked_by=(*check.blocked_by, REASON_TOO_MANY_REFS),
            )
            if check.check_type == SCA and check.state == "pass"
            else check
            for check in evaluation.checks
        ),
    )


__all__ = [
    "AskedRef",
    "CHECK_STATES",
    "PACKAGE_HUMAN_CLOSED_VERDICTS",
    "UPLOAD_CHECK_TYPES",
    "CheckResult",
    "CheckState",
    "ChecksEvaluation",
    "CurrentScan",
    "Overall",
    "ChecksScanNotFound",
    "SeverityCounts",
    "SnapshotNotFresh",
    "Violation",
    "checks_snapshot",
    "choose_runs",
    "counts_against",
    "evaluate_checks",
    "evaluate_checks_in_snapshot",
    "evaluate_refs_in_snapshot",
    "excepted_and_held",
    "newest_scan_of_commit",
    "normalize_commit_sha",
    "open_rows",
    "overall_verdict",
    "priority_counts_against",
    "priority_threshold",
    "reflect_exceptions",
    "sca_blockers",
    "tier_to_judge",
    "top_violations",
    "verdict_of",
]
