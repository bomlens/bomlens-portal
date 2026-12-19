# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Per-gate results for one commit or scan (DevSecOps stage 4, unit 4-08).

:func:`evaluate_checks` answers, for each of the six gates, one of
:data:`CHECK_STATES` with the counts by severity it rests on, the effective
policy (``services.security_check_policy``) and where it came from, the scan
or runs it read, and how many findings an exception released. It only reads:
no route exposes it yet (4-09 does), and nothing here changes
``evaluate_gate`` or the ``gate`` its callers already return (D4-10).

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
``baseline_sha_mismatch``. With neither, the project's current scan, as for
``evaluate_gate``; but no scan is ``no_run`` here, never the no-signal pass.

Upload gates (secret detection, SAST, container, IaC, DAST). The evidence is
the SARIF runs reported for the commit (``sha_source`` ``caller``: the CI
says which commit it scanned, D4-1). Per scan target the newest completed
run counts; a run whose tool failed counts as no run. A finding is counted
when the run stored it as not suppressed by the tool, and not when a person
closed it (:data:`HUMAN_CLOSED_STATUSES`, or the person's verdict on a
container finding) or an exception releases it. Exceptions are read through
``security_finding_read_service.gate_exception_in_force`` only: one past its
last day releases nothing before the expiry sweep runs. Without a commit
(none given and the scan recorded none) an upload gate is ``no_run`` with
reason ``commit_unknown``.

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
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

import structlog
from sqlalchemy import String, and_, case, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased
from sqlalchemy.sql.elements import ColumnElement

from models import (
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
from models.security_check_vocab import CHECK_TYPE_VALUES
from models.security_finding_vocab import HUMAN_CLOSED_STATUSES, PACKAGE_CHECK_TYPES
from services.epss_gate_outcome import epss_gate_blocks
from services.gate_axis_outcome import axis_blocks
from services.policy_gate import (
    GateResult,
    evaluate_gate,
    gate_open_condition,
    gate_verdict_view,
    incomplete_scan_blocks,
)
from services.scan_resolution import latest_succeeded_scan_id
from services.security_check_policy import ResolvedCheckPolicy, resolve_check_policies
from services.security_finding_read_service import gate_exception_in_force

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
    #: ``counts`` at or above the policy's ``block_severity``.
    blocking_count: int = 0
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

    @property
    def excepted_count(self) -> int:
        return self.excepted_counts.total

    @property
    def observe_only_for_commit_status(self) -> bool:
        return self.policy.commit_status_observe_reason is not None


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


async def _scan_row(session: AsyncSession, scan_id: uuid.UUID) -> Any:
    return (
        await session.execute(
            select(Scan.id, Scan.scanned_sha, Scan.sha_source).where(Scan.id == scan_id)
        )
    ).one()


async def _resolve_sca_scan(
    session: AsyncSession,
    project_id: uuid.UUID,
    commit_sha: str | None,
    scan_id: uuid.UUID | None,
) -> _ScaScan:
    if scan_id is not None:
        row = (
            await session.execute(
                select(Scan.id, Scan.scanned_sha, Scan.sha_source).where(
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
            "baseline_sha_mismatch" if mismatch else None, row.id, row.scanned_sha, row.sha_source
        )
    if commit_sha is not None:
        found = (
            await session.execute(
                select(Scan.id, Scan.scanned_sha, Scan.sha_source)
                .where(
                    Scan.project_id == project_id,
                    cast(Scan.status, String) == "succeeded",
                    Scan.scanned_sha == commit_sha,
                )
                .order_by(Scan.created_at.desc(), Scan.completed_at.desc(), Scan.id.desc())
                .limit(1)
            )
        ).one_or_none()
        if found is not None:
            return _ScaScan(None, found.id, found.scanned_sha, found.sha_source)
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
    current = await latest_succeeded_scan_id(session, project_id)
    if current is None:
        return _ScaScan("no_run")
    latest = await _scan_row(session, current)
    return _ScaScan(None, latest.id, latest.scanned_sha, latest.sha_source)


async def _sca_counts(
    session: AsyncSession, scan_id: uuid.UUID, *, relax_unreachable_criticals: bool
) -> tuple[SeverityCounts, SeverityCounts]:
    """Open findings of the scan by the gate's verdict, by severity: those no
    exception releases, and those one does. One statement."""
    verdict = gate_verdict_view()
    vuln = VulnerabilityModel
    finding = VulnerabilityFinding
    identity = aliased(SecurityFinding, name="sca_identity")
    severity = cast(vuln.severity, String)
    excepted = case((gate_exception_in_force(identity), True), else_=False)
    stmt = (
        select(severity, excepted, func.count())
        .select_from(finding)
        .join(verdict, verdict.c.vulnerability_finding_id == finding.id)
        .join(vuln, vuln.id == finding.vulnerability_id)
        .outerjoin(identity, identity.id == verdict.c.security_finding_id)
        .where(finding.scan_id == scan_id)
        .where(gate_open_condition(verdict))
        .group_by(severity, excepted)
    )
    if relax_unreachable_criticals:
        # evaluate_gate's reachable-only relaxation, on the same rows.
        stmt = stmt.where(~and_(severity == "critical", finding.reachable.is_(False)))
    return _split((await session.execute(stmt)).all())


def _split(rows: Iterable[Any]) -> tuple[SeverityCounts, SeverityCounts]:
    kept: dict[str, int] = {}
    released: dict[str, int] = {}
    for severity, excepted, count in rows:
        target = released if excepted else kept
        target[severity] = target.get(severity, 0) + int(count)
    return SeverityCounts.of(kept), SeverityCounts.of(released)


async def _sca_check(
    session: AsyncSession,
    project_id: uuid.UUID,
    policy: ResolvedCheckPolicy,
    resolved: _ScaScan,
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
    gate = await evaluate_gate(session, project_id, scan_id=resolved.scan_id)
    counts, excepted = await _sca_counts(
        session,
        resolved.scan_id,
        relax_unreachable_criticals=gate.reachable_relaxation_applied,
    )
    blocking = counts.at_or_above(policy.block_severity)
    blockers = sca_blockers(gate)
    state: CheckState = "violation" if blocking > 0 or blockers else "pass"
    return CheckResult(
        state=state,
        verdict=verdict_of(state, policy.missing_run_mode),
        counts=counts,
        excepted_counts=excepted,
        blocking_count=blocking,
        blocked_by=blockers,
        gate_result=gate,
        **base,
    )


# ---------------------------------------------------------------------------
# Upload gates
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _RunRow:
    id: uuid.UUID
    check_type: str
    scan_target: str
    processing_status: str
    tool_execution_failed: bool
    truncated: bool
    received_at: datetime


@dataclass(frozen=True)
class _Evidence:
    """What the runs of one gate for the commit say before counting."""

    counted: tuple[_RunRow, ...]
    in_flight: bool
    failed_only: bool


def choose_runs(runs: Sequence[_RunRow]) -> _Evidence:
    """Per scan target, the newest completed run whose tool ran; whether a
    run newer than that (or any, for a target without one) is still being
    processed; and whether every run there is failed."""
    by_target: dict[str, list[_RunRow]] = {}
    for run in runs:
        by_target.setdefault(run.scan_target, []).append(run)
    counted: list[_RunRow] = []
    in_flight = False
    for target_runs in by_target.values():
        ordered = sorted(target_runs, key=lambda r: (r.received_at, str(r.id)), reverse=True)
        usable = next(
            (
                r
                for r in ordered
                if r.processing_status == "completed" and not r.tool_execution_failed
            ),
            None,
        )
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
    failed_only = bool(runs) and not counted and not in_flight
    return _Evidence(tuple(sorted(counted, key=lambda r: str(r.id))), in_flight, failed_only)


async def _upload_runs(
    session: AsyncSession, project_id: uuid.UUID, commit_sha: str
) -> dict[str, list[_RunRow]]:
    R = SecurityCheckRun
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
        by_type.setdefault(row.check_type, []).append(_RunRow(*row))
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


async def _upload_counts(
    session: AsyncSession, project_id: uuid.UUID, run_ids: Sequence[uuid.UUID]
) -> dict[str, tuple[SeverityCounts, SeverityCounts]]:
    """Findings of the runs by gate and severity, each finding once: those
    no exception releases and those one does. Tool-suppressed occurrences
    and findings a person closed are not counted. One statement."""
    if not run_ids:
        return {}
    occurrence = SecurityCheckResult
    finding = aliased(SecurityFinding, name="upload_finding")
    counted = (
        select(occurrence.finding_id)
        .where(
            occurrence.project_id == project_id,
            occurrence.run_id.in_(list(run_ids)),
            occurrence.tool_suppressed.is_(False),
        )
        .distinct()
        .subquery("counted_findings")
    )
    severity = cast(finding.severity, String)
    excepted = case((gate_exception_in_force(finding), True), else_=False)
    stmt = (
        select(finding.check_type, severity, excepted, func.count())
        .select_from(counted)
        .join(finding, finding.id == counted.c.finding_id)
        .where(finding.project_id == project_id, ~_human_closed(finding))
        .group_by(finding.check_type, severity, excepted)
    )
    grouped: dict[str, list[Any]] = {}
    for check_type, sev, exc, count in (await session.execute(stmt)).all():
        grouped.setdefault(check_type, []).append((sev, exc, count))
    return {t: _split(rows) for t, rows in grouped.items()}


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
    run_ids = [r.id for t in UPLOAD_CHECK_TYPES if t not in declared for r in evidence[t].counted]
    counts = await _upload_counts(session, project_id, run_ids)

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
        kept, released = counts.get(check_type, (SeverityCounts(), SeverityCounts()))
        blocking = kept.at_or_above(policy.block_severity)
        state: CheckState
        reason: str | None = None
        if blocking > 0:
            state = "violation"
        elif found.in_flight:
            state = "processing"
        elif found.counted:
            state = "pass"
        else:
            state = "no_run"
            if commit_sha is None:
                reason = REASON_COMMIT_UNKNOWN
            elif found.failed_only:
                reason = REASON_RUNS_FAILED
        results.append(
            CheckResult(
                state=state,
                verdict=verdict_of(state, policy.missing_run_mode),
                counts=kept,
                excepted_counts=released,
                blocking_count=blocking,
                run_ids=tuple(r.id for r in found.counted),
                reason=reason,
                evidence_truncated=any(r.truncated for r in found.counted),
                **base,
            )
        )
    return results


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


async def _evaluate(
    session: AsyncSession,
    project_id: uuid.UUID,
    commit_sha: str | None,
    scan_id: uuid.UUID | None,
) -> tuple[CheckResult, ...]:
    policies = await resolve_check_policies(session, project_id)
    resolved = await _resolve_sca_scan(session, project_id, commit_sha, scan_id)
    sca = await _sca_check(session, project_id, policies[SCA], resolved)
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
) -> ChecksEvaluation:
    """Every gate's result for ``project`` at ``commit_sha`` or ``scan_id``
    (both: the scan must have scanned that commit), in one read-only
    REPEATABLE READ snapshot. See the module docstring."""
    project_id = project.id if isinstance(project, Project) else project
    commit = normalize_commit_sha(commit_sha)
    if session.in_transaction():
        raise SnapshotNotFresh(
            "evaluate_checks opens its own snapshot: end the session's transaction first"
        )
    evaluated_at = datetime.now(tz=UTC)
    await session.connection(
        execution_options={"isolation_level": "REPEATABLE READ", "postgresql_readonly": True}
    )
    try:
        checks = await _evaluate(session, project_id, commit, scan_id)
    finally:
        await session.rollback()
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


__all__ = [
    "CHECK_STATES",
    "PACKAGE_HUMAN_CLOSED_VERDICTS",
    "UPLOAD_CHECK_TYPES",
    "CheckResult",
    "CheckState",
    "ChecksEvaluation",
    "ChecksScanNotFound",
    "SeverityCounts",
    "SnapshotNotFresh",
    "choose_runs",
    "counts_against",
    "evaluate_checks",
    "normalize_commit_sha",
    "sca_blockers",
    "verdict_of",
]
