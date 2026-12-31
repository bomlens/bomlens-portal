# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Resolution and recurrence of the portal's own scan findings (stage 2b-09a).

A package gate (``sca``, ``container``) whose verdict is cut over to the
finding layer and whose baseline source in effect is the portal's own scan
(:func:`services.security_check_baseline_source.portal_judged_condition`) has
its identity rows judged here, by the stage 2a pure module
(:func:`services.security_finding_judgment.judge_unit_run`): sharp-drop
holds, unit retirement and D2-8 supersession all apply as they do to a SARIF
upload. Every other pair keeps today's behaviour: nothing here writes.

The verdict unit (plan D2b-6) is ``(check_type, 'bomlens-portal', scan kind,
target)``. ``security_check_units`` has four key columns, so the scan kind and
the target share ``scan_target`` (:func:`unit_scan_target`):

* a source scan: the project, ``source:``;
* an SBOM upload: the document's ``metadata.component`` purl without its
  version, else its name (``sbom:purl:...``, ``sbom:name:...``);
* a container scan: the image repository without tag or digest
  (``container:docker.io/library/alpine``).

A scan whose target cannot be read has no unit and only observes
(:mod:`services.portal_unit_key`).

What the judgment stands on. The run is the scan's ``security_check_runs``
row (``source = self_scan``, written when the scan succeeds). Which scans
are baseline scans is :func:`services.baseline_scan.is_baseline_scan`: a
default-branch scan fetched from git (or an SBOM or image scan) that either
requested no ref or requested the main-line branch; release labels are not
excluded, and a project with no main-line scan does not fall back to another
branch. Other scans only observe (their link already recorded the
observation). The run of a judged baseline scan gets the unit's
``tool_family`` and ``scan_target``, which is how a later scan finds the
unit's earlier runs (contract 5.3 order key; ``baseline_eligible`` stays
false, so no stage 2a reader of eligible runs sees them).

When it runs: only on a succeeded scan, after its snapshot rows are linked,
under the pair's judgment lock, and never while a row of the scan is
unlinked. Three callers: the success of a scan (``tasks._scan_pipeline.
claim_success``), a later save of an already succeeded scan (the rematch, in
:meth:`services.vulnerability_matching.FindingReconciler.finish`), and the
deferred link task (:mod:`tasks.sca_identity_link`), which also takes over
when the success could not get the lock in time. Judging the same scan again
is a no-op unless its rows changed; a finding gone between two judgments of
the same run was withdrawn by the rematch and resolves as
``advisory_withdrawn`` (D2b-8, left out of mean time to remediate). A second
judgment of a run only resolves and opens: it reopens nothing, clears no
person's ``fixed``, holds a sharp drop even when the unit has no other run,
and never brings a retired unit back.

The person's verdict (plan 4.0, D2b-23):

* the status a finding opens or reopens with is the person's
  ``verdict_status`` when there is one other than ``fixed`` (open or closed by
  a person), else ``new``;
* a person's ``fixed`` that a baseline scan sees again, as a recurrence or as
  the first baseline sighting of a row a pull request scan saw, is cleared
  (2a R10), with one audit row each;
* the judgment never writes any other verdict column.

Every change gets one explicit audit row from the system actor (R13).
"""

from __future__ import annotations

import uuid
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any, Final, Literal

import structlog
from sqlalchemy import String, and_, cast, func, select, update
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value

from core.config import (
    security_check_drop_hold_min,
    security_check_drop_hold_ratio,
    security_finding_states_enabled,
)
from models import (
    Component,
    ComponentVersion,
    Project,
    ProjectSecurityCheckSetting,
    Scan,
    SecurityCheckRun,
    SecurityCheckUnit,
    SecurityFinding,
    SecurityFindingHold,
    SecurityFindingTarget,
    VulnerabilityFinding,
)
from models.security_check_vocab import CHECK_TYPE_BY_SCAN_KIND
from models.security_finding_vocab import INITIAL_STATUS, RESOLVED_STATUS
from models.source_match import SourceMatchResult
from services import security_finding_ingest as ingest
from services import security_finding_judgment as judgment
from services.baseline_scan import is_baseline_scan
from services.portal_finding_identity import portal_identity
from services.portal_unit_key import unit_scan_target
from services.sca_verdict import verdict_token_bump
from services.security_check_baseline_source import cut_over_condition, portal_judges
from services.security_check_self_scan import SELF_SCAN, pin_scan_starter
from services.security_check_units import BaselineRun, select_current

log = structlog.get_logger("services.sca_portal_judgment")

#: The second column of a portal verdict unit (plan D2b-6 calls it
#: ``bomlens-portal``). Never produced by an upload: an upload's family is
#: lower case (:func:`integrations.sarif.targets.normalize_tool_family`).
TOOL_FAMILY: Final = ingest.PORTAL_TOOL_FAMILY
#: What the judgment compares across runs instead of a tool version: the
#: portal's matching is not judged by version (spec 6.9 has no listing for
#: it), so every portal run reads as the same tool.
_TOOL_VERSION: Final = TOOL_FAMILY
#: Spec 6.9: a package disappearing needs no rule listing.
_RULES_LISTING: Final = "not_applicable"

#: The ``reason`` of the audit rows written here.
AUDIT_REASON: Final = "sca_portal_judged"
VERDICT_CLEARED_REASON: Final = "sca_portal_fixed_verdict_cleared"
WITHDRAWN_CONTEXT: Final = "advisory_withdrawn"
#: A person decided that the source is not the package (``services.source_match``).
REVIEWED_CONTEXT: Final = "identification_review"

SkipReason = Literal[
    "no_gate",
    "states_disabled",
    "scan_missing",
    "not_succeeded",
    "not_portal_judged",
    "not_baseline",
    "unlinked_rows",
    "no_run",
    "no_unit_target",
    "unit_retired",
    "hold_already_decided",
]


@dataclass
class PortalJudgment:
    """What :func:`judge_scan` did, for the log line and the tests."""

    status: Literal["judged", "skipped"]
    reason: SkipReason | None = None
    scan_target: str | None = None
    unit_id: uuid.UUID | None = None
    became_current: bool = False
    #: The run was the unit's current run already: a rematch of the scan.
    rejudged: bool = False
    unit_reactivated: bool = False
    target_changes: int = 0
    transitions: int = 0
    holds_opened: int = 0
    holds_closed: int = 0
    verdicts_cleared: int = 0
    exception_changes: int = 0
    audit_rows: int = 0
    kinds: dict[str, int] = field(default_factory=dict)

    def as_log(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "reason": self.reason,
            "unit_id": str(self.unit_id) if self.unit_id else None,
            "became_current": self.became_current,
            "rejudged": self.rejudged,
            "unit_reactivated": self.unit_reactivated,
            "target_changes": self.target_changes,
            "transitions": self.transitions,
            "holds_opened": self.holds_opened,
            "holds_closed": self.holds_closed,
            "verdicts_cleared": self.verdicts_cleared,
            "exception_changes": self.exception_changes,
            "audit_rows": self.audit_rows,
            **{f"transition_{kind}": count for kind, count in sorted(self.kinds.items())},
        }


def _skip(reason: SkipReason) -> PortalJudgment:
    return PortalJudgment("skipped", reason)


# ---------------------------------------------------------------------------
# The unit
# ---------------------------------------------------------------------------


# The target functions live in :mod:`services.portal_unit_key` (the SBOM
# ingest records the subject key with them); ``unit_scan_target`` is
# re-exported here.


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _ScanFacts:
    scan_id: uuid.UUID
    project_id: uuid.UUID
    kind: str
    status: str
    baseline: bool
    scan_metadata: dict[str, Any] | None
    input_document: dict[str, Any] | None


def _scan_facts(session: Session, scan_uuid: uuid.UUID) -> _ScanFacts | None:
    row = session.execute(
        select(
            Scan.id,
            Scan.project_id,
            cast(Scan.kind, String),
            cast(Scan.status, String),
            Scan.ref,
            Project.default_branch,
            Scan.scan_metadata,
            Scan.input_document,
            Scan.requested_sha,
            Scan.scanned_sha,
            Scan.ref_tip_sha,
        )
        .join(Project, Project.id == Scan.project_id)
        .where(Scan.id == scan_uuid)
    ).first()
    if row is None:
        return None
    baseline = is_baseline_scan(
        kind=row[2],
        metadata=row[6],
        scan_ref=row[4],
        default_branch=row[5],
        requested_sha=row[8],
        scanned_sha=row[9],
        ref_tip_sha=row[10],
    )
    return _ScanFacts(row[0], row[1], row[2], row[3], baseline, row[6], row[7])


def _unlinked_rows(session: Session, scan_uuid: uuid.UUID) -> int:
    snapshot = VulnerabilityFinding
    return int(
        session.execute(
            select(func.count()).where(
                snapshot.scan_id == scan_uuid, snapshot.security_finding_id.is_(None)
            )
        ).scalar_one()
    )


def _run_of(session: Session, scan_uuid: uuid.UUID) -> SecurityCheckRun | None:
    return session.execute(
        select(SecurityCheckRun)
        .where(SecurityCheckRun.scan_id == scan_uuid)
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()


def _mark_run(session: Session, run: SecurityCheckRun, scan_target: str) -> str:
    """Give the run its unit; a run judged before keeps the unit it had.

    A run recorded before 0113 gets who started its scan pinned here, while
    the scan row is still read under the lock (unit 2b-11b)."""
    pin_scan_starter(session, run)
    if run.tool_family == TOOL_FAMILY:
        return run.scan_target
    session.execute(
        update(SecurityCheckRun)
        .where(SecurityCheckRun.id == run.id)
        .values(tool_family=TOOL_FAMILY, scan_target=scan_target, updated_at=func.now()),
        execution_options={"synchronize_session": False},
    )
    # The loaded row learns the values without being dirtied: the UPDATE
    # above is the one write.
    set_committed_value(run, "tool_family", TOOL_FAMILY)  # type: ignore[no-untyped-call]
    set_committed_value(run, "scan_target", scan_target)  # type: ignore[no-untyped-call]
    return scan_target


def _prior_runs(session: Session, run: SecurityCheckRun) -> tuple[BaselineRun, ...]:
    """The unit's other judged baseline runs."""
    other = SecurityCheckRun
    rows = session.execute(
        select(other.id, other.received_at, other.executed_at, other.commit_sha).where(
            other.project_id == run.project_id,
            other.check_type == run.check_type,
            other.source == "self_scan",
            other.tool_family == TOOL_FAMILY,
            other.scan_target == run.scan_target,
            other.processing_status == "completed",
            other.id != run.id,
        )
    )
    return tuple(BaselineRun(*row) for row in rows)


def _observed(session: Session, scan_uuid: uuid.UUID) -> frozenset[uuid.UUID]:
    snapshot = VulnerabilityFinding
    ids = session.execute(
        select(snapshot.security_finding_id)
        .where(snapshot.scan_id == scan_uuid, snapshot.security_finding_id.is_not(None))
        .distinct()
    ).scalars()
    return frozenset(finding_id for finding_id in ids if finding_id is not None)


def _findings(
    session: Session, project_id: uuid.UUID, check_type: str, ids: Iterable[uuid.UUID]
) -> tuple[dict[uuid.UUID, judgment.FindingRow], dict[uuid.UUID, str | None]]:
    """The pair's identity rows among ``ids``, and each one's person's verdict."""
    finding = SecurityFinding
    rows: dict[uuid.UUID, judgment.FindingRow] = {}
    verdicts: dict[uuid.UUID, str | None] = {}
    wanted = sorted(set(ids))
    for start in range(0, len(wanted), ingest.BATCH_SIZE):
        for row in session.execute(
            select(finding)
            .where(
                finding.id.in_(wanted[start : start + ingest.BATCH_SIZE]),
                finding.project_id == project_id,
                finding.check_type == check_type,
            )
            .execution_options(populate_existing=True)
        ).scalars():
            rows[row.id] = ingest.finding_row(row, secondary=False)
            verdicts[row.id] = row.verdict_status
    return rows, verdicts


def _blocked(
    session: Session, project_id: uuid.UUID, check_type: str, unit_id: uuid.UUID
) -> frozenset[uuid.UUID]:
    """Findings another active portal unit of the pair still shows or holds.

    Only portal units: the lifecycle belongs to the baseline source in
    effect (D2b-22), so an upload's unit, secondary here, holds nothing."""
    target = SecurityFindingTarget
    unit = SecurityCheckUnit
    return frozenset(
        session.execute(
            select(target.finding_id)
            .join(unit, unit.id == target.unit_id)
            .where(
                unit.project_id == project_id,
                unit.check_type == check_type,
                unit.tool_family == TOOL_FAMILY,
                unit.id != unit_id,
                unit.retired_at.is_(None),
                target.state.in_((judgment.STATE_PRESENT, judgment.STATE_HELD)),
            )
            .distinct()
        ).scalars()
    )


def _run_info(run: BaselineRun) -> judgment.RunInfo:
    return judgment.RunInfo(
        baseline=run,
        baseline_eligible=True,
        tool_version=_TOOL_VERSION,
        rules_listing=_RULES_LISTING,
        evaluated_rule_ids=None,
    )


# ---------------------------------------------------------------------------
# The person's verdict in a transition
# ---------------------------------------------------------------------------

_OPENING_KINDS = (judgment.TRANSITION_NEW, judgment.TRANSITION_REOPEN)


def _taken_out(
    session: Session,
    scan_id: uuid.UUID,
    check_type: str,
    findings: Mapping[uuid.UUID, judgment.FindingRow],
) -> frozenset[uuid.UUID]:
    """Those of ``findings`` that decisions about the scan's source match took out."""
    kept = session.scalar(
        select(SourceMatchResult.evidence["open_findings"]).where(
            SourceMatchResult.scan_id == scan_id
        )
    )
    if not kept:
        return frozenset()
    gone = set()
    for purl, version, package_type, namespace, name in session.execute(
        select(
            ComponentVersion.purl_with_version,
            ComponentVersion.version,
            Component.package_type,
            Component.namespace,
            Component.name,
        )
        .join(Component, Component.id == ComponentVersion.component_id)
        .where(ComponentVersion.purl_with_version.in_(kept))
    ):
        for cve, *_ in kept[purl]:
            identity = portal_identity(
                check_type,
                purl_with_version=purl,
                reported=None,
                package_type=package_type,
                namespace=namespace,
                name=name,
                version=version,
                vulnerability_id=cve,
            )
            gone.add((identity.package_purl, identity.package_ref, identity.vulnerability_ref))
    return frozenset(
        finding_id
        for finding_id, row in findings.items()
        if (row.package_purl, row.package_ref, row.vulnerability_ref) in gone
    )


def _with_verdicts(
    transitions: Sequence[judgment.FindingTransition],
    findings: Mapping[uuid.UUID, judgment.FindingRow],
    verdicts: Mapping[uuid.UUID, str | None],
    *,
    rejudged: bool,
    taken_out: Collection[uuid.UUID] = (),
) -> list[judgment.FindingTransition]:
    """Apply the module docstring's verdict rules to the 2a transitions.
    ``taken_out`` are the findings the scan has no longer because of decisions."""
    result: list[judgment.FindingTransition] = []
    for item in transitions:
        row = findings[item.finding_id]
        if item.kind in _OPENING_KINDS:
            verdict = verdicts.get(item.finding_id)
            status = verdict if verdict not in (None, RESOLVED_STATUS) else INITIAL_STATUS
            changes: dict[str, Any] = {"status": status}
            if item.kind == judgment.TRANSITION_NEW:
                # A row a pull request scan saw has no lifecycle yet; one the
                # cut-over carried keeps the earlier start (plan 4.2: the SCA
                # SLA already runs and is never moved later).
                starts = [t for t in (row.first_detected_at, item.first_detected_at) if t]
                changes["first_detected_at"] = min(starts) if starts else None
                clocks = [t for t in (row.sla_started_at, item.sla_started_at) if t]
                changes["sla_started_at"] = min(clocks) if clocks else None
            item = replace(item, **changes)
        elif (
            item.kind not in judgment.RESOLVING_KINDS
            or item.resolution_context == judgment.CONTEXT_SUPERSEDED
        ):
            pass
        elif item.finding_id in taken_out:
            item = replace(item, resolution_context=REVIEWED_CONTEXT)
        elif rejudged:
            # Gone between two judgments of the same run: the rematch no
            # longer matches it (D2b-8).
            item = replace(item, resolution_context=WITHDRAWN_CONTEXT)
        result.append(item)
    return result


def _clear_fixed_verdicts(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    finding_ids: Sequence[uuid.UUID],
    audit: ingest.AuditBatch,
    context: Mapping[str, Any],
) -> int:
    """R10: a baseline scan sees a finding a person called ``fixed``. A
    person-owned column changes, so the row's ``If-Match`` token moves (unit
    2b-10e, :func:`services.sca_verdict.verdict_token_bump`): a drawer opened
    on the ``fixed`` verdict must not save over the cleared one."""
    if not finding_ids:
        return 0
    finding = SecurityFinding
    now = datetime.now(tz=UTC)
    cleared: list[uuid.UUID] = []
    for start in range(0, len(finding_ids), ingest.BATCH_SIZE):
        cleared.extend(
            session.execute(
                update(finding)
                .where(
                    finding.id.in_(list(finding_ids[start : start + ingest.BATCH_SIZE])),
                    finding.project_id == project_id,
                    finding.check_type == check_type,
                    finding.verdict_status == RESOLVED_STATUS,
                )
                .values(
                    verdict_status=None,
                    verdict_changed_at=verdict_token_bump(now),
                    updated_at=func.now(),
                )
                .returning(finding.id),
                execution_options={"synchronize_session": False},
            ).scalars()
        )
    if len(cleared) != len(finding_ids):
        raise RuntimeError(
            f"person's verdict changed under the judgment lock "
            f"({len(cleared)} of {len(finding_ids)} cleared)"
        )
    for finding_id in sorted(cleared):
        audit.add(
            "update",
            "security_findings",
            finding_id,
            {
                "reason": VERDICT_CLEARED_REASON,
                "project_id": project_id,
                "check_type": check_type,
                **context,
                "previous_verdict_status": RESOLVED_STATUS,
                "verdict_status": None,
            },
        )
    return len(cleared)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def judge_scan(session: Session, scan_uuid: uuid.UUID) -> PortalJudgment:
    """Judge a scan's findings (module docstring). The caller holds the pair's
    judgment lock, taken before any snapshot row, and commits."""
    facts = _scan_facts(session, scan_uuid)
    if facts is None:
        return _skip("scan_missing")
    check_type = CHECK_TYPE_BY_SCAN_KIND.get(facts.kind)
    if check_type is None:
        return _skip("no_gate")
    if facts.status != "succeeded":
        return _skip("not_succeeded")
    if not security_finding_states_enabled():
        return _skip("states_disabled")
    if not portal_judges(session, facts.project_id, check_type):
        return _skip("not_portal_judged")
    if not facts.baseline:
        return _skip("not_baseline")
    # Plan 4.3: judged only once its rows are linked. A cut-over pair never
    # commits unlinked rows; this is the last line for a scan whose link the
    # task still owes (the pair cut over in between).
    if _unlinked_rows(session, scan_uuid):
        return _skip("unlinked_rows")
    run = _run_of(session, scan_uuid)
    if run is None:
        return _skip("no_run")

    target = unit_scan_target(
        facts.kind, scan_metadata=facts.scan_metadata, input_document=facts.input_document
    )
    if target is None and run.tool_family != TOOL_FAMILY:
        # No readable target (portal_unit_key): the scan only observes.
        return _skip("no_unit_target")
    target = _mark_run(session, run, target or "")
    prior = _prior_runs(session, run)
    baseline = BaselineRun(run.id, run.received_at, run.executed_at, run.commit_sha)
    plan = ingest.UnitPlan(
        tool_family=TOOL_FAMILY,
        scan_target=target,
        run=baseline,
        eligible=True,
        prior_runs=prior,
        becomes_current=judgment.becomes_current(prior, baseline),
        start_judgment=False,
        awaiting_initial_calc=False,
    )
    unit = ingest._locked_unit(session, run, plan)
    outcome = PortalJudgment(
        "judged", scan_target=target, unit_id=unit.id, became_current=plan.becomes_current
    )
    outcome.rejudged = unit.current_run_id == run.id
    if unit.retired_at is not None and not _brings_back(unit, run, plan, outcome.rejudged):
        # A rematch, or a run older than the unit's current one or than its
        # retirement, never brings a retired unit back (manual retirement
        # included). Nothing else is written; the run keeps the unit marking
        # _mark_run gave it above on purpose: it is a baseline run of this
        # unit, and a later run of the unit orders itself against it.
        return _skip("unit_retired")
    audit = ingest.AuditBatch(ingest.team_of(session, facts.project_id))
    context = {
        "scan_id": scan_uuid,
        "run_id": run.id,
        "unit_id": unit.id,
        "scan_target": target,
        "rejudged": outcome.rejudged,
    }

    if plan.becomes_current:
        skipped = _judge(session, facts, check_type, run, plan, unit, audit, outcome, context)
        if skipped is not None:
            return skipped
    outcome.unit_reactivated = ingest._keep_unit(session, unit, run, plan)
    if outcome.unit_reactivated:
        audit.add(
            "update",
            "security_check_units",
            unit.id,
            {
                "reason": "security_check_unit_reactivated",
                **ingest.unit_diff(unit),
                "run_id": run.id,
                "previous_retired_at": unit.retired_at,
                "previous_retired_kind": unit.retired_kind,
            },
        )
    outcome.exception_changes = ingest.apply_exceptions(
        session, facts.project_id, check_type, audit
    )
    outcome.audit_rows = audit.flush(session)
    return outcome


def _brings_back(
    unit: SecurityCheckUnit, run: SecurityCheckRun, plan: ingest.UnitPlan, rejudged: bool
) -> bool:
    """A retired unit comes back only for a new baseline run received after
    its retirement that becomes the current run."""
    retired_at = unit.retired_at
    return (
        retired_at is not None
        and plan.becomes_current
        and not rejudged
        and run.received_at > retired_at
    )


def _rejudged_result(
    result: judgment.UnitJudgment,
    *,
    targets: Sequence[judgment.TargetState],
    findings: Mapping[uuid.UUID, judgment.FindingRow],
    unit_id: uuid.UUID,
    run_id: uuid.UUID,
    single_run: bool,
    thresholds: judgment.DropHoldThresholds,
) -> judgment.UnitJudgment:
    """What a second judgment of the same run may do (2b-09a review S1, S2).

    Only resolutions (advisory withdrawn) and first observations: nothing
    reopens, so a person's ``fixed`` written since the run was first judged
    stands. A unit with this run alone has no previous run to compare with,
    so the sharp-drop hold is checked against what the run showed before.
    """
    reopened = {
        item.finding_id for item in result.transitions if item.kind in judgment.REOPENING_KINDS
    }
    changes = [c for c in result.target_changes if c.finding_id not in reopened]
    transitions = [t for t in result.transitions if t.finding_id not in reopened]
    holds = list(result.holds)
    if single_run:
        gone = [
            c.finding_id
            for c in changes
            if c.state == judgment.STATE_ABSENT and c.previous_state == judgment.STATE_PRESENT
        ]
        shown_before = sum(
            1
            for t in targets
            if t.state == judgment.STATE_PRESENT and not findings[t.finding_id].is_secret
        )
        if judgment._drop_triggered(len(gone), shown_before, thresholds):
            held = set(gone)
            changes = [
                judgment.TargetChange(
                    c.finding_id,
                    c.unit_id,
                    c.previous_state,
                    judgment.STATE_HELD,
                    judgment.HOLD_DROP,
                    c.evidence_run_id,
                )
                if c.finding_id in held
                else c
                for c in changes
            ]
            transitions = [t for t in transitions if t.finding_id not in held]
            holds.append(judgment.HoldToOpen(unit_id, run_id, judgment.HOLD_DROP, tuple(gone)))
    return replace(
        result, target_changes=tuple(changes), transitions=tuple(transitions), holds=tuple(holds)
    )


def _judge(
    session: Session,
    facts: _ScanFacts,
    check_type: str,
    run: SecurityCheckRun,
    plan: ingest.UnitPlan,
    unit: SecurityCheckUnit,
    audit: ingest.AuditBatch,
    outcome: PortalJudgment,
    context: Mapping[str, Any],
) -> PortalJudgment | None:
    """The judgment of a run that is (or stays) the unit's current run.
    Returns a skip when nothing may be written."""
    project_id = facts.project_id
    observed = _observed(session, facts.scan_id)
    targets = ingest._unit_targets(session, unit.id)
    findings, verdicts = _findings(
        session, project_id, check_type, [*observed, *(t.finding_id for t in targets)]
    )
    previous = select_current(plan.prior_runs).current if plan.prior_runs else None
    thresholds = judgment.DropHoldThresholds(
        min_count=security_check_drop_hold_min(), ratio=security_check_drop_hold_ratio()
    )
    result = judgment.judge_unit_run(
        unit=judgment.UnitInfo(id=unit.id, retired=unit.retired_at is not None),
        run=_run_info(plan.run),
        previous_run=_run_info(previous) if previous is not None else None,
        prior_runs=plan.prior_runs,
        observed=observed,
        targets=targets,
        findings=findings,
        observed_in_other_active_units=_blocked(session, project_id, check_type, unit.id),
        thresholds=thresholds,
    )
    if outcome.rejudged:
        result = _rejudged_result(
            result,
            targets=targets,
            findings=findings,
            unit_id=unit.id,
            run_id=run.id,
            single_run=previous is None,
            thresholds=thresholds,
        )
    if result.holds and _decided_hold_exists(session, unit.id, run.id, result.holds):
        # A rematch of the same run would put findings under a hold a person
        # already decided (2a write_holds refuses it). Nothing is written; the
        # next scan of the unit judges again.
        log.warning(
            "sca_portal_judgment.hold_already_decided",
            scan_id=str(facts.scan_id),
            unit_id=str(unit.id),
        )
        return _skip("hold_already_decided")

    hold_ids = ingest.write_holds(session, unit, result.holds, audit)
    ingest.write_targets(session, project_id, check_type, result.target_changes, hold_ids)
    outcome.target_changes = len(result.target_changes)
    outcome.holds_opened = len(result.holds)
    outcome.holds_closed = ingest.close_emptied_holds(
        session, unit, ingest._left_holds(result.target_changes, targets), audit
    )
    transitions = _with_verdicts(
        result.transitions,
        findings,
        verdicts,
        rejudged=outcome.rejudged,
        taken_out=_taken_out(session, facts.scan_id, check_type, findings),
    )
    for item in transitions:
        outcome.kinds[item.kind] = outcome.kinds.get(item.kind, 0) + 1
    outcome.transitions = ingest.write_finding_transitions(
        session,
        project_id,
        check_type,
        transitions,
        findings,
        audit,
        reason=AUDIT_REASON,
        context=lambda _item: dict(context),
        at=run.received_at,
        opened_by_rematch=outcome.rejudged,
    )
    # R10, on a new baseline run only: a rematch never clears a person's
    # ``fixed`` (2b-09a review S1).
    seen_fixed = [
        finding_id
        for finding_id in sorted(observed)
        if not outcome.rejudged
        and finding_id in findings
        and verdicts.get(finding_id) == RESOLVED_STATUS
    ]
    outcome.verdicts_cleared = _clear_fixed_verdicts(
        session, project_id, check_type, seen_fixed, audit, context
    )
    return None


def _decided_hold_exists(
    session: Session,
    unit_id: uuid.UUID,
    run_id: uuid.UUID,
    holds: Sequence[judgment.HoldToOpen],
) -> bool:
    hold = SecurityFindingHold
    reasons = sorted({item.reason for item in holds})
    return (
        session.execute(
            select(func.count()).where(
                hold.unit_id == unit_id,
                hold.run_id == run_id,
                hold.reason.in_(reasons),
                hold.status != ingest.HOLD_OPEN,
            )
        ).scalar_one()
        > 0
    )


def judge_scan_safely(
    session: Session, scan_uuid: uuid.UUID, *, trigger: str
) -> PortalJudgment | None:
    """:func:`judge_scan` in a savepoint: a judgment that fails leaves the
    caller's transaction (the scan's success, its rematch, its link) as it
    was, and is logged at ERROR. ``None`` when it failed. The caller holds the
    pair's judgment lock."""
    try:
        with session.begin_nested():
            outcome = judge_scan(session, scan_uuid)
    except Exception:  # noqa: BLE001 - the caller's write must stand
        # The savepoint's rollback expires the rows it loaded, so the run row
        # does not keep the unit it was given (review note N5, pinned by
        # test_a_judgment_failing_after_the_run_was_marked_leaves_no_stale_row).
        log.error(
            "sca_portal_judgment.failed", scan_id=str(scan_uuid), trigger=trigger, exc_info=True
        )
        return None
    if outcome.status == "judged":
        log.info(
            "sca_portal_judgment.judged",
            scan_id=str(scan_uuid),
            trigger=trigger,
            **{k: v for k, v in outcome.as_log().items() if k != "status"},
        )
    elif outcome.reason in ("unlinked_rows", "no_run", "hold_already_decided"):
        log.warning(
            "sca_portal_judgment.skipped",
            scan_id=str(scan_uuid),
            trigger=trigger,
            reason=outcome.reason,
        )
    return outcome


def wants_judgment(session: Session, scan: Scan) -> bool:
    """Read before the lock: whether a succeeding ``scan`` may be judged, so a
    scan of any other pair never waits for a judgment lock.

    The pair is cut over and its source is not pinned to the uploads. The
    automatic rule is not read here: the scan's own success is what gives a
    project its first portal scan record, so :func:`judge_scan` asks the full
    question again under the lock, once the run is recorded."""
    check_type = CHECK_TYPE_BY_SCAN_KIND.get(str(scan.kind))
    if check_type is None or not security_finding_states_enabled():
        return False
    setting = ProjectSecurityCheckSetting
    pinned = (
        select(setting.baseline_source)
        .where(setting.project_id == scan.project_id, setting.check_type == check_type)
        .scalar_subquery()
    )
    return bool(
        session.execute(
            select(
                and_(
                    cut_over_condition(scan.project_id, check_type),
                    func.coalesce(pinned, SELF_SCAN) == SELF_SCAN,
                )
            )
        ).scalar()
    )


__all__ = [
    "AUDIT_REASON",
    "TOOL_FAMILY",
    "VERDICT_CLEARED_REASON",
    "REVIEWED_CONTEXT",
    "WITHDRAWN_CONTEXT",
    "PortalJudgment",
    "judge_scan",
    "judge_scan_safely",
    "unit_scan_target",
    "wants_judgment",
]
