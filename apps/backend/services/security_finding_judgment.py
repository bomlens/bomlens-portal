# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Resolution and recurrence judgment for the finding layer, as pure functions.

The DevSecOps posture plan's resolution model ("해결·재발 판정 모델",
revision 3) and upload contract version 1, sections 4.5, 5 and 6.9, decide
when a finding opens, resolves, recurs or waits for a person. The stage 2a
unit plan (revision 1, R2 to R4, R10, R14) narrows it. This module computes
those decisions from plain values. It reads no database, no configuration and
no clock; the caller (the ingest path, unit 2a-05) loads the inputs inside the
judgment lock and writes the outputs.

Three entry points:

* :func:`judge_unit_run`: a baseline run of one verdict unit. It works out
  itself whether the run becomes the unit's current baseline run (contract
  5.3, through :func:`services.security_check_units.select_current`), and
  returns nothing when it does not. Secret findings are left out (R4).
* :func:`judge_secret_run`: secret findings, for any completed run (R4).
* :func:`sweep_retired_units`: the daily or manual retirement (R2), with
  :func:`units_due_for_retirement` to pick the units.
* :func:`judge_source_switch`: the SARIF findings of an SCA or container gate
  becoming its baseline source again (D1-3, unit 2a-13).

What the model leaves open and this module decides is written next to the
code that decides it, and summarized in the PR.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta

from integrations.sarif.catalog import (
    PACKAGE_CHECK_TYPES,
    RULES_FULL,
    RULES_NOT_APPLICABLE,
    tool_versions_match,
)
from models.security_finding_vocab import (
    AUTO_RESOLVABLE_STATUSES,
    HUMAN_CLOSED_STATUSES,
    INITIAL_STATUS,
    RESOLVED_STATUS,
)
from services.security_check_units import BaselineRun, select_current

# Target states (models.security_finding_vocab.TARGET_STATE_VALUES).
STATE_PRESENT = "present"
STATE_ABSENT = "absent"
STATE_HELD = "held"

#: ``models.security_check_vocab.FINGERPRINT_BASIS_VALUES``: an identity that
#: depends on the line number.
FINGERPRINT_LINE = "line"

# Hold reasons (models.security_finding_vocab.HOLD_REASON_VALUES).
HOLD_RULES_LISTING = "rules_listing"
HOLD_TOOL_VERSION_CHANGED = "tool_version_changed"
HOLD_DROP = "drop"
HOLD_UNIT_RETIRED = "unit_retired"

# Resolution contexts (models.security_finding_vocab.RESOLUTION_CONTEXT_VALUES).
CONTEXT_GENERAL = "general"
CONTEXT_TOOL_VERSION_CHANGED = "tool_version_changed"
CONTEXT_SUPERSEDED = "superseded"

# What a finding transition does.
#: First seen in a current baseline run: status ``new``.
TRANSITION_NEW = "new"
#: Absent from every active unit: status ``fixed``.
TRANSITION_FIXED = "fixed"
#: ``fixed`` and seen again: status ``new``, ``reopened_count + 1``.
TRANSITION_REOPEN = "reopen"
#: A person closed it and it is now absent everywhere: ``resolved_at`` only.
TRANSITION_CLOSED_RESOLVED = "closed_resolved"
#: A person closed it, it had resolved, and it is back: count only.
TRANSITION_CLOSED_REOPEN = "closed_reopen"
#: A change of the gate's baseline source made it the baseline (D1-3): status
#: ``new``, the SLA from the switch.
TRANSITION_SOURCE_SWITCH = "source_switch"
#: Kinds that record a resolution: fresh ``resolved_at`` and context.
RESOLVING_KINDS: tuple[str, ...] = (TRANSITION_FIXED, TRANSITION_CLOSED_RESOLVED)
#: Kinds that undo a resolution: ``resolved_at`` and context become NULL.
REOPENING_KINDS: tuple[str, ...] = (TRANSITION_REOPEN, TRANSITION_CLOSED_REOPEN)

# Secret markers (R4). Storage is the caller's choice.
#: A current baseline run no longer shows a secret it showed before.
MARKER_NO_LONGER_DETECTED = "no_longer_detected"
#: A current baseline run shows a secret marked no longer detected.
MARKER_DETECTED_AGAIN = "detected_again"
#: A secret whose revocation was confirmed shows up again. Not a recurrence:
#: a person checks whether it is the same value.
MARKER_REVOKED_VALUE_REDETECTED = "revoked_value_redetected"


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class UnitInfo:
    """A verdict unit ``(project_id, check_type, tool_family, scan_target)``."""

    id: uuid.UUID
    retired: bool = False
    #: The unit's current baseline run. The retirement sweep needs it for the
    #: hold row; the run judgment does not read it.
    current_run_id: uuid.UUID | None = None


@dataclass(frozen=True)
class RunInfo:
    """What the judgment reads from a ``security_check_runs`` row."""

    #: Order-key columns (contract 5.3).
    baseline: BaselineRun
    baseline_eligible: bool
    tool_version: str | None
    #: ``rules_listing``; NULL is read as ``absent``.
    rules_listing: str | None
    evaluated_rule_ids: frozenset[str] | None

    @property
    def id(self) -> uuid.UUID:
        return self.baseline.id

    @property
    def received_at(self) -> datetime:
        return self.baseline.received_at


@dataclass(frozen=True)
class TargetState:
    """A ``security_finding_targets`` row."""

    finding_id: uuid.UUID
    unit_id: uuid.UUID
    state: str
    hold_reason: str | None = None
    hold_id: uuid.UUID | None = None
    #: ``received_at`` of the run that opened the hold (``hold_id``'s run).
    #: A tool-version hold that later resolves records this time.
    hold_run_received_at: datetime | None = None
    #: ``received_at`` of the run that set the state (``evidence_run_id``),
    #: None once retention removed it. Only :func:`judge_source_switch` reads it.
    evidence_received_at: datetime | None = None


@dataclass(frozen=True)
class FindingRow:
    """What the judgment reads from a ``security_findings`` row."""

    id: uuid.UUID
    check_type: str
    rule_id: str
    status: str | None
    first_seen_at: datetime
    first_detected_at: datetime | None = None
    #: First receipt of a current baseline run that showed it (R3).
    first_seen_baseline_at: datetime | None = None
    sla_started_at: datetime | None = None
    resolved_at: datetime | None = None
    resolution_context: str | None = None
    reopened_count: int = 0
    #: ``check_type == 'secret_detection' or secret_category``.
    is_secret: bool = False
    #: An SCA or container result from the secondary source (contract 10).
    #: Gets no state (R14).
    is_secondary_source: bool = False
    revocation_confirmed_at: datetime | None = None
    #: Secret marker from an earlier run (:data:`MARKER_NO_LONGER_DETECTED`).
    no_longer_detected: bool = False
    package_purl: str | None = None
    package_ref: str | None = None
    vulnerability_ref: str | None = None
    #: For a line-fingerprint move (unit 2a-12): where the finding is and
    #: whether its identity depends on the line number.
    location_uri: str | None = None
    fingerprint_basis: str | None = None


@dataclass(frozen=True)
class DropHoldThresholds:
    """``SECURITY_CHECK_DROP_HOLD_MIN`` and ``_RATIO``. The caller reads them."""

    min_count: int
    ratio: float


# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TargetChange:
    """Set the finding's state in the unit. ``previous_state`` None: new row.

    A change to ``held`` belongs to the :class:`HoldToOpen` with the same
    unit, run and reason; the caller fills ``hold_id`` from it. A change away
    from ``held`` leaves the old hold row as it is; the caller decides what
    an emptied hold becomes.
    """

    finding_id: uuid.UUID
    unit_id: uuid.UUID
    previous_state: str | None
    state: str
    hold_reason: str | None
    evidence_run_id: uuid.UUID


@dataclass(frozen=True)
class FindingTransition:
    """New values for a finding's state columns.

    ``status`` None means the status stays as it is (a person closed it).
    The other fields are the full new value of their column, and the caller
    writes every one of them, ``None`` included: ``resolved_at`` and
    ``resolution_context`` are always written, never merged with the row.

    Invariant, checked on construction so no transition can carry a stale
    resolution (retention reads ``resolved_at``):

    * :data:`RESOLVING_KINDS` set ``resolved_at`` to the resolving run's time
      and a ``resolution_context``, both fresh, never the earlier values.
    * :data:`REOPENING_KINDS`, ``new`` and ``source_switch`` clear both.
    """

    finding_id: uuid.UUID
    kind: str
    status: str | None
    first_detected_at: datetime | None
    sla_started_at: datetime | None
    resolved_at: datetime | None
    resolution_context: str | None
    reopened_count: int

    def __post_init__(self) -> None:
        if self.kind in RESOLVING_KINDS:
            if self.resolved_at is None or self.resolution_context is None:
                raise ValueError(f"{self.kind} needs resolved_at and resolution_context")
        elif self.kind in (*REOPENING_KINDS, TRANSITION_NEW, TRANSITION_SOURCE_SWITCH):
            if self.resolved_at is not None or self.resolution_context is not None:
                raise ValueError(f"{self.kind} must clear resolved_at and resolution_context")
        else:
            raise ValueError(f"unknown transition kind {self.kind!r}")


@dataclass(frozen=True)
class HoldToOpen:
    """A ``security_finding_holds`` row: resolutions held for a person."""

    unit_id: uuid.UUID
    run_id: uuid.UUID
    reason: str
    finding_ids: tuple[uuid.UUID, ...]

    @property
    def finding_count(self) -> int:
        return len(self.finding_ids)


@dataclass(frozen=True)
class UnitJudgment:
    became_current: bool
    #: The unit was retired and a baseline run arrived, used for judgment or
    #: not (plan: it comes back).
    unit_reactivated: bool = False
    target_changes: tuple[TargetChange, ...] = ()
    transitions: tuple[FindingTransition, ...] = ()
    holds: tuple[HoldToOpen, ...] = ()


@dataclass(frozen=True)
class SecretMarker:
    finding_id: uuid.UUID
    kind: str


@dataclass(frozen=True)
class SecretJudgment:
    transitions: tuple[FindingTransition, ...] = ()
    markers: tuple[SecretMarker, ...] = ()


@dataclass(frozen=True)
class UnitActivity:
    """For :func:`units_due_for_retirement`."""

    id: uuid.UUID
    last_baseline_received_at: datetime | None
    retired: bool


@dataclass(frozen=True)
class RetirementSweep:
    target_changes: tuple[TargetChange, ...] = ()
    holds: tuple[HoldToOpen, ...] = field(default_factory=tuple)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def becomes_current(prior_runs: Sequence[BaselineRun], run: BaselineRun) -> bool:
    """Whether ``run`` becomes the unit's current baseline run (contract 5.3).

    ``prior_runs`` are the unit's baseline runs received before ``run``. A run
    with a smaller order key, or an old commit built again, does not.
    """
    if any(prior.id == run.id for prior in prior_runs):
        raise ValueError("run is already among the prior runs")
    return select_current([*prior_runs, run]).current.id == run.id


def rules_listing_hold(rule_id: str, run: RunInfo, previous_run: RunInfo | None) -> str | None:
    """Spec 6.9: the hold reason for a finding gone from ``run``, or None.

    ``full``: the rule must be in the list. ``fired_only`` and ``absent``: in
    the list, or the same tool version as the previous current run (unknown
    equals nothing). ``not_applicable``: no check.
    """
    listing = run.rules_listing
    if listing == RULES_NOT_APPLICABLE:
        return None
    listed = run.evaluated_rule_ids is not None and rule_id in run.evaluated_rule_ids
    if listed:
        return None
    if listing == RULES_FULL:
        return HOLD_RULES_LISTING
    # fired_only, absent, or a NULL listing.
    previous_version = previous_run.tool_version if previous_run is not None else None
    if tool_versions_match(run.tool_version, previous_version):
        return None
    return HOLD_TOOL_VERSION_CHANGED


def versionless_package_key(package_purl: str | None, package_ref: str | None) -> str | None:
    """The package of a package finding without its version (D2-8).

    ``package_purl`` is stored as spec 6.7 writes it,
    ``pkg:type/namespace/name@version`` with no qualifiers or subpath, so the
    version is what follows the last ``@`` of the last segment (a leading
    ``@`` belongs to the name, as in :func:`normalize_purl`). ``package_ref``
    is Trivy's ``name@version``. The kind is kept in the key: the two forms
    never share a fingerprint, so they never supersede each other.
    """
    if package_purl:
        head, slash, last = package_purl.rpartition("/")
        at = last.rfind("@")
        name = last[:at] if at > 0 else last
        return f"purl:{head}{slash}{name}"
    if package_ref:
        at = package_ref.rfind("@")
        return f"ref:{package_ref[:at] if at > 0 else package_ref}"
    return None


def _drop_triggered(count: int, shown_before: int, thresholds: DropHoldThresholds) -> bool:
    """``count`` resolutions out of ``shown_before`` findings the unit showed.

    ``shown_before`` counts target rows, not the previous run's
    ``result_count``: that is the raw SARIF result count, with ``kind: pass``
    results and repeats of one fingerprint, and would hide a drop behind an
    inflated denominator.
    """
    if count == 0:
        return False
    return count >= thresholds.min_count and count >= thresholds.ratio * shown_before


def _finding(findings: Mapping[uuid.UUID, FindingRow], finding_id: uuid.UUID) -> FindingRow:
    row = findings.get(finding_id)
    if row is None:
        raise ValueError(f"finding {finding_id} has no row")
    return row


def _new(row: FindingRow, at: datetime) -> FindingTransition:
    return FindingTransition(
        finding_id=row.id,
        kind=TRANSITION_NEW,
        status=INITIAL_STATUS,
        first_detected_at=at,
        sla_started_at=at,
        resolved_at=None,
        resolution_context=None,
        reopened_count=row.reopened_count,
    )


# ---------------------------------------------------------------------------
# Baseline run of one unit
# ---------------------------------------------------------------------------


def judge_unit_run(
    *,
    unit: UnitInfo,
    run: RunInfo,
    previous_run: RunInfo | None,
    prior_runs: Sequence[BaselineRun],
    observed: frozenset[uuid.UUID],
    targets: Sequence[TargetState],
    findings: Mapping[uuid.UUID, FindingRow],
    observed_in_other_active_units: frozenset[uuid.UUID],
    thresholds: DropHoldThresholds,
) -> UnitJudgment:
    """Judge one baseline run of ``unit``.

    ``prior_runs``: the unit's baseline runs received before ``run``; the
    function decides with :func:`becomes_current` whether ``run`` is used, and
    returns an empty judgment when it is not or when ``run`` is not baseline
    eligible. ``previous_run`` must be the current run of ``prior_runs``
    (None when there are none); a mismatch raises ``ValueError``.

    ``observed``: finding ids in ``run`` (one per fingerprint). ``targets``:
    the unit's existing target rows. ``findings``: every finding in
    ``observed`` and ``targets``. ``observed_in_other_active_units``: findings
    whose target is ``present`` or ``held`` in another active unit; they do
    not resolve here.
    """
    if not run.baseline_eligible:
        return UnitJudgment(became_current=False)
    # Any baseline run brings a retired unit back, used for judgment or not.
    reactivated = unit.retired
    if not becomes_current(prior_runs, run.baseline):
        return UnitJudgment(became_current=False, unit_reactivated=reactivated)
    expected_previous = select_current(prior_runs).current.id if prior_runs else None
    if (previous_run.id if previous_run is not None else None) != expected_previous:
        raise ValueError("previous_run is not the current run of prior_runs")
    if any(target.unit_id != unit.id for target in targets):
        raise ValueError("a target belongs to another unit")

    by_finding = {target.finding_id: target for target in targets}
    changes: list[TargetChange] = []

    def change(finding_id: uuid.UUID, state: str, hold_reason: str | None = None) -> None:
        previous = by_finding.get(finding_id)
        changes.append(
            TargetChange(
                finding_id=finding_id,
                unit_id=unit.id,
                previous_state=previous.state if previous is not None else None,
                state=state,
                hold_reason=hold_reason,
                evidence_run_id=run.id,
            )
        )

    # Seen in this run: present. A held target that is seen again is released
    # and the finding stays open (plan: drop and tool-version holds).
    for finding_id in sorted(observed):
        if _finding(findings, finding_id).is_secret:
            continue
        target = by_finding.get(finding_id)
        if target is None or target.state != STATE_PRESENT:
            change(finding_id, STATE_PRESENT)

    version_changed = previous_run is not None and not tool_versions_match(
        run.tool_version, previous_run.tool_version
    )
    fresh: list[uuid.UUID] = []
    # Tool-version holds the re-check would resolve, with the time they
    # resolve at.
    rechecked: dict[uuid.UUID, datetime] = {}
    held: dict[str, list[uuid.UUID]] = defaultdict(list)
    # Finding id to the resolution this run makes in the unit.
    resolving: dict[uuid.UUID, tuple[datetime, str]] = {}
    # Non-secret findings the unit showed before this run: present, or held
    # for a reason this run can resolve (the drop denominator; the numerator
    # is always a part of it).
    shown_before = sum(
        1
        for target in targets
        if not _finding(findings, target.finding_id).is_secret
        and (
            target.state == STATE_PRESENT
            or (
                target.state == STATE_HELD
                and target.hold_reason in (HOLD_UNIT_RETIRED, HOLD_TOOL_VERSION_CHANGED)
            )
        )
    )

    for target in sorted(targets, key=lambda t: t.finding_id):
        finding_id = target.finding_id
        if finding_id in observed:
            continue
        row = _finding(findings, finding_id)
        if row.is_secret:
            continue
        if target.state == STATE_PRESENT or (
            # Decision: a unit that comes back from retirement judges what it
            # held as what it last saw, so the usual checks apply.
            target.state == STATE_HELD and target.hold_reason == HOLD_UNIT_RETIRED
        ):
            reason = rules_listing_hold(row.rule_id, run, previous_run)
            if reason is None:
                fresh.append(finding_id)
            else:
                held[reason].append(finding_id)
        elif target.state == STATE_HELD and target.hold_reason == HOLD_TOOL_VERSION_CHANGED:
            # Spec 6.9 and plan revision 3.2: looked at again whenever the
            # current run changes. Resolves at the time of the run that
            # opened the hold (decision: its received_at, R3's time basis).
            if rules_listing_hold(row.rule_id, run, previous_run) is None:
                rechecked[finding_id] = target.hold_run_received_at or run.received_at
        # Absent stays absent. Rules-listing, drop, and first-calculation
        # holds wait for a person or a reappearance (decision: the plan
        # re-checks only the tool-version hold on its own).

    # Drop hold (plan, D2-11): counted over every resolution the run would
    # make in the unit, before looking at other units: the fresh
    # disappearances that pass the rules-listing check and the tool-version
    # holds the re-check would resolve. Leaving the second out let a version
    # change followed by an empty run of the same version resolve everything
    # without a person (the first run holds, so nothing there is fresh).
    if previous_run is not None and _drop_triggered(
        len(fresh) + len(rechecked), shown_before, thresholds
    ):
        held[HOLD_DROP].extend([*fresh, *rechecked])
    else:
        context = CONTEXT_TOOL_VERSION_CHANGED if version_changed else CONTEXT_GENERAL
        for finding_id in fresh:
            change(finding_id, STATE_ABSENT)
            resolving[finding_id] = (run.received_at, context)
        for finding_id, resolved_at in rechecked.items():
            change(finding_id, STATE_ABSENT)
            resolving[finding_id] = (resolved_at, CONTEXT_TOOL_VERSION_CHANGED)

    holds: list[HoldToOpen] = []
    for reason in sorted(held):
        finding_ids = tuple(held[reason])
        for finding_id in finding_ids:
            change(finding_id, STATE_HELD, reason)
        holds.append(HoldToOpen(unit.id, run.id, reason, finding_ids))

    transitions = _unit_transitions(
        run=run,
        observed=observed,
        resolving=resolving,
        findings=findings,
        blocked=observed_in_other_active_units,
    )
    return UnitJudgment(
        became_current=True,
        unit_reactivated=reactivated,
        target_changes=tuple(changes),
        transitions=tuple(transitions),
        holds=tuple(holds),
    )


def _unit_transitions(
    *,
    run: RunInfo,
    observed: frozenset[uuid.UUID],
    resolving: Mapping[uuid.UUID, tuple[datetime, str]],
    findings: Mapping[uuid.UUID, FindingRow],
    blocked: frozenset[uuid.UUID],
) -> list[FindingTransition]:
    transitions: list[FindingTransition] = []
    for finding_id in sorted(observed):
        row = _finding(findings, finding_id)
        if row.is_secret or row.is_secondary_source:
            continue
        if row.status is None:
            # R3: first sighting in a current baseline run, at its receipt.
            transitions.append(_new(row, run.received_at))
        elif row.status == RESOLVED_STATUS:
            # Automatic or chosen by a person, ``fixed`` and still here is a
            # recurrence (R10). The SLA start is kept (decision: restarting
            # it is a later policy option, plan D2-3 notes).
            transitions.append(
                FindingTransition(
                    finding_id=row.id,
                    kind=TRANSITION_REOPEN,
                    status=INITIAL_STATUS,
                    first_detected_at=row.first_detected_at,
                    sla_started_at=row.sla_started_at,
                    resolved_at=None,
                    resolution_context=None,
                    reopened_count=row.reopened_count + 1,
                )
            )
        elif row.status in HUMAN_CLOSED_STATUSES and row.resolved_at is not None:
            # The person's verdict stands; only the count moves (D2-3, R10).
            transitions.append(
                FindingTransition(
                    finding_id=row.id,
                    kind=TRANSITION_CLOSED_REOPEN,
                    status=None,
                    first_detected_at=row.first_detected_at,
                    sla_started_at=row.sla_started_at,
                    resolved_at=None,
                    resolution_context=None,
                    reopened_count=row.reopened_count + 1,
                )
            )

    transitions.extend(_resolutions(resolving, findings, blocked))
    return _supersede(transitions, findings)


def _resolutions(
    resolving: Mapping[uuid.UUID, tuple[datetime, str]],
    findings: Mapping[uuid.UUID, FindingRow],
    blocked: frozenset[uuid.UUID],
) -> list[FindingTransition]:
    """The resolutions of findings gone from a unit, at the given time and
    context, for those no other active unit still shows (``blocked``)."""
    transitions: list[FindingTransition] = []
    for finding_id in sorted(resolving):
        row = _finding(findings, finding_id)
        if row.is_secondary_source or finding_id in blocked:
            continue
        at, context = resolving[finding_id]
        if row.status in AUTO_RESOLVABLE_STATUSES:
            kind, status = TRANSITION_FIXED, RESOLVED_STATUS
        elif row.status in HUMAN_CLOSED_STATUSES and row.resolved_at is None:
            kind, status = TRANSITION_CLOSED_RESOLVED, None
        else:
            # No state (never a current baseline observation), or already
            # ``fixed``.
            continue
        transitions.append(
            FindingTransition(
                finding_id=row.id,
                kind=kind,
                status=status,
                first_detected_at=row.first_detected_at,
                sla_started_at=row.sla_started_at,
                resolved_at=at,
                resolution_context=context,
                reopened_count=row.reopened_count,
            )
        )
    return transitions


def judge_hold_release(
    *,
    finding_ids: Iterable[uuid.UUID],
    resolved_at: datetime,
    context: str,
    findings: Mapping[uuid.UUID, FindingRow],
    blocked: frozenset[uuid.UUID],
) -> tuple[FindingTransition, ...]:
    """A person releases a hold (unit 2a-10): the held findings resolve as the
    run that opened the hold would have resolved them.

    ``resolved_at`` is that run's ``received_at`` (R3: the resolution belongs
    to the run's place in the order, not to the time of the release) and
    ``context`` the hold reason's resolution context
    (:data:`models.security_finding_vocab.HOLD_REASON_RESOLUTION_CONTEXT`).
    The rules are the run's own: only open statuses become ``fixed``, a status
    a person closed records ``resolved_at`` only, and a finding another active
    unit still shows (``blocked``) or one from the secondary source does not
    resolve. No supersession: a release opens nothing.
    """
    resolving = {finding_id: (resolved_at, context) for finding_id in finding_ids}
    return tuple(_resolutions(resolving, findings, blocked))


#: Transitions that open a finding without a status, for D2-8.
_OPENING_KINDS = frozenset({TRANSITION_NEW, TRANSITION_SOURCE_SWITCH})


def _supersede(
    transitions: list[FindingTransition], findings: Mapping[uuid.UUID, FindingRow]
) -> list[FindingTransition]:
    """D2-8: a finding that replaces another in one run keeps its SLA start.

    Two kinds of replacement:

    * A version bump. A new SCA or container finding with the same
      version-less package and vulnerability id as one this run moved to
      ``fixed``.
    * A line-fingerprint move (unit 2a-12, the note from the 2a-04/2a-05
      review). A finding whose fingerprint depends on its line number
      (``fingerprint_basis == 'line'``) gets a new identity when code above
      it moves, or when one of two identical snippets is removed and the
      other falls back to a ``resource`` fingerprint (2a-04 notes). A new
      finding with the same rule and file as a ``line`` finding this run
      moved to ``fixed`` is treated as the same problem, one to one: each
      new finding takes the earliest-started old one still unpaired, and
      old ones left over keep their resolution. Decided in favour
      of the earlier deadline: a genuinely new instance of the rule in that
      file starts its clock early, but moving code can never restart one.

    The new finding starts its SLA where the earliest replaced one did, and
    the replaced resolution is ``superseded`` (left out of mean time to
    remediate: nothing was fixed). A baseline source switch applies it the
    same way to the findings it opens and resolves. Secrets are judged
    elsewhere (R4) and never take part.
    """
    resolved_by_key: dict[tuple[str, ...], list[FindingRow]] = defaultdict(list)
    moved_by_key: dict[tuple[str, ...], list[FindingRow]] = defaultdict(list)
    for item in transitions:
        if item.kind != TRANSITION_FIXED:
            continue
        row = findings[item.finding_id]
        if (package := _supersede_key(row)) is not None:
            resolved_by_key[package].append(row)
        if row.fingerprint_basis == FINGERPRINT_LINE and (move := _move_key(row)) is not None:
            moved_by_key[move].append(row)
    if not resolved_by_key and not moved_by_key:
        return transitions
    # A move pairs one old finding with one new one, the earliest-started old
    # finding first: a second resolution of the same rule in the file may be
    # a real fix and keeps its place in mean time to remediate.
    for olds in moved_by_key.values():
        olds.sort(key=lambda old: (_start_of(old) or datetime.max.replace(tzinfo=UTC), old.id))

    superseded: set[uuid.UUID] = set()
    inherited: dict[uuid.UUID, datetime] = {}
    for item in transitions:
        if item.kind not in _OPENING_KINDS:
            continue
        row = findings[item.finding_id]
        package = _supersede_key(row)
        olds = list(resolved_by_key.get(package, ())) if package is not None else []
        move = _move_key(row)
        if move is not None and moved_by_key.get(move):
            olds.append(moved_by_key[move].pop(0))
        if not olds:
            continue
        starts = [start for start in (_start_of(old) for old in olds) if start is not None]
        if starts:
            inherited[item.finding_id] = min(starts)
        superseded.update(old.id for old in olds)

    result = []
    for item in transitions:
        if item.finding_id in inherited:
            item = replace(item, sla_started_at=inherited[item.finding_id])
        elif item.finding_id in superseded and item.kind == TRANSITION_FIXED:
            item = replace(item, resolution_context=CONTEXT_SUPERSEDED)
        result.append(item)
    return result


def _start_of(row: FindingRow) -> datetime | None:
    return row.sla_started_at or row.first_detected_at


def _supersede_key(row: FindingRow) -> tuple[str, str, str] | None:
    if row.check_type not in PACKAGE_CHECK_TYPES or not row.vulnerability_ref:
        return None
    package = versionless_package_key(row.package_purl, row.package_ref)
    if package is None:
        return None
    return (row.check_type, package, row.vulnerability_ref)


def _move_key(row: FindingRow) -> tuple[str, ...] | None:
    if row.is_secret or not row.location_uri:
        return None
    return ("line", row.check_type, row.rule_id, row.location_uri)


# ---------------------------------------------------------------------------
# Secrets (R4)
# ---------------------------------------------------------------------------


def judge_secret_run(
    *,
    completed: bool,
    is_current_baseline: bool,
    observed: frozenset[uuid.UUID],
    findings: Mapping[uuid.UUID, FindingRow],
    previously_present: frozenset[uuid.UUID],
) -> SecretJudgment:
    """Secret findings of one run. Independent of units and of the
    first-calculation flag (R4); the person decides resolution and recurrence.

    ``completed``: the run finished processing; any completed run counts,
    pull request and JWT uploads included. ``is_current_baseline``: the run
    became its unit's current baseline run; only such a run sets the "no
    longer detected" marker. ``previously_present``: secret findings the
    unit's previous current baseline run showed. Findings in ``findings``
    that are not secrets are ignored.
    """
    if not completed:
        return SecretJudgment()
    transitions: list[FindingTransition] = []
    markers: list[SecretMarker] = []
    for finding_id in sorted(observed):
        row = _finding(findings, finding_id)
        if not row.is_secret:
            continue
        if row.status is None:
            # D2-8: the SLA starts at the first sighting anywhere.
            transitions.append(_new(row, row.first_seen_at))
        elif row.status == RESOLVED_STATUS and row.revocation_confirmed_at is not None:
            markers.append(SecretMarker(row.id, MARKER_REVOKED_VALUE_REDETECTED))
        if is_current_baseline and row.no_longer_detected:
            markers.append(SecretMarker(row.id, MARKER_DETECTED_AGAIN))
    if is_current_baseline:
        for finding_id in sorted(previously_present - observed):
            row = _finding(findings, finding_id)
            if row.is_secret and row.status is not None and not row.no_longer_detected:
                markers.append(SecretMarker(row.id, MARKER_NO_LONGER_DETECTED))
    return SecretJudgment(tuple(transitions), tuple(markers))


# ---------------------------------------------------------------------------
# Retirement (R2)
# ---------------------------------------------------------------------------


def units_due_for_retirement(
    units: Iterable[UnitActivity], *, now: datetime, retire_days: int
) -> list[uuid.UUID]:
    """Active units without a baseline run for ``retire_days``
    (``SECURITY_CHECK_TARGET_RETIRE_DAYS``), by the latest receipt (plan 2-7).
    """
    cutoff = now - timedelta(days=retire_days)
    return [
        unit.id
        for unit in units
        if not unit.retired
        and unit.last_baseline_received_at is not None
        and unit.last_baseline_received_at < cutoff
    ]


def sweep_retired_units(
    *,
    retiring: Sequence[UnitInfo],
    active_unit_ids: frozenset[uuid.UUID],
    targets: Sequence[TargetState],
) -> RetirementSweep:
    """Hold what only the retiring units still show (``unit_retired``).

    ``retiring``: units retired now, each with its current run (the hold's
    run). ``active_unit_ids``: units that stay active. ``targets``: the
    target rows of the project and gate (non-secret findings). A finding
    still ``present`` or ``held`` in an active unit is left alone: the active
    unit decides it. Retirement never records a resolution.
    """
    retiring_ids = {unit.id for unit in retiring}
    if retiring_ids & active_unit_ids:
        raise ValueError("a unit is both retiring and active")
    observed_elsewhere = {
        target.finding_id
        for target in targets
        if target.unit_id in active_unit_ids and target.state in (STATE_PRESENT, STATE_HELD)
    }
    changes: list[TargetChange] = []
    holds: list[HoldToOpen] = []
    for unit in sorted(retiring, key=lambda u: u.id):
        held = tuple(
            sorted(
                target.finding_id
                for target in targets
                if target.unit_id == unit.id
                and target.state == STATE_PRESENT
                and target.finding_id not in observed_elsewhere
            )
        )
        if not held:
            continue
        if unit.current_run_id is None:
            raise ValueError(f"unit {unit.id} has targets but no current run")
        for finding_id in held:
            changes.append(
                TargetChange(
                    finding_id=finding_id,
                    unit_id=unit.id,
                    previous_state=STATE_PRESENT,
                    state=STATE_HELD,
                    hold_reason=HOLD_UNIT_RETIRED,
                    evidence_run_id=unit.current_run_id,
                )
            )
        holds.append(HoldToOpen(unit.id, unit.current_run_id, HOLD_UNIT_RETIRED, held))
    return RetirementSweep(tuple(changes), tuple(holds))


# ---------------------------------------------------------------------------
# Baseline source switch (D1-3, unit 2a-13)
# ---------------------------------------------------------------------------


def judge_source_switch(
    *,
    findings: Mapping[uuid.UUID, FindingRow],
    targets: Sequence[TargetState],
    switched_at: datetime,
) -> list[FindingTransition]:
    """The gate's SARIF findings, secondary until now, become its baseline.

    While they were secondary the runs kept their targets (R14) but wrote no
    status, so the targets say where each finding stands now:

    * A finding without a status that some unit shows (``present``) or holds
      opens ``new``. ``first_detected_at`` is its first baseline observation;
      the SLA starts at the switch (D1-3), not earlier.
    * A finding without a status whose targets are all ``absent``, or that
      has no target (pull request observation), stays without one: it went
      away while it was secondary, and nothing is left to track.
    * A finding that kept the status of an earlier period as the baseline
      (the status is never cleared, R14 only stops writing it) catches up:
      open and absent everywhere is ``fixed``, ``fixed`` and shown again
      reopens, and a person's verdict records only the resolution or the
      count, as in a run (R10). A resolution takes the latest receipt among
      the runs that made its targets absent, or the switch when retention
      removed them all, with the ``general`` context: the units only turn
      ``absent`` past the rules listing and drop checks. The SLA start is
      kept.

    D2-8 applies as in a run (:func:`_supersede`): a finding this switch
    opens takes the SLA start of one of the same version-less package and
    vulnerability that it resolves, and that resolution is ``superseded``.

    Secrets are never secondary and are left out.
    """
    by_finding: dict[uuid.UUID, list[TargetState]] = defaultdict(list)
    for target in targets:
        by_finding[target.finding_id].append(target)

    transitions: list[FindingTransition] = []
    for finding_id in sorted(findings):
        row = findings[finding_id]
        if row.is_secret:
            continue
        states = by_finding.get(finding_id, [])
        shown = any(t.state == STATE_PRESENT for t in states)
        held = any(t.state == STATE_HELD for t in states)
        gone = bool(states) and all(t.state == STATE_ABSENT for t in states)
        if row.status is None:
            if not (shown or held):
                continue
            detected = row.first_seen_baseline_at or row.first_seen_at
            transitions.append(
                FindingTransition(
                    finding_id=row.id,
                    kind=TRANSITION_SOURCE_SWITCH,
                    status=INITIAL_STATUS,
                    first_detected_at=detected,
                    sla_started_at=max(detected, switched_at),
                    resolved_at=None,
                    resolution_context=None,
                    reopened_count=row.reopened_count,
                )
            )
            continue
        resolved_at = max(
            (t.evidence_received_at for t in states if t.evidence_received_at is not None),
            default=switched_at,
        )
        kind: str | None = None
        status: str | None = None
        if gone and row.status in AUTO_RESOLVABLE_STATUSES:
            kind, status = TRANSITION_FIXED, RESOLVED_STATUS
        elif gone and row.status in HUMAN_CLOSED_STATUSES and row.resolved_at is None:
            kind = TRANSITION_CLOSED_RESOLVED
        elif shown and row.status == RESOLVED_STATUS:
            kind, status = TRANSITION_REOPEN, INITIAL_STATUS
        elif shown and row.status in HUMAN_CLOSED_STATUSES and row.resolved_at is not None:
            kind = TRANSITION_CLOSED_REOPEN
        if kind is None:
            continue
        resolving = kind in RESOLVING_KINDS
        transitions.append(
            FindingTransition(
                finding_id=row.id,
                kind=kind,
                status=status,
                first_detected_at=row.first_detected_at,
                sla_started_at=row.sla_started_at,
                resolved_at=resolved_at if resolving else None,
                resolution_context=CONTEXT_GENERAL if resolving else None,
                reopened_count=row.reopened_count + (0 if resolving else 1),
            )
        )
    return _supersede(transitions, findings)


__all__ = [
    "CONTEXT_GENERAL",
    "CONTEXT_SUPERSEDED",
    "CONTEXT_TOOL_VERSION_CHANGED",
    "HOLD_DROP",
    "HOLD_RULES_LISTING",
    "HOLD_TOOL_VERSION_CHANGED",
    "HOLD_UNIT_RETIRED",
    "MARKER_DETECTED_AGAIN",
    "MARKER_NO_LONGER_DETECTED",
    "MARKER_REVOKED_VALUE_REDETECTED",
    "REOPENING_KINDS",
    "RESOLVING_KINDS",
    "STATE_ABSENT",
    "STATE_HELD",
    "STATE_PRESENT",
    "TRANSITION_CLOSED_REOPEN",
    "TRANSITION_CLOSED_RESOLVED",
    "TRANSITION_FIXED",
    "TRANSITION_NEW",
    "TRANSITION_REOPEN",
    "TRANSITION_SOURCE_SWITCH",
    "DropHoldThresholds",
    "FindingRow",
    "FindingTransition",
    "HoldToOpen",
    "RetirementSweep",
    "RunInfo",
    "SecretJudgment",
    "SecretMarker",
    "TargetChange",
    "TargetState",
    "UnitActivity",
    "UnitInfo",
    "UnitJudgment",
    "becomes_current",
    "judge_hold_release",
    "judge_unit_run",
    "judge_secret_run",
    "judge_source_switch",
    "rules_listing_hold",
    "sweep_retired_units",
    "units_due_for_retirement",
    "versionless_package_key",
]
