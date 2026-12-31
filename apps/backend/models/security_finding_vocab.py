# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Closed vocabularies of the stage 2 finding workflow (migration 0105).

The finding layer (``security_findings``) gets a state in stage 2a, and the
tables around it (verdict units, per-unit observation, holds, exceptions) get
their own small vocabularies. They live here, in one module, so the judgment
module, the services and the schema read the same tuples. As with
:mod:`models.security_check_vocab`, each tuple also exists as a literal in
migration 0105, which stays frozen; the two copies are held together by
``tests/unit/test_security_finding_vocab_contract.py`` (migration literals)
and ``tests/integration/test_security_finding_state_schema.py`` (the live
``pg_constraint`` definitions).

Nothing here imports SQLAlchemy. Migration 0110 (stage 2b) adds the
resolution context ``advisory_withdrawn``, the observation sources and the
per-gate SLA open set; its literals are held to these tuples by
``tests/unit/test_sca_verdict_schema_contract.py``.

The priority rule table at the end (stage 3) is not stored by any migration;
``tests/unit/test_finding_priority.py`` holds it to the user guide.
"""

from __future__ import annotations

from typing import Final

from .security_check_vocab import BASELINE_SOURCE_CHECK_TYPES, CHECK_TYPE_VALUES

#: The stored status vocabulary. It is the ``vuln_finding_status`` enum the
#: SCA findings already use (decision D2-2: one stored vocabulary, labels per
#: gate). The enum is the one source in the database; this copy is pinned to
#: ``models.scan.VULN_FINDING_STATUS_VALUES`` by the contract test.
FINDING_STATUS_VALUES: tuple[str, ...] = (
    "new",
    "analyzing",
    "exploitable",
    "not_affected",
    "false_positive",
    "suppressed",
    "fixed",
)

#: Open statuses the resolution model may move to ``fixed`` on its own
#: (stage 2a plan, revision 1, R10). Also the "open" set for SLA and the due
#: date index.
AUTO_RESOLVABLE_STATUSES: tuple[str, ...] = ("new", "analyzing", "exploitable")

#: Statuses a person closed. The resolution model never changes them; a
#: recurrence only records ``resolved_at`` and ``reopened_count`` (R10).
HUMAN_CLOSED_STATUSES: tuple[str, ...] = ("not_affected", "false_positive", "suppressed")

#: The resolved status. Reached automatically from an auto-resolvable status
#: or chosen by a person; either way ``resolved_at`` is recorded.
RESOLVED_STATUS = "fixed"

#: Status a finding gets when a baseline run first sees it.
INITIAL_STATUS = "new"

#: Why a resolution happened (``security_findings.resolution_context``). The
#: plan's resolution model names the first six; ``superseded`` is D2-8 (a
#: version bump that replaces one package finding with another);
#: ``advisory_withdrawn`` is stage 2b D2b-8 (a rematch no longer matches the
#: package, because the advisory was withdrawn or narrowed, migration 0110);
#: ``identification_review``: a person decided that the source is not that package
#: (migration 0161).
RESOLUTION_CONTEXT_VALUES: tuple[str, ...] = (
    "general",
    "tool_version_changed",
    "rules_listing_hold",
    "drop_hold",
    "unit_retired_hold",
    "initial_calc",
    "superseded",
    "advisory_withdrawn",
    "identification_review",
)

#: Resolution contexts excluded from mean time to remediate: the time is not
#: when the fix happened (``initial_calc``; ``unit_retired_hold``, recorded
#: when a person released a retired scan target's hold, unit 2a-10) or nothing
#: was fixed (``superseded``, ``advisory_withdrawn``, ``identification_review``).
RESOLUTION_CONTEXTS_EXCLUDED_FROM_MTTR: tuple[str, ...] = (
    "initial_calc",
    "unit_retired_hold",
    "superseded",
    "advisory_withdrawn",
    "identification_review",
)

#: Statuses that count as open only while the finding has no resolution time
#: (stage 2b D2b-5, D2b-19). A person's ``suppressed`` on a package finding
#: keeps the remediation clock running, but a recurrence of a closed finding
#: records ``resolved_at`` (R10) and such a row is not open.
OPEN_WHILE_UNRESOLVED_STATUSES: tuple[str, ...] = ("suppressed",)

#: Gates whose findings are packages (``sca``, ``container``). Stage 2b moves
#: the SCA verdict onto their identity rows, so the person's verdict columns,
#: the portal observation columns and ``suppressed`` as an open status exist
#: for these gates only.
PACKAGE_CHECK_TYPES: tuple[str, ...] = BASELINE_SOURCE_CHECK_TYPES

#: Why the last cutover attempt of a pair refused it in a way that only a new
#: scan (or a project change) can end (stage 2b-12b), kept on the pair's
#: ``security_check_judgment_states.sca_verdict_cutover_refusal`` so the pair
#: states read it without trying the pair again: no baseline scan of the pair
#: has a verdict unit target (``no_unit_target``), or the first resolution
#: held every unit for a sudden drop (``units_held``). Migration 0115 holds
#: the same set in its CHECK.
SCA_VERDICT_CUTOVER_REFUSALS: tuple[str, ...] = ("no_unit_target", "units_held")

#: Why a pair was finalized instead of cut over (stage 2b-16b,
#: ``security_check_judgment_states.sca_verdict_finalized_reason``): the pair
#: state that kept it from the cutover when it was finalized, or
#: :data:`SCA_VERDICT_NEW_PAIR` for a pair that started finalized because it
#: had nothing on the scan rows once the installation had converged.
#: Migration 0116 holds the same set in its CHECK.
SCA_VERDICT_NEW_PAIR: str = "new_pair"
SCA_VERDICT_FINALIZE_REASONS: tuple[str, ...] = (
    "upload_only",
    "no_baseline_scan",
    "stale_baseline_scan",
    "no_unit_target",
    "units_held",
    "states_disabled",
    "unit_already_judged",
    SCA_VERDICT_NEW_PAIR,
)
#: Every pair state a pair not cut over can be in (``services.
#: sca_verdict_cutover.PAIR_STATES`` without ``cut_over``), as
#: ``security_check_judgment_states.sca_verdict_left_state`` records it
#: (migration 0116).
SCA_VERDICT_LEFT_STATES: tuple[str, ...] = (
    "pending",
    "unlinked_rows",
    "no_baseline_scan",
    "stale_baseline_scan",
    "upload_only",
    "no_unit_target",
    "units_held",
    "states_disabled",
    "unit_already_judged",
)

#: The open set for the SLA, per gate (``services.security_finding_sla.
#: open_condition`` and the partial index ``ix_security_findings_open_due``).
#: Every gate counts the auto-resolvable statuses; the package gates also
#: count :data:`OPEN_WHILE_UNRESOLVED_STATUSES` (while unresolved), as the SCA
#: gate and SLA sweep always have. The verdict accessor
#: (:func:`services.sca_verdict.open_condition`) reads the package gates' open
#: set from here in both read modes; its complement is the build gate's closed
#: set (``services.policy_gate._CLOSED_FINDING_STATUSES``), which
#: ``tests/unit/test_sca_verdict_contract.py`` holds equal.
SLA_OPEN_STATUSES_BY_GATE: dict[str, tuple[str, ...]] = {
    gate: (
        (*AUTO_RESOLVABLE_STATUSES, *OPEN_WHILE_UNRESOLVED_STATUSES)
        if gate in PACKAGE_CHECK_TYPES
        else AUTO_RESOLVABLE_STATUSES
    )
    for gate in CHECK_TYPE_VALUES
}

# Finding episodes (stage 5, unit 5-01a, migration 0141). An episode is one
# stretch of time a finding was open (:data:`SLA_OPEN_STATUSES_BY_GATE`).

#: Why an episode opened (``security_finding_episodes.open_cause``): a
#: baseline run saw the finding for the first time, the finding came back
#: after a resolution, a person's close was taken back (by the person or by a
#: scan still showing the finding), a baseline source switch's close was taken
#: back, or the record started with the finding already open.
EPISODE_OPEN_CAUSES: tuple[str, ...] = (
    "first_detected",
    "recurred",
    "reversed_by_person",
    "reversed_by_config",
    "seeded",
)
EPISODE_FIRST_DETECTED: Final = "first_detected"
EPISODE_RECURRED: Final = "recurred"
EPISODE_REVERSED_BY_PERSON: Final = "reversed_by_person"
EPISODE_REVERSED_BY_CONFIG: Final = "reversed_by_config"
EPISODE_SEEDED: Final = "seeded"

#: How an episode closed (``security_finding_episodes.close_kind``): the
#: scans no longer show it, a person chose ``fixed``, a person closed it with
#: another status (``not_affected``, ``false_positive``, ``suppressed`` outside
#: the package gates), a baseline source switch closed it, or the record found
#: it no longer open after a time it was off (the close itself was not seen).
EPISODE_CLOSE_KINDS: tuple[str, ...] = (
    "fixed_by_scan",
    "fixed_by_person",
    "closed_by_person",
    "closed_by_config",
    "closed_unrecorded",
)
EPISODE_FIXED_BY_SCAN: Final = "fixed_by_scan"
EPISODE_FIXED_BY_PERSON: Final = "fixed_by_person"
EPISODE_CLOSED_BY_PERSON: Final = "closed_by_person"
EPISODE_CLOSED_BY_CONFIG: Final = "closed_by_config"
EPISODE_CLOSED_UNRECORDED: Final = "closed_unrecorded"

#: The closes time to remediate counts (D5-5); every other close is left out.
EPISODE_MTTR_CLOSE_KINDS: tuple[str, ...] = ("fixed_by_scan", "fixed_by_person")
#: Closes a later opening takes back (a reversal): the next episode carries
#: the start on and this one is marked ``reversed_at``.
EPISODE_REVERSIBLE_CLOSE_KINDS: tuple[str, ...] = (
    "fixed_by_person",
    "closed_by_person",
    "closed_by_config",
)

#: How an episode ended against its remediation deadline
#: (``security_finding_deadline_outcomes.outcome``, unit 5-01b): fixed by the
#: deadline, still open or fixed after it, closed by a person by the
#: deadline, or closed while an exception paused the clock (no deadline then).
DEADLINE_OUTCOMES: tuple[str, ...] = ("met", "missed", "closed_by_person", "paused")
DEADLINE_MET: Final = "met"
DEADLINE_MISSED: Final = "missed"
DEADLINE_CLOSED_BY_PERSON: Final = "closed_by_person"
DEADLINE_PAUSED: Final = "paused"

#: How a reader of a package finding's verdict reads it (stage 2b, plan 4.0,
#: D2b-18), the required argument of :mod:`services.sca_verdict`:
#:
#: * ``scan_pinned``: what a person decided about the finding, as of now, for a
#:   question asked about one scan (build gate, PR comment, SARIF filter, scan
#:   diff, trends, an export of a named scan, a past scan's list). The
#:   automatic resolution is never seen: a version bump on the default branch
#:   does not close the old version's finding in a pull request's scan.
#: * ``current``: the lifecycle state, automatic resolution and recurrence
#:   included, for questions about the project now (current list, findings
#:   view, action queue, metrics, SLA, evidence).
VERDICT_READ_MODES: tuple[str, ...] = ("scan_pinned", "current")
VERDICT_READ_SCAN_PINNED: Final = "scan_pinned"
VERDICT_READ_CURRENT: Final = "current"

#: Which paths have observed a finding (``security_findings.observed_by``,
#: migration 0110): SARIF uploads, the portal's own scans, or both. Every row
#: written before 0110 came from a SARIF upload.
OBSERVED_BY_VALUES: tuple[str, ...] = ("sarif", "portal")
OBSERVED_BY_SARIF = "sarif"
OBSERVED_BY_PORTAL = "portal"

#: A finding's state in one verdict unit (``security_finding_targets.state``).
TARGET_STATE_VALUES: tuple[str, ...] = ("present", "absent", "held")

#: The target state of a resolution waiting for a person. Retention keeps a
#: finding with such a target.
TARGET_STATE_HELD = "held"
#: The target state where a verdict unit shows the finding.
TARGET_STATE_PRESENT = "present"

#: Why a resolution was held instead of recorded. Shared by
#: ``security_finding_targets.hold_reason`` and ``security_finding_holds.reason``.
HOLD_REASON_VALUES: tuple[str, ...] = (
    "rules_listing",
    "tool_version_changed",
    "drop",
    "unit_retired",
    "initial_calc",
)

#: The resolution context a released hold records, per hold reason. Every
#: hold reason resolves under exactly one context.
HOLD_REASON_RESOLUTION_CONTEXT: dict[str, str] = {
    "rules_listing": "rules_listing_hold",
    "tool_version_changed": "tool_version_changed",
    "drop": "drop_hold",
    "unit_retired": "unit_retired_hold",
    "initial_calc": "initial_calc",
}

#: Life of a hold (``security_finding_holds.status``). ``released`` records
#: the held resolutions; ``dismissed`` keeps the findings open.
HOLD_STATUS_VALUES: tuple[str, ...] = ("open", "released", "dismissed")

#: How a verdict unit was retired (``security_check_units.retired_kind``):
#: by the daily sweep after ``SECURITY_CHECK_TARGET_RETIRE_DAYS`` without a
#: baseline run, or by a Team Admin.
UNIT_RETIRED_KIND_VALUES: tuple[str, ...] = ("auto", "manual")

# Services (stage 3, unit 3-04, migration 0119). A person declares these on a
# service; the priority model reads exposure and environment. ``unknown`` is
# the default of each and is not the lowest value: an unknown exposure or
# environment is ranked like the riskiest one (stage 3 plan, D3-4).

#: ``services.exposure``: reachable from the internet, only from inside.
SERVICE_EXPOSURE_VALUES: tuple[str, ...] = ("internet", "internal", "unknown")

#: ``services.environment``.
SERVICE_ENVIRONMENT_VALUES: tuple[str, ...] = ("production", "non_production", "unknown")

#: ``services.data_classification``: the most sensitive data the service
#: handles, least sensitive first.
SERVICE_DATA_CLASSIFICATION_VALUES: tuple[str, ...] = (
    "public",
    "internal",
    "confidential",
    "restricted",
    "unknown",
)

#: The value each of the three columns starts with.
SERVICE_ATTRIBUTE_UNKNOWN: Final = "unknown"

#: The order of exposure and environment values by the priority they give,
#: higher first-ranked: a change to a lower rank lowers priority (a loosening
#: change, D3-9, opened as a ``service_attribute`` change request), one to a
#: higher rank raises it, one between equal ranks changes nothing. ``unknown``
#: ranks with the riskiest value (D3-4). The one place this order is written;
#: ``tests/unit/test_service_attribute_order.py`` holds it to what
#: :func:`services.finding_priority.compute_priority` does.
SERVICE_ATTRIBUTE_PRIORITY_RANK: Final[dict[str, dict[str, int]]] = {
    "exposure": {"internet": 1, "unknown": 1, "internal": 0},
    "environment": {"production": 1, "unknown": 1, "non_production": 0},
}

#: What an exception covers (``finding_exceptions.scope_kind``).
EXCEPTION_SCOPE_VALUES: tuple[str, ...] = ("finding", "project_rule", "path_pattern", "group_rule")

#: Life of an exception. Rows are never deleted (D2-7); terminal states keep
#: the record.
EXCEPTION_STATUS_VALUES: tuple[str, ...] = (
    "requested",
    "approved",
    "rejected",
    "expired",
    "revoked",
)

#: The one status in which an exception applies to findings.
EXCEPTION_ACTIVE_STATUS = "approved"

#: Statuses that end an exception. ``closed_at`` is set exactly for these.
EXCEPTION_CLOSED_STATUSES: tuple[str, ...] = ("rejected", "expired", "revoked")

#: Statuses an exception reaches only after approval; ``approved_at`` is set
#: for these.
EXCEPTION_APPROVED_STATUSES: tuple[str, ...] = ("approved", "expired", "revoked")

#: What the approver decided (``finding_exceptions.decision_kind``).
EXCEPTION_DECISION_KIND_VALUES: tuple[str, ...] = ("accept", "compensating_control")

#: Which approved exception a finding records when several cover it
#: (``security_findings.active_exception_id``): the narrowest scope first.
#: Not stored; a permutation of :data:`EXCEPTION_SCOPE_VALUES`.
EXCEPTION_SCOPE_PRIORITY: tuple[str, ...] = (
    "finding",
    "project_rule",
    "path_pattern",
    "group_rule",
)

#: Scopes wider than one finding. Agreed between two Team Admins (D2-5): only
#: a Team Admin may ask for one, and another Team Admin decides.
EXCEPTION_WIDE_SCOPES: tuple[str, ...] = ("project_rule", "path_pattern", "group_rule")

#: The status a finding reads as while an approved exception covers it and
#: its own status is open (N5, R11). Nobody sets it on a security finding
#: directly; every gate bans it as a target.
EXCEPTION_EFFECTIVE_STATUS = "suppressed"


# ---------------------------------------------------------------------------
# Finding priority, model p1 (stage 3, unit 3-02, decisions D3-2 and D3-4)
# ---------------------------------------------------------------------------
#
# The rule table of :mod:`services.finding_priority`, kept as data so the
# module, the user guide and the guard tests read one table. Nothing here is
# stored yet (unit 3-06 adds the columns), and the build gate never reads a
# priority (revision 1 of the stage 3 plan, D4-2): the gate path guard in
# ``tests/unit/test_judgment_read_sites.py`` keeps it that way. Changing a
# value below changes the model, so it needs a new model version.

#: The version every priority computed from this table carries, and the
#: model in force while ``DEPLOYMENT_RECORDS_ENABLED`` is off.
PRIORITY_MODEL_VERSION: Final = "p1"

#: Model p2 (unit 3-14, D3-11): p1 plus one rule, ``deployed_production``.
#: In force while ``DEPLOYMENT_RECORDS_ENABLED`` is on.
PRIORITY_MODEL_DEPLOYMENT: Final = "p2"

#: Every model version, oldest first.
PRIORITY_MODEL_VALUES: tuple[str, ...] = (PRIORITY_MODEL_VERSION, PRIORITY_MODEL_DEPLOYMENT)

#: Tiers, most urgent first.
PRIORITY_TIER_VALUES: tuple[str, ...] = ("urgent", "high", "medium", "low")

#: A service's exposure, as a person declares it (D3-8). A finding row has no
#: service of its own, so its stored tier is computed with ``unknown``.
#: The same words as ``services.exposure``: priority reads what a service declares.
PRIORITY_EXPOSURE_VALUES: tuple[str, ...] = SERVICE_EXPOSURE_VALUES

#: A service's environment, as a person declares it.
PRIORITY_ENVIRONMENT_VALUES: tuple[str, ...] = SERVICE_ENVIRONMENT_VALUES

#: An EPSS percentile at or above this raises the tier (rule ``epss_high``).
PRIORITY_EPSS_PERCENTILE_THRESHOLD: Final = 0.95

#: Severities in the order a tier lists them (the second part of the in-tier
#: sort key). ``unknown`` sits after ``high`` and before ``medium``: a finding
#: whose severity nobody normalised is not the least severe one. A permutation
#: of ``models.scan.VULN_SEVERITY_VALUES`` (contract test).
PRIORITY_SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "unknown", "medium", "low", "info")

#: The tier a finding starts from, by severity, before any rule applies.
PRIORITY_BASE_TIER_BY_SEVERITY: dict[str, str] = {
    "critical": "high",
    "high": "medium",
    "unknown": "medium",
    "medium": "low",
    "low": "low",
    "info": "low",
}

#: What a rule does when its condition holds.
#:
#: * ``floor``: the tier is at least the rule's tier. Floors apply last, so a
#:   lowering rule does not take a finding below them.
#: * ``raise``: one tier up. Each raise group counts once, however many of its
#:   rules hold.
#: * ``lower``: one tier down. Only an analyser's proof of unreachability
#:   lowers (D3-4); an unknown input never does.
#: * ``none``: the reason is recorded and the tier does not move.
PRIORITY_EFFECT_FLOOR: Final = "floor"
PRIORITY_EFFECT_RAISE: Final = "raise"
PRIORITY_EFFECT_LOWER: Final = "lower"
PRIORITY_EFFECT_NONE: Final = "none"
PRIORITY_EFFECT_VALUES: tuple[str, ...] = ("floor", "raise", "lower", "none")

#: Raise groups. ``exploitability`` is evidence about the vulnerability,
#: ``context`` is where the code runs. An unknown exposure or environment
#: raises like a declared internet-facing production service (revision 1,
#: D3-4: unknown is not zero), so declaring a service internal and
#: non-production is what takes the context raise away. ``deployment``
#: (model p2 only) is a reported deployment: the finding is in the scan a
#: person or CI reported as running in production.
PRIORITY_RAISE_GROUPS: tuple[str, ...] = ("exploitability", "context", "deployment")

#: The rule table: ``(reason code, effect, argument)``. The argument is the
#: tier of a ``floor`` and the group of a ``raise``, and None otherwise. The
#: order is the order of a result's reason codes.
PRIORITY_RULES: tuple[tuple[str, str, str | None], ...] = (
    ("kev", "floor", "urgent"),
    ("secret", "floor", "high"),
    ("epss_high", "raise", "exploitability"),
    ("reachable", "raise", "exploitability"),
    ("internet_exposed", "raise", "context"),
    ("exposure_unknown", "raise", "context"),
    ("production", "raise", "context"),
    ("environment_unknown", "raise", "context"),
    ("unreachable", "lower", None),
    ("severity_unknown", "none", None),
    ("kev_unknown", "none", None),
    ("epss_unknown", "none", None),
    ("reachability_unknown", "none", None),
    ("fix_available", "none", None),
    ("fix_unknown", "none", None),
)

#: Model p2's rule table (unit 3-14, D3-11): p1's with ``deployed_production``
#: after the environment rules, written out so the guides and the screens
#: read one literal table (a unit test holds it to p1 plus that one row).
#: The finding is in the scan that a deployment record reports as running in
#: production now (``services.deployment_records``). One tier up, in its own
#: raise group, so among findings with the same other inputs the deployed
#: ones rank first. The record is a reported value (D3-8): it only raises,
#: and a newer record that names another scan takes the raise away again,
#: never lower than model p1 would put the finding.
PRIORITY_RULES_P2: tuple[tuple[str, str, str | None], ...] = (
    ("kev", "floor", "urgent"),
    ("secret", "floor", "high"),
    ("epss_high", "raise", "exploitability"),
    ("reachable", "raise", "exploitability"),
    ("internet_exposed", "raise", "context"),
    ("exposure_unknown", "raise", "context"),
    ("production", "raise", "context"),
    ("environment_unknown", "raise", "context"),
    ("deployed_production", "raise", "deployment"),
    ("unreachable", "lower", None),
    ("severity_unknown", "none", None),
    ("kev_unknown", "none", None),
    ("epss_unknown", "none", None),
    ("reachability_unknown", "none", None),
    ("fix_available", "none", None),
    ("fix_unknown", "none", None),
)

#: The rule table of each model version.
PRIORITY_RULES_BY_MODEL: Final[dict[str, tuple[tuple[str, str, str | None], ...]]] = {
    PRIORITY_MODEL_VERSION: PRIORITY_RULES,
    PRIORITY_MODEL_DEPLOYMENT: PRIORITY_RULES_P2,
}

#: The closed vocabulary of reason codes, of every model, in rule order.
PRIORITY_REASON_CODES: tuple[str, ...] = tuple(code for code, _effect, _arg in PRIORITY_RULES_P2)

#: The reason codes only a later model gives, with the model that adds each.
PRIORITY_REASON_CODE_MODEL: Final[dict[str, str]] = {"deployed_production": "p2"}

#: Gates whose findings name a vulnerability, so KEV, EPSS, reachability and a
#: fixed version are expected and their absence is reported as unknown. On the
#: other gates these inputs do not apply and no unknown code is added.
PRIORITY_VULNERABILITY_CHECK_TYPES: tuple[str, ...] = PACKAGE_CHECK_TYPES


__all__ = [
    "AUTO_RESOLVABLE_STATUSES",
    "EXCEPTION_ACTIVE_STATUS",
    "EXCEPTION_APPROVED_STATUSES",
    "DEADLINE_CLOSED_BY_PERSON",
    "DEADLINE_MET",
    "DEADLINE_MISSED",
    "DEADLINE_OUTCOMES",
    "DEADLINE_PAUSED",
    "EXCEPTION_CLOSED_STATUSES",
    "EXCEPTION_DECISION_KIND_VALUES",
    "EXCEPTION_EFFECTIVE_STATUS",
    "EXCEPTION_SCOPE_PRIORITY",
    "EXCEPTION_SCOPE_VALUES",
    "EXCEPTION_STATUS_VALUES",
    "EXCEPTION_WIDE_SCOPES",
    "FINDING_STATUS_VALUES",
    "HOLD_REASON_RESOLUTION_CONTEXT",
    "HOLD_REASON_VALUES",
    "HOLD_STATUS_VALUES",
    "HUMAN_CLOSED_STATUSES",
    "INITIAL_STATUS",
    "OBSERVED_BY_PORTAL",
    "OBSERVED_BY_SARIF",
    "OBSERVED_BY_VALUES",
    "OPEN_WHILE_UNRESOLVED_STATUSES",
    "PACKAGE_CHECK_TYPES",
    "PRIORITY_BASE_TIER_BY_SEVERITY",
    "PRIORITY_EFFECT_FLOOR",
    "PRIORITY_EFFECT_LOWER",
    "PRIORITY_EFFECT_NONE",
    "PRIORITY_EFFECT_RAISE",
    "PRIORITY_EFFECT_VALUES",
    "PRIORITY_ENVIRONMENT_VALUES",
    "PRIORITY_EPSS_PERCENTILE_THRESHOLD",
    "PRIORITY_EXPOSURE_VALUES",
    "PRIORITY_MODEL_DEPLOYMENT",
    "PRIORITY_MODEL_VALUES",
    "PRIORITY_MODEL_VERSION",
    "PRIORITY_RAISE_GROUPS",
    "PRIORITY_REASON_CODES",
    "PRIORITY_REASON_CODE_MODEL",
    "PRIORITY_RULES",
    "PRIORITY_RULES_BY_MODEL",
    "PRIORITY_RULES_P2",
    "PRIORITY_SEVERITY_ORDER",
    "PRIORITY_TIER_VALUES",
    "PRIORITY_VULNERABILITY_CHECK_TYPES",
    "SCA_VERDICT_CUTOVER_REFUSALS",
    "SCA_VERDICT_FINALIZE_REASONS",
    "SCA_VERDICT_LEFT_STATES",
    "SCA_VERDICT_NEW_PAIR",
    "SERVICE_ATTRIBUTE_PRIORITY_RANK",
    "SERVICE_ATTRIBUTE_UNKNOWN",
    "SERVICE_DATA_CLASSIFICATION_VALUES",
    "SERVICE_ENVIRONMENT_VALUES",
    "SERVICE_EXPOSURE_VALUES",
    "RESOLUTION_CONTEXTS_EXCLUDED_FROM_MTTR",
    "RESOLUTION_CONTEXT_VALUES",
    "RESOLVED_STATUS",
    "SLA_OPEN_STATUSES_BY_GATE",
    "TARGET_STATE_HELD",
    "TARGET_STATE_PRESENT",
    "TARGET_STATE_VALUES",
    "UNIT_RETIRED_KIND_VALUES",
    "VERDICT_READ_CURRENT",
    "VERDICT_READ_MODES",
    "VERDICT_READ_SCAN_PINNED",
]
