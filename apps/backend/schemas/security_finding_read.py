# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Response shapes of the security findings read API (stage 2a, unit 2a-08).

``GET /v1/projects/{project_id}/findings``, one finding's detail, and the
finding changes of one run. Secret findings carry the rule, the location and
the "no longer detected" marker only: the normalizer never stores a matched
value, and these shapes have no field for the tool's raw inputs or message
text of a secret.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

#: Mirrors of the stored vocabularies, as query parameter types. A unit test
#: holds each to its tuple (hardening rule 2).
FindingStatus = Literal[
    "new", "analyzing", "exploitable", "not_affected", "false_positive", "suppressed", "fixed"
]
#: ``none`` matches a finding outside the workflow (status null).
FindingStatusFilter = Literal[
    "new",
    "analyzing",
    "exploitable",
    "not_affected",
    "false_positive",
    "suppressed",
    "fixed",
    "none",
]
Severity = Literal["critical", "high", "medium", "low", "info", "unknown"]
FingerprintBasis = Literal["tool", "resource", "line", "package"]
HoldReason = Literal[
    "rules_listing", "tool_version_changed", "drop", "unit_retired", "initial_calc"
]
FindingSort = Literal["severity", "last_seen", "first_seen"]
#: Mirrors ``services.security_finding_sla.SLA_FILTER_VALUES``.
SlaFilter = Literal["overdue", "due_soon", "paused", "none"]
#: Mirrors ``models.security_check_vocab.BASELINE_SOURCE_VALUES``.
BaselineSourceValue = Literal["sarif_upload", "self_scan"]
#: Mirrors ``models.security_finding_vocab.OBSERVED_BY_VALUES``.
ObservedBy = Literal["sarif", "portal"]
#: Mirrors ``services.due_date.DUE_SOURCE_SLA`` and ``DUE_SOURCE_MANUAL``.
DueSource = Literal["sla", "manual"]


class SecurityFindingItem(BaseModel):
    """One finding (one ``(project, check, fingerprint)``) as the list shows it."""

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "id": "6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f",
                    "check_type": "sast",
                    "tool_family": "semgrep",
                    "rule_id": "python.lang.security.audit.eval-detected",
                    "severity": "high",
                    "fingerprint_basis": "resource",
                    "secret": False,
                    "location_uri": "app/handlers.py",
                    "start_line": 42,
                    "resource_key": None,
                    "package_purl": None,
                    "package_ref": None,
                    "vulnerability_ref": None,
                    "status": "new",
                    "effective_status": "new",
                    "pr_only": False,
                    "assignee_user_id": None,
                    "assignee_display_name": None,
                    "due_on": "2026-12-31",
                    "ticket_key": None,
                    "ticket_url": None,
                    "ticket_status": None,
                    "ticket_resolved": None,
                    "first_seen_at": "2026-12-01T09:00:00Z",
                    "last_seen_at": "2026-12-08T09:00:00Z",
                    "first_detected_at": "2026-12-01T09:00:00Z",
                    "sla_started_at": "2026-12-01T09:00:00Z",
                    "resolved_at": None,
                    "resolution_context": None,
                    "reopened_count": 0,
                    "seen_run_count": 6,
                    "held": False,
                    "hold_reasons": [],
                    "no_longer_detected": None,
                    "active_exception_id": None,
                    "exception_expires_on": None,
                    "sla_paused": False,
                    "overdue": False,
                    "sla_paused_days": 0,
                    "revocation_confirmed_at": None,
                    "secondary_source": False,
                    "observed_by": ["sarif"],
                    "verdict_cut_over": False,
                    "verdict_status": None,
                    "due_source": "sla",
                    "manual_due_on": None,
                    "source_switched_at": None,
                }
            ]
        }
    )

    id: uuid.UUID
    check_type: str
    tool_family: str | None = Field(description="Null for SCA and container package findings.")
    rule_id: str
    severity: Severity
    fingerprint_basis: FingerprintBasis
    secret: bool = Field(
        description=(
            "A secret detection finding, or one another check classified as a secret. "
            "It shows the rule, the location and the marker only."
        )
    )
    location_uri: str | None
    start_line: int | None
    resource_key: str | None = Field(
        description="The tool's resource identity; for a secret, the commit it was found in."
    )
    package_purl: str | None
    package_ref: str | None
    vulnerability_ref: str | None
    status: FindingStatus | None = Field(
        description=(
            "Null for a finding outside the workflow: seen by no baseline run (`pr_only`), "
            "an SCA or container upload the portal's own scan supersedes, or a check whose "
            "first state calculation has not run."
        )
    )
    effective_status: FindingStatus | None = Field(
        description=(
            "What the finding reads as: `suppressed` while an approved exception "
            "covers it and `status` is open (`new`, `analyzing`, `exploitable`), "
            "otherwise `status`. The exception does not change `status`, so its "
            "expiry or revocation leaves `status` as it was."
        )
    )
    pr_only: bool = Field(
        description=(
            "No baseline run has seen it: it was only reported by other runs. For a "
            "finding the portal's own scan judges, its baseline scans count."
        )
    )
    assignee_user_id: uuid.UUID | None
    assignee_display_name: str | None
    due_on: date | None = Field(
        description=(
            "Last day of the remediation window (UTC): the UTC day of `sla_started_at` plus "
            "the window of the check and severity plus `sla_paused_days`. Null when there "
            "is no window (status null, `info` or `unknown` severity, the secondary source) "
            "and while an exception pauses the clock (`sla_paused`)."
        )
    )
    ticket_key: str | None
    ticket_url: str | None
    ticket_status: str | None
    ticket_resolved: bool | None
    first_seen_at: datetime = Field(description="Receipt of the first run that reported it.")
    last_seen_at: datetime = Field(description="Receipt of the latest run that reported it.")
    first_detected_at: datetime | None = Field(
        description="When it entered the workflow: the first baseline observation."
    )
    sla_started_at: datetime | None
    resolved_at: datetime | None = Field(description="Receipt of the run that resolved it.")
    resolution_context: str | None
    reopened_count: int
    seen_run_count: int
    held: bool = Field(
        description="A resolution of it waits for a Team Admin in at least one scan target."
    )
    hold_reasons: list[HoldReason]
    no_longer_detected: bool | None = Field(
        description=(
            "Secrets only: every scan target that showed it no longer does. "
            "The credential still has to be revoked. Null for other findings."
        )
    )
    active_exception_id: uuid.UUID | None = Field(
        description=(
            "The approved exception that covers it today, the narrowest scope first. "
            "Null once its last day has passed, even before the daily sweep ends it."
        )
    )
    exception_expires_on: date | None = Field(description="The last day of that exception (UTC).")
    sla_paused: bool = Field(
        description="That exception stops the remediation clock (`pauses_sla`)."
    )
    overdue: bool = Field(
        description=(
            "Open (`new`, `analyzing`, `exploitable`), not paused, and `due_on` is "
            "before today (UTC). Never for an archived project's findings."
        )
    )
    sla_paused_days: int = Field(description="Days earlier exception pauses added to the deadline.")
    revocation_confirmed_at: datetime | None
    secondary_source: bool = Field(
        description=(
            "An SCA or container finding from SARIF uploads while the portal's own scan "
            "is the check's baseline source. It gets no state from runs, and the list "
            "leaves it out unless `include_secondary` is `true`. Once the check's "
            "verdicts moved to the findings layer, a finding the portal's own scan also "
            "saw is the portal's and not secondary."
        )
    )
    observed_by: list[ObservedBy] = Field(
        default_factory=list,
        description=(
            "Which sources reported the finding: `sarif` (uploads), `portal` (the "
            "portal's own scans, SCA and container only)."
        ),
    )
    verdict_cut_over: bool = Field(
        default=False,
        description=(
            "SCA and container: the check's verdicts moved to the findings layer. "
            "`status` is then the lifecycle (resolved when the baseline no longer "
            "reports it, reopened when it comes back) and `verdict_status` the verdict "
            "a person gave, which a status change starts from."
        ),
    )
    verdict_status: FindingStatus | None = Field(
        default=None,
        description=(
            "The verdict a person (or a VEX import) gave, `new` when nobody has, while "
            "`verdict_cut_over` is true. Null elsewhere: there `status` is the verdict."
        ),
    )
    due_source: DueSource | None = Field(
        default=None,
        description=(
            "Which deadline `due_on` is: `manual` when the day a person committed to "
            "is not later than the policy's, `sla` otherwise. Null without `due_on`."
        ),
    )
    manual_due_on: date | None = Field(
        default=None,
        description=(
            "SCA and container: the day a person committed to while the finding has no "
            "`due_on` (status null, the secondary source, or paused by an exception). A "
            "date a person set, not an SLA: never `overdue`, and SLA alerts, the `sla` "
            "filter, overdue counts, compliance metrics and the build gate do not count "
            "it. Null when `due_on` is set (the person's day then competes in it) or "
            "nobody set a day."
        ),
    )
    source_switched_at: datetime | None = Field(
        description=(
            "When a change of the check's baseline source brought it into the workflow. "
            "Its SLA starts then."
        )
    )


class BaselineSourceSummary(BaseModel):
    """The baseline source of one of the two checks that have two sources."""

    check_type: Literal["sca", "container"]
    baseline_source: BaselineSourceValue = Field(
        description=(
            "`self_scan`: the portal's own scan is the baseline and SARIF findings of the "
            "check are secondary. `sarif_upload`: SARIF findings are the baseline."
        )
    )
    configured_source: BaselineSourceValue | None = Field(
        description="What a Team Admin pinned. Null: the automatic rule decides."
    )
    secondary_total: int = Field(
        description="Findings of the check folded away as secondary, whatever the filters."
    )


class SecurityFindingPage(BaseModel):
    """Keyset page of a project's findings."""

    items: list[SecurityFindingItem]
    next_cursor: str | None = Field(
        description="Pass as `cursor` with the same `sort` for the next page. Null on the last."
    )
    baseline_key_missing_check_types: list[str] = Field(
        description=(
            "Checks that received uploads but have no active baseline upload key. "
            "Their findings cannot be resolved until a key is designated."
        )
    )
    baseline_sources: list[BaselineSourceSummary] = Field(
        description="The SCA and container checks, always both, in that order."
    )


class FindingUnitState(BaseModel):
    """The finding in one verdict unit (tool family and scan target)."""

    unit_id: uuid.UUID
    tool_family: str | None
    scan_target: str
    state: Literal["present", "absent", "held"]
    hold_reason: HoldReason | None
    hold_id: uuid.UUID | None
    evidence_run_id: uuid.UUID | None = Field(
        description="The baseline run that set the state. Null once retention removed it."
    )
    changed_at: datetime
    unit_current_run_id: uuid.UUID | None
    unit_retired_at: datetime | None


class FindingOccurrence(BaseModel):
    """One run that reported the finding. Runs pruned by retention are gone."""

    run_id: uuid.UUID
    received_at: datetime
    executed_at: datetime | None
    trigger: str
    ref: str | None
    commit_sha: str | None
    scan_target: str
    tool_name: str | None
    tool_version: str | None
    baseline_eligible: bool | None
    severity: Severity
    location_uri: str | None
    start_line: int | None
    end_line: int | None
    occurrence_count: int
    tool_suppressed: bool
    message: str | None = Field(description="The tool's message. Always null for a secret.")


class FindingScanObservation(BaseModel):
    """One portal scan that saw a package finding: the scan's own row for it."""

    vulnerability_finding_id: uuid.UUID = Field(
        description="The finding as that scan recorded it (the Vulnerabilities tab's row)."
    )
    scan_id: uuid.UUID
    scan_kind: str = Field(description="`source`, `sbom` or `container`.")
    scan_status: str
    ref: str | None = Field(description="The branch or tag scanned, if any.")
    scanned_at: datetime = Field(description="When the scan was created.")
    completed_at: datetime | None
    package: str = Field(description="The package and version that scan matched (purl).")
    installed_version: str | None = Field(
        default=None, description="The version of the package that scan found."
    )
    fixed_version: str | None


class SecurityFindingDetail(SecurityFindingItem):
    """One finding with its history and its state in each verdict unit."""

    gate_baseline_source: BaselineSourceValue | None = Field(
        description=(
            "The baseline source of the finding's check, for SCA and container. "
            "Null for the checks that have one source."
        )
    )
    first_seen_run_id: uuid.UUID | None
    last_seen_run_id: uuid.UUID | None
    first_seen_baseline_at: datetime | None
    last_seen_baseline_at: datetime | None
    last_seen_baseline_run_id: uuid.UUID | None
    analysis_justification: str | None
    analyst_user_id: uuid.UUID | None
    analyzed_at: datetime | None
    ticket_checked_at: datetime | None
    ticket_check_error: str | None = Field(
        default=None, description="Why the last ticket check found no answer, or null."
    )
    revocation_confirmed_by_user_id: uuid.UUID | None
    revocation_note: str | None = Field(
        default=None, description="How a secret's credential was revoked, as confirmed."
    )
    units: list[FindingUnitState]
    occurrences: list[FindingOccurrence] = Field(description="Newest first, at most 50.")
    occurrence_total: int = Field(description="Kept runs that reported it, all of them.")
    observations: list[FindingScanObservation] = Field(
        default_factory=list,
        description=(
            "SCA and container: the portal's own scans that saw it, newest first, at most "
            "50. Empty for the other checks and for a finding only uploads reported."
        ),
    )
    observation_total: int = Field(
        default=0, description="Kept portal scans that saw it, all of them."
    )


class FindingChangeItem(BaseModel):
    id: uuid.UUID
    check_type: str
    rule_id: str
    severity: Severity
    secret: bool
    location_uri: str | None
    start_line: int | None
    status: FindingStatus | None
    first_seen_in_run: bool = Field(description="This run is the first that ever reported it.")


class RunFindingChanges(BaseModel):
    """What one run reported that the previous run of the same scan target and
    ref did not, and the other way round."""

    run_id: uuid.UUID
    previous_run_id: uuid.UUID | None = Field(
        description=(
            "The newest completed run before this one with the same check, tool family, "
            "scan target and ref. Null when there is none: every finding then appears."
        )
    )
    comparable: bool
    not_comparable_reason: Literal["run_not_completed", "occurrences_pruned"] | None = Field(
        description=(
            "`run_not_completed`: the run has not finished processing. "
            "`occurrences_pruned`: retention removed what this run or the previous one "
            "reported, so the change cannot be computed."
        )
    )
    appeared_total: int
    new_total: int = Field(description="Of those that appeared, how many no run reported before.")
    disappeared_total: int
    unchanged_total: int
    appeared: list[FindingChangeItem] = Field(description="Worst severity first, up to `limit`.")
    disappeared: list[FindingChangeItem]


__all__ = [
    "BaselineSourceSummary",
    "BaselineSourceValue",
    "DueSource",
    "FindingChangeItem",
    "FindingOccurrence",
    "FindingSort",
    "FindingStatus",
    "FindingStatusFilter",
    "FindingUnitState",
    "FingerprintBasis",
    "HoldReason",
    "ObservedBy",
    "RunFindingChanges",
    "SecurityFindingDetail",
    "SecurityFindingItem",
    "SecurityFindingPage",
    "Severity",
]
