# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Request and response of ``POST /v1/projects/{id}/gate-verdicts`` (stage
4, unit 4-11), and the two reads of the stored verdicts (unit 4-17)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from schemas.policy_gate import GateCheck, GateCheckCounts

DeliveryReason = Literal[
    "no_connection",
    "pipeline_id_required",
    "host_unauthorized",
    "host_not_found",
    "host_unavailable",
    "host_refused",
    "host_timeout",
    "credential_unavailable",
    "earlier_post_unsettled",
]
DeliveryState = Literal["none", "unknown", "posted", "failed"]
ReevaluationNote = Literal["scan_commit_changed", "scan_appeared", "status_name_moved"]


class GateVerdictCreate(BaseModel):
    """What a CI job sends when its pipeline has finished."""

    model_config = ConfigDict(extra="forbid")

    commit_sha: str = Field(
        min_length=40,
        max_length=64,
        description=(
            "The commit the pipeline built: the full 40 or 64 character hex id "
            "(GitLab `CI_COMMIT_SHA`, GitHub `github.sha`). The verdict is stored "
            "for it and the commit status is posted on it."
        ),
    )
    scan_id: uuid.UUID | None = Field(
        default=None,
        description=(
            "Optional: the scan the job started. It must be a succeeded scan of "
            "the project whose checked-out commit is `commit_sha`, and without a full "
            "`ref` the newest such scan. It does not choose what is judged: that is the "
            "newest scan of the commit, or the ref's own where something is approved."
        ),
    )
    pipeline_id: int | None = Field(
        default=None,
        ge=1,
        le=9_223_372_036_854_775_807,
        description=(
            "The host pipeline id (GitLab `CI_PIPELINE_ID`). Required to post on "
            "GitLab, which attaches a status to a pipeline; ignored on GitHub."
        ),
    )
    repository: str | None = Field(
        default=None,
        min_length=1,
        max_length=1024,
        description=(
            "Optional: the repository the job runs in (GitLab `CI_PROJECT_PATH`, "
            "GitHub `github.repository`). When given it must be the repository "
            "the status is posted to, compared case-insensitively, or the request "
            "is refused before anything is written."
        ),
    )
    ref: str | None = Field(
        default=None,
        description=(
            "Optional: the full name of the ref the pipeline runs for "
            "(`refs/heads/main`, `refs/tags/v1.2.0`). Decisions on the source match "
            "that were approved for this ref then count, here and when the verdict is "
            "judged again. A commit asked for as several refs is judged for each, and "
            "the worst result is its status. The refs of pull and merge requests are taken "
            "too; the decisions do not count for a pull request or a merged result. Any other "
            "value, a bare branch name included, is not an error and counts as none."
        ),
    )


_REF_DESCRIPTION = (
    "The ref this result is of. A commit has one status and is judged for every ref in "
    "`asked_refs`: this is the one with the worst result. Null when that is a request "
    "that gave no full name, for which no decision approved for a ref counts."
)
_ASKED_REFS_DESCRIPTION = (
    "Every ref the commit was judged for, in the order they first asked; null stands for "
    "a request without a full name. The next verdict takes over the refs that have a "
    "succeeded scan of the commit and were not deleted since (`ref_results[].kept`), at "
    "most 64. Asked for as more, null is in the list and the SCA gate does not pass "
    "(`too_many_refs`). In a full list null also stands for refs without a scan."
)
_REF_RESULTS_DESCRIPTION = "The result of the commit for each of `asked_refs`, in that order."


class GateVerdictRefOut(BaseModel):
    """What a commit came to for one of the refs it was judged for."""

    ref: str | None = Field(
        description="The full name of the ref; null for a request without one."
    )
    state: Literal["success", "failure", "pending", "error"] | None = Field(
        description=(
            "The status the commit would have for this ref alone. Null in a verdict stored "
            "before this was recorded."
        )
    )
    scan_id: uuid.UUID | None = Field(
        description="The scan the SCA gate judged for this ref; null without one."
    )
    kept: bool = Field(
        description=(
            "Whether the commit's next verdict is judged for it too. False for a ref "
            "without a succeeded scan of the commit: the next one leaves it out unless it "
            "has one by then, or one is queued or running."
        )
    )


class GateVerdictOut(BaseModel):
    """The stored verdict and what happened to its commit status."""

    id: uuid.UUID
    project_id: uuid.UUID
    commit_sha: str
    ref: str | None = Field(
        default=None,
        description=_REF_DESCRIPTION,
    )
    asked_refs: list[str | None] = Field(
        default_factory=list, description=_ASKED_REFS_DESCRIPTION
    )
    ref_results: list[GateVerdictRefOut] = Field(
        default_factory=list, description=_REF_RESULTS_DESCRIPTION
    )
    status_name: str = Field(
        description=(
            "The commit status name, `bomlens-portal/<project slug>`; with an id "
            "suffix when another project of the same repository has that name. A "
            "project keeps the name it first posted under."
        )
    )
    overall: Literal["pass", "fail", "pending"] = Field(
        description=(
            "The build's answer from the gates whose commit-status mode is `block`: "
            "`fail` if one fails, else `pending` if one waits, else `pass`. `pending` "
            "instead of `pass` when a gate applies and the commit has no finished "
            "scan or upload to judge."
        )
    )
    target_state: Literal["success", "failure", "pending", "error"] = Field(
        description=(
            "The commit status. Only gates whose commit-status mode is `block` can "
            "make it `failure`; `warn` and `observe` gates add to the description. It "
            "is `pending` while a `block` gate waits, and when nothing fails, a gate "
            "applies and the commit has no finished scan or upload to judge."
        )
    )
    description: str = Field(
        description=(
            "The status description in `HOST_TEXT_LANGUAGE`: at most 140 "
            "characters for GitHub or without a connection, 255 for GitLab."
        )
    )
    verdict_url: str | None = Field(
        default=None,
        description=(
            "The verdict's page in the portal, the status link; `null` unless "
            "`PORTAL_PUBLIC_URL` is an https address."
        ),
    )
    summary_lines: list[str] = Field(
        default_factory=list,
        description=(
            "The job log summary in `HOST_TEXT_LANGUAGE`: the result, each gate, "
            "the most severe findings and the links. Plain lines, safe to print."
        ),
    )
    sha_source: str | None
    evidence_scan_id: uuid.UUID | None
    evidence_run_ids: list[uuid.UUID]
    checks: list[GateCheck]
    posted: bool = Field(description="Whether the host accepted the commit status.")
    delivery_state: DeliveryState = Field(
        description=(
            "Where the status stands on the host: none (nothing sent), unknown (sent "
            "without a known outcome, or an earlier post of the commit may still land "
            "after it; the portal posts the newest verdict again), posted, or failed."
        )
    )
    reason: DeliveryReason | None = Field(
        default=None, description="Why the status is not posted; null when it is."
    )
    created_at: datetime


# A stored verdict answers the fields it was stored with, whatever the
# switches are now: turning ``BLOCK_PRIORITY_ENABLED`` off does not take from
# an older verdict why it blocked. The OpenAPI document therefore keeps the
# priority fields of the two models below either way (unit 4-23; they are not
# in ``core.openapi.SWITCHED_FIELDS``).


class StoredGateCheckPolicy(BaseModel):
    """The policy a stored verdict was judged by. Where each value came from
    is not stored."""

    block_severity: str
    block_priority: str | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
        description=(
            "The priority threshold the verdict was judged with; absent when it had none, "
            "as on every verdict stored while BLOCK_PRIORITY_ENABLED was off."
        ),
    )
    enforcement_mode: Literal["observe", "warn", "block"]
    missing_run_mode: str
    commit_status_enforcement_mode: str
    commit_status_observe_reason: str | None = None


class StoredGateCheck(BaseModel):
    """One gate as the verdict stored it (``services.gate_verdict_service.
    check_record``), the ``GateCheck`` shape without the policy sources."""

    check_type: str
    state: Literal[
        "pass", "violation", "no_run", "processing", "not_applicable", "baseline_sha_mismatch"
    ]
    verdict: Literal["pass", "fail", "pending"]
    decides_overall: bool
    counts: GateCheckCounts
    excepted_counts: GateCheckCounts
    excepted_count: int = Field(ge=0)
    blocking_count: int = Field(ge=0)
    priority_blocking_count: int | None = Field(
        default=None,
        ge=0,
        exclude_if=lambda value: value is None,
        description=(
            "The part of `blocking_count` that counts by stored priority alone; absent on "
            "a verdict stored while BLOCK_PRIORITY_ENABLED was off."
        ),
    )
    priority_unjudged_count: int | None = Field(
        default=None,
        ge=0,
        exclude_if=lambda value: value is None,
        description=(
            "Findings below the block severity whose priority could not be read when the "
            "verdict was judged; absent like `priority_blocking_count`."
        ),
    )
    policy: StoredGateCheckPolicy
    scan_id: uuid.UUID | None = None
    run_ids: list[uuid.UUID] = Field(default_factory=list)
    commit_sha: str | None = None
    sha_source: str | None = None
    reason_codes: list[str] = Field(default_factory=list)
    excluded_component_count: int | None = Field(
        default=None, ge=1, exclude_if=lambda value: value is None
    )


class GateVerdictSummaryOut(BaseModel):
    """One stored verdict in a list."""

    id: uuid.UUID
    project_id: uuid.UUID
    commit_sha: str
    status_name: str
    is_head: bool = Field(
        description="Whether this is the verdict in force for the commit and status name."
    )
    overall: Literal["pass", "fail", "pending"]
    target_state: Literal["success", "failure", "pending", "error"]
    posted: bool
    delivery_state: DeliveryState
    reason: DeliveryReason | None = None
    failed_checks: list[str] = Field(
        description=(
            "Gates that decide `overall` (commit status mode `block`) and whose verdict "
            "is `fail`."
        )
    )
    excepted_count: int = Field(ge=0, description="Findings an exception released.")
    created_at: datetime


class GateVerdictDetailOut(GateVerdictSummaryOut):
    """One stored verdict with its gates and evidence."""

    ref: str | None = Field(default=None, description=_REF_DESCRIPTION)
    asked_refs: list[str | None] = Field(
        default_factory=list, description=_ASKED_REFS_DESCRIPTION
    )
    ref_results: list[GateVerdictRefOut] = Field(
        default_factory=list, description=_REF_RESULTS_DESCRIPTION
    )
    description: str | None = Field(description="The status description as posted.")
    sha_source: str | None
    evidence_scan_id: uuid.UUID | None
    evidence_run_ids: list[uuid.UUID]
    checks: list[StoredGateCheck]
    evaluated_at: datetime | None = Field(
        default=None,
        description=(
            "When a re-evaluation last looked at this verdict without writing a new "
            "one, one that failed in the periodic run included; null when none has."
        ),
    )
    reevaluation_note: ReevaluationNote | None = Field(
        default=None,
        description=(
            "Why the last re-evaluation did not judge this verdict again: "
            "`scan_commit_changed` (a verdict that does not pass, whose scan no longer "
            "records its commit; the CI's next verdict decides), `scan_appeared` (a scan "
            "of the commit appeared after a verdict judged without one; the CI's next "
            "verdict decides) or `status_name_moved` (the project posts under another "
            "status name). Null when it was judged, or no re-evaluation ran."
        ),
    )


__all__ = [
    "DeliveryReason",
    "DeliveryState",
    "GateVerdictCreate",
    "GateVerdictDetailOut",
    "GateVerdictOut",
    "GateVerdictRefOut",
    "GateVerdictSummaryOut",
    "ReevaluationNote",
    "StoredGateCheck",
    "StoredGateCheckPolicy",
]
