# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Decisions about a project's source match: what there is to decide, the decisions
sent, and what a preview of them found."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

MAX_DECISIONS = 200
MAX_ITEM_NUMBER = 1_000
#: Of each list of a preview. The counts are of all.
MAX_BUNDLE_ENTRIES = 1_000

ItemState = Literal["decide", "recheck", "decided", "auto", "reference"]
UnusedBecause = Literal["held", "failed", "confirmed_after", "recheck"]
AcceptedDecision = Literal[
    "add", "version", "origin", "ours", "coincidence", "declared", "later"
]
BundleState = Literal[
    "queued",
    "computing",
    "ready",
    "pending_approval",
    "effective",
    "superseded",
    "rejected",
    "cancelled",
    "expired",
    "failed",
]


def _storable(value: str) -> str:
    """The database takes neither, and a log or a query should not see them first."""
    if "\0" in value or any("\ud800" <= ch <= "\udfff" for ch in value):
        raise ValueError("the text has characters that cannot be stored")
    return value


Text = Annotated[str, AfterValidator(_storable)]


class SourceMatchCandidate(BaseModel):
    """A library the files may be of."""

    library: str = Field(description="Names it in the `choice` of a decision.")
    name: str
    purls: list[str]
    versions: list[str]
    licenses: list[str]
    weaker: bool = Field(
        description="Another library that claims the file has stricter license terms, by "
        "the portal's own classes of licenses."
    )
    unranked: bool = Field(
        description="It names no license, or one the portal cannot compare with others."
    )


class SourceMatchLastDecision(BaseModel):
    sequence: int
    decision: str
    reason: str | None
    declared_as: str | None
    version: str | None
    choice: str | None = Field(
        description="The library a file came from: one of its `purls`, or its `library`."
    )
    decided_at: datetime
    on_this_scan: bool = Field(description="Made on this scan, not on an earlier one.")


class SourceMatchConfirmedDecision(BaseModel):
    """The confirmed decision about an item: the next scan takes it."""

    sequence: int
    decision: str
    reason: str | None
    declared_as: str | None
    version: str | None
    choice: str | None
    branch: str | None = Field(
        description="The branch it was confirmed for. Null for uploaded source."
    )
    from_default_branch: bool = Field(
        description="The scan takes the default branch's: its ref has no confirmed "
        "decisions, or the scan was of a commit the ref did not hold."
    )
    used: bool = Field(description="This scan has it. False also when it was confirmed later.")
    unused_because: UnusedBecause | None = Field(
        description="Why this scan does not have it. Null when it has it, or where "
        "that is not known."
    )
    confirmed_at: datetime | None


class SourceMatchProposal(BaseModel):
    """What was decided about the item on the default branch."""

    decision: str
    reason: str | None
    declared_as: str | None
    version: str | None
    choice: str | None


class SourceMatchItemOut(BaseModel):
    id: uuid.UUID
    item_number: str = Field(description="Names the item in a decision.")
    kind: Literal["group", "contest"] = Field(
        description="The files of one library, or a file that several libraries claim."
    )
    name: str
    tier: Literal["decide", "auto", "reference"]
    state: ItemState
    reasons: list[str]
    licenses: list[str]
    versions: dict[str, int] = Field(description="Versions with the number of files of each.")
    candidates: list[SourceMatchCandidate]
    file_count: int
    blocked: str | None = Field(description="Why nobody can decide about it.")
    recheck_reason: str | None = Field(
        description="Why the earlier decision is not used on this scan."
    )
    proposed: bool = Field(
        description="Decided on the default branch. It takes a confirmation of its own here."
    )
    proposal: SourceMatchProposal | None = Field(
        description="That decision, while it is in force there."
    )
    decision: SourceMatchLastDecision | None
    confirmed: SourceMatchConfirmedDecision | None


class SourceMatchPreviewOut(BaseModel):
    id: uuid.UUID
    state: BundleState


class SourceMatchPreviewEntry(SourceMatchPreviewOut):
    requested_at: datetime


class SourceMatchItemList(BaseModel):
    review_id: uuid.UUID
    scan_id: uuid.UUID | None
    ref: str | None
    origin: str
    is_latest: bool = Field(description="Only about the latest scan of a branch can be decided.")
    problem: str | None = Field(description="Why there are no items to decide about.")
    etag: str
    outcome: Literal["none", "applied", "held", "failed"] | None = Field(
        description="What became of the confirmed decisions in this scan."
    )
    outcome_reason: str | None
    bundles: list[SourceMatchPreviewEntry] = Field(
        description="The previews of this branch that are open, the one in force and the "
        "newest, the newest first."
    )
    counts: dict[ItemState, int]
    items: list[SourceMatchItemOut]
    next_cursor: str | None


class SourceMatchFile(BaseModel):
    path: str
    lines: str
    url: str | None
    library: str = Field(description="The library that claims the file.")


class SourceMatchFileList(BaseModel):
    total: int
    files: list[SourceMatchFile]


class SourceMatchDecisionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_number: Text = Field(min_length=1, max_length=MAX_ITEM_NUMBER)
    decision: AcceptedDecision
    # The service counts them once cleaned, so there is some room here.
    reason: Text | None = Field(default=None, max_length=4_000)
    declared_as: Text | None = Field(default=None, max_length=1_000)
    version: Text | None = Field(default=None, max_length=400)
    choice: Text | None = Field(
        default=None, max_length=2_000, description="The `library` of a candidate."
    )


class SourceMatchDecisionsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    review_id: uuid.UUID = Field(description="The review the caller has looked at.")
    decisions: list[SourceMatchDecisionIn] = Field(min_length=1, max_length=MAX_DECISIONS)


class SourceMatchDecisionsOut(BaseModel):
    saved: int
    etag: str


class SourceMatchPreviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    review_id: uuid.UUID


class SourceMatchBundleDecision(BaseModel):
    sequence: int
    item_number: str
    kind: str
    name: str
    decision: str
    reason: str | None
    declared_as: str | None
    version: str | None
    choice: str | None
    unlisted_version: bool = Field(
        description="The match found no file in the version that was entered."
    )
    weaker_choice: bool = Field(
        description="Another library that claims the file has stricter license terms."
    )
    unranked_choice: bool = Field(
        description="The license terms of the libraries that claim the file could not all "
        "be compared."
    )
    already_declared: bool = Field(
        description="The project declares the library, which stays as it is declared."
    )
    recheck_reason: str | None = Field(description="Why it is not applied.")


class SourceMatchBundleLibrary(BaseModel):
    purl: str
    name: str
    version: str | None
    licenses: list[str]


class SourceMatchBundleChange(SourceMatchBundleLibrary):
    previous_version: str | None


class SourceMatchEffectEntry(BaseModel):
    rule: str
    purl: str | None
    value: Any
    decided: bool | None = None


class SourceMatchBundleOut(BaseModel):
    id: uuid.UUID
    ref: str | None
    origin: str
    state: BundleState
    failure_reason: str | None
    scan_id: uuid.UUID | None
    newer_scan: bool = Field(description="The branch was scanned again after this scan.")
    newer_decisions: bool = Field(description="Decisions were made that are not in it.")
    same_commit_refs: list[str] = Field(
        description="Other refs of the project whose finished source scans were of the same commit."
    )
    needs_approval: bool | None = Field(
        description="Whether confirming it asks a second person. `null` before it is computed."
    )
    change_request_id: uuid.UUID | None
    approved: bool
    requested_at: datetime
    confirmed_at: datetime | None
    expires_at: datetime | None
    details_deleted: bool = Field(description="It ended long ago and lists nothing any more.")
    decisions_count: int
    decisions: list[SourceMatchBundleDecision] = Field(
        description="This and the other lists are empty before the preview is computed."
    )
    removed_count: int
    removed: list[SourceMatchBundleLibrary]
    added_count: int
    added: list[SourceMatchBundleLibrary]
    changed_count: int
    changed: list[SourceMatchBundleChange] = Field(
        description="Libraries that get another version."
    )
    allowed_count: int
    allowed: list[SourceMatchEffectEntry] = Field(
        description="What is no longer held against the project."
    )
    unchecked_count: int
    unchecked: list[SourceMatchEffectEntry] = Field(
        description="Libraries that decisions bring in and whose vulnerabilities cannot be "
        "looked up. To accept one counts as letting something go."
    )
    newly_blocking_count: int
    newly_blocking: list[SourceMatchEffectEntry]


class SourceMatchConfirmIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    replace: bool = Field(
        default=False,
        description="Withdraw the open request of the branch first. For who made that request "
        "and for group administrators.",
    )
    justification: Text | None = Field(default=None, max_length=4_000)


class SourceMatchConfirmOut(BaseModel):
    state: BundleState
    change_request_id: uuid.UUID | None


__all__ = [
    "MAX_BUNDLE_ENTRIES",
    "MAX_DECISIONS",
    "MAX_ITEM_NUMBER",
    "AcceptedDecision",
    "SourceMatchBundleOut",
    "SourceMatchConfirmIn",
    "SourceMatchConfirmOut",
    "SourceMatchDecisionsIn",
    "SourceMatchDecisionsOut",
    "SourceMatchFileList",
    "SourceMatchItemList",
    "SourceMatchPreviewIn",
    "SourceMatchPreviewOut",
]
