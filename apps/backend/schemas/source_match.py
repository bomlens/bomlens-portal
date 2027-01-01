# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a source match said about a scan, as the API answers it."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from schemas.policy_gate import SourceMatchReason

#: Items of a list in an answer. The count beside a list has all of them.
MAX_LISTED = 200
#: Branches whose evidence is listed.
MAX_EVIDENCE_ROWS = 50

SourceMatchStatus = Literal["verified", "unverified", "withdrawn"]
SourceMatchOrigin = Literal["branch", "other_ref", "upload", "fallback", "unreadable"]


class SourceMatchLibrary(BaseModel):
    """A library of an earlier match that the scan is judged on."""

    model_config = ConfigDict(from_attributes=True)

    purl: str = Field(description="Package URL with the version the match gave.")
    name: str
    version: str | None
    licenses: list[str] = Field(description="Every license the match gave; all of them apply.")
    hidden_by: (
        Literal[
            "name_declared",
            "declared_otherwise",
            "excluded_by_decision",
            "decision_not_applied",
        ]
        | None
    ) = Field(
        description="Set when a later match found the library and did not count it: "
        "`name_declared`, a package of its name is declared; `declared_otherwise`, its "
        "package is declared with other licenses; `excluded_by_decision`, a review of the "
        "match took it out; `decision_not_applied`, a review put it in and the scan did not "
        "get that decision."
    )
    scan_id: uuid.UUID | None = Field(
        description="The scan that found it. It may have been deleted since."
    )
    scan_created_at: datetime | None


class SourceMatchLeftOut(BaseModel):
    """A library the match recognized and did not add, because a declared package
    has its name."""

    model_config = ConfigDict(from_attributes=True)

    name: str
    licenses: list[str]


class SourceMatchDiffers(BaseModel):
    """A declared package whose own licenses do not cover those the match gives."""

    model_config = ConfigDict(from_attributes=True)

    purl: str = Field(description="Package URL the match gave.")
    declared_purl: str = Field(description="Package URL of the declared package.")
    name: str
    licenses: list[str] = Field(description="The licenses the match gives.")


class SourceMatchScanResult(BaseModel):
    """The source match of one scan."""

    model_config = ConfigDict(from_attributes=True)

    status: SourceMatchStatus = Field(
        description="`verified`: the match is confirmed. `unverified`: it could not be "
        "confirmed. `withdrawn`: matching was off for this scan, and an earlier match had "
        "left evidence."
    )
    reason: SourceMatchReason | None = Field(
        description="Why the match is not confirmed. Null when it is."
    )
    included_count: int | None = Field(
        description="Libraries the match added to the SBOM. Null unless confirmed."
    )
    review_count: int | None = Field(
        description="Identified items a person can review. Null when there is no review."
    )
    evidence_state: Literal["active", "release_pending", "released"] | None = Field(
        description="State of `libraries`. `active`: the scan is judged on them. "
        "`release_pending`: the same, and matching is off now, so a group administrator can "
        "release them. `released`: the scan is not judged on them any more. Null without any "
        "evidence."
    )
    evidence_ref: str | None = Field(
        description="The branch the evidence is from. Null for the default branch, for a "
        "confirmed match and without evidence."
    )
    evidence_scan_id: uuid.UUID | None = Field(
        description="The last scan whose match was confirmed, when this one's is not."
    )
    evidence_scan_created_at: datetime | None
    library_count: int = Field(ge=0)
    libraries: list[SourceMatchLibrary] = Field(
        description=f"The first {MAX_LISTED} libraries of earlier matches the scan is judged "
        "on: all of the evidence when this match is not confirmed, and otherwise those it "
        "found again and did not count."
    )
    left_out_count: int = Field(ge=0)
    left_out: list[SourceMatchLeftOut] = Field(description=f"The first {MAX_LISTED}.")
    differs_count: int = Field(ge=0)
    differs: list[SourceMatchDiffers] = Field(description=f"The first {MAX_LISTED}.")
    host: str | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
        description="Host of the service that was asked. Present for a super admin only.",
    )


class SourceMatchBranchEvidence(BaseModel):
    """What the last confirmed match of one branch left."""

    model_config = ConfigDict(from_attributes=True)

    ref: str | None = Field(description="Null for a default branch whose name is not known.")
    origin: SourceMatchOrigin
    state: Literal["active", "release_pending"]
    scan_id: uuid.UUID = Field(description="It may have been deleted since.")
    scan_created_at: datetime
    library_count: int = Field(ge=0)


class ProjectSourceMatch(BaseModel):
    """Source match of a project, as of one succeeded scan."""

    model_config = ConfigDict(from_attributes=True)

    scan_id: uuid.UUID | None = Field(
        description="The scan `result` is of. Null when no scan has succeeded."
    )
    result: SourceMatchScanResult | None = Field(
        description="Null when that scan was not matched and is judged on no earlier match."
    )
    release_pending: bool = Field(
        description="Matching is off for the project now, and `evidence` waits to be released."
    )
    evidence_count: int = Field(ge=0)
    evidence: list[SourceMatchBranchEvidence] = Field(
        description=f"The project's evidence now, whatever `scan_id` is: the {MAX_EVIDENCE_ROWS} "
        "newest branches."
    )


__all__ = [
    "MAX_EVIDENCE_ROWS",
    "MAX_LISTED",
    "ProjectSourceMatch",
    "SourceMatchBranchEvidence",
    "SourceMatchDiffers",
    "SourceMatchLeftOut",
    "SourceMatchLibrary",
    "SourceMatchScanResult",
]
