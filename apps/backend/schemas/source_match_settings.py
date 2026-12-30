# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The match service of the deployment and a project's use of it, over HTTP."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from schemas.policy_gate import SourceMatchReason
from schemas.source_match import SourceMatchOrigin, SourceMatchStatus

ApplyTo = Literal["selected", "all"]
#: What a connection test can find (``services.source_match_probe``).
ProbeOutcome = Literal[
    "ok",
    "name_not_found",
    "address_refused",
    "unreachable",
    "certificate_error",
    "key_refused",
    "timed_out",
    "redirected",
    "unexpected_answer",
]


class SourceMatchRegistrationOut(BaseModel):
    """The registered service. It has no field for the key."""

    generation: int = Field(description="Goes up when another address is registered.")
    url: str
    host: str
    has_api_key: bool
    secret_name: str | None = Field(description="Kubernetes only.")
    secret_has_key: bool
    enabled: bool
    apply_to: ApplyTo
    agreed_by_user_id: uuid.UUID | None
    agreed_at: datetime
    updated_at: datetime


class NamedProject(BaseModel):
    id: uuid.UUID
    name: str


class ProjectsWithoutBranchOut(BaseModel):
    count: int
    projects: list[NamedProject] = Field(description="The first ones by name.")


class LastSourceMatch(BaseModel):
    """The newest scan with a result under this registration."""

    model_config = ConfigDict(from_attributes=True)

    project_id: uuid.UUID
    project_name: str
    scan_id: uuid.UUID
    at: datetime
    status: SourceMatchStatus
    reason: SourceMatchReason | None


class SourceMatchAdminOut(BaseModel):
    etag: str = Field(
        description="Send it back as `If-Match` on PUT and DELETE. Also in the `ETag` header."
    )
    registration: SourceMatchRegistrationOut | None
    engine_supported: bool = Field(
        description="Whether source scans run on the BomLens engine, the only one that can match."
    )
    uses_kubernetes_secret: bool = Field(
        description="The address and the key are in a Kubernetes Secret that BomLens Portal "
        "cannot read. There is no connection test then."
    )
    paused: bool | None = Field(
        description="Matching is paused after failures. Null when that could not be read."
    )
    projects_without_branch: ProjectsWithoutBranchOut = Field(
        description="Projects left out under `apply_to: all` because no default branch is set."
    )
    projects_matched_without_branch: ProjectsWithoutBranchOut = Field(
        description="Projects where matching was turned on and that have no default branch any "
        "more. They are still matched."
    )
    last_match: LastSourceMatch | None


class SourceMatchRegistrationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(
        max_length=2048,
        description="Address of the match service: scheme, host and port. https only in "
        "production.",
    )
    enabled: bool = True
    apply_to: ApplyTo = Field(
        default="selected",
        description="`selected`: projects that turned it on. `all`: every project with a "
        "default branch, except those that turned it off.",
    )
    api_key: str | None = Field(
        default=None,
        max_length=8192,
        description="Leave it out to keep the stored key; null removes it. Stored encrypted "
        "and never returned. Not on Kubernetes.",
    )
    secret_name: str | None = Field(
        default=None, max_length=1024, description="Kubernetes only, and required there."
    )
    secret_has_key: bool = False
    agreed: bool = Field(
        default=False,
        description="The person has read what is sent and the terms of the service. Needed for "
        "a new address and for a change to `apply_to: all`.",
    )


class SourceMatchDeleted(BaseModel):
    projects_with_evidence: int = Field(
        description="Projects that still have evidence of an earlier match to release."
    )


class SourceMatchProbeOut(BaseModel):
    outcome: ProbeOutcome
    http_status: int | None = Field(description="What the service answered, if it did.")


class ProjectSourceMatchEvidence(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    ref: str | None
    origin: SourceMatchOrigin
    state: Literal["active", "release_pending"]
    scan_id: uuid.UUID
    scan_created_at: datetime
    component_count: int


class ProjectSourceMatchSettings(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    etag: str = Field(description="Send it back as `If-Match` on PUT. Also in the `ETag` header.")
    choice: Literal["enabled", "excluded"] | None = Field(
        description="What was chosen for the project. Null when nobody has chosen."
    )
    active: bool = Field(description="Whether the next source scan is matched.")
    engine_supported: bool
    may_change: bool = Field(
        description="Whether the caller may turn it on and off and release the evidence."
    )
    registration_enabled: bool = Field(
        description="Whether a match service is registered and turned on."
    )
    host: str | None = Field(
        description="Of the service. Only for a group administrator signed in as themselves."
    )
    default_branch: str | None
    fetched_branch: str | None = Field(
        description="The branch the code host last gave a scan that named none."
    )
    confirmed_branch: str | None
    default_branch_changed: bool
    default_branch_differs_from_host: bool
    evidence: list[ProjectSourceMatchEvidence]
    scans_with_a_copy: int = Field(
        description="Finished scans that are judged on a copy of evidence. A release reaches "
        "them too."
    )
    release_request_id: uuid.UUID | None = Field(
        description="The open change request to release the evidence."
    )


class ProjectSourceMatchIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    default_branch: str | None = Field(
        default=None,
        max_length=1024,
        description="Needed to turn it on. Stored as the project's default branch.",
    )
    agreed: bool = Field(
        default=False,
        description="The person has read what is sent to the service. Needed to turn it on.",
    )


class SourceMatchReleaseIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    justification: str = Field(max_length=8000)


class SourceMatchReleaseOut(BaseModel):
    released: int = Field(description="Branches whose evidence was released. 0 with a request.")
    change_request_id: uuid.UUID | None = Field(
        description="Set when a second person has to agree first (202)."
    )
