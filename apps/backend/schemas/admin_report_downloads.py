# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Schemas of the organization-wide download history
(``/v1/admin/report-downloads``).

``client_ip`` and ``user_agent`` are not here: they are personal data, the
project's own history list leaves them out as well, and the anonymisation
command clears them.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

#: Every value of ``report_type_enum``; a test holds it to the model's list.
AdminReportType = Literal["notice", "sbom", "vuln_pdf", "vex_export", "vuln_xlsx"]


class AdminDownloadUser(BaseModel):
    id: uuid.UUID
    email: str


class AdminDownloadRef(BaseModel):
    id: uuid.UUID
    name: str


class AdminReportDownload(BaseModel):
    id: uuid.UUID
    created_at: datetime
    user: AdminDownloadUser | None = Field(
        default=None, description="NULL when the user's row was deleted."
    )
    project: AdminDownloadRef
    team: AdminDownloadRef
    scan_id: uuid.UUID | None = None
    report_type: AdminReportType
    format: str
    size_bytes: int | None = None


class AdminReportDownloadPage(BaseModel):
    items: list[AdminReportDownload]
    has_more: bool
    next_cursor: str | None


__all__ = [
    "AdminDownloadRef",
    "AdminDownloadUser",
    "AdminReportDownload",
    "AdminReportDownloadPage",
    "AdminReportType",
]
