# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Follow-up scans waiting for a ref to come free (DevSecOps stage 4, unit 4-06).

A push of commit B while a scan pinned to commit A runs on the same ref used to
end as ``skipped_active_scan``, and B never got a verdict. With
``COMMIT_PINNED_SCANS_ENABLED`` on, the delivery leaves one row here instead:
the newest commit for that ref and the scan metadata to replay.
``tasks.scan_followup`` starts the scan once the ref is free. The unique key on
``(project_id, ref)`` is what keeps it to one pending follow-up per ref: a
later delivery replaces the commit rather than adding a second row.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base
from .scan import COMMIT_SHA_PATTERN

UUID_PK = UUID(as_uuid=True)
GEN_UUID = text("gen_random_uuid()")
NOW = text("now()")


class ScanFollowup(Base):
    __tablename__ = "scan_followups"

    id: Mapped[uuid.UUID] = mapped_column(UUID_PK, primary_key=True, server_default=GEN_UUID)
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    #: The normalized ref, as ``scans.ref`` holds it; NULL for the ref-less group.
    ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    #: The commit to scan: the newest a delivery named for this ref.
    commit_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    #: The delivery's scan metadata, replayed as the follow-up scan's own.
    scan_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    #: When the commit was last replaced; a scan of the ref created after
    #: this covers newer code, and the follow-up is dropped.
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )

    __table_args__ = (
        UniqueConstraint(
            "project_id",
            "ref",
            name="uq_scan_followups_project_ref",
            postgresql_nulls_not_distinct=True,
        ),
        CheckConstraint(
            f"commit_sha ~ '{COMMIT_SHA_PATTERN}'", name="ck_scan_followups_commit_sha"
        ),
    )
