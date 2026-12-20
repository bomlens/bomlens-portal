# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
A ``pending`` commit status the portal owes a pipeline (stage 4, unit 4-14,
G5-5).

A code host merges a change when every status it shows has passed, and the
portal's status appears only once the CI job asks for a verdict. A pipeline
whose job was removed, or skipped by its rules, never asks, so the change
merges as if the portal had passed it. The Pipeline Hook of a token host
and the ``pull_request`` event of an app installation therefore put a
``pending`` status under the project's name on the commit as soon as the
pipeline or the change starts; only a verdict replaces it.

One row per ``(project, commit, status name, pipeline)``: a second event for
the same pipeline finds the row and posts nothing (one pending per head).
GitHub has no pipeline, so ``pipeline_id`` is NULL there and the unique
index reads it as 0.

* ``delivery_state``: ``queued`` until a worker tried it; ``posted`` when
  the host accepted the pending; ``skipped`` when nothing was posted on
  purpose (a verdict of ours is already there, or our status is already on
  the host); ``failed`` or ``unknown`` when the post did not go through or
  its outcome is not known. The guard beat
  (``tasks.commit_status_guard``) tries ``queued``, ``failed`` and
  ``unknown`` rows again.
* ``poster_user_id``: the host account the pending was posted as, which
  forgery detection compares with.
* ``authorship_checked_at``: when forgery detection last read the statuses
  of this pipeline; the beat takes the rows read longest ago first.

Rows are written and updated with Core statements by
``services.commit_status_guard`` (bookkeeping, not decisions: a forgery it
finds is written to the audit log explicitly). They go with their project.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base
from .gate_verdict import STATUS_NAME_MAX_LENGTH, STATUS_NAME_PATTERN
from .scan import COMMIT_SHA_PATTERN
from .security_check_vocab import sql_in_list

UUID_PK = UUID(as_uuid=True)
GEN_UUID = text("gen_random_uuid()")
NOW = text("now()")

#: What started the pending. Frozen in migration 0136's CHECK.
PENDING_SOURCES: tuple[str, ...] = ("gitlab_pipeline_hook", "github_pull_request")
#: Where the pending stands. Frozen in migration 0136's CHECK.
PENDING_DELIVERY_STATES: tuple[str, ...] = ("queued", "posted", "skipped", "failed", "unknown")
#: States the guard beat tries again.
PENDING_RETRY_STATES: tuple[str, ...] = ("queued", "failed", "unknown")
#: Why a pending is not ``posted``. Frozen in migration 0136's CHECK.
PENDING_DELIVERY_REASONS: tuple[str, ...] = (
    "verdict_exists",
    "status_on_host",
    "not_enabled",
    "no_connection",
    "host_unauthorized",
    "host_not_found",
    "host_unavailable",
    "host_refused",
    "host_timeout",
    "credential_unavailable",
    "observe_only",
    "name_changed",
    "other_target",
    "status_canceled",
    "verdict_carried",
    "pipeline_mismatch",
)


class CommitStatusPending(Base):
    """One pending status owed to one pipeline of one commit."""

    __tablename__ = "commit_status_pendings"
    __table_args__ = (
        CheckConstraint(
            f"commit_sha ~ '{COMMIT_SHA_PATTERN}'", name="ck_commit_status_pendings_commit_sha"
        ),
        CheckConstraint(
            f"status_name ~ '{STATUS_NAME_PATTERN}'", name="ck_commit_status_pendings_status_name"
        ),
        CheckConstraint(
            "pipeline_id IS NULL OR pipeline_id > 0", name="ck_commit_status_pendings_pipeline_id"
        ),
        CheckConstraint(
            f"source IN {sql_in_list(PENDING_SOURCES)}", name="ck_commit_status_pendings_source"
        ),
        CheckConstraint(
            f"delivery_state IN {sql_in_list(PENDING_DELIVERY_STATES)}",
            name="ck_commit_status_pendings_delivery_state",
        ),
        CheckConstraint(
            "delivery_reason IS NULL OR delivery_reason IN "
            f"{sql_in_list(PENDING_DELIVERY_REASONS)}",
            name="ck_commit_status_pendings_delivery_reason",
        ),
        CheckConstraint(
            "delivery_attempts >= 0", name="ck_commit_status_pendings_delivery_attempts"
        ),
        Index(
            "uq_commit_status_pendings_head",
            "project_id",
            "commit_sha",
            "status_name",
            text("COALESCE(pipeline_id, 0)"),
            unique=True,
        ),
        Index("ix_commit_status_pendings_state", "delivery_state", "attempted_at"),
        Index("ix_commit_status_pendings_created_at", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    commit_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    status_name: Mapped[str] = mapped_column(String(STATUS_NAME_MAX_LENGTH), nullable=False)
    pipeline_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    source: Mapped[str] = mapped_column(String(24), nullable=False)
    delivery_state: Mapped[str] = mapped_column(
        String(16), nullable=False, default="queued", server_default=text("'queued'")
    )
    delivery_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
    delivery_attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    poster_user_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    posted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    attempted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    authorship_checked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW, onupdate=NOW
    )


#: Which receiver a receipt is from. Frozen in migration 0136's CHECK.
HOOK_RECEIPT_SOURCES: tuple[str, ...] = PENDING_SOURCES


class CommitStatusHookReceipt(Base):
    """When a verified pending webhook last reached the portal for a
    project. A host disables a webhook that keeps failing (GitLab after
    four failures in a row), and nothing of ours shows that it stopped;
    this row lets an admin see when the deliveries ended. Upserted with a
    Core statement on each verified delivery; goes with its project."""

    __tablename__ = "commit_status_hook_receipts"
    __table_args__ = (
        CheckConstraint(
            f"source IN {sql_in_list(HOOK_RECEIPT_SOURCES)}",
            name="ck_commit_status_hook_receipts_source",
        ),
    )

    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True
    )
    source: Mapped[str] = mapped_column(String(24), primary_key=True)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )


__all__ = [
    "HOOK_RECEIPT_SOURCES",
    "CommitStatusHookReceipt",
    "PENDING_DELIVERY_REASONS",
    "PENDING_DELIVERY_STATES",
    "PENDING_RETRY_STATES",
    "PENDING_SOURCES",
    "CommitStatusPending",
]
