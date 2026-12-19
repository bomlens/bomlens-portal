# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The stored build-gate verdict of a commit (stage 4, unit 4-10, G5-2).

A row records what the portal decided for one commit under one status name,
from which evidence, and what it told the code host. Unit 4-11 writes rows
and posts them; unit 4-13 re-evaluates and reposts. Writes go through
``services.gate_verdict_service``.

* ``is_head``: the verdict in force for ``(project_id, commit_sha,
  status_name)``. A partial unique index allows one head; the writer demotes
  the previous head in the transaction that inserts the new one, so the
  history of a commit stays readable as non-head rows.
* ``status_name``: ``bomlens-portal/<project-slug>``, with a short id suffix
  when another project of the same repository already has that name (D4-9).
* ``checks``: the per-gate results (the ``GateCheck`` shape of 4-09) as they
  were when the verdict was decided. They stay when the evidence is gone.
* ``evidence_scan_id`` and ``evidence_run_ids``: the scan and the security
  check runs the verdict stands on. Retention leaves them alone while a head
  verdict inside the repost window names them (revision 1 of the stage 3
  plan: after the window only the JSON is kept).
* ``target_state``: what the host is told: ``success``, ``failure``,
  ``pending`` or ``error``. A verdict whose evidence is gone keeps its state
  (closed: it never becomes success).
* ``delivery_*``: how the status was posted. The connection or credential id
  carries no foreign key, so the verdict keeps naming it after it is removed.
  ``delivery_poster_user_id`` is the host account the status was posted as
  (unit 4-07), which forgery detection (4-14) compares with.
* ``created_by_*``: the user or API key the verdict was asked for by, neither
  for a re-evaluation by the portal.

Rows follow the audit log retention (D4-13): non-head rows older than
``AUDIT_LOG_RETENTION_DAYS`` are removed by ``tasks.gate_verdict_retention``.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    false,
    text,
    true,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base
from .scan import COMMIT_SHA_PATTERN, SHA_SOURCE_VALUES
from .security_check_vocab import sql_in_list

UUID_PK = UUID(as_uuid=True)
GEN_UUID = text("gen_random_uuid()")
NOW = text("now()")
EMPTY_UUID_ARRAY = text("'{}'::uuid[]")

#: The build's answer from its gates (``services.gate_checks.overall_verdict``).
GATE_VERDICT_OVERALL_VALUES: tuple[str, ...] = ("pass", "fail", "pending")
#: Commit status states the portal posts. Frozen in migration 0131's CHECK.
GATE_VERDICT_TARGET_STATES: tuple[str, ...] = ("success", "failure", "pending", "error")
#: How the commit was learnt: a scan's ``sha_source``, or ``caller`` when the
#: CI reported it (an upload gate, D4-1).
GATE_VERDICT_SHA_SOURCES: tuple[str, ...] = (*SHA_SOURCE_VALUES, "caller")
#: Prefix of every status name (D4-9).
STATUS_NAME_PREFIX = "bomlens-portal/"
#: A status name: the prefix and an ASCII slug that starts and ends with a
#: letter or digit.
STATUS_NAME_PATTERN = "^bomlens-portal/[a-z0-9]([a-z0-9._-]*[a-z0-9])?$"
STATUS_NAME_MAX_LENGTH = 255


class GateVerdict(Base):
    """One verdict for one commit and status name."""

    __tablename__ = "gate_verdicts"
    __table_args__ = (
        CheckConstraint(f"commit_sha ~ '{COMMIT_SHA_PATTERN}'", name="ck_gate_verdicts_commit_sha"),
        CheckConstraint(
            f"status_name ~ '{STATUS_NAME_PATTERN}'", name="ck_gate_verdicts_status_name"
        ),
        CheckConstraint(
            f"overall IN {sql_in_list(GATE_VERDICT_OVERALL_VALUES)}",
            name="ck_gate_verdicts_overall",
        ),
        CheckConstraint(
            f"target_state IN {sql_in_list(GATE_VERDICT_TARGET_STATES)}",
            name="ck_gate_verdicts_target_state",
        ),
        CheckConstraint(
            f"sha_source IS NULL OR sha_source IN {sql_in_list(GATE_VERDICT_SHA_SOURCES)}",
            name="ck_gate_verdicts_sha_source",
        ),
        CheckConstraint("jsonb_typeof(checks) = 'array'", name="ck_gate_verdicts_checks_array"),
        CheckConstraint(
            "delivery_posted = (delivery_posted_at IS NOT NULL)",
            name="ck_gate_verdicts_posted_at_when_posted",
        ),
        CheckConstraint("delivery_attempts >= 0", name="ck_gate_verdicts_delivery_attempts"),
        CheckConstraint(
            "delivery_response_code IS NULL OR delivery_response_code BETWEEN 100 AND 599",
            name="ck_gate_verdicts_delivery_response_code",
        ),
        CheckConstraint(
            "delivery_connection_id IS NULL OR delivery_app_credential_id IS NULL",
            name="ck_gate_verdicts_one_delivery_credential",
        ),
        CheckConstraint(
            "created_by_user_id IS NULL OR created_by_api_key_id IS NULL",
            name="ck_gate_verdicts_one_creator",
        ),
        Index(
            "uq_gate_verdicts_head",
            "project_id",
            "commit_sha",
            "status_name",
            unique=True,
            postgresql_where=text("is_head"),
        ),
        Index("ix_gate_verdicts_project_created_at", "project_id", "created_at"),
        Index("ix_gate_verdicts_evidence_scan_id", "evidence_scan_id"),
        Index(
            "ix_gate_verdicts_not_head_created_at",
            "created_at",
            postgresql_where=text("NOT is_head"),
        ),
        Index("ix_gate_verdicts_created_by_user_id", "created_by_user_id"),
        Index("ix_gate_verdicts_created_by_api_key_id", "created_by_api_key_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    commit_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    status_name: Mapped[str] = mapped_column(String(STATUS_NAME_MAX_LENGTH), nullable=False)
    is_head: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )
    checks: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    overall: Mapped[str] = mapped_column(String(16), nullable=False)
    target_state: Mapped[str] = mapped_column(String(16), nullable=False)
    evidence_scan_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    evidence_run_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID_PK), nullable=False, default=list, server_default=EMPTY_UUID_ARRAY
    )
    sha_source: Mapped[str | None] = mapped_column(String(16), nullable=True)
    exception_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID_PK), nullable=False, default=list, server_default=EMPTY_UUID_ARRAY
    )
    delivery_connection_id: Mapped[uuid.UUID | None] = mapped_column(UUID_PK, nullable=True)
    delivery_app_credential_id: Mapped[uuid.UUID | None] = mapped_column(UUID_PK, nullable=True)
    delivery_posted: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    delivery_posted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    delivery_response_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    delivery_attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    delivery_poster_user_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_by_api_key_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("api_keys.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW, onupdate=NOW
    )


__all__ = [
    "GATE_VERDICT_OVERALL_VALUES",
    "GATE_VERDICT_SHA_SOURCES",
    "GATE_VERDICT_TARGET_STATES",
    "STATUS_NAME_MAX_LENGTH",
    "STATUS_NAME_PATTERN",
    "STATUS_NAME_PREFIX",
    "GateVerdict",
]
