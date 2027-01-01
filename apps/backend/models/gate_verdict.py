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
* ``status_name``: ``bomlens-portal/<project-slug>``, with an id suffix when
  another project of the same repository already has that name (D4-9). The
  name a project posts under is reserved in ``gate_verdict_status_names``.
* ``checks``: the per-gate results (the ``GateCheck`` shape of 4-09) as they
  were when the verdict was decided. They stay when the evidence is gone and
  keep every scan and run id they named.
* ``evidence_scan_id`` and ``evidence_run_ids``: the scan and the security
  check runs of the project the verdict stands on, as they existed when it
  was written (a scan or run already gone is not stored here). Retention
  leaves them alone while a head verdict inside the repost window names them
  (revision 1 of the stage 3 plan: after the window only the JSON is kept).
* ``ref`` and ``asked_refs``: a commit has one status, and can be asked for as
  several refs. ``asked_refs`` names each of them (null for a request without a
  ref) with the scan it was judged on and its status (``state``); ``ref`` is the one
  whose result, the worst of them, the rest of the row holds. ``once`` marks one that
  the next verdict does not take over (``services.gate_verdict_refs``). ``more`` on the
  entry without a ref says that there were more than are kept; the SCA gate does not
  pass then. ``waiting`` on it names refs without a scan that had no room, and
  ``asked_at`` is when the ref last asked.
* ``target_state``: what the host is told: ``success``, ``failure``,
  ``pending`` or ``error``. A verdict whose evidence is gone keeps its state
  (closed: it never becomes success).
* ``delivery_*``: how the status was posted (a head whose state and
  description the host already showed keeps the previous head's). ``delivery_state`` says where
  the status stands on the host (``none``, ``unknown``, ``posted``,
  ``failed``); the pipeline id and description are kept so the newest
  verdict can be posted again unchanged (4-11, 4-13). The connection or credential id
  carries no foreign key, so the verdict keeps naming it after it is removed.
  ``delivery_poster_user_id`` is the host account the status was posted as
  (unit 4-07), which forgery detection (4-14) compares with.
* ``created_by_*``: the user or API key the verdict was asked for by, neither
  for a re-evaluation by the portal.

* ``window_started_at``: when the repost window started, for a head that
  replaced one whose counts alone changed (unit 4-22a); NULL for every other
  verdict, whose window starts at ``created_at``. Read it through
  :meth:`GateVerdict.window_open` and :attr:`GateVerdict.window_start`.

Rows follow the audit log retention (D4-13): rows older than
``AUDIT_LOG_RETENTION_DAYS``, heads among them only once also outside the
repost window, are removed by ``tasks.gate_verdict_retention``.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    ColumnElement,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    and_,
    false,
    or_,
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
#: Where the status stands on the host (migration 0134). ``none``: nothing
#: was sent; ``unknown``: a request was sent and its outcome is not known (a
#: timeout, or the process stopped mid-post), or an earlier post of the same
#: key that is unknown may still land after this one; ``posted``: the host
#: accepted it and no earlier post can land later; ``failed``: the host
#: refused it, or it was not sent because of the host.
GATE_VERDICT_DELIVERY_STATES: tuple[str, ...] = ("none", "unknown", "posted", "failed")
#: Why a verdict is not ``posted`` (``delivery_reason``, the answer's
#: ``reason``). Frozen in migration 0134's CHECK.
GATE_VERDICT_DELIVERY_REASONS: tuple[str, ...] = (
    "no_connection",
    "pipeline_id_required",
    "host_unauthorized",
    "host_not_found",
    "host_unavailable",
    "host_refused",
    "host_timeout",
    "credential_unavailable",
    "earlier_post_unsettled",
)
#: Why the last re-evaluation of a head did not judge it again
#: (``reevaluation_note``, unit 4-22a). Frozen in migration 0137's CHECK.
GATE_VERDICT_REEVALUATION_NOTES: tuple[str, ...] = (
    "scan_commit_changed",
    "scan_appeared",
    "status_name_moved",
)
#: Longest stored description (the hosts' limit).
DELIVERY_DESCRIPTION_MAX_LENGTH = 255
#: Prefix of every status name (D4-9).
STATUS_NAME_PREFIX = "bomlens-portal/"
#: A status name: the prefix and an ASCII slug that starts and ends with a
#: letter or digit.
STATUS_NAME_PATTERN = "^bomlens-portal/[a-z0-9]([a-z0-9._-]*[a-z0-9])?$"
STATUS_NAME_MAX_LENGTH = 255
#: The most refs a commit is judged for, and the most entries of ``asked_refs``:
#: those and one without a ref. Frozen in migration 0163's CHECK.
MAX_ASKED_REFS = 64
MAX_ASKED = MAX_ASKED_REFS + 1
#: Size bounds, also CHECKs in migration 0131.
MAX_CHECKS = 32
MAX_CHECKS_BYTES = 262144
MAX_EVIDENCE_RUN_IDS = 500
MAX_EXCEPTION_IDS = 1000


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
            f"CASE WHEN jsonb_typeof(checks) = 'array' "
            f"THEN jsonb_array_length(checks) <= {MAX_CHECKS} ELSE true END "
            f"AND octet_length(checks::text) <= {MAX_CHECKS_BYTES}",
            name="ck_gate_verdicts_checks_size",
        ),
        CheckConstraint(
            f"cardinality(evidence_run_ids) <= {MAX_EVIDENCE_RUN_IDS} "
            "AND array_position(evidence_run_ids, NULL) IS NULL",
            name="ck_gate_verdicts_evidence_run_ids",
        ),
        CheckConstraint(
            f"cardinality(exception_ids) <= {MAX_EXCEPTION_IDS} "
            "AND array_position(exception_ids, NULL) IS NULL",
            name="ck_gate_verdicts_exception_ids",
        ),
        CheckConstraint(
            "asked_refs IS NULL OR CASE WHEN jsonb_typeof(asked_refs) = 'array' "
            f"THEN jsonb_array_length(asked_refs) BETWEEN 1 AND {MAX_ASKED} ELSE false END",
            name="ck_gate_verdicts_asked_refs",
        ),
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
        CheckConstraint(
            f"delivery_state IN {sql_in_list(GATE_VERDICT_DELIVERY_STATES)}",
            name="ck_gate_verdicts_delivery_state",
        ),
        CheckConstraint(
            "delivery_reason IS NULL OR delivery_reason IN "
            f"{sql_in_list(GATE_VERDICT_DELIVERY_REASONS)}",
            name="ck_gate_verdicts_delivery_reason",
        ),
        CheckConstraint(
            "delivery_state <> 'posted' OR (delivery_posted AND delivery_reason IS NULL)",
            name="ck_gate_verdicts_posted_state",
        ),
        CheckConstraint(
            "delivery_pipeline_id IS NULL OR delivery_pipeline_id > 0",
            name="ck_gate_verdicts_delivery_pipeline_id",
        ),
        CheckConstraint(
            "reevaluation_note IS NULL OR reevaluation_note IN "
            f"{sql_in_list(GATE_VERDICT_REEVALUATION_NOTES)}",
            name="ck_gate_verdicts_reevaluation_note",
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
            "ix_gate_verdicts_asked_refs",
            "asked_refs",
            postgresql_using="gin",
            postgresql_ops={"asked_refs": "jsonb_path_ops"},
            postgresql_where=text("is_head AND asked_refs IS NOT NULL"),
        ),
        Index("ix_gate_verdicts_created_at", "created_at"),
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
    #: The full name of the ref the result is of (``refs/heads/main``): of all the
    #: commit was asked for, the one with the worst result. NULL: that is a request
    #: that named none, or only a bare name.
    ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    #: ``{"ref", "scan_id", …}`` of each ref the commit was asked for, in the order they
    #: first asked. NULL on a verdict judged for ``ref`` alone (before migration 0163).
    asked_refs: Mapped[list[dict[str, Any]] | None] = mapped_column(
        JSONB(none_as_null=True),  # type: ignore[no-untyped-call]
        nullable=True,
    )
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
    delivery_state: Mapped[str] = mapped_column(
        String(16), nullable=False, default="none", server_default=text("'none'")
    )
    delivery_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: The host pipeline the status is attached to (GitLab), kept for a repost.
    delivery_pipeline_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    #: The status text as posted, kept for a repost.
    delivery_description: Mapped[str | None] = mapped_column(
        String(DELIVERY_DESCRIPTION_MAX_LENGTH), nullable=True
    )
    #: When the last post of this verdict was sent.
    delivery_attempted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: When the newest post of this verdict whose outcome is not known (a
    #: request that may have reached the host) was sent. Kept when a later
    #: post of the row succeeds: that request may still land after it.
    delivery_maybe_sent_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: When a re-evaluation (unit 4-13) last found this head's result
    #: unchanged; NULL reads as ``created_at``. The safety net beat takes
    #: the heads with the oldest value first.
    evaluated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: Why the last re-evaluation (unit 4-22a) did not judge this head again
    #: (:data:`GATE_VERDICT_REEVALUATION_NOTES`); NULL when it did, or when
    #: none ran. Stamped with ``evaluated_at``.
    reevaluation_note: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: Start of the repost window when it is not ``created_at`` (written by
    #: ``services.gate_verdict_service.carry_window``, never later than it).
    window_started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: When forgery detection (unit 4-14) last read the host's statuses of
    #: this head; the guard beat takes the heads read longest ago first.
    authorship_checked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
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

    @property
    def window_start(self) -> datetime:
        """When the repost window of this verdict started."""
        return self.window_started_at or self.created_at

    @classmethod
    def window_open(cls, cutoff: datetime) -> ColumnElement[bool]:
        """SQL condition: the window started at or after ``cutoff``. The
        carried start is never later than ``created_at``, so both are asked
        and the indexes on ``created_at`` still serve."""
        return and_(
            cls.created_at >= cutoff,
            or_(cls.window_started_at.is_(None), cls.window_started_at >= cutoff),
        )


class GateVerdictStatusName(Base):
    """The status name one project posts under, unique per repository (D4-9).

    Claimed under an advisory lock on the repository by
    ``services.gate_verdict_service``. A live reservation (``released_at``
    NULL) never changes, so a name the host requires stays put; when the
    project's clone URL moves to another repository it is released (kept as
    history) and the project reserves again there. Goes with its project.
    """

    __tablename__ = "gate_verdict_status_names"
    __table_args__ = (
        Index(
            "uq_gate_verdict_status_names_project_id",
            "project_id",
            unique=True,
            postgresql_where=text("released_at IS NULL"),
        ),
        Index(
            "uq_gate_verdict_status_names_repository_name",
            "repository_key",
            "status_name",
            unique=True,
            postgresql_where=text("released_at IS NULL"),
        ),
        CheckConstraint(
            f"status_name ~ '{STATUS_NAME_PATTERN}'",
            name="ck_gate_verdict_status_names_status_name",
        ),
        CheckConstraint(
            "btrim(repository_key) <> ''", name="ck_gate_verdict_status_names_repository_key"
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    #: ``host/path`` of the project's clone URL
    #: (``services.gate_verdict_service.repository_key``), or
    #: ``project/<id>`` for a project without a repository URL.
    repository_key: Mapped[str] = mapped_column(String(2048), nullable=False)
    status_name: Mapped[str] = mapped_column(String(STATUS_NAME_MAX_LENGTH), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    #: Set when the project's repository changed and it reserved again there.
    released_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


__all__ = [
    "DELIVERY_DESCRIPTION_MAX_LENGTH",
    "GATE_VERDICT_DELIVERY_REASONS",
    "GATE_VERDICT_REEVALUATION_NOTES",
    "GATE_VERDICT_DELIVERY_STATES",
    "GATE_VERDICT_OVERALL_VALUES",
    "GATE_VERDICT_SHA_SOURCES",
    "GATE_VERDICT_TARGET_STATES",
    "MAX_CHECKS",
    "MAX_CHECKS_BYTES",
    "MAX_EVIDENCE_RUN_IDS",
    "MAX_EXCEPTION_IDS",
    "STATUS_NAME_MAX_LENGTH",
    "STATUS_NAME_PATTERN",
    "STATUS_NAME_PREFIX",
    "GateVerdict",
    "GateVerdictStatusName",
]
