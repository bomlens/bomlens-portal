# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a source match said about a scan, and what is kept from it.

* ``source_match_results``: one row per scan that was matched, or that should
  have been. Whether the match could be confirmed, and for a scan where it
  could not, a copy of the evidence it is judged on instead.
* ``source_match_evidence``: one row per project, ref and origin, the components
  of the last scan whose match was confirmed. It has no foreign key to that scan,
  so it outlives it.
* ``source_match_reviews``: the engine files a person's review starts from. The
  files are in the workspace (:mod:`services.source_match_files`).

The worker writes all three (:mod:`services.source_match`). A scan without a
source match has no row in any of them.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Final

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base
from .security_check_vocab import sql_in_list

UUID_PK = UUID(as_uuid=True)
GEN_UUID = text("gen_random_uuid()")
NOW = text("now()")

MATCH_VERIFIED: Final = "verified"
MATCH_UNVERIFIED: Final = "unverified"
#: Matching is off for the project and evidence of an earlier match is left.
MATCH_WITHDRAWN: Final = "withdrawn"
SOURCE_MATCH_STATUSES: tuple[str, ...] = (MATCH_VERIFIED, MATCH_UNVERIFIED, MATCH_WITHDRAWN)

REASON_MERGE_FAILED: Final = "merge_failed"
REASON_EVIDENCE_TOO_LARGE: Final = "evidence_too_large"
#: Why a match could not be confirmed.
UNVERIFIED_REASONS: tuple[str, ...] = (
    "service_unavailable",
    REASON_MERGE_FAILED,
    "no_result",
    "precheck_failed",
    "paused_after_failures",
    "timed_out",
    "carry_failed",
    REASON_EVIDENCE_TOO_LARGE,
    # The scan had too little time left to match, which says nothing of the service.
    "no_time_left",
)
#: Why a scan of a project with evidence was not matched.
WITHDRAWN_REASONS: tuple[str, ...] = (
    "project_disabled",
    "registration_disabled",
    "registration_deleted",
)

EVIDENCE_ACTIVE: Final = "active"
#: Matching was turned off and nobody has released the evidence yet.
EVIDENCE_RELEASE_PENDING: Final = "release_pending"
#: Only in the copy a scan was given (``source_match_results.evidence``): what it
#: was copied from has been released, and the scan is not judged on it any more.
EVIDENCE_RELEASED: Final = "released"
EVIDENCE_STATES: tuple[str, ...] = (EVIDENCE_ACTIVE, EVIDENCE_RELEASE_PENDING)

#: What ``scans.ref`` stands for on a scan. The same value, or none, can name
#: different sources, which must not take each other's place.
#: The branch of that name, or the default branch for a scan that asked for none.
ORIGIN_BRANCH: Final = "branch"
#: A tag, a pull or merge request, or another ``refs/`` path.
ORIGIN_OTHER_REF: Final = "other_ref"
#: An uploaded archive, whatever ref it names.
ORIGIN_UPLOAD: Final = "upload"
#: The ref could not be fetched and another one was scanned.
ORIGIN_FALLBACK: Final = "fallback"
#: A ref was asked for that ``scans.ref`` cannot hold (``한국어``, ``fix#1``). The
#: rows here have it as it was asked for, or no ref when git has no such name.
ORIGIN_UNREADABLE: Final = "unreadable"
SCAN_ORIGINS: tuple[str, ...] = (
    ORIGIN_BRANCH,
    ORIGIN_OTHER_REF,
    ORIGIN_UPLOAD,
    ORIGIN_FALLBACK,
    ORIGIN_UNREADABLE,
)


class SourceMatchResult(Base):
    __tablename__ = "source_match_results"

    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    #: NULL for a confirmed match, one of the two reason lists otherwise.
    reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: The registration the scan was matched under.
    generation: Mapped[int] = mapped_column(Integer, nullable=False)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    #: Components the match put into the SBOM. NULL unless confirmed.
    included_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    #: Items to review. NULL when there is nothing to review them with.
    review_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    #: ``{"components": [...]}`` of a confirmed match until the scan succeeds,
    #: when it moves to ``source_match_evidence``. For any other status, the
    #: copy the scan is judged on, taken when it succeeded; NULL without one.
    #: Either way with ``left_out``, the libraries the match recognised and the
    #: engine kept out for having the name of a declared package, and ``differs``,
    #: those declared with other licences than the match gives, if there are any.
    #: A confirmed match also has ``carried``: the evidence it kept from before
    #: for being one of either, in full.
    evidence: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB(none_as_null=True),  # type: ignore[no-untyped-call]
        nullable=True,
    )
    #: Of the earlier evidence in ``evidence`` that the scan is judged on
    #: (``services.source_match.copied``), written with it: it can be 2 MiB, and a
    #: project is asked about all its scans at once. NULL without any.
    copy_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    copy_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    #: Somebody released it, and the scan is not judged on it any more.
    copy_released: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )

    __table_args__ = (
        CheckConstraint(
            "(copy_sha256 IS NULL AND copy_count IS NULL AND NOT copy_released) OR"
            " (copy_sha256 IS NOT NULL AND copy_count IS NOT NULL AND copy_count > 0)",
            name="ck_source_match_results_copy",
        ),
        CheckConstraint(
            f"status IN {sql_in_list(SOURCE_MATCH_STATUSES)}",
            name="ck_source_match_results_status",
        ),
        # A NULL reason makes ``IN`` unknown, which a CHECK lets through.
        CheckConstraint(
            "(status = 'verified' AND reason IS NULL)"
            " OR (status = 'unverified' AND reason IS NOT NULL"
            f" AND reason IN {sql_in_list(UNVERIFIED_REASONS)})"
            " OR (status = 'withdrawn' AND reason IS NOT NULL"
            f" AND reason IN {sql_in_list(WITHDRAWN_REASONS)})",
            name="ck_source_match_results_reason",
        ),
    )


class SourceMatchEvidence(Base):
    __tablename__ = "source_match_evidence"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    #: ``services.source_match.evidence_key``. Without a ref: the default branch's,
    #: whatever its name, and for another origin scans that asked for none.
    ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    origin: Mapped[str] = mapped_column(String(16), nullable=False)
    #: ``[{"purl", "name", "version", "licenses", "critical_cves"}]``: every
    #: component, not only the blocking ones, so a stricter policy still sees them.
    components: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    #: The scan it came from. No foreign key: the scan may be gone.
    scan_id: Mapped[uuid.UUID] = mapped_column(UUID_PK, nullable=False)
    #: When that scan was created. An older scan that ends later changes nothing.
    scan_created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    generation: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'active'")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )

    __table_args__ = (
        CheckConstraint(
            f"state IN {sql_in_list(EVIDENCE_STATES)}", name="ck_source_match_evidence_state"
        ),
        CheckConstraint(
            f"origin IN {sql_in_list(SCAN_ORIGINS)}", name="ck_source_match_evidence_origin"
        ),
        Index(
            "uq_source_match_evidence_project_ref_origin",
            "project_id",
            "ref",
            "origin",
            unique=True,
            postgresql_nulls_not_distinct=True,
        ),
        Index("ix_source_match_evidence_scan_id", "scan_id"),
    )


class SourceMatchReview(Base):
    __tablename__ = "source_match_reviews"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    #: As in ``source_match_evidence``: one origin's review does not replace another's.
    origin: Mapped[str] = mapped_column(String(16), nullable=False)
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    engine_version: Mapped[str | None] = mapped_column(String(200), nullable=True)
    #: ``{file name: {"role", "sha256", "bytes"}}``.
    files: Mapped[dict[str, dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    total_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    #: When the files may go. NULL for the latest review of its ref and origin.
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    files_deleted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        CheckConstraint(
            f"origin IN {sql_in_list(SCAN_ORIGINS)}", name="ck_source_match_reviews_origin"
        ),
        Index("uq_source_match_reviews_scan_id", "scan_id", unique=True),
        Index("ix_source_match_reviews_project_ref", "project_id", "ref"),
        Index(
            "ix_source_match_reviews_with_files",
            "expires_at",
            postgresql_where=text("files_deleted_at IS NULL"),
        ),
    )


__all__ = [
    "EVIDENCE_ACTIVE",
    "EVIDENCE_RELEASE_PENDING",
    "EVIDENCE_STATES",
    "MATCH_UNVERIFIED",
    "MATCH_VERIFIED",
    "MATCH_WITHDRAWN",
    "ORIGIN_BRANCH",
    "ORIGIN_FALLBACK",
    "ORIGIN_OTHER_REF",
    "ORIGIN_UNREADABLE",
    "ORIGIN_UPLOAD",
    "REASON_EVIDENCE_TOO_LARGE",
    "SCAN_ORIGINS",
    "SOURCE_MATCH_STATUSES",
    "UNVERIFIED_REASONS",
    "WITHDRAWN_REASONS",
    "SourceMatchEvidence",
    "SourceMatchResult",
    "SourceMatchReview",
]
