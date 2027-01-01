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
* ``source_match_items``: what there is to decide in a review, one row per item
  (:mod:`services.source_match_items`). They go with the review's files.
* ``source_match_decisions``: what people decided about the items of a ref and
  origin. Only added to (:mod:`services.source_match_decisions`).
* ``source_match_bundles``: decisions that are previewed, approved and applied
  together. Nothing confirms one yet.

The worker writes the first four. A scan without a source match has no row in
any of them.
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
    Text,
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

#: One library's files, or one file that several libraries claim.
ITEM_GROUP: Final = "group"
ITEM_CONTEST: Final = "contest"
ITEM_KINDS: tuple[str, ...] = (ITEM_GROUP, ITEM_CONTEST)
#: Whether the engine wants a person to decide, put it into the SBOM by itself,
#: or only mentions it.
TIER_DECIDE: Final = "decide"
ITEM_TIERS: tuple[str, ...] = (TIER_DECIDE, "auto", "reference")
STATE_RECHECK: Final = "recheck"
STATE_DECIDED: Final = "decided"
#: Where an item starts in a review: its tier, or what became of a decision that
#: was made before about it.
ITEM_FIRST_STATES: tuple[str, ...] = (
    TIER_DECIDE,
    STATE_RECHECK,
    STATE_DECIDED,
    "auto",
    "reference",
)

BLOCKED_NO_KEY: Final = "no_key"
BLOCKED_FILE_TOO_LARGE: Final = "file_too_large"
BLOCKED_PARTIAL: Final = "partial"
BLOCKED_CANDIDATES_DIFFER: Final = "candidates_differ"
#: Why nobody can decide about an item: a file that cannot be told from another,
#: or one decision that would mean different libraries for different files.
ITEM_BLOCKS: tuple[str, ...] = (
    BLOCKED_NO_KEY,
    BLOCKED_FILE_TOO_LARGE,
    BLOCKED_PARTIAL,
    BLOCKED_CANDIDATES_DIFFER,
)

REVIEW_TOO_LARGE: Final = "too_large"
REVIEW_UNREADABLE: Final = "unreadable"
REVIEW_AMBIGUOUS: Final = "ambiguous"
#: Why a review has no items. Nothing of it is cut to make it fit.
REVIEW_PROBLEMS: tuple[str, ...] = (REVIEW_TOO_LARGE, REVIEW_UNREADABLE, REVIEW_AMBIGUOUS)

DECISION_OURS: Final = "ours"
DECISION_COINCIDENCE: Final = "coincidence"
DECISION_DECLARED: Final = "declared"
#: It is that library, whatever the engine lists.
DECISION_ADD: Final = "add"
#: It is that library in another version.
DECISION_VERSION: Final = "version"
#: Which of the libraries that claim a file it came from.
DECISION_ORIGIN: Final = "origin"
#: Takes back the decision before it.
DECISION_LATER: Final = "later"
#: The engine's words.
SOURCE_MATCH_DECISIONS: tuple[str, ...] = (
    DECISION_OURS,
    DECISION_COINCIDENCE,
    DECISION_DECLARED,
    DECISION_ADD,
    DECISION_VERSION,
    DECISION_ORIGIN,
    DECISION_LATER,
)

BUNDLE_QUEUED: Final = "queued"
BUNDLE_COMPUTING: Final = "computing"
BUNDLE_READY: Final = "ready"
BUNDLE_PENDING_APPROVAL: Final = "pending_approval"
BUNDLE_EFFECTIVE: Final = "effective"
BUNDLE_SUPERSEDED: Final = "superseded"
BUNDLE_REJECTED: Final = "rejected"
BUNDLE_CANCELLED: Final = "cancelled"
BUNDLE_EXPIRED: Final = "expired"
BUNDLE_FAILED: Final = "failed"
#: Somebody can still confirm or approve it, for which the review's files are kept.
OPEN_BUNDLE_STATES: tuple[str, ...] = (
    BUNDLE_QUEUED,
    BUNDLE_COMPUTING,
    BUNDLE_READY,
    BUNDLE_PENDING_APPROVAL,
)
BUNDLE_STATES: tuple[str, ...] = (
    *OPEN_BUNDLE_STATES,
    BUNDLE_EFFECTIVE,
    BUNDLE_SUPERSEDED,
    BUNDLE_REJECTED,
    BUNDLE_CANCELLED,
    BUNDLE_EXPIRED,
    BUNDLE_FAILED,
)

#: What became of the decisions in a scan.
OUTCOME_NONE: Final = "none"
OUTCOME_APPLIED: Final = "applied"
#: What disappeared goes beyond what was confirmed. The scan has no decision.
OUTCOME_HELD: Final = "held"
#: They could not be worked out. The scan has no decision either.
OUTCOME_FAILED: Final = "failed"
REVIEW_OUTCOMES: tuple[str, ...] = (
    OUTCOME_NONE,
    OUTCOME_APPLIED,
    OUTCOME_HELD,
    OUTCOME_FAILED,
)


def _json(*, nullable: bool = False) -> Any:
    return mapped_column(
        JSONB(none_as_null=True),  # type: ignore[no-untyped-call]
        nullable=nullable,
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
    #: for being one of either, in full. ``excluded`` are the libraries decisions
    #: took out, of the scan itself or in a copy, where ``borrowed`` says that what
    #: was allowed for them does not count for this scan.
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
    #: The decisions the scan was stored with, and what became of them.
    bundle_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("source_match_bundles.id", ondelete="SET NULL"), nullable=True
    )
    review_outcome: Mapped[str] = mapped_column(
        String(16), nullable=False, default="none", server_default=text("'none'")
    )
    #: Items to look at again, and what went beyond the approval.
    review_detail: Mapped[dict[str, Any] | None] = _json(nullable=True)

    __table_args__ = (
        CheckConstraint(
            f"review_outcome IN {sql_in_list(REVIEW_OUTCOMES)}",
            name="ck_source_match_results_review_outcome",
        ),
        Index("ix_source_match_results_bundle_id", "bundle_id"),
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
    #: What decisions took out, beside ``components`` and not in it: an older
    #: release does not know the mark and would block on it again.
    excluded: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    #: The scan ``excluded`` is of. An older release replaces the rest of the row
    #: only, so the list counts while this is ``scan_id``.
    excluded_scan_id: Mapped[uuid.UUID | None] = mapped_column(UUID_PK, nullable=True)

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


class SourceMatchDeletedRef(Base):
    """When the code host last said that a ref was deleted. What was reviewed in the
    scans up to then is not for a ref made again under the name."""

    __tablename__ = "source_match_deleted_refs"

    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True
    )
    ref: Mapped[str] = mapped_column(String(255), primary_key=True)
    origin: Mapped[str] = mapped_column(String(16), primary_key=True)
    deleted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        CheckConstraint(
            f"origin IN {sql_in_list(SCAN_ORIGINS)}", name="ck_source_match_deleted_refs_origin"
        ),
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
    #: Of the address the scan read (``services.source_match_files.repository_digest``).
    repository_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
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
    #: Why there are no items although there are files. NULL otherwise.
    problem: Mapped[str | None] = mapped_column(String(16), nullable=True)

    __table_args__ = (
        CheckConstraint(
            f"problem IN {sql_in_list(REVIEW_PROBLEMS)}", name="ck_source_match_reviews_problem"
        ),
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


class SourceMatchItem(Base):
    __tablename__ = "source_match_items"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    review_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("source_match_reviews.id", ondelete="CASCADE"), nullable=False
    )
    #: The engine's own (``item_id`` of its review script).
    item_number: Mapped[str] = mapped_column(String(1000), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    key: Mapped[str] = mapped_column(String(1000), nullable=False)
    #: Of a contest, the path of its first file.
    name: Mapped[str] = mapped_column(Text, nullable=False)
    tier: Mapped[str] = mapped_column(String(16), nullable=False)
    reasons: Mapped[list[str]] = _json()
    licenses: Mapped[list[str]] = _json()
    #: Version candidates with the number of files for each.
    versions: Mapped[dict[str, int]] = _json()
    #: ``[{"name_key", "name", "purls", "versions", "licenses"}]``: every library
    #: in the item, one for a group.
    candidates: Mapped[list[dict[str, Any]]] = _json()
    file_count: Mapped[int] = mapped_column(Integer, nullable=False)
    #: ``[{"path", "lines", "rkey", "akey", "url", "name_key"}]``, once for each
    #: library that claims the file.
    files: Mapped[list[dict[str, Any]]] = _json()
    #: One of ``ITEM_BLOCKS`` when nobody can decide about it.
    blocked: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: One of ``ITEM_FIRST_STATES``. NULL: an older release wrote the row.
    first_state: Mapped[str | None] = mapped_column(String(16), nullable=True)

    __table_args__ = (
        CheckConstraint(
            f"first_state IN {sql_in_list(ITEM_FIRST_STATES)}",
            name="ck_source_match_items_first_state",
        ),
        CheckConstraint(f"kind IN {sql_in_list(ITEM_KINDS)}", name="ck_source_match_items_kind"),
        CheckConstraint(f"tier IN {sql_in_list(ITEM_TIERS)}", name="ck_source_match_items_tier"),
        CheckConstraint(
            f"blocked IN {sql_in_list(ITEM_BLOCKS)}", name="ck_source_match_items_blocked"
        ),
        Index("uq_source_match_items_review_number", "review_id", "item_number", unique=True),
    )


class SourceMatchDecision(Base):
    """One decision. A trigger refuses to change a row; the person and the review
    can only be taken off it."""

    __tablename__ = "source_match_decisions"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    origin: Mapped[str] = mapped_column(String(16), nullable=False)
    #: The registration's. Its decisions are not used under another one.
    generation: Mapped[int] = mapped_column(Integer, nullable=False)
    #: From 1 on, for each project, ref, origin and generation. The last decision
    #: about an item counts.
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    review_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("source_match_reviews.id", ondelete="SET NULL"), nullable=True
    )
    item_number: Mapped[str] = mapped_column(String(1000), nullable=False)
    item_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    #: A copy: the item goes with the review's files.
    item_name: Mapped[str] = mapped_column(Text, nullable=False)
    decision: Mapped[str] = mapped_column(String(16), nullable=False)
    #: The engine writes it into the SBOM.
    reason: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    version: Mapped[str | None] = mapped_column(String(200), nullable=True)
    declared_as: Mapped[str | None] = mapped_column(String(500), nullable=True)
    choice: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    #: ``[[rkey, akey]]`` of the item's files, sorted, with every copy.
    files: Mapped[list[list[str]]] = _json()
    #: What else has to be as it was (``services.source_match_decisions``).
    premises: Mapped[dict[str, Any]] = _json()
    decided_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )

    __table_args__ = (
        CheckConstraint(
            f"origin IN {sql_in_list(SCAN_ORIGINS)}", name="ck_source_match_decisions_origin"
        ),
        CheckConstraint(
            f"item_kind IN {sql_in_list(ITEM_KINDS)}", name="ck_source_match_decisions_kind"
        ),
        CheckConstraint(
            f"decision IN {sql_in_list(SOURCE_MATCH_DECISIONS)}",
            name="ck_source_match_decisions_decision",
        ),
        CheckConstraint("sequence > 0", name="ck_source_match_decisions_sequence"),
        Index(
            "uq_source_match_decisions_sequence",
            "project_id",
            "ref",
            "origin",
            "generation",
            "sequence",
            unique=True,
            postgresql_nulls_not_distinct=True,
        ),
        Index("ix_source_match_decisions_review_id", "review_id"),
        Index("ix_source_match_decisions_decided_by_user_id", "decided_by_user_id"),
    )


class SourceMatchBundle(Base):
    __tablename__ = "source_match_bundles"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    origin: Mapped[str] = mapped_column(String(16), nullable=False)
    generation: Mapped[int] = mapped_column(Integer, nullable=False)
    #: The last decision that is in it.
    last_sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    review_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("source_match_reviews.id", ondelete="SET NULL"), nullable=True
    )
    #: Of the review's input files, by name.
    input_sha256: Mapped[dict[str, str]] = _json()
    #: The decisions as the engine reads them, and what each depends on.
    document: Mapped[list[dict[str, Any]]] = _json()
    premises: Mapped[dict[str, Any]] = _json()
    #: Of the two together, as JSON with sorted keys and no white space: JSONB
    #: does not keep the order of keys.
    pinned_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    #: What was effective when it was computed.
    base_bundle_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("source_match_bundles.id", ondelete="SET NULL"), nullable=True
    )
    #: The libraries without any decision, with those of the base, and with these.
    before_libraries: Mapped[list[dict[str, Any]] | None] = _json(nullable=True)
    base_libraries: Mapped[list[dict[str, Any]] | None] = _json(nullable=True)
    after_libraries: Mapped[list[dict[str, Any]] | None] = _json(nullable=True)
    #: What stops being held against the project, and what starts to be.
    allowed: Mapped[list[dict[str, Any]] | None] = _json(nullable=True)
    newly_blocking: Mapped[list[dict[str, Any]] | None] = _json(nullable=True)
    #: The decisions that do not hold for the review, and why. They are not applied.
    recheck: Mapped[list[dict[str, Any]] | None] = _json(nullable=True)
    #: The organization's settings when it was confirmed.
    approval_settings: Mapped[dict[str, Any] | None] = _json(nullable=True)
    approved: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    state: Mapped[str] = mapped_column(
        String(16), nullable=False, default=BUNDLE_QUEUED, server_default=text("'queued'")
    )
    failure_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: One more for each start. A run that ends late has an old one.
    attempt: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    queued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    change_request_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("change_requests.id", ondelete="SET NULL"), nullable=True
    )
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: A preview nobody confirmed ends then.
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(
            f"origin IN {sql_in_list(SCAN_ORIGINS)}", name="ck_source_match_bundles_origin"
        ),
        CheckConstraint(
            f"state IN {sql_in_list(BUNDLE_STATES)}", name="ck_source_match_bundles_state"
        ),
        CheckConstraint(
            "last_sequence > 0 AND attempt >= 0", name="ck_source_match_bundles_numbers"
        ),
        CheckConstraint(
            "state <> 'ready' OR expires_at IS NOT NULL", name="ck_source_match_bundles_ready"
        ),
        # A bundle can end in the other states without ever being computed.
        CheckConstraint(
            "state NOT IN ('ready', 'pending_approval', 'effective')"
            " OR (before_libraries IS NOT NULL AND base_libraries IS NOT NULL"
            " AND after_libraries IS NOT NULL AND allowed IS NOT NULL"
            " AND newly_blocking IS NOT NULL AND recheck IS NOT NULL)",
            name="ck_source_match_bundles_computed",
        ),
        CheckConstraint(
            "state <> 'effective' OR approval_settings IS NOT NULL",
            name="ck_source_match_bundles_confirmed",
        ),
        *(
            Index(
                f"uq_source_match_bundles_one_{state}",
                "project_id",
                "ref",
                "origin",
                "generation",
                unique=True,
                postgresql_nulls_not_distinct=True,
                postgresql_where=text(f"state = '{state}'"),
            )
            for state in (BUNDLE_EFFECTIVE, BUNDLE_PENDING_APPROVAL)
        ),
        Index("ix_source_match_bundles_project_ref", "project_id", "ref"),
        Index("ix_source_match_bundles_review_id", "review_id"),
        Index("ix_source_match_bundles_base_bundle_id", "base_bundle_id"),
        Index("ix_source_match_bundles_requested_by_user_id", "requested_by_user_id"),
        Index("ix_source_match_bundles_change_request_id", "change_request_id"),
    )


__all__ = [
    "BLOCKED_CANDIDATES_DIFFER",
    "BLOCKED_FILE_TOO_LARGE",
    "BLOCKED_NO_KEY",
    "BLOCKED_PARTIAL",
    "BUNDLE_CANCELLED",
    "BUNDLE_COMPUTING",
    "BUNDLE_EFFECTIVE",
    "BUNDLE_EXPIRED",
    "BUNDLE_FAILED",
    "BUNDLE_PENDING_APPROVAL",
    "BUNDLE_QUEUED",
    "BUNDLE_READY",
    "BUNDLE_REJECTED",
    "BUNDLE_STATES",
    "BUNDLE_SUPERSEDED",
    "DECISION_ADD",
    "DECISION_COINCIDENCE",
    "DECISION_DECLARED",
    "DECISION_LATER",
    "DECISION_ORIGIN",
    "DECISION_OURS",
    "DECISION_VERSION",
    "EVIDENCE_ACTIVE",
    "EVIDENCE_RELEASED",
    "EVIDENCE_RELEASE_PENDING",
    "EVIDENCE_STATES",
    "ITEM_BLOCKS",
    "ITEM_FIRST_STATES",
    "ITEM_CONTEST",
    "ITEM_GROUP",
    "ITEM_KINDS",
    "ITEM_TIERS",
    "MATCH_UNVERIFIED",
    "MATCH_VERIFIED",
    "MATCH_WITHDRAWN",
    "OPEN_BUNDLE_STATES",
    "OUTCOME_APPLIED",
    "OUTCOME_FAILED",
    "OUTCOME_HELD",
    "OUTCOME_NONE",
    "ORIGIN_BRANCH",
    "ORIGIN_FALLBACK",
    "ORIGIN_OTHER_REF",
    "ORIGIN_UNREADABLE",
    "ORIGIN_UPLOAD",
    "REASON_EVIDENCE_TOO_LARGE",
    "REVIEW_AMBIGUOUS",
    "REVIEW_OUTCOMES",
    "REVIEW_PROBLEMS",
    "REVIEW_TOO_LARGE",
    "REVIEW_UNREADABLE",
    "SCAN_ORIGINS",
    "SOURCE_MATCH_DECISIONS",
    "SOURCE_MATCH_STATUSES",
    "STATE_DECIDED",
    "STATE_RECHECK",
    "TIER_DECIDE",
    "UNVERIFIED_REASONS",
    "WITHDRAWN_REASONS",
    "SourceMatchBundle",
    "SourceMatchDecision",
    "SourceMatchDeletedRef",
    "SourceMatchEvidence",
    "SourceMatchItem",
    "SourceMatchResult",
    "SourceMatchReview",
]
