# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Stage 2a tables around the finding layer (migration 0105).

The resolution model of the DevSecOps posture plan ("해결·재발 판정 모델",
revision 3) and upload contract version 1, sections 4.5 and 5, decide what a
finding's state is. These tables hold what that decision needs and leaves
behind:

* ``security_check_units``: one row per verdict unit
  ``(project_id, check_type, tool_family, scan_target)``. Contract 5.1 says a
  unit comes into being with its first baseline run; until now it was only
  ever computed. The row stores what cannot be recomputed: the previous
  current baseline run (the tool version comparison of spec 6.9 reads it) and
  a retirement, automatic or by a Team Admin.
* ``security_check_judgment_states``: per ``(project_id, check_type)``, the
  key of the judgment lock, whether the first state calculation ran (R1).
* ``security_finding_targets``: a finding's state in one unit. A finding is
  resolved only when it is absent from every active unit it was seen in.
* ``security_finding_holds``: resolutions held for a person (rule listing,
  tool version, sharp drop, retirement, first calculation).
* ``finding_exceptions``: a risk acceptance with scope, approver and expiry.

Delete rules. Holds, exceptions and approvals are evidence of what was
decided, so every FK that points at one of them, or at a finding from an
approval or an exception, is ``RESTRICT``; so are the FKs that keep a hold's
run and a unit's current and previous current run. ``RESTRICT`` is checked
immediately for each deleted row and cannot be deferred. Deleting a project
or an organization still succeeds because the referencing rows are removed
by the cascades of the same statement (pinned by
``tests/integration/test_security_finding_state_schema.py``). The retention
task must leave referenced rows alone (unit 2a-03).

Two triggers (0105) cover what a CHECK cannot: an exception is approved only
by a person other than a known requester, and ``active_exception_id`` names
an exception of the finding's project, gate and tree of groups.

Tenancy. Every table carries ``project_id`` (exceptions: ``project_id`` or
``group_id``) and ``check_type``; composite FKs to the parent's
``(id, project_id, check_type)`` make a mismatched copy impossible, as in
:mod:`models.security_check`.

Nothing writes these tables while ``SECURITY_FINDING_STATES_ENABLED`` is off.
Closed vocabularies live in :mod:`models.security_finding_vocab`.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    PrimaryKeyConstraint,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base
from .security_check_vocab import CHECK_TYPE_VALUES, sql_in_list
from .security_finding_vocab import (
    EXCEPTION_CLOSED_STATUSES,
    EXCEPTION_DECISION_KIND_VALUES,
    EXCEPTION_SCOPE_VALUES,
    EXCEPTION_STATUS_VALUES,
    HOLD_REASON_VALUES,
    HOLD_STATUS_VALUES,
    PACKAGE_CHECK_TYPES,
    SCA_VERDICT_CUTOVER_REFUSALS,
    SCA_VERDICT_FINALIZE_REASONS,
    SCA_VERDICT_LEFT_STATES,
    TARGET_STATE_VALUES,
    UNIT_RETIRED_KIND_VALUES,
)

UUID_PK = UUID(as_uuid=True)
GEN_UUID = text("gen_random_uuid()")
NOW = text("now()")
FALSE = text("false")
ZERO = text("0")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN {sql_in_list(values)}"


def _nullable_in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IS NULL OR {column} IN {sql_in_list(values)}"


def _scoped_fk(
    table: str, name: str, column: str, target: str, ondelete: str
) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        [column, "project_id", "check_type"],
        [f"{target}.id", f"{target}.project_id", f"{target}.check_type"],
        ondelete=ondelete,
        name=f"fk_{table}_{name}",
    )


def _not_null_index(table: str, column: str) -> Index:
    # nosemgrep: avoid-sqlalchemy-text
    return Index(f"ix_{table}_{column}", column, postgresql_where=text(f"{column} IS NOT NULL"))


# ---------------------------------------------------------------------------
# security_check_units
# ---------------------------------------------------------------------------


class SecurityCheckUnit(Base):
    """One verdict unit and the baseline runs its judgment stands on."""

    __tablename__ = "security_check_units"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    check_type: Mapped[str] = mapped_column(String(32), nullable=False)
    #: As on ``security_check_runs``: NULL when the run named no tool family.
    tool_family: Mapped[str | None] = mapped_column(String(128), nullable=True)
    scan_target: Mapped[str] = mapped_column(String(255), nullable=False, server_default=text("''"))
    #: The run with the largest order key used for judgment (contract 5.3).
    current_run_id: Mapped[uuid.UUID | None] = mapped_column(UUID_PK, nullable=True)
    #: The current run before it; spec 6.9 compares tool versions with it.
    previous_current_run_id: Mapped[uuid.UUID | None] = mapped_column(UUID_PK, nullable=True)
    #: Receipt of the latest baseline run, judged or not. Retirement reads it.
    last_baseline_received_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retired_kind: Mapped[str | None] = mapped_column(String(16), nullable=True)
    retired_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    retired_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW, onupdate=NOW
    )

    __table_args__ = (
        _scoped_fk(
            "security_check_units",
            "current_run",
            "current_run_id",
            "security_check_runs",
            "RESTRICT",
        ),
        _scoped_fk(
            "security_check_units",
            "previous_current_run",
            "previous_current_run_id",
            "security_check_runs",
            "RESTRICT",
        ),
        CheckConstraint(
            _in("check_type", CHECK_TYPE_VALUES), name="ck_security_check_units_check_type"
        ),
        CheckConstraint(
            _nullable_in("retired_kind", UNIT_RETIRED_KIND_VALUES),
            name="ck_security_check_units_retired_kind",
        ),
        CheckConstraint(
            "(retired_at IS NULL) = (retired_kind IS NULL) "
            "AND (retired_at IS NOT NULL OR (retired_reason IS NULL "
            "AND retired_by_user_id IS NULL))",
            name="ck_security_check_units_retired_fields",
        ),
        CheckConstraint(
            "retired_kind IS DISTINCT FROM 'manual' "
            "OR (retired_reason IS NOT NULL AND btrim(retired_reason) <> '')",
            name="ck_security_check_units_manual_retirement_reason",
        ),
        CheckConstraint(
            "previous_current_run_id IS NULL OR previous_current_run_id <> current_run_id",
            name="ck_security_check_units_previous_differs",
        ),
        # Leads with project_id, so it also serves the projects FK.
        UniqueConstraint(
            "project_id",
            "check_type",
            "tool_family",
            "scan_target",
            name="uq_security_check_units_unit",
            postgresql_nulls_not_distinct=True,
        ),
        # The composite FKs from targets and holds point here.
        UniqueConstraint(
            "id", "project_id", "check_type", name="uq_security_check_units_id_project_check_type"
        ),
        _not_null_index("security_check_units", "current_run_id"),
        _not_null_index("security_check_units", "previous_current_run_id"),
        _not_null_index("security_check_units", "retired_by_user_id"),
        Index(
            "ix_security_check_units_active_last_baseline",
            "last_baseline_received_at",
            postgresql_where=text("retired_at IS NULL"),
        ),
    )


# ---------------------------------------------------------------------------
# security_check_judgment_states
# ---------------------------------------------------------------------------


class SecurityCheckJudgmentState(Base):
    """Whether the first state calculation ran for a project and gate (R1).

    Same key as the judgment lock. Without a row, or with
    ``initial_calc_completed_at`` NULL, real-time judgment skips a pair that
    already has baseline history and the first-calculation task finishes it.
    """

    __tablename__ = "security_check_judgment_states"

    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    check_type: Mapped[str] = mapped_column(String(32), nullable=False)
    initial_calc_completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: When the pair's SCA verdict moved from the scan snapshot rows to the
    #: finding layer (stage 2b, migration 0110). NULL: the snapshot rows are
    #: the truth. Package gates only.
    sca_verdict_cutover_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: Why the pair's last cutover attempt refused it (stage 2b-12b,
    #: migration 0115, :data:`SCA_VERDICT_CUTOVER_REFUSALS`), when (the
    #: database's clock), and its basis: the latest finish time of the pair's
    #: succeeded scans or change of the project the attempt saw. The pair
    #: states read the refusal while nothing passed the basis; the cutover
    #: clears all three.
    sca_verdict_cutover_refusal: Mapped[str | None] = mapped_column(String(32), nullable=True)
    sca_verdict_cutover_refused_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    sca_verdict_cutover_refusal_basis: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: Set with ``sca_verdict_cutover_at`` when the pair was finalized
    #: rather than cut over (stage 2b-16b, migration 0116,
    #: :data:`SCA_VERDICT_FINALIZE_REASONS`): its verdict moved to the finding
    #: layer without a first resolution or an SLA start, and live judgment
    #: takes it from its next baseline scan. NULL on a pair cut over.
    sca_verdict_finalized_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: The state the cutover beat last saw the pair left in
    #: (:data:`SCA_VERDICT_LEFT_STATES`) and since when it has been in it
    #: unchanged (the database's clock): the beat finalizes a pair left in a
    #: finalizable state for ``SCA_VERDICT_FINALIZE_AFTER_DAYS``. Cleared by
    #: the cutover and the finalize.
    sca_verdict_left_state: Mapped[str | None] = mapped_column(String(32), nullable=True)
    sca_verdict_left_since: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: Whether the pair's stored priority tiers are up to date (stage 4-23,
    #: migration 0139, ``services.priority_debt``): the revision of what they
    #: are computed from, and the revision and model the last computation of
    #: the whole pair used. Not equal, or NULL: one is owed.
    priority_inputs_revision: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text("0")
    )
    priority_settled_revision: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    priority_settled_model: Mapped[str | None] = mapped_column(String(8), nullable=True)
    #: When the catch-up beat last started on the pair: it takes the one it
    #: tried longest ago first, so a pair that keeps failing goes behind.
    priority_attempted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW, onupdate=NOW
    )

    __table_args__ = (
        # Leads with project_id, so it also serves the projects FK.
        PrimaryKeyConstraint("project_id", "check_type", name="pk_security_check_judgment_states"),
        CheckConstraint(
            "sca_verdict_cutover_refusal IS NULL OR "
            f"({_in('sca_verdict_cutover_refusal', SCA_VERDICT_CUTOVER_REFUSALS)} "
            f"AND {_in('check_type', PACKAGE_CHECK_TYPES)})",
            name="ck_security_check_judgment_states_cutover_refusal",
        ),
        CheckConstraint(
            "(sca_verdict_cutover_refusal IS NULL) = (sca_verdict_cutover_refused_at IS NULL) "
            "AND (sca_verdict_cutover_refusal IS NULL) = "
            "(sca_verdict_cutover_refusal_basis IS NULL)",
            name="ck_security_check_judgment_states_cutover_refused_at",
        ),
        CheckConstraint(
            "sca_verdict_finalized_reason IS NULL OR "
            f"({_in('sca_verdict_finalized_reason', SCA_VERDICT_FINALIZE_REASONS)} "
            "AND sca_verdict_cutover_at IS NOT NULL)",
            name="ck_security_check_judgment_states_finalized_reason",
        ),
        CheckConstraint(
            "(sca_verdict_left_state IS NULL) = (sca_verdict_left_since IS NULL) "
            "AND (sca_verdict_left_state IS NULL OR "
            f"({_in('sca_verdict_left_state', SCA_VERDICT_LEFT_STATES)} "
            f"AND {_in('check_type', PACKAGE_CHECK_TYPES)}))",
            name="ck_security_check_judgment_states_left_state",
        ),
        CheckConstraint(
            _in("check_type", CHECK_TYPE_VALUES),
            name="ck_security_check_judgment_states_check_type",
        ),
        CheckConstraint(
            f"sca_verdict_cutover_at IS NULL OR {_in('check_type', PACKAGE_CHECK_TYPES)}",
            name="ck_security_check_judgment_states_cutover_package_only",
        ),
    )


# ---------------------------------------------------------------------------
# security_finding_holds
# ---------------------------------------------------------------------------


class SecurityFindingHold(Base):
    """Resolutions one run would have made in one unit, held for a person.

    Released (the resolutions are recorded at the run's order key) or
    dismissed (the findings stay open). Never deleted by the application,
    with one exception: the reverse sync of a cut-over pair (unit 2b-10d,
    ``services.sca_verdict_reverse_sync``) removes the portal units' holds
    with their units, records each one whole in an audit row, and refuses
    the pair while a two-person request names one.
    """

    __tablename__ = "security_finding_holds"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    check_type: Mapped[str] = mapped_column(String(32), nullable=False)
    unit_id: Mapped[uuid.UUID] = mapped_column(UUID_PK, nullable=False)
    #: The run whose judgment was held. Protected from retention (R6).
    run_id: Mapped[uuid.UUID] = mapped_column(UUID_PK, nullable=False)
    reason: Mapped[str] = mapped_column(String(32), nullable=False)
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=ZERO)
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'open'"))
    decided_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: One alert per open hold, again at most every seven days (R15).
    last_alerted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW, onupdate=NOW
    )

    __table_args__ = (
        _scoped_fk("security_finding_holds", "unit", "unit_id", "security_check_units", "RESTRICT"),
        _scoped_fk("security_finding_holds", "run", "run_id", "security_check_runs", "RESTRICT"),
        CheckConstraint(
            _in("check_type", CHECK_TYPE_VALUES), name="ck_security_finding_holds_check_type"
        ),
        CheckConstraint(_in("reason", HOLD_REASON_VALUES), name="ck_security_finding_holds_reason"),
        CheckConstraint(_in("status", HOLD_STATUS_VALUES), name="ck_security_finding_holds_status"),
        CheckConstraint("finding_count >= 0", name="ck_security_finding_holds_finding_count"),
        CheckConstraint(
            "(status = 'open') = (decided_at IS NULL) "
            "AND (decided_at IS NOT NULL OR decided_by_user_id IS NULL)",
            name="ck_security_finding_holds_decided_fields",
        ),
        # Leads with unit_id, so it also serves the unit FK.
        UniqueConstraint(
            "unit_id", "run_id", "reason", name="uq_security_finding_holds_unit_run_reason"
        ),
        # The composite FK from targets points here, so a target can only
        # name a hold of its own unit.
        UniqueConstraint(
            "id",
            "unit_id",
            "project_id",
            "check_type",
            name="uq_security_finding_holds_id_unit_project_check_type",
        ),
        Index("ix_security_finding_holds_run_id", "run_id"),
        # Leads with project_id, so it also serves the projects FK.
        Index("ix_security_finding_holds_project", "project_id", "check_type", "created_at"),
        _not_null_index("security_finding_holds", "decided_by_user_id"),
    )


# ---------------------------------------------------------------------------
# security_finding_targets
# ---------------------------------------------------------------------------


class SecurityFindingTarget(Base):
    """A finding's state in one verdict unit. Input to the one status column."""

    __tablename__ = "security_finding_targets"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(UUID_PK, nullable=False)
    unit_id: Mapped[uuid.UUID] = mapped_column(UUID_PK, nullable=False)
    #: Copied from the finding and the unit; the composite FKs keep them equal.
    project_id: Mapped[uuid.UUID] = mapped_column(UUID_PK, nullable=False)
    check_type: Mapped[str] = mapped_column(String(32), nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    hold_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: The hold batch a held resolution belongs to, when there is one.
    hold_id: Mapped[uuid.UUID | None] = mapped_column(UUID_PK, nullable=True)
    #: The baseline run that set ``state``. Informational, so retention may
    #: remove the run. The FK is scoped to the project and gate and is
    #: ``ON DELETE SET NULL (evidence_run_id)`` in the database (0105), which
    #: clears only this column; SQLAlchemy cannot express the column list,
    #: so the model says ``SET NULL`` and never creates this table.
    evidence_run_id: Mapped[uuid.UUID | None] = mapped_column(UUID_PK, nullable=True)
    changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )

    __table_args__ = (
        _scoped_fk(
            "security_finding_targets", "finding", "finding_id", "security_findings", "CASCADE"
        ),
        _scoped_fk(
            "security_finding_targets", "unit", "unit_id", "security_check_units", "CASCADE"
        ),
        ForeignKeyConstraint(
            ["hold_id", "unit_id", "project_id", "check_type"],
            [
                "security_finding_holds.id",
                "security_finding_holds.unit_id",
                "security_finding_holds.project_id",
                "security_finding_holds.check_type",
            ],
            ondelete="RESTRICT",
            name="fk_security_finding_targets_hold",
        ),
        _scoped_fk(
            "security_finding_targets",
            "evidence_run",
            "evidence_run_id",
            "security_check_runs",
            "SET NULL",
        ),
        CheckConstraint(
            _in("check_type", CHECK_TYPE_VALUES), name="ck_security_finding_targets_check_type"
        ),
        CheckConstraint(
            _in("state", TARGET_STATE_VALUES), name="ck_security_finding_targets_state"
        ),
        CheckConstraint(
            _nullable_in("hold_reason", HOLD_REASON_VALUES),
            name="ck_security_finding_targets_hold_reason",
        ),
        CheckConstraint(
            "(state = 'held') = (hold_reason IS NOT NULL) "
            "AND (hold_id IS NULL OR state = 'held')",
            name="ck_security_finding_targets_held_fields",
        ),
        # Leads with finding_id, so it also serves the finding FK.
        UniqueConstraint("finding_id", "unit_id", name="uq_security_finding_targets_finding_unit"),
        # Leads with unit_id, so it also serves the unit FK.
        Index("ix_security_finding_targets_unit_state", "unit_id", "state"),
        _not_null_index("security_finding_targets", "hold_id"),
        _not_null_index("security_finding_targets", "evidence_run_id"),
    )


# ---------------------------------------------------------------------------
# finding_exceptions
# ---------------------------------------------------------------------------


class FindingException(Base):
    """A risk acceptance: what it covers, why, who asked, who agreed, until when.

    Scopes: one finding; a rule in a project; a path pattern in a project
    (optionally narrowed to a gate and a rule); a rule in a group. The scope
    CHECKs pin which of ``project_id``, ``group_id``, ``security_finding_id``,
    ``check_type``, ``rule_id`` and ``path_pattern`` each scope fills.
    Retention never deletes one (D2-7); it goes only with its project or
    group (CASCADE), and the application archives projects rather than
    deleting them. The expiry date is required.
    """

    __tablename__ = "finding_exceptions"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    project_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=True
    )
    group_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("groups.id", ondelete="CASCADE"), nullable=True
    )
    scope_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    security_finding_id: Mapped[uuid.UUID | None] = mapped_column(UUID_PK, nullable=True)
    check_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    rule_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    path_pattern: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    decision_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    #: Who the requester asked to approve (UI 9). Anyone eligible may decide.
    approval_target_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    approver_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_on: Mapped[date] = mapped_column(Date, nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'requested'")
    )
    reject_reason: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    revoke_reason: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    #: When it was rejected, expired or revoked, and by whom (NULL for expiry).
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    pauses_sla: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=FALSE)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW, onupdate=NOW
    )

    __table_args__ = (
        _scoped_fk(
            "finding_exceptions",
            "security_finding",
            "security_finding_id",
            "security_findings",
            "RESTRICT",
        ),
        CheckConstraint(
            _nullable_in("check_type", CHECK_TYPE_VALUES), name="ck_finding_exceptions_check_type"
        ),
        CheckConstraint(
            _in("scope_kind", EXCEPTION_SCOPE_VALUES), name="ck_finding_exceptions_scope_kind"
        ),
        CheckConstraint(
            _in("status", EXCEPTION_STATUS_VALUES), name="ck_finding_exceptions_status"
        ),
        CheckConstraint(
            _in("decision_kind", EXCEPTION_DECISION_KIND_VALUES),
            name="ck_finding_exceptions_decision_kind",
        ),
        CheckConstraint(
            "scope_kind <> 'finding' OR (project_id IS NOT NULL AND check_type IS NOT NULL "
            "AND security_finding_id IS NOT NULL AND group_id IS NULL AND rule_id IS NULL "
            "AND path_pattern IS NULL)",
            name="ck_finding_exceptions_scope_finding",
        ),
        CheckConstraint(
            "scope_kind <> 'project_rule' OR (project_id IS NOT NULL AND check_type IS NOT NULL "
            "AND rule_id IS NOT NULL AND group_id IS NULL AND security_finding_id IS NULL "
            "AND path_pattern IS NULL)",
            name="ck_finding_exceptions_scope_project_rule",
        ),
        CheckConstraint(
            "scope_kind <> 'path_pattern' OR (project_id IS NOT NULL "
            "AND path_pattern IS NOT NULL AND group_id IS NULL "
            "AND security_finding_id IS NULL)",
            name="ck_finding_exceptions_scope_path_pattern",
        ),
        CheckConstraint(
            "scope_kind <> 'group_rule' OR (group_id IS NOT NULL AND check_type IS NOT NULL "
            "AND rule_id IS NOT NULL AND project_id IS NULL AND security_finding_id IS NULL "
            "AND path_pattern IS NULL)",
            name="ck_finding_exceptions_scope_group_rule",
        ),
        CheckConstraint(
            "btrim(justification) <> '' "
            "AND (rule_id IS NULL OR btrim(rule_id) <> '') "
            "AND (path_pattern IS NULL OR btrim(path_pattern) <> '')",
            name="ck_finding_exceptions_text_not_blank",
        ),
        CheckConstraint(
            "(status NOT IN ('approved', 'revoked') OR approved_at IS NOT NULL) "
            "AND (status NOT IN ('requested', 'rejected') OR approved_at IS NULL) "
            "AND (approver_user_id IS NULL OR approved_at IS NOT NULL)",
            name="ck_finding_exceptions_approval_fields",
        ),
        CheckConstraint(
            "approver_user_id IS NULL OR requested_by_user_id IS NULL "
            "OR approver_user_id <> requested_by_user_id",
            name="ck_finding_exceptions_not_self_approved",
        ),
        CheckConstraint(
            "approval_target_user_id IS NULL OR requested_by_user_id IS NULL "
            "OR approval_target_user_id <> requested_by_user_id",
            name="ck_finding_exceptions_target_not_requester",
        ),
        CheckConstraint(
            f"(status IN {sql_in_list(EXCEPTION_CLOSED_STATUSES)}) = (closed_at IS NOT NULL) "
            "AND (closed_at IS NOT NULL OR closed_by_user_id IS NULL)",
            name="ck_finding_exceptions_closed_fields",
        ),
        CheckConstraint(
            "(status = 'rejected') = (reject_reason IS NOT NULL) "
            "AND (reject_reason IS NULL OR btrim(reject_reason) <> '')",
            name="ck_finding_exceptions_reject_reason",
        ),
        CheckConstraint(
            "(status = 'revoked') = (revoke_reason IS NOT NULL) "
            "AND (revoke_reason IS NULL OR btrim(revoke_reason) <> '')",
            name="ck_finding_exceptions_revoke_reason",
        ),
        # The service's lower bound (check_expiry), held by the table too.
        CheckConstraint(
            "expires_on > (requested_at AT TIME ZONE 'UTC')::date",
            name="ck_finding_exceptions_expiry_after_request",
        ),
        # One open exception per finding: the service's duplicate rule for the
        # finding scope, so two requests racing past its check cannot both land.
        Index(
            "uq_finding_exceptions_open_finding",
            "security_finding_id",
            unique=True,
            postgresql_where=text(
                "status IN ('requested', 'approved') AND security_finding_id IS NOT NULL"
            ),
        ),
        Index(
            "ix_finding_exceptions_project_status",
            "project_id",
            "status",
            postgresql_where=text("project_id IS NOT NULL"),
        ),
        Index(
            "ix_finding_exceptions_group_status",
            "group_id",
            "status",
            postgresql_where=text("group_id IS NOT NULL"),
        ),
        _not_null_index("finding_exceptions", "security_finding_id"),
        _not_null_index("finding_exceptions", "requested_by_user_id"),
        _not_null_index("finding_exceptions", "approval_target_user_id"),
        _not_null_index("finding_exceptions", "approver_user_id"),
        _not_null_index("finding_exceptions", "closed_by_user_id"),
        Index(
            "ix_finding_exceptions_approved_expiry",
            "expires_on",
            postgresql_where=text("status = 'approved'"),
        ),
    )


# ---------------------------------------------------------------------------
# sca_verdict_cutover_arming (stage 2b-12b, migration 0115)
# ---------------------------------------------------------------------------


class ScaVerdictCutoverArming(Base):
    """The installation's last full preview of the SCA verdict cutover.

    One row at most (``id`` is always 1). The cutover beat moves nothing until
    an operator has run ``python -m scripts.sca_verdict_cutover --dry-run``
    over every project once on this installation, which writes this row
    (:mod:`services.sca_verdict_cutover_arming`): when, who (the script's
    ``--operator``), and what the preview counted. A later full preview
    replaces it.
    """

    __tablename__ = "sca_verdict_cutover_arming"

    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True, server_default=text("1"))
    armed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    operator: Mapped[str] = mapped_column(String(128), nullable=False)
    #: The preview's counts: pairs by state before it, and what it would cut
    #: over, skip by reason, and change in the gate's reads.
    pair_counts: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    #: When a pass of the cutover beat or script first found every pair cut
    #: over or finalized (stage 2b-16b, migration 0116). From then on a pair
    #: with nothing on the scan rows starts finalized
    #: (:mod:`services.sca_verdict_new_pair`). A later full preview keeps
    #: it; a reverse sync clears it.
    converged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (CheckConstraint("id = 1", name="ck_sca_verdict_cutover_arming_single_row"),)


__all__ = [
    "FindingException",
    "ScaVerdictCutoverArming",
    "SecurityCheckJudgmentState",
    "SecurityCheckUnit",
    "SecurityFindingHold",
    "SecurityFindingTarget",
]
