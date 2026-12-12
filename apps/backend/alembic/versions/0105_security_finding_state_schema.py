"""security findings stage 2a: state columns, verdict units, holds, exceptions

Revision ID: 0105
Revises: 0104
Create Date: 2026-12-13

Phase: DevSecOps stage 2a, unit 2a-02
Kind: schema (columns added to two tables, five new empty tables; no data
migration)
Forward-only: yes

What:
  - ``security_findings`` (expand): ``status`` on the existing
    ``vuln_finding_status`` enum, nullable; analysis, assignee, due date and
    ticket columns with the names and types of ``vulnerability_findings``;
    ``first_detected_at``, ``sla_started_at``, ``resolved_at``,
    ``resolution_context``, ``reopened_count``; the secret revocation
    confirmation; ``active_exception_id``. Partial indexes on
    ``(project_id, status)``, the assignee and the open due dates.
  - ``security_check_units``: one row per verdict unit
    ``(project_id, check_type, tool_family, scan_target)`` with its current
    and previous current baseline run, last baseline receipt and retirement.
  - ``security_check_judgment_states``: per ``(project_id, check_type)``, the
    same key as the judgment lock, whether the first state calculation ran.
  - ``security_finding_targets``: a finding's state in one verdict unit
    (present, absent, held).
  - ``security_finding_holds``: a batch of resolutions held for a person.
  - ``finding_exceptions``: risk acceptance with scope, approver and a
    mandatory expiry date. Retention never deletes one; it goes only with
    its project or group (CASCADE), and the application archives projects
    rather than deleting them. A trigger refuses an approval without two
    different people, and the approval target may not be the requester.
  - Triggers on ``security_findings``: ``active_exception_id`` must name an
    exception of the finding's project, or a group rule of the project's
    group or one of its ancestors, of the same gate, and a finding-scope
    exception only for that finding.
  - ``transition_approvals``: ``finding_id`` becomes nullable and the row
    names exactly one subject among ``finding_id``, ``security_finding_id``,
    ``hold_id`` and ``exception_id``, with one open request per subject.
  - GRANTs to ``trustedoss_app``: SELECT, INSERT, UPDATE on the five new
    tables, no DELETE.

Why:
  - Stage 2a units plan (2026-12-12) unit 2a-02 as amended by revision 1:
    R1 (judgment state per lock key), R6 (every table the retention change
    has to protect exists in one revision, with RESTRICT), R7 (approvals of
    holds and exceptions), R10 (status sets), R11 (``active_exception_id``).
  - The resolution model of the posture plan ("해결·재발 판정 모델",
    revision 3) and upload contract version 1, sections 4.5 and 5.

Notes:
  - Delete rules. Approval and exception records are evidence of a decision
    (ISO/IEC 18974 4.3.2.2), so every new FK from ``transition_approvals``
    and ``finding_exceptions`` to a finding, a hold or an exception is
    ``RESTRICT``, as are the FKs that keep a hold's run and unit and a unit's
    current and previous current run. ``RESTRICT`` is checked immediately
    for each deleted row; unlike ``NO ACTION`` it cannot be deferred.
    Deleting a project or an organization still succeeds, because the
    referencing rows are removed by the cascades of the same statement;
    ``tests/integration/test_security_finding_state_schema.py`` pins both,
    measured on PostgreSQL 16 and run on 17 in CI. Nothing references these rows
    yet, so the retention task is unaffected today; unit 2a-03 teaches it to
    leave referenced rows alone before anything writes them.
  - A ``transition_approvals`` row has no project column and is removed with
    its group. A hard delete of a single project that has an approval on one
    of its security findings is refused. The application archives projects
    instead of deleting them.
  - ``reopened_count`` is NOT NULL with a constant default: PostgreSQL 11+
    adds it without rewriting the table. Every other new column of
    ``security_findings`` is nullable. Validating the new CHECKs and FKs
    reads the table once under an ACCESS EXCLUSIVE lock, so writes to it wait
    for a time proportional to its size; every row passes because the new
    columns are NULL.
  - The new tables are empty and nothing writes them until
    ``SECURITY_FINDING_STATES_ENABLED`` is turned on by a later unit.
  - Vocabularies are written out below and frozen with this revision. The
    same tuples live in ``models.security_finding_vocab``; contract tests
    hold the copies together.
"""

from collections.abc import Sequence
from typing import Any

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0105"
down_revision: str | None = "0104"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NOW = sa.text("now()")
GEN_UUID = sa.text("gen_random_uuid()")
FALSE = sa.text("false")
ZERO = sa.text("0")

# Vocabularies as of this revision. Frozen here on purpose: changing a set
# later is a new revision that replaces the CHECK, never an edit to this file.
_CHECK_TYPES = ("secret_detection", "sast", "sca", "container", "iac", "dast")
_AUTO_RESOLVABLE_STATUSES = ("new", "analyzing", "exploitable")
_RESOLUTION_CONTEXTS = (
    "general",
    "tool_version_changed",
    "rules_listing_hold",
    "drop_hold",
    "unit_retired_hold",
    "initial_calc",
    "superseded",
)
_TARGET_STATES = ("present", "absent", "held")
_HOLD_REASONS = ("rules_listing", "tool_version_changed", "drop", "unit_retired", "initial_calc")
_HOLD_STATUSES = ("open", "released", "dismissed")
_UNIT_RETIRED_KINDS = ("auto", "manual")
_EXCEPTION_SCOPES = ("finding", "project_rule", "path_pattern", "group_rule")
_EXCEPTION_STATUSES = ("requested", "approved", "rejected", "expired", "revoked")
_EXCEPTION_DECISION_KINDS = ("accept", "compensating_control")

#: Which column each vocabulary constrains, by CHECK name. The contract tests
#: read this to compare the frozen sets against ``models.security_finding_vocab``.
_VOCAB_CHECKS: dict[str, tuple[str, ...]] = {
    "ck_security_findings_resolution_context": _RESOLUTION_CONTEXTS,
    "ck_security_check_units_check_type": _CHECK_TYPES,
    "ck_security_check_units_retired_kind": _UNIT_RETIRED_KINDS,
    "ck_security_check_judgment_states_check_type": _CHECK_TYPES,
    "ck_security_finding_targets_check_type": _CHECK_TYPES,
    "ck_security_finding_targets_state": _TARGET_STATES,
    "ck_security_finding_targets_hold_reason": _HOLD_REASONS,
    "ck_security_finding_holds_check_type": _CHECK_TYPES,
    "ck_security_finding_holds_reason": _HOLD_REASONS,
    "ck_security_finding_holds_status": _HOLD_STATUSES,
    "ck_finding_exceptions_check_type": _CHECK_TYPES,
    "ck_finding_exceptions_scope_kind": _EXCEPTION_SCOPES,
    "ck_finding_exceptions_status": _EXCEPTION_STATUSES,
    "ck_finding_exceptions_decision_kind": _EXCEPTION_DECISION_KINDS,
}

_FINDINGS = "security_findings"
_UNITS = "security_check_units"
_STATES = "security_check_judgment_states"
_TARGETS = "security_finding_targets"
_HOLDS = "security_finding_holds"
_EXCEPTIONS = "finding_exceptions"
_APPROVALS = "transition_approvals"


def _list(values: tuple[str, ...]) -> str:
    return "(" + ", ".join(f"'{v}'" for v in values) + ")"


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN {_list(values)}"


def _nullable_in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IS NULL OR {_in(column, values)}"


def _uuid_pk() -> sa.Column[Any]:
    return sa.Column("id", sa.UUID(as_uuid=True), primary_key=True, server_default=GEN_UUID)


def _uuid(name: str, *, nullable: bool) -> sa.Column[Any]:
    return sa.Column(name, sa.UUID(as_uuid=True), nullable=nullable)


def _fk(name: str, target: str, ondelete: str, *, nullable: bool) -> sa.Column[Any]:
    return sa.Column(
        name,
        sa.UUID(as_uuid=True),
        sa.ForeignKey(target, ondelete=ondelete),
        nullable=nullable,
    )


def _ts(name: str, *, nullable: bool = False, default: bool = True) -> sa.Column[Any]:
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        nullable=nullable,
        server_default=NOW if default else None,
    )


def _scoped_fk(
    table: str, name: str, column: str, target: str, ondelete: str
) -> sa.ForeignKeyConstraint:
    """FK on ``(column, project_id, check_type)`` so the copies cannot differ."""
    return sa.ForeignKeyConstraint(
        [column, "project_id", "check_type"],
        [f"{target}.id", f"{target}.project_id", f"{target}.check_type"],
        ondelete=ondelete,
        name=f"fk_{table}_{name}",
    )


def _not_null_index(table: str, column: str, name: str | None = None) -> None:
    op.create_index(
        f"ix_{table}_{name or column}",
        table,
        [column],
        # nosemgrep: avoid-sqlalchemy-text
        postgresql_where=sa.text(f"{column} IS NOT NULL"),
    )


# ---------------------------------------------------------------------------
# New tables
# ---------------------------------------------------------------------------


def _create_units() -> None:
    t = _UNITS
    op.create_table(
        t,
        _uuid_pk(),
        _fk("project_id", "projects.id", "CASCADE", nullable=False),
        sa.Column("check_type", sa.String(32), nullable=False),
        sa.Column("tool_family", sa.String(128), nullable=True),
        sa.Column("scan_target", sa.String(255), nullable=False, server_default=sa.text("''")),
        _uuid("current_run_id", nullable=True),
        _uuid("previous_current_run_id", nullable=True),
        _ts("last_baseline_received_at", nullable=True, default=False),
        _ts("retired_at", nullable=True, default=False),
        sa.Column("retired_kind", sa.String(16), nullable=True),
        sa.Column("retired_reason", sa.String(500), nullable=True),
        _fk("retired_by_user_id", "users.id", "SET NULL", nullable=True),
        _ts("created_at"),
        _ts("updated_at"),
        _scoped_fk(t, "current_run", "current_run_id", "security_check_runs", "RESTRICT"),
        _scoped_fk(
            t, "previous_current_run", "previous_current_run_id", "security_check_runs", "RESTRICT"
        ),
        sa.CheckConstraint(_in("check_type", _CHECK_TYPES), name=f"ck_{t}_check_type"),
        sa.CheckConstraint(
            _nullable_in("retired_kind", _UNIT_RETIRED_KINDS), name=f"ck_{t}_retired_kind"
        ),
        sa.CheckConstraint(
            "(retired_at IS NULL) = (retired_kind IS NULL) "
            "AND (retired_at IS NOT NULL OR (retired_reason IS NULL "
            "AND retired_by_user_id IS NULL))",
            name=f"ck_{t}_retired_fields",
        ),
        sa.CheckConstraint(
            "retired_kind IS DISTINCT FROM 'manual' "
            "OR (retired_reason IS NOT NULL AND btrim(retired_reason) <> '')",
            name=f"ck_{t}_manual_retirement_reason",
        ),
        sa.CheckConstraint(
            "previous_current_run_id IS NULL OR previous_current_run_id <> current_run_id",
            name=f"ck_{t}_previous_differs",
        ),
        sa.UniqueConstraint(
            "project_id",
            "check_type",
            "tool_family",
            "scan_target",
            name=f"uq_{t}_unit",
            postgresql_nulls_not_distinct=True,
        ),
        sa.UniqueConstraint("id", "project_id", "check_type", name=f"uq_{t}_id_project_check_type"),
    )
    _not_null_index(t, "current_run_id")
    _not_null_index(t, "previous_current_run_id")
    _not_null_index(t, "retired_by_user_id")
    # The daily retirement sweep reads active units by last baseline receipt.
    op.create_index(
        f"ix_{t}_active_last_baseline",
        t,
        ["last_baseline_received_at"],
        postgresql_where=sa.text("retired_at IS NULL"),
    )


def _create_judgment_states() -> None:
    t = _STATES
    op.create_table(
        t,
        _fk("project_id", "projects.id", "CASCADE", nullable=False),
        sa.Column("check_type", sa.String(32), nullable=False),
        _ts("initial_calc_completed_at", nullable=True, default=False),
        _ts("created_at"),
        _ts("updated_at"),
        sa.PrimaryKeyConstraint("project_id", "check_type", name=f"pk_{t}"),
        sa.CheckConstraint(_in("check_type", _CHECK_TYPES), name=f"ck_{t}_check_type"),
    )


def _create_holds() -> None:
    t = _HOLDS
    op.create_table(
        t,
        _uuid_pk(),
        _fk("project_id", "projects.id", "CASCADE", nullable=False),
        sa.Column("check_type", sa.String(32), nullable=False),
        _uuid("unit_id", nullable=False),
        _uuid("run_id", nullable=False),
        sa.Column("reason", sa.String(32), nullable=False),
        sa.Column("finding_count", sa.Integer(), nullable=False, server_default=ZERO),
        sa.Column("status", sa.String(16), nullable=False, server_default=sa.text("'open'")),
        _fk("decided_by_user_id", "users.id", "SET NULL", nullable=True),
        _ts("decided_at", nullable=True, default=False),
        _ts("last_alerted_at", nullable=True, default=False),
        _ts("created_at"),
        _ts("updated_at"),
        _scoped_fk(t, "unit", "unit_id", _UNITS, "RESTRICT"),
        _scoped_fk(t, "run", "run_id", "security_check_runs", "RESTRICT"),
        sa.CheckConstraint(_in("check_type", _CHECK_TYPES), name=f"ck_{t}_check_type"),
        sa.CheckConstraint(_in("reason", _HOLD_REASONS), name=f"ck_{t}_reason"),
        sa.CheckConstraint(_in("status", _HOLD_STATUSES), name=f"ck_{t}_status"),
        sa.CheckConstraint("finding_count >= 0", name=f"ck_{t}_finding_count"),
        sa.CheckConstraint(
            "(status = 'open') = (decided_at IS NULL) "
            "AND (decided_at IS NOT NULL OR decided_by_user_id IS NULL)",
            name=f"ck_{t}_decided_fields",
        ),
        # A run holds at most one batch per reason in a unit. Leads with
        # unit_id, so it also serves the unit FK.
        sa.UniqueConstraint("unit_id", "run_id", "reason", name=f"uq_{t}_unit_run_reason"),
        # The composite FK from targets points here, so a target can only
        # name a hold of its own unit, project and gate.
        sa.UniqueConstraint(
            "id", "unit_id", "project_id", "check_type", name=f"uq_{t}_id_unit_project_check_type"
        ),
    )
    op.create_index(f"ix_{t}_run_id", t, ["run_id"])
    # Holds of a project and gate, newest last; serves the projects FK.
    op.create_index(f"ix_{t}_project", t, ["project_id", "check_type", "created_at"])
    _not_null_index(t, "decided_by_user_id")


def _create_targets() -> None:
    t = _TARGETS
    op.create_table(
        t,
        _uuid_pk(),
        _uuid("finding_id", nullable=False),
        _uuid("unit_id", nullable=False),
        # Copied from the finding and the unit; the composite FKs keep them equal.
        sa.Column("project_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("check_type", sa.String(32), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("hold_reason", sa.String(32), nullable=True),
        _uuid("hold_id", nullable=True),
        _uuid("evidence_run_id", nullable=True),
        _ts("changed_at"),
        _scoped_fk(t, "finding", "finding_id", _FINDINGS, "CASCADE"),
        _scoped_fk(t, "unit", "unit_id", _UNITS, "CASCADE"),
        sa.ForeignKeyConstraint(
            ["hold_id", "unit_id", "project_id", "check_type"],
            [f"{_HOLDS}.id", f"{_HOLDS}.unit_id", f"{_HOLDS}.project_id", f"{_HOLDS}.check_type"],
            ondelete="RESTRICT",
            name=f"fk_{t}_hold",
        ),
        sa.CheckConstraint(_in("check_type", _CHECK_TYPES), name=f"ck_{t}_check_type"),
        sa.CheckConstraint(_in("state", _TARGET_STATES), name=f"ck_{t}_state"),
        sa.CheckConstraint(_nullable_in("hold_reason", _HOLD_REASONS), name=f"ck_{t}_hold_reason"),
        sa.CheckConstraint(
            "(state = 'held') = (hold_reason IS NOT NULL) "
            "AND (hold_id IS NULL OR state = 'held')",
            name=f"ck_{t}_held_fields",
        ),
        # Leads with finding_id, so it also serves the finding FK.
        sa.UniqueConstraint("finding_id", "unit_id", name=f"uq_{t}_finding_unit"),
    )
    # Findings of a unit by state; leads with unit_id for the unit FK.
    op.create_index(f"ix_{t}_unit_state", t, ["unit_id", "state"])
    _not_null_index(t, "hold_id")
    # Scoped to the project and gate like the other run FKs. SET NULL with a
    # column list (PostgreSQL 15+) clears only evidence_run_id; a plain SET
    # NULL would clear project_id and check_type too. SQLAlchemy cannot emit
    # the column list, hence the literal SQL.
    op.execute(
        f"ALTER TABLE {t} ADD CONSTRAINT fk_{t}_evidence_run "
        "FOREIGN KEY (evidence_run_id, project_id, check_type) "
        "REFERENCES security_check_runs (id, project_id, check_type) "
        "ON DELETE SET NULL (evidence_run_id)"
    )
    # The retention task deletes old runs; SET NULL needs to find the rows.
    _not_null_index(t, "evidence_run_id")


def _create_exceptions() -> None:
    t = _EXCEPTIONS
    closed = ("rejected", "expired", "revoked")
    op.create_table(
        t,
        _uuid_pk(),
        _fk("project_id", "projects.id", "CASCADE", nullable=True),
        _fk("group_id", "groups.id", "CASCADE", nullable=True),
        sa.Column("scope_kind", sa.String(16), nullable=False),
        _uuid("security_finding_id", nullable=True),
        sa.Column("check_type", sa.String(32), nullable=True),
        sa.Column("rule_id", sa.String(255), nullable=True),
        sa.Column("path_pattern", sa.String(1024), nullable=True),
        sa.Column("justification", sa.Text(), nullable=False),
        sa.Column("decision_kind", sa.String(32), nullable=False),
        _fk("requested_by_user_id", "users.id", "SET NULL", nullable=True),
        _fk("approval_target_user_id", "users.id", "SET NULL", nullable=True),
        _fk("approver_user_id", "users.id", "SET NULL", nullable=True),
        _ts("requested_at"),
        _ts("approved_at", nullable=True, default=False),
        sa.Column("expires_on", sa.Date(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default=sa.text("'requested'")),
        sa.Column("reject_reason", sa.String(2000), nullable=True),
        sa.Column("revoke_reason", sa.String(2000), nullable=True),
        _ts("closed_at", nullable=True, default=False),
        _fk("closed_by_user_id", "users.id", "SET NULL", nullable=True),
        sa.Column("pauses_sla", sa.Boolean(), nullable=False, server_default=FALSE),
        _ts("created_at"),
        _ts("updated_at"),
        _scoped_fk(t, "security_finding", "security_finding_id", _FINDINGS, "RESTRICT"),
        sa.CheckConstraint(_nullable_in("check_type", _CHECK_TYPES), name=f"ck_{t}_check_type"),
        sa.CheckConstraint(_in("scope_kind", _EXCEPTION_SCOPES), name=f"ck_{t}_scope_kind"),
        sa.CheckConstraint(_in("status", _EXCEPTION_STATUSES), name=f"ck_{t}_status"),
        sa.CheckConstraint(
            _in("decision_kind", _EXCEPTION_DECISION_KINDS), name=f"ck_{t}_decision_kind"
        ),
        # One CHECK per scope, so a violation names the scope it broke.
        sa.CheckConstraint(
            "scope_kind <> 'finding' OR (project_id IS NOT NULL AND check_type IS NOT NULL "
            "AND security_finding_id IS NOT NULL AND group_id IS NULL AND rule_id IS NULL "
            "AND path_pattern IS NULL)",
            name=f"ck_{t}_scope_finding",
        ),
        sa.CheckConstraint(
            "scope_kind <> 'project_rule' OR (project_id IS NOT NULL AND check_type IS NOT NULL "
            "AND rule_id IS NOT NULL AND group_id IS NULL AND security_finding_id IS NULL "
            "AND path_pattern IS NULL)",
            name=f"ck_{t}_scope_project_rule",
        ),
        sa.CheckConstraint(
            "scope_kind <> 'path_pattern' OR (project_id IS NOT NULL "
            "AND path_pattern IS NOT NULL AND group_id IS NULL "
            "AND security_finding_id IS NULL)",
            name=f"ck_{t}_scope_path_pattern",
        ),
        sa.CheckConstraint(
            "scope_kind <> 'group_rule' OR (group_id IS NOT NULL AND check_type IS NOT NULL "
            "AND rule_id IS NOT NULL AND project_id IS NULL AND security_finding_id IS NULL "
            "AND path_pattern IS NULL)",
            name=f"ck_{t}_scope_group_rule",
        ),
        sa.CheckConstraint(
            "btrim(justification) <> '' "
            "AND (rule_id IS NULL OR btrim(rule_id) <> '') "
            "AND (path_pattern IS NULL OR btrim(path_pattern) <> '')",
            name=f"ck_{t}_text_not_blank",
        ),
        sa.CheckConstraint(
            "(status NOT IN ('approved', 'revoked') OR approved_at IS NOT NULL) "
            "AND (status NOT IN ('requested', 'rejected') OR approved_at IS NULL) "
            "AND (approver_user_id IS NULL OR approved_at IS NOT NULL)",
            name=f"ck_{t}_approval_fields",
        ),
        sa.CheckConstraint(
            "approver_user_id IS NULL OR requested_by_user_id IS NULL "
            "OR approver_user_id <> requested_by_user_id",
            name=f"ck_{t}_not_self_approved",
        ),
        sa.CheckConstraint(
            "approval_target_user_id IS NULL OR requested_by_user_id IS NULL "
            "OR approval_target_user_id <> requested_by_user_id",
            name=f"ck_{t}_target_not_requester",
        ),
        sa.CheckConstraint(
            f"(status IN {_list(closed)}) = (closed_at IS NOT NULL) "
            "AND (closed_at IS NOT NULL OR closed_by_user_id IS NULL)",
            name=f"ck_{t}_closed_fields",
        ),
        sa.CheckConstraint(
            "(status = 'rejected') = (reject_reason IS NOT NULL) "
            "AND (reject_reason IS NULL OR btrim(reject_reason) <> '')",
            name=f"ck_{t}_reject_reason",
        ),
        sa.CheckConstraint(
            "(status = 'revoked') = (revoke_reason IS NOT NULL) "
            "AND (revoke_reason IS NULL OR btrim(revoke_reason) <> '')",
            name=f"ck_{t}_revoke_reason",
        ),
    )
    op.create_index(
        f"ix_{t}_project_status",
        t,
        ["project_id", "status"],
        postgresql_where=sa.text("project_id IS NOT NULL"),
    )
    op.create_index(
        f"ix_{t}_group_status",
        t,
        ["group_id", "status"],
        postgresql_where=sa.text("group_id IS NOT NULL"),
    )
    _not_null_index(t, "security_finding_id")
    _not_null_index(t, "requested_by_user_id")
    _not_null_index(t, "approval_target_user_id")
    _not_null_index(t, "approver_user_id")
    _not_null_index(t, "closed_by_user_id")
    # The expiry sweep reads approved exceptions by date.
    op.create_index(
        f"ix_{t}_approved_expiry",
        t,
        ["expires_on"],
        postgresql_where=sa.text("status = 'approved'"),
    )


# ---------------------------------------------------------------------------
# Existing tables
# ---------------------------------------------------------------------------


def _expand_findings() -> None:
    t = _FINDINGS
    status_enum = postgresql.ENUM(name="vuln_finding_status", create_type=False)
    columns: list[sa.Column[Any]] = [
        sa.Column("status", status_enum, nullable=True),
        sa.Column("analysis_justification", sa.Text(), nullable=True),
        _fk("analyst_user_id", "users.id", "SET NULL", nullable=True),
        _ts("analyzed_at", nullable=True, default=False),
        _fk("assignee_user_id", "users.id", "SET NULL", nullable=True),
        sa.Column("due_on", sa.Date(), nullable=True),
        sa.Column("ticket_url", sa.String(2048), nullable=True),
        sa.Column("ticket_key", sa.String(255), nullable=True),
        sa.Column("ticket_status", sa.String(64), nullable=True),
        sa.Column("ticket_resolved", sa.Boolean(), nullable=True),
        _ts("ticket_checked_at", nullable=True, default=False),
        sa.Column("ticket_check_error", sa.Text(), nullable=True),
        _ts("first_detected_at", nullable=True, default=False),
        _ts("sla_started_at", nullable=True, default=False),
        _ts("resolved_at", nullable=True, default=False),
        sa.Column("resolution_context", sa.String(32), nullable=True),
        sa.Column("reopened_count", sa.Integer(), nullable=False, server_default=ZERO),
        _ts("revocation_confirmed_at", nullable=True, default=False),
        _fk("revocation_confirmed_by_user_id", "users.id", "SET NULL", nullable=True),
        sa.Column("revocation_note", sa.String(2000), nullable=True),
        _fk("active_exception_id", f"{_EXCEPTIONS}.id", "SET NULL", nullable=True),
    ]
    for column in columns:
        op.add_column(t, column)

    op.create_check_constraint(
        f"ck_{t}_resolution_context", t, _nullable_in("resolution_context", _RESOLUTION_CONTEXTS)
    )
    op.create_check_constraint(f"ck_{t}_reopened_count", t, "reopened_count >= 0")
    op.create_check_constraint(
        f"ck_{t}_fixed_has_resolved_at",
        t,
        "status IS DISTINCT FROM 'fixed' OR resolved_at IS NOT NULL",
    )
    op.create_check_constraint(
        f"ck_{t}_resolution_context_needs_resolved_at",
        t,
        "resolution_context IS NULL OR resolved_at IS NOT NULL",
    )
    op.create_check_constraint(
        f"ck_{t}_revocation_fields",
        t,
        "revocation_confirmed_at IS NOT NULL OR "
        "(revocation_confirmed_by_user_id IS NULL AND revocation_note IS NULL)",
    )
    op.create_check_constraint(
        f"ck_{t}_revocation_secret_only",
        t,
        "revocation_confirmed_at IS NULL OR check_type = 'secret_detection' OR secret_category",
    )

    op.create_index(
        f"ix_{t}_project_status",
        t,
        ["project_id", "status"],
        postgresql_where=sa.text("status IS NOT NULL"),
    )
    _not_null_index(t, "assignee_user_id", "assignee")
    op.create_index(
        f"ix_{t}_open_due",
        t,
        ["due_on"],
        # nosemgrep: avoid-sqlalchemy-text
        postgresql_where=sa.text(
            f"due_on IS NOT NULL AND {_in('status', _AUTO_RESOLVABLE_STATUSES)}"
        ),
    )
    _not_null_index(t, "analyst_user_id")
    _not_null_index(t, "revocation_confirmed_by_user_id")
    _not_null_index(t, "active_exception_id")


# The CHECKs above allow NULL users so that a later user deletion (SET NULL)
# does not invalidate a decided row. That leaves a gap at the moment of
# approval: a row could be written as approved with no requester or no
# approver, and the not-self-approved CHECK would pass. This trigger closes it
# for the write that approves, and for a write that re-points the approver or
# requester of an approved row to another person. A SET NULL changes neither
# to a non-NULL value and passes.
_EXCEPTION_APPROVAL_GUARD = """
CREATE FUNCTION finding_exceptions_guard_approval()
RETURNS trigger AS $$
BEGIN
  IF NEW.status = 'approved' AND (
       TG_OP = 'INSERT'
       OR OLD.status IS DISTINCT FROM 'approved'
       OR (NEW.approver_user_id IS NOT NULL
           AND NEW.approver_user_id IS DISTINCT FROM OLD.approver_user_id)
       OR (NEW.requested_by_user_id IS NOT NULL
           AND NEW.requested_by_user_id IS DISTINCT FROM OLD.requested_by_user_id)
     ) THEN
    IF NEW.requested_by_user_id IS NULL
       OR NEW.approver_user_id IS NULL
       OR NEW.approver_user_id = NEW.requested_by_user_id THEN
      RAISE EXCEPTION 'an exception is approved by someone other than its requester'
        USING ERRCODE = 'check_violation',
              TABLE = 'finding_exceptions',
              CONSTRAINT = 'trg_finding_exceptions_approval_guard';
    END IF;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;

CREATE TRIGGER trg_finding_exceptions_approval_guard
  BEFORE INSERT OR UPDATE ON finding_exceptions
  FOR EACH ROW EXECUTE FUNCTION finding_exceptions_guard_approval();
"""

# ``active_exception_id`` is a plain FK because a group rule has no project to
# compose with. This keeps the tenant boundary: the exception belongs to the
# finding's project, or is a group rule of the project's group or one of its
# ancestors (``groups.path`` holds the ancestor ids, 0091). It also refuses an
# exception of another gate and a finding-scope exception of another finding.
# Checked when the column is written; moving a project to another group later
# does not re-check rows already pointing at a group rule.
_ACTIVE_EXCEPTION_SCOPE = """
CREATE FUNCTION security_findings_check_active_exception()
RETURNS trigger AS $$
DECLARE
  e record;
  project_group uuid;
  ancestors uuid[];
BEGIN
  SELECT x.project_id, x.group_id, x.check_type, x.scope_kind, x.security_finding_id
    INTO e
    FROM public.finding_exceptions x
   WHERE x.id = NEW.active_exception_id;
  IF NOT FOUND THEN
    RETURN NULL;  -- the FK reports a missing row
  END IF;
  IF e.project_id IS NOT NULL THEN
    IF e.project_id <> NEW.project_id THEN
      RAISE EXCEPTION 'active exception belongs to another project'
        USING ERRCODE = 'check_violation', TABLE = 'security_findings',
              CONSTRAINT = 'trg_security_findings_active_exception_scope';
    END IF;
  ELSE
    SELECT g.id, g.path INTO project_group, ancestors
      FROM public.projects p JOIN public.groups g ON g.id = p.group_id
     WHERE p.id = NEW.project_id;
    IF project_group IS DISTINCT FROM e.group_id
       AND NOT (e.group_id = ANY (coalesce(ancestors, '{}'::uuid[]))) THEN
      RAISE EXCEPTION 'active exception is a rule of a group outside the project''s tree'
        USING ERRCODE = 'check_violation', TABLE = 'security_findings',
              CONSTRAINT = 'trg_security_findings_active_exception_scope';
    END IF;
  END IF;
  IF (e.check_type IS NOT NULL AND e.check_type <> NEW.check_type)
     OR (e.scope_kind = 'finding' AND e.security_finding_id <> NEW.id) THEN
    RAISE EXCEPTION 'active exception does not cover this finding'
      USING ERRCODE = 'check_violation', TABLE = 'security_findings',
            CONSTRAINT = 'trg_security_findings_active_exception_scope';
  END IF;
  RETURN NULL;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;

CREATE CONSTRAINT TRIGGER trg_security_findings_active_exception_scope_insert
  AFTER INSERT ON security_findings
  FOR EACH ROW
  WHEN (NEW.active_exception_id IS NOT NULL)
  EXECUTE FUNCTION security_findings_check_active_exception();

CREATE CONSTRAINT TRIGGER trg_security_findings_active_exception_scope_update
  AFTER UPDATE OF active_exception_id, project_id, check_type ON security_findings
  FOR EACH ROW
  WHEN (NEW.active_exception_id IS NOT NULL)
  EXECUTE FUNCTION security_findings_check_active_exception();
"""


def _create_triggers() -> None:
    op.execute(_EXCEPTION_APPROVAL_GUARD)
    op.execute(_ACTIVE_EXCEPTION_SCOPE)


def _generalize_approvals() -> None:
    t = _APPROVALS
    op.alter_column(t, "finding_id", existing_type=sa.UUID(as_uuid=True), nullable=True)
    for column, target in (
        ("security_finding_id", _FINDINGS),
        ("hold_id", _HOLDS),
        ("exception_id", _EXCEPTIONS),
    ):
        op.add_column(t, _fk(column, f"{target}.id", "RESTRICT", nullable=True))
    op.create_check_constraint(
        f"ck_{t}_one_subject",
        t,
        "num_nonnulls(finding_id, security_finding_id, hold_id, exception_id) = 1",
    )
    for column in ("security_finding_id", "hold_id", "exception_id"):
        subject = column.removesuffix("_id")
        # One open request per subject, as uq_transition_approvals_open does
        # for SCA findings.
        op.create_index(
            f"uq_{t}_open_{subject}",
            t,
            [column],
            unique=True,
            postgresql_where=sa.text("state = 'pending'"),
        )
        # The partial unique index only covers pending rows; RESTRICT has to
        # find decided ones too.
        _not_null_index(t, column)


def _grant() -> None:
    # Literal SQL, as in earlier migrations. No DELETE: units, judgment states
    # and holds are updated, never removed; targets go with their finding by
    # FK cascade, which runs as the table owner; exceptions are kept (D2-7).
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE ON security_check_units TO trustedoss_app;
                GRANT SELECT, INSERT, UPDATE ON security_check_judgment_states TO trustedoss_app;
                GRANT SELECT, INSERT, UPDATE ON security_finding_targets TO trustedoss_app;
                GRANT SELECT, INSERT, UPDATE ON security_finding_holds TO trustedoss_app;
                GRANT SELECT, INSERT, UPDATE ON finding_exceptions TO trustedoss_app;
                REVOKE DELETE ON security_check_units FROM trustedoss_app;
                REVOKE DELETE ON security_check_judgment_states FROM trustedoss_app;
                REVOKE DELETE ON security_finding_targets FROM trustedoss_app;
                REVOKE DELETE ON security_finding_holds FROM trustedoss_app;
                REVOKE DELETE ON finding_exceptions FROM trustedoss_app;
            ELSE
                RAISE NOTICE 'trustedoss_app role not found - '
                    'single-role legacy mode (no-op)';
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    # Order follows the FKs: holds point at units, targets at holds, the
    # finding columns at exceptions, approvals at all three.
    _create_units()
    _create_judgment_states()
    _create_holds()
    _create_targets()
    _create_exceptions()
    _expand_findings()
    _create_triggers()
    _generalize_approvals()
    _grant()


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
