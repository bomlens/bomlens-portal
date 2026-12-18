"""security_check_policies: how each gate is enforced, per organization and group

Revision ID: 0121
Revises: 0120
Create Date: 2026-12-19

Phase: DevSecOps stage 4, unit 4-04
Kind: schema (one new empty table; no data migration)
Forward-only: yes

What:
  - ``security_check_policies``::
        id                  UUID PK
        organization_id     UUID NOT NULL  FK organizations, CASCADE
        group_id            UUID NULL      NULL = the organization row;
                                           (group_id, organization_id) FK
                                           groups (id, organization_id), CASCADE
        check_type          VARCHAR(32) NOT NULL  one of the six gates
        block_severity      VARCHAR(16) NULL  critical | high | medium | low | info
        enforcement_mode    VARCHAR(16) NULL  observe | warn | block
        missing_run_mode    VARCHAR(16) NULL  pending | failed
        created_by_user_id  UUID NULL      FK users, SET NULL
        created_at, updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
  - Unique ``(organization_id, group_id, check_type)``, and a partial unique
    index on ``(organization_id, check_type) WHERE group_id IS NULL`` for the
    organization row (NULLs are distinct in the first).
  - GRANT SELECT, INSERT, UPDATE, DELETE to ``trustedoss_app`` where that
    role exists. Unit 4-05a writes the table; removing a group's override is
    a delete.

Why:
  - Stage 4 units plan (2026-12-18), unit 4-04 and D4-2: a policy table for
    every gate, apart from the SCA-only ``gate_policies``. A NULL policy
    column means "inherit", as in ``gate_policies``. The resolver
    (``services.security_check_policy``) folds the organization value in as
    a floor (D4-5).

Notes:
  - Nothing reads or writes the table yet outside the resolver, which no
    gate path calls before unit 4-08. With no rows the resolver answers what
    the build gate does today, so the table is additive and changes no
    behaviour (release rule for 0.31.0).
  - The composite FK uses ``uq_groups_id_organization`` from 0119, so a
    group row cannot carry another organization's id.
  - Audit: written through the ORM, audited by the flush listener
    (``core.audit``) like every table not listed in ``_NON_AUDITED_TABLES``.
  - Plain DDL inside the revision's transaction. The new FKs take
    ``SHARE ROW EXCLUSIVE`` on ``organizations``, ``groups`` and ``users``
    until the upgrade commits; writes to those wait, reads do not.
    ``lock_timeout`` is 10 seconds, so an upgrade that meets a running
    worker fails fast and can be retried with the workers stopped.
  - Vocabularies are written out below and frozen with this revision. The
    same tuples live in ``models.security_check_vocab`` and, as orders, in
    ``services.policy_strictness``; contract tests hold the copies together.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0121"
down_revision: str | None = "0120"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NOW = sa.text("now()")
GEN_UUID = sa.text("gen_random_uuid()")

# Frozen with this revision; a change is a new revision replacing the CHECK.
_CHECK_TYPES = ("secret_detection", "sast", "sca", "container", "iac", "dast")
_BLOCK_SEVERITIES = ("critical", "high", "medium", "low", "info")
_ENFORCEMENT_MODES = ("observe", "warn", "block")
_MISSING_RUN_MODES = ("pending", "failed")

#: Vocabulary CHECKs by name, read by the contract tests.
_VOCAB_CHECKS: dict[str, tuple[str, ...]] = {
    "ck_security_check_policies_check_type": _CHECK_TYPES,
    "ck_security_check_policies_block_severity": _BLOCK_SEVERITIES,
    "ck_security_check_policies_enforcement_mode": _ENFORCEMENT_MODES,
    "ck_security_check_policies_missing_run_mode": _MISSING_RUN_MODES,
}


def _list(values: tuple[str, ...]) -> str:
    return "(" + ", ".join(f"'{v}'" for v in values) + ")"


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN {_list(values)}"


def _nullable_in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IS NULL OR {column} IN {_list(values)}"


def upgrade() -> None:
    # Fail fast rather than queue behind a running worker (see Notes).
    op.execute("SET LOCAL lock_timeout = '10s'")
    t = "security_check_policies"
    op.create_table(
        t,
        sa.Column("id", sa.UUID(as_uuid=True), primary_key=True, server_default=GEN_UUID),
        sa.Column(
            "organization_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("group_id", sa.UUID(as_uuid=True), nullable=True),
        sa.Column("check_type", sa.String(32), nullable=False),
        sa.Column("block_severity", sa.String(16), nullable=True),
        sa.Column("enforcement_mode", sa.String(16), nullable=True),
        sa.Column("missing_run_mode", sa.String(16), nullable=True),
        sa.Column(
            "created_by_user_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        sa.ForeignKeyConstraint(
            ["group_id", "organization_id"],
            ["groups.id", "groups.organization_id"],
            ondelete="CASCADE",
            name=f"fk_{t}_group",
        ),
        sa.CheckConstraint(_in("check_type", _CHECK_TYPES), name=f"ck_{t}_check_type"),
        sa.CheckConstraint(
            _nullable_in("block_severity", _BLOCK_SEVERITIES), name=f"ck_{t}_block_severity"
        ),
        sa.CheckConstraint(
            _nullable_in("enforcement_mode", _ENFORCEMENT_MODES),
            name=f"ck_{t}_enforcement_mode",
        ),
        sa.CheckConstraint(
            _nullable_in("missing_run_mode", _MISSING_RUN_MODES),
            name=f"ck_{t}_missing_run_mode",
        ),
        sa.UniqueConstraint(
            "organization_id", "group_id", "check_type", name=f"uq_{t}_org_group_check"
        ),
    )
    op.create_index(
        f"uq_{t}_org_default",
        t,
        ["organization_id", "check_type"],
        unique=True,
        postgresql_where=sa.text("group_id IS NULL"),
    )
    op.create_index(f"ix_{t}_group_id", t, ["group_id"])
    op.create_index(f"ix_{t}_created_by_user_id", t, ["created_by_user_id"])
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE
                    ON security_check_policies TO trustedoss_app;
            ELSE
                RAISE NOTICE 'trustedoss_app role not found - '
                    'single-role legacy mode (no-op)';
            END IF;
        END
        $$;
        """
    )
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
