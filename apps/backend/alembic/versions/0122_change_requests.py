"""change_requests: a policy change that waits for a second person (stage 4)

Revision ID: 0122
Revises: 0120
Create Date: 2026-12-19

Phase: DevSecOps stage 4, unit 4-03 (G3-1b)
Kind: schema (one new empty table, one column with a constant default on
      ``organizations``, one enum label; no data migration)
Forward-only: yes

What:
  - ``notification_kind`` gets ``change_request_decided``: the requester is
    told when their request is applied, rejected or expires. Added outside a
    transaction block, as in 0049 and 0102, and first, so the DDL below runs
    in the revision's own transaction.
  - ``organizations.policy_revision`` BIGINT NOT NULL DEFAULT 0, CHECK >= 0:
    a counter every applied policy change raises by one. A request records
    the value it was made against (``base_revision``); approving it after
    the counter moved is refused, because the change was worked out against
    a policy that is no longer the one in force.
  - ``change_requests``: one row per requested change::
        organization_id       UUID NOT NULL  -- FK organizations, CASCADE
        group_id              UUID NULL      -- the group whose admins decide;
                                             -- NULL for an organization-wide
                                             -- target (super admins decide).
                                             -- (group_id, organization_id) FK
                                             -- to groups, CASCADE
        target_kind           VARCHAR(32)    -- CHECK, see _TARGET_KINDS
        target_id             UUID           -- what the kind names (the
                                             -- group, project, service or
                                             -- organization the change is on)
        target_key            VARCHAR(128)   -- '' or the part of the target
                                             -- (a check type, a setting)
        payload               JSONB          -- the requested change, an object
        base_revision         BIGINT >= 0    -- organizations.policy_revision
                                             -- when the request was made
        classification        VARCHAR(16)    -- loosening, other
        state                 VARCHAR(16)    -- pending, applied, rejected,
                                             -- cancelled, expired
        justification         TEXT NULL      -- the requester's reason
        requested_by_user_id  UUID NULL      -- FK users, SET NULL
        decided_by_user_id    UUID NULL      -- FK users, SET NULL; set only
                                             -- by a decision (applied, rejected)
        decision_note         TEXT NULL
        closed_at             TIMESTAMPTZ    -- when it left pending, NULL
                                             -- exactly while pending
        expires_at            TIMESTAMPTZ    -- after created_at
        created_at, updated_at
  - Partial unique index ``uq_change_requests_one_pending``: one pending
    request per (target_kind, target_id, target_key). A second request on
    the same target would let a decider approve half of a question.
  - Indexes for the queue (group, state), the organization's queue, the
    expiry sweep (pending by expires_at) and the two user FKs.
  - GRANT SELECT, INSERT, UPDATE on ``change_requests`` to ``trustedoss_app``;
    no DELETE (a request is closed, never removed; group and organization
    deletion cascade as the table owner's FK action).

Why:
  - Stage 4 units plan (2026-12-18), unit 4-03 and D4-6, with revision 1 of
    the stage 3 plan: a weakening of enforcement (a gate policy, a security
    check policy, a not-applicable declaration, a baseline key, an
    organization setting, a service's exposure or environment) does not
    apply on one person's word. Units 4-05a and later create the requests
    and register how each kind is applied; this revision only adds the
    record.

Notes:
  - The vocabularies are written out below and frozen with this revision; the
    same tuples live in ``models.change_request`` and a contract test holds
    the copies and the live CHECKs together.
  - Plain DDL inside the revision's transaction. ``ADD COLUMN`` with a
    constant default does not rewrite ``organizations``; it and the FKs take
    short ``ACCESS EXCLUSIVE`` / ``SHARE ROW EXCLUSIVE`` locks on
    ``organizations``, ``groups`` and ``users``. ``lock_timeout`` is set to
    10 seconds first, as in 0119 (the enum ``ADD VALUE`` in its autocommit
    step included), so an upgrade that meets a running worker
    fails fast and can be retried instead of queueing everything behind it.
  - Numbered 0122 on 0120: 0121 is taken by a unit in flight; the two are
    renumbered at merge if they land in the other order.
  - Audit: the table is audited by the ORM flush listener (``core.audit``),
    like every table not listed in ``_NON_AUDITED_TABLES``.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0122"
down_revision: str | None = "0120"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NOW = sa.text("now()")
GEN_UUID = sa.text("gen_random_uuid()")

# Frozen with this revision; a change is a new revision replacing the CHECK.
_TARGET_KINDS = (
    "check_policy",
    "gate_policy",
    "not_applicable",
    "baseline_key",
    "org_setting",
    "service_attribute",
)
_CLASSIFICATIONS = ("loosening", "other")
_STATES = ("pending", "applied", "rejected", "cancelled", "expired")

#: Vocabulary CHECKs by name, read by the contract tests.
_VOCAB_CHECKS: dict[str, tuple[str, ...]] = {
    "ck_change_requests_target_kind": _TARGET_KINDS,
    "ck_change_requests_classification": _CLASSIFICATIONS,
    "ck_change_requests_state": _STATES,
}


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{v}'" for v in values) + ")"


def _create_change_requests() -> None:
    t = "change_requests"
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
        sa.Column("target_kind", sa.String(32), nullable=False),
        sa.Column("target_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("target_key", sa.String(128), nullable=False, server_default=sa.text("''")),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.Column("base_revision", sa.BigInteger(), nullable=False),
        sa.Column("classification", sa.String(16), nullable=False),
        sa.Column("state", sa.String(16), nullable=False, server_default=sa.text("'pending'")),
        sa.Column("justification", sa.Text(), nullable=True),
        sa.Column(
            "requested_by_user_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "decided_by_user_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("decision_note", sa.Text(), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        sa.ForeignKeyConstraint(
            ["group_id", "organization_id"],
            ["groups.id", "groups.organization_id"],
            ondelete="CASCADE",
            name=f"fk_{t}_group",
        ),
        sa.CheckConstraint(_in("target_kind", _TARGET_KINDS), name=f"ck_{t}_target_kind"),
        sa.CheckConstraint(_in("classification", _CLASSIFICATIONS), name=f"ck_{t}_classification"),
        sa.CheckConstraint(_in("state", _STATES), name=f"ck_{t}_state"),
        sa.CheckConstraint("jsonb_typeof(payload) = 'object'", name=f"ck_{t}_payload_object"),
        sa.CheckConstraint("base_revision >= 0", name=f"ck_{t}_base_revision"),
        sa.CheckConstraint("expires_at > created_at", name=f"ck_{t}_expires_after_created"),
        sa.CheckConstraint(
            "(state = 'pending') = (closed_at IS NULL)", name=f"ck_{t}_closed_when_not_pending"
        ),
        sa.CheckConstraint(
            "decided_by_user_id IS NULL OR state IN ('applied', 'rejected')",
            name=f"ck_{t}_decider_only_when_decided",
        ),
        sa.CheckConstraint(
            "justification IS NULL OR btrim(justification) <> ''",
            name=f"ck_{t}_justification_not_blank",
        ),
    )
    op.create_index(
        "uq_change_requests_one_pending",
        t,
        ["target_kind", "target_id", "target_key"],
        unique=True,
        postgresql_where=sa.text("state = 'pending'"),
    )
    # The queue of a group; leads with group_id, so it also serves the FK.
    op.create_index(f"ix_{t}_group_state", t, ["group_id", "state"])
    # The organization's queue; serves the organizations FK.
    op.create_index(f"ix_{t}_organization_state", t, ["organization_id", "state"])
    op.create_index(
        f"ix_{t}_pending_expires_at",
        t,
        ["expires_at"],
        postgresql_where=sa.text("state = 'pending'"),
    )
    op.create_index(f"ix_{t}_requested_by_user_id", t, ["requested_by_user_id"])
    op.create_index(f"ix_{t}_decided_by_user_id", t, ["decided_by_user_id"])


def _add_policy_revision() -> None:
    op.add_column(
        "organizations",
        sa.Column("policy_revision", sa.BigInteger(), nullable=False, server_default="0"),
    )
    op.create_check_constraint(
        "ck_organizations_policy_revision", "organizations", "policy_revision >= 0"
    )


def _grant() -> None:
    # 0014's default privileges give SELECT and INSERT on new tables.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE ON change_requests TO trustedoss_app;
                REVOKE DELETE ON change_requests FROM trustedoss_app;
            ELSE
                RAISE NOTICE 'trustedoss_app role not found - '
                    'single-role legacy mode (no-op)';
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    with op.get_context().autocommit_block():
        # ADD VALUE takes a lock on the type and runs outside the revision's
        # transaction, so it gets its own (session) lock_timeout; the RESET
        # at the end clears it.
        op.execute("SET lock_timeout = '10s'")
        op.execute("ALTER TYPE notification_kind ADD VALUE IF NOT EXISTS 'change_request_decided'")
    # Fail fast rather than queue behind a running worker (see Notes).
    op.execute("SET LOCAL lock_timeout = '10s'")
    _add_policy_revision()
    _create_change_requests()
    _grant()
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
