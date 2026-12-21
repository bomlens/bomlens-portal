"""security check policies: a ``block_priority`` threshold (stage 4-23)

Revision ID: 0139
Revises: 0138
Create Date: 2026-12-21

Phase: DevSecOps stage 4, unit 4-23
Kind: schema (four columns and one CHECK; no data migration)
Forward-only: yes

What:
  - ``security_check_policies.block_priority`` VARCHAR(16) NULL: the stored
    finding priority (stage 3, unit 3-06) at or above which a finding counts
    against the gate, besides ``block_severity``. NULL means "not decided
    here", as for every policy column; with no row deciding it the gate has
    no priority threshold.
  - ``ck_security_check_policies_block_priority``: NULL or one of the
    priority tiers ``urgent``, ``high``, ``medium``, ``low``.
  - ``security_check_judgment_states``: ``priority_inputs_revision`` BIGINT
    NOT NULL DEFAULT 0, ``priority_settled_revision`` BIGINT NULL,
    ``priority_settled_model`` VARCHAR(8) NULL and ``priority_attempted_at``
    TIMESTAMPTZ NULL (the catch-up beat's last try). They say whether the stored
    priority tiers of a project and gate are up to date
    (``services.priority_debt``). Every existing row reads NULL, "owes a
    computation", until the next one of the whole pair.

Why:
  - Unit 4-23 lets a gate block on a finding's priority as well as its
    severity. A finding blocks when either threshold says so.
  - A gate must not trust a tier an input has moved away from, so the change
    records it in its own transaction.

Notes:
  - Additive only. A nullable column without a default is a catalog change.
    The CHECK is added NOT VALID and validated in the same transaction, so
    that does not shorten the ``ACCESS EXCLUSIVE`` lock: it is held through
    the validation scan until the migration commits. The scan is short
    because the table is small (at most one row per group and gate, and one
    per organization and gate). ``lock_timeout`` (10 seconds, as in 0125 to
    0130) bounds the wait for the lock, not how long it is held.
  - The BIGINT column has a constant default, so adding it rewrites no row.
  - The app role already has the privileges it needs on both tables (0121
    and the state table's own migration); a new column needs no new grant.
  - Nothing reads the column for a verdict while ``BLOCK_PRIORITY_ENABLED``
    is off, and the API refuses to write it then.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0139"
down_revision: str | None = "0138"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Frozen with this revision; a change is a new revision replacing the CHECK.
_BLOCK_PRIORITY = ("urgent", "high", "medium", "low")

#: Vocabulary CHECKs by name, read by the contract tests.
_VOCAB_CHECKS: dict[str, tuple[str, ...]] = {
    "ck_security_check_policies_block_priority": _BLOCK_PRIORITY,
}

_NAME = "ck_security_check_policies_block_priority"


def _nullable_in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IS NULL OR {column} IN (" + ", ".join(f"'{v}'" for v in values) + ")"


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.add_column(
        "security_check_policies",
        sa.Column("block_priority", sa.String(16), nullable=True),
    )
    # Built from the frozen _NAME and _BLOCK_PRIORITY constants above, with no
    # outside input.
    # nosemgrep: sqlalchemy-execute-raw-query
    op.execute(
        f"ALTER TABLE security_check_policies ADD CONSTRAINT {_NAME} "
        f"CHECK ({_nullable_in('block_priority', _BLOCK_PRIORITY)}) NOT VALID"
    )
    # nosemgrep: sqlalchemy-execute-raw-query
    op.execute(f"ALTER TABLE security_check_policies VALIDATE CONSTRAINT {_NAME}")
    op.add_column(
        "security_check_judgment_states",
        sa.Column(
            "priority_inputs_revision", sa.BigInteger(), nullable=False, server_default=sa.text("0")
        ),
    )
    op.add_column(
        "security_check_judgment_states",
        sa.Column("priority_settled_revision", sa.BigInteger(), nullable=True),
    )
    op.add_column(
        "security_check_judgment_states",
        sa.Column("priority_settled_model", sa.String(8), nullable=True),
    )
    op.add_column(
        "security_check_judgment_states",
        sa.Column("priority_attempted_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
