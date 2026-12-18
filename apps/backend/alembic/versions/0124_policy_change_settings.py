"""organizations: policy change approval and gate policy floor settings (stage 4)

Revision ID: 0124
Revises: 0123
Create Date: 2026-12-19

Phase: DevSecOps stage 4, unit 4-05a (D4-5, D4-6)
Kind: schema (two columns with constant defaults on ``organizations``; no
      data migration)
Forward-only: yes

What:
  - ``organizations.policy_change_approval`` VARCHAR(16) NOT NULL DEFAULT
    'off', CHECK IN ('off', 'loosening_only', 'all'): which per-gate policy
    writes wait for a second person. ``off`` applies every write at once,
    ``loosening_only`` turns a write that weakens enforcement into a change
    request, ``all`` turns every write into one.
  - ``organizations.gate_policy_floor`` BOOLEAN NOT NULL DEFAULT false:
    whether the organization's ``gate_policies`` row becomes a floor a group
    cannot go below (D4-5). Nothing reads it yet; it is stored here so that
    turning it off can go through a change request from the start.

Why:
  - Stage 4 units plan (2026-12-18), unit 4-05a, D4-5 and D4-6, with
    revision 1 of the stage 3 plan: lowering ``policy_change_approval`` and
    turning ``gate_policy_floor`` off are themselves change requests, and
    ``policy_change_approval`` defaults to ``off`` during the 0.31.x patch
    series (the next minor turns it to ``loosening_only``).
  - Columns, not ``settings`` keys, for the reason 0083 gives: a misspelt
    JSONB key reads as NULL and would silently fall back to the loosest
    behaviour. A CHECK keeps the values to the strictness order's domain
    (``services.policy_strictness``).

Notes:
  - ``ADD COLUMN`` with a constant default does not rewrite the table; it
    takes a short ``ACCESS EXCLUSIVE`` lock on ``organizations``, so
    ``lock_timeout`` is set to 10 seconds first, as in 0122.
  - Existing organizations get ``off`` and ``false``, which is today's
    behaviour.
  - Follows 0123 (stored finding priority, unit 3-06).
  - The app role already holds SELECT, INSERT, UPDATE on ``organizations``;
    new columns need no grant.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0124"
down_revision: str | None = "0123"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Frozen with this revision; a change is a new revision replacing the CHECK.
_POLICY_CHANGE_APPROVAL = ("off", "loosening_only", "all")

#: Vocabulary CHECKs by name, read by the contract tests.
_VOCAB_CHECKS: dict[str, tuple[str, ...]] = {
    "ck_organizations_policy_change_approval": _POLICY_CHANGE_APPROVAL,
}


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{v}'" for v in values) + ")"


def upgrade() -> None:
    # Fail fast rather than queue behind a running worker (see Notes).
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.add_column(
        "organizations",
        sa.Column(
            "policy_change_approval",
            sa.String(16),
            nullable=False,
            server_default=sa.text("'off'"),
        ),
    )
    op.create_check_constraint(
        "ck_organizations_policy_change_approval",
        "organizations",
        _in("policy_change_approval", _POLICY_CHANGE_APPROVAL),
    )
    op.add_column(
        "organizations",
        sa.Column(
            "gate_policy_floor",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
