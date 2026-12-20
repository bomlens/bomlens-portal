"""gate_verdicts: delivery state and what a repost needs

Revision ID: 0133
Revises: 0132
Create Date: 2026-12-20

Phase: DevSecOps stage 4, unit 4-11 (G5-3)
Kind: schema (five columns on gate_verdicts; no data migration)
Forward-only: yes

What:
  - ``delivery_state VARCHAR(16) NOT NULL DEFAULT 'none'``: where the status
    stands on the host: ``none`` (nothing sent), ``unknown`` (sent, outcome
    not known, or an earlier unknown post may still land after it),
    ``posted`` (accepted, final), ``failed``.
  - ``delivery_reason VARCHAR(32) NULL``: why it is not ``posted``.
  - ``delivery_pipeline_id BIGINT NULL``: the GitLab pipeline the status is
    attached to.
  - ``delivery_description VARCHAR(255) NULL``: the status text as posted.
  - ``delivery_attempted_at TIMESTAMPTZ NULL``: when the last post was sent.
  - ``delivery_maybe_sent_at TIMESTAMPTZ NULL``: when the newest post whose
    outcome is not known was sent; a later success of the row keeps it.
  - CHECKs: the two vocabularies, ``posted`` only with ``delivery_posted``
    and no reason, a positive pipeline id.

Why:
  A post the portal gave up on (timeout) may still land on the host after a
  newer verdict's post, and a failed post of the newest verdict leaves an
  older status on the host. The newest verdict is then posted again (the
  next write, or 4-13), which needs the pipeline id and the text it was
  posted with, and needs to tell "not known" from "failed".

Notes:
  - Existing rows: none was ever posted (the route was added with this
    unit, behind a setting that is off), so every row takes ``none``. The
    CHECK ``ck_gate_verdicts_posted_state`` holds for them: none is
    ``posted``.
  - Adding a column with a constant default is a catalogue change in
    PostgreSQL 11 and later; no table rewrite.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision: str = "0133"
down_revision: str | None = "0132"
branch_labels: str | None = None
depends_on: str | None = None

_DELIVERY_STATES: tuple[str, ...] = ("none", "unknown", "posted", "failed")
_DELIVERY_REASONS: tuple[str, ...] = (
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

#: Vocabulary CHECKs by name, read by the contract tests.
_VOCAB_CHECKS: dict[str, tuple[str, ...]] = {
    "ck_gate_verdicts_delivery_state": _DELIVERY_STATES,
    "ck_gate_verdicts_delivery_reason": _DELIVERY_REASONS,
}


def _in(values: tuple[str, ...]) -> str:
    return "(" + ", ".join(f"'{v}'" for v in values) + ")"


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    t = "gate_verdicts"
    op.add_column(
        t,
        sa.Column(
            "delivery_state", sa.String(16), nullable=False, server_default=sa.text("'none'")
        ),
    )
    op.add_column(t, sa.Column("delivery_reason", sa.String(32), nullable=True))
    op.add_column(t, sa.Column("delivery_pipeline_id", sa.BigInteger(), nullable=True))
    op.add_column(t, sa.Column("delivery_description", sa.String(255), nullable=True))
    op.add_column(t, sa.Column("delivery_attempted_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(t, sa.Column("delivery_maybe_sent_at", sa.DateTime(timezone=True), nullable=True))
    op.create_check_constraint(
        f"ck_{t}_delivery_state", t, f"delivery_state IN {_in(_DELIVERY_STATES)}"
    )
    op.create_check_constraint(
        f"ck_{t}_delivery_reason",
        t,
        f"delivery_reason IS NULL OR delivery_reason IN {_in(_DELIVERY_REASONS)}",
    )
    op.create_check_constraint(
        f"ck_{t}_posted_state",
        t,
        "delivery_state <> 'posted' OR (delivery_posted AND delivery_reason IS NULL)",
    )
    op.create_check_constraint(
        f"ck_{t}_delivery_pipeline_id",
        t,
        "delivery_pipeline_id IS NULL OR delivery_pipeline_id > 0",
    )
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
