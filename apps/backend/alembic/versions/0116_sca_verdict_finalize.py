"""SCA verdict finalize: the finalized marker, the left state, convergence (2b-16b)

Revision ID: 0116
Revises: 0115
Create Date: 2026-12-18

Phase: DevSecOps stage 2b, unit 2b-16b
Kind: schema (four columns, two CHECKs; no data migration)
Forward-only: yes

What:
  - ``security_check_judgment_states.sca_verdict_finalized_reason
    VARCHAR(32)``: set with ``sca_verdict_cutover_at`` when the pair was
    finalized instead of cut over (its verdict, assignment, ticket and
    two-person requests moved to the finding layer with no first resolution
    and no SLA start), and why: the pair state that kept it from the cutover,
    or ``new_pair``. NULL on a pair cut over. CHECK: one of the reasons, and
    only beside a cutover time.
  - ``security_check_judgment_states.sca_verdict_left_state VARCHAR(32)`` and
    ``sca_verdict_left_since TIMESTAMPTZ``, set together, package gates
    only: the state the cutover beat last saw the pair left in and since
    when it has been in it unchanged. The beat finalizes a pair left in a
    finalizable state for ``SCA_VERDICT_FINALIZE_AFTER_DAYS``.
  - ``sca_verdict_cutover_arming.converged_at TIMESTAMPTZ``: when a pass
    first found every pair cut over or finalized; from then on a pair with
    nothing on the scan rows starts finalized.

Why:
  - Review of 2b-17 (stage 2b plan, 12-18, D2b-15 revision): pairs the
    cutover refuses (an upload-only source, no or stale default branch scan,
    no unit target, every unit held, the finding workflow off, an archived
    project in any of those) would otherwise keep their verdict on the scan
    rows for ever, and the contract migration cannot drop those columns
    while any pair still reads them.

Notes:
  - Plain DDL in the revision's transaction, ``lock_timeout`` 10 seconds as
    in 0115. ``ADD COLUMN`` without a default is a catalog-only change; the
    CHECKs are added ``NOT VALID`` and then validated (every row holds NULL).
    No ``CONCURRENTLY`` and no autocommit block.
  - GRANT: the new columns follow the table-level privileges of their
    tables (``trustedoss_app`` has SELECT, INSERT, UPDATE on both).
  - Forward-only per CLAUDE.md section 6: ``downgrade()`` raises.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0116"
down_revision: str | None = "0115"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

#: ``models.security_finding_vocab.SCA_VERDICT_FINALIZE_REASONS`` and
#: ``SCA_VERDICT_LEFT_STATES``, written out (a revision does not import
#: application code; a unit test holds them equal).
FINALIZE_REASONS: tuple[str, ...] = (
    "upload_only",
    "no_baseline_scan",
    "stale_baseline_scan",
    "no_unit_target",
    "units_held",
    "states_disabled",
    "unit_already_judged",
    "new_pair",
)
LEFT_STATES: tuple[str, ...] = (
    "pending",
    "unlinked_rows",
    "no_baseline_scan",
    "stale_baseline_scan",
    "upload_only",
    "no_unit_target",
    "units_held",
    "states_disabled",
    "unit_already_judged",
)
PACKAGE_CHECK_TYPES: tuple[str, ...] = ("sca", "container")


def _in(values: Sequence[str]) -> str:
    return "(" + ", ".join(f"'{value}'" for value in values) + ")"


STATEMENTS: tuple[str, ...] = (
    """
    ALTER TABLE security_check_judgment_states
        ADD COLUMN sca_verdict_finalized_reason VARCHAR(32),
        ADD COLUMN sca_verdict_left_state VARCHAR(32),
        ADD COLUMN sca_verdict_left_since TIMESTAMPTZ
    """,
    f"""
    ALTER TABLE security_check_judgment_states
        ADD CONSTRAINT ck_security_check_judgment_states_finalized_reason
        CHECK (
            sca_verdict_finalized_reason IS NULL
            OR (sca_verdict_finalized_reason IN {_in(FINALIZE_REASONS)}
                AND sca_verdict_cutover_at IS NOT NULL)
        ) NOT VALID
    """,
    f"""
    ALTER TABLE security_check_judgment_states
        ADD CONSTRAINT ck_security_check_judgment_states_left_state
        CHECK (
            (sca_verdict_left_state IS NULL) = (sca_verdict_left_since IS NULL)
            AND (sca_verdict_left_state IS NULL
                 OR (sca_verdict_left_state IN {_in(LEFT_STATES)}
                     AND check_type IN {_in(PACKAGE_CHECK_TYPES)}))
        ) NOT VALID
    """,
    """
    ALTER TABLE security_check_judgment_states
        VALIDATE CONSTRAINT ck_security_check_judgment_states_finalized_reason
    """,
    """
    ALTER TABLE security_check_judgment_states
        VALIDATE CONSTRAINT ck_security_check_judgment_states_left_state
    """,
    """
    ALTER TABLE sca_verdict_cutover_arming
        ADD COLUMN converged_at TIMESTAMPTZ
    """,
)


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    for statement in STATEMENTS:
        op.execute(statement)
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
