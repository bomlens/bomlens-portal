"""SCA verdict cutover: refusal record per pair and the arming marker (2b-12b)

Revision ID: 0115
Revises: 0114
Create Date: 2026-12-17

Phase: DevSecOps stage 2b, unit 2b-12b
Kind: schema (three columns, two CHECKs, one table; no data migration)
Forward-only: yes

What:
  - ``security_check_judgment_states.sca_verdict_cutover_refusal
    VARCHAR(32)`` (``no_unit_target`` | ``units_held``, package gates only)
    ``sca_verdict_cutover_refused_at TIMESTAMPTZ`` and
    ``sca_verdict_cutover_refusal_basis TIMESTAMPTZ``, set together: why the
    pair's last cutover attempt refused it, when, and the latest finish time
    of the pair's succeeded scans or change of its project that the attempt
    saw. Neither refusal can be computed in SQL (a unit target is read by
    Python, a held unit needs the first resolution's plan), so the pair
    states read the record while no scan finished and the project did not
    change after the basis. The basis is compared with the same columns it
    was taken from, so the workers' clocks and the database's never meet. A
    cutover clears all three.
  - ``sca_verdict_cutover_arming``: at most one row (``id = 1``), written by
    a full ``python -m scripts.sca_verdict_cutover --dry-run``: when, by
    whom, and the preview's counts. The cutover beat moves nothing until it
    exists.

Why:
  - Review before turning the cutover on (stage 2b plan, 12-17): a pair with
    no unit target, or with every unit held at its first resolution, would
    be cut over with neither resolution nor SLA (plan M1), so it stays; and
    the beat must not move anything before an operator has seen what it will
    move.

Notes:
  - Plain DDL in the revision's transaction, ``lock_timeout`` 10 seconds as
    in 0113. ``ADD COLUMN`` without a default is a catalog-only change; the
    CHECKs are added ``NOT VALID`` and then validated (every row holds NULL).
    No ``CONCURRENTLY`` and no autocommit block.
  - GRANT: SELECT, INSERT, UPDATE on the new table to ``trustedoss_app``, no
    DELETE (a later preview replaces the row). The new columns follow the
    table-level privileges of ``security_check_judgment_states``.
  - Forward-only per CLAUDE.md section 6: ``downgrade()`` raises.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0115"
down_revision: str | None = "0114"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

#: ``models.security_finding_vocab.SCA_VERDICT_CUTOVER_REFUSALS``, written out
#: (a revision does not import application code; a unit test holds the two
#: equal).
REFUSALS: tuple[str, ...] = ("no_unit_target", "units_held")
PACKAGE_CHECK_TYPES: tuple[str, ...] = ("sca", "container")


def _in(values: Sequence[str]) -> str:
    return "(" + ", ".join(f"'{value}'" for value in values) + ")"


STATEMENTS: tuple[str, ...] = (
    """
    ALTER TABLE security_check_judgment_states
        ADD COLUMN sca_verdict_cutover_refusal VARCHAR(32),
        ADD COLUMN sca_verdict_cutover_refused_at TIMESTAMPTZ,
        ADD COLUMN sca_verdict_cutover_refusal_basis TIMESTAMPTZ
    """,
    f"""
    ALTER TABLE security_check_judgment_states
        ADD CONSTRAINT ck_security_check_judgment_states_cutover_refusal
        CHECK (
            sca_verdict_cutover_refusal IS NULL
            OR (sca_verdict_cutover_refusal IN {_in(REFUSALS)}
                AND check_type IN {_in(PACKAGE_CHECK_TYPES)})
        ) NOT VALID
    """,
    """
    ALTER TABLE security_check_judgment_states
        ADD CONSTRAINT ck_security_check_judgment_states_cutover_refused_at
        CHECK (
            (sca_verdict_cutover_refusal IS NULL) = (sca_verdict_cutover_refused_at IS NULL)
            AND (sca_verdict_cutover_refusal IS NULL)
                = (sca_verdict_cutover_refusal_basis IS NULL)
        ) NOT VALID
    """,
    """
    ALTER TABLE security_check_judgment_states
        VALIDATE CONSTRAINT ck_security_check_judgment_states_cutover_refusal
    """,
    """
    ALTER TABLE security_check_judgment_states
        VALIDATE CONSTRAINT ck_security_check_judgment_states_cutover_refused_at
    """,
    """
    CREATE TABLE sca_verdict_cutover_arming (
        id SMALLINT NOT NULL DEFAULT 1,
        armed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        operator VARCHAR(128) NOT NULL,
        pair_counts JSONB NOT NULL,
        CONSTRAINT pk_sca_verdict_cutover_arming PRIMARY KEY (id),
        CONSTRAINT ck_sca_verdict_cutover_arming_single_row CHECK (id = 1)
    )
    """,
    """
    DO $$
    BEGIN
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
            GRANT SELECT, INSERT, UPDATE ON sca_verdict_cutover_arming TO trustedoss_app;
            REVOKE DELETE ON sca_verdict_cutover_arming FROM trustedoss_app;
        ELSE
            RAISE NOTICE 'trustedoss_app role not found - single-role legacy mode (no-op)';
        END IF;
    END
    $$;
    """,
)


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    for statement in STATEMENTS:
        op.execute(statement)
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
