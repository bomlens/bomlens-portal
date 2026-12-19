"""security_check_runs: the service and environment a CI reported (stage 3)

Revision ID: 0128
Revises: 0125
Create Date: 2026-12-19

Phase: DevSecOps stage 3, unit 3-09
Kind: schema (two nullable columns, two CHECKs, one partial index; no data
      migration)
Forward-only: yes

What:
  - ``security_check_runs.reported_service`` (VARCHAR(255)) and
    ``reported_environment`` (VARCHAR(16)): the optional ``service`` and
    ``environment`` upload fields, stored as the uploading CI reported them
    after normalization. NULL on every existing row and on every
    ``self_scan`` row.
  - CHECKs: ``reported_environment`` is NULL or one of the frozen values
    below; ``reported_service`` is NULL or not blank.
  - ``ix_security_check_runs_project_reported_service``: ``(project_id,
    received_at DESC, id DESC)`` over the rows that reported a service. It
    serves the latest report per project for the service link suggestions.

Why:
  - Stage 3 units plan, unit 3-09 and D3-8: what a CI reports about where it
    deployed is kept on the run row as a reported value and used only to
    suggest a service link. Priority reads only the service attributes a
    person sets, so a key holder who reports ``non_production`` cannot lower
    a rank.

Notes:
  - Revises 0125, the head of main when this was written. 0126 and 0127
    belong to unit 4-06, not merged yet; whichever of the two lands second
    points its first revision at the other's last one.
  - The CHECKs are added ``NOT VALID``: every existing row holds NULL and
    passes them. New writes are checked from this revision on.
  - Plain DDL inside the revision's transaction, no ``CONCURRENTLY`` (the
    0111 lesson). ``ADD COLUMN`` with no default changes the catalogue only.
    The index build reads the table once under the ``ACCESS EXCLUSIVE`` lock
    the first ``ADD COLUMN`` took, and starts empty since no row matches its
    predicate. ``lock_timeout`` is 10 seconds so an upgrade that meets a
    running worker fails fast and can be retried with the workers stopped.
  - Measured (PostgreSQL 16, local, warm cache) on 1,000,000 runs rows
    (928 MB with indexes, 20 projects): the revision held the lock for 203
    to 271 ms over three runs, of which the index build took 199 to 253 ms
    and the rest under 35 ms; ``alembic upgrade 0128`` took 1.7 s including
    start-up. The index starts at 8 kB. A cold cache adds one sequential
    read of the table. Well under a second, so no ``CONCURRENTLY`` step.
  - No GRANT: privileges on ``security_check_runs`` are table-wide (0095).
  - The vocabulary is a copy frozen with this revision; contract tests hold
    it equal to ``models.security_check_vocab.REPORTED_ENVIRONMENT_VALUES``.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0128"
down_revision: str | None = "0125"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

T = "security_check_runs"

# Frozen with this revision.
_ENVIRONMENTS = ("production", "non_production")

#: CHECKs by name, read by the contract tests.
CHECKS: dict[str, str] = {
    "ck_security_check_runs_reported_environment": (
        "reported_environment IS NULL OR reported_environment IN ("
        + ", ".join(f"'{v}'" for v in _ENVIRONMENTS)
        + ")"
    ),
    "ck_security_check_runs_reported_service_not_blank": (
        "reported_service IS NULL OR btrim(reported_service) <> ''"
    ),
}


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.execute(
        f"ALTER TABLE {T} "
        "ADD COLUMN IF NOT EXISTS reported_service VARCHAR(255), "
        "ADD COLUMN IF NOT EXISTS reported_environment VARCHAR(16)"
    )
    for name, condition in CHECKS.items():
        # Built from the frozen module constants above, with no outside input.
        # nosemgrep: sqlalchemy-execute-raw-query
        op.execute(f"ALTER TABLE {T} ADD CONSTRAINT {name} CHECK ({condition}) NOT VALID")
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_security_check_runs_project_reported_service "
        f"ON {T} (project_id, received_at DESC, id DESC) WHERE reported_service IS NOT NULL"
    )


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
