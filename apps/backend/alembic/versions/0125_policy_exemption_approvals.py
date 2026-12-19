"""security checks: link declarations and designations to the request that approved them (stage 4)

Revision ID: 0125
Revises: 0124
Create Date: 2026-12-19

Phase: DevSecOps stage 4, unit 4-05b (PR #842 review, M-1)
Kind: schema (two nullable columns with foreign keys; no data migration)
Forward-only: yes

What:
  - ``project_security_check_settings.change_request_id`` UUID NULL,
    FK ``change_requests(id)`` ON DELETE SET NULL: the applied change request
    that made the current not applicable declaration. NULL for a
    declaration made directly, and whenever ``not_applicable`` is false.
  - ``project_security_check_baseline_keys.change_request_id`` UUID NULL,
    same FK: the applied change request that made this designation. NULL
    for a designation made directly.

Why:
  - Under ``loosening_only`` a declaration or designation made while its
    gate observes or warns applies directly, and so does a later policy
    change that makes the gate block. The pair would leave a blocking gate
    neutralised without anybody approving it. A policy write that makes a
    gate block now counts as loosening for every project with such an
    exemption that no request approved, and this column is how it tells
    them apart (following the hidden loosening rule of unit 4-05a).

Notes:
  - Existing rows get NULL: they were made directly. A block-making policy
    write under ``loosening_only`` or ``all`` therefore asks for approval
    for them, which is the conservative reading.
  - ON DELETE SET NULL: a request that is removed leaves the exemption
    unapproved, never approved.
  - ``ADD COLUMN`` without a default does not rewrite the table; the
    foreign keys are added NOT VALID and validated afterwards so the
    ``SHARE ROW EXCLUSIVE`` lock is short. ``lock_timeout`` is 10 seconds,
    as in 0122 and 0124.
  - The app role already holds SELECT, INSERT, UPDATE on both tables; new
    columns need no grant.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0125"
down_revision: str | None = "0124"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLES = ("project_security_check_settings", "project_security_check_baseline_keys")


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    for table in _TABLES:
        op.add_column(
            table,
            sa.Column("change_request_id", postgresql.UUID(as_uuid=True), nullable=True),
        )
        name = f"fk_{table}_change_request_id"
        # Built from the frozen _TABLES constant above, with no outside input.
        # nosemgrep: sqlalchemy-execute-raw-query
        op.execute(
            f"ALTER TABLE {table} ADD CONSTRAINT {name} FOREIGN KEY (change_request_id) "
            "REFERENCES change_requests (id) ON DELETE SET NULL NOT VALID"
        )
        # nosemgrep: sqlalchemy-execute-raw-query
        op.execute(f"ALTER TABLE {table} VALIDATE CONSTRAINT {name}")
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
