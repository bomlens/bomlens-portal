"""scans: record the requested and the scanned commit (stage 4)

Revision ID: 0126
Revises: 0125
Create Date: 2026-12-19

Phase: DevSecOps stage 4, unit 4-06 (commit-pinned scans, G5-0)
Kind: schema (three nullable columns and four CHECK constraints; no data
migration)
Forward-only: yes

What:
  - ``scans.requested_sha`` VARCHAR(64) NULL: the commit the trigger asked
    for. NULL when it named none.
  - ``scans.scanned_sha`` VARCHAR(64) NULL: ``git rev-parse HEAD`` of the
    tree the worker scanned.
  - ``scans.sha_source`` VARCHAR(16) NULL: ``pinned``, ``ref_head``,
    ``default_branch`` or ``ref_fallback``.
  - CHECK constraints: both commit columns hold full lowercase hex (40 or 64
    digits), ``sha_source`` is one of the four values, and a scan that
    requested a commit cannot record a different one.

Why:
  - A verdict published for a commit has to describe that commit (decision
    D4-1). Until now a scan fetched a ref and, when the ref was gone, the
    default branch, and recorded no commit at all.

Notes:
  - Existing rows get NULL in all three columns: nothing was recorded, which
    is a different statement from any recorded value.
  - ``ADD COLUMN`` without a default does not rewrite the table. The CHECK
    constraints are added NOT VALID: every existing row is NULL and passes
    them, so validating would only scan the table under lock to prove what
    is already known. New writes are checked either way. A later contract
    step may VALIDATE them.
  - ``lock_timeout`` is 10 seconds, as in 0122, 0124 and 0125.
  - The app role already holds SELECT, INSERT, UPDATE on ``scans``; new
    columns need no grant.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0126"
down_revision: str | None = "0125"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SHA = "^([0-9a-f]{40}|[0-9a-f]{64})$"

#: (name, expression). Frozen literals, no outside input.
_CHECKS: tuple[tuple[str, str], ...] = (
    ("ck_scans_requested_sha", f"requested_sha IS NULL OR requested_sha ~ '{_SHA}'"),
    ("ck_scans_scanned_sha", f"scanned_sha IS NULL OR scanned_sha ~ '{_SHA}'"),
    (
        "ck_scans_sha_source",
        "sha_source IS NULL OR sha_source IN "
        "('pinned', 'ref_head', 'default_branch', 'ref_fallback')",
    ),
    (
        "ck_scans_pinned_sha_matches",
        "requested_sha IS NULL OR scanned_sha IS NULL OR scanned_sha = requested_sha",
    ),
)


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.add_column("scans", sa.Column("requested_sha", sa.String(64), nullable=True))
    op.add_column("scans", sa.Column("scanned_sha", sa.String(64), nullable=True))
    op.add_column("scans", sa.Column("sha_source", sa.String(16), nullable=True))
    for name, expression in _CHECKS:
        # Built from the frozen _CHECKS constant above, with no outside input.
        # nosemgrep: sqlalchemy-execute-raw-query
        op.execute(f"ALTER TABLE scans ADD CONSTRAINT {name} CHECK ({expression}) NOT VALID")
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
