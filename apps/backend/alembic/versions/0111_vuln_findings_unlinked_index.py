"""partial index on the scan findings not linked to a finding identity

Revision ID: 0111
Revises: 0110
Create Date: 2026-12-16

Kind: schema (one additive partial index; no column change, no data migration)
Forward-only: yes

What:
  - ``ix_vuln_findings_unlinked`` on ``vulnerability_findings (scan_id)
    WHERE security_finding_id IS NULL``

Why: the SCA verdict cutover (stage 2b, unit 2b-10a) reports each project and
package gate as ``unlinked_rows`` while one of its scan findings has no
identity row. That question is asked at every metrics scrape and on every
``GET /v1/projects/{id}``, over every pair. The only index on the column is
``ix_vuln_findings_security_finding_id``, partial on ``IS NOT NULL``, so the
answer read every snapshot row of each pair. Linked rows are the normal
state, so this index holds next to nothing and the question costs one probe
per scan.

Notes:
  - Built ``CONCURRENTLY``, unlike the earlier index revisions in this tree:
    ``vulnerability_findings`` is the largest table of a deployment, and a
    plain build would block scan saves for its duration. ``CREATE INDEX
    CONCURRENTLY`` cannot run in a transaction, so it runs in Alembic's
    autocommit block, which commits what the run did so far first. That
    commit also releases the run's migration advisory lock (``alembic/env.py``),
    so the lock is taken again right after the block.
  - A build that failed leaves an invalid index of the same name, which
    ``IF NOT EXISTS`` would keep; such an index is dropped first.
  - No GRANT: an index needs none.
  - Forward-only per CLAUDE.md section 6: ``downgrade()`` raises.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0111"
down_revision: str | None = "0110"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

#: The migration advisory lock of ``alembic/env.py``
#: (``MIGRATION_ADVISORY_LOCK_KEY``), taken again after the autocommit block.
_RELOCK = "SELECT pg_advisory_xact_lock(6075166039590127442)"

_INVALID = (
    "SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
    "JOIN pg_namespace n ON n.oid = c.relnamespace "
    "WHERE c.relname = 'ix_vuln_findings_unlinked' "
    "AND n.nspname = current_schema() AND NOT i.indisvalid"
)
_DROP_INVALID = "DROP INDEX CONCURRENTLY IF EXISTS ix_vuln_findings_unlinked"
_CREATE = (
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vuln_findings_unlinked "
    "ON vulnerability_findings (scan_id) WHERE security_finding_id IS NULL"
)


def upgrade() -> None:
    with op.get_context().autocommit_block():
        bind = op.get_bind()
        # nosemgrep: avoid-sqlalchemy-text
        if bind.execute(sa.text(_INVALID)).first() is not None:
            op.execute(_DROP_INVALID)
        op.execute(_CREATE)
    op.execute(_RELOCK)


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
