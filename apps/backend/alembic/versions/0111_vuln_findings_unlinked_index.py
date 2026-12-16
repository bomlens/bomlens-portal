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
  - A plain build inside the migration's transaction, like the earlier index
    revisions in this tree. ``CONCURRENTLY`` was tried and dropped: it needs
    Alembic's autocommit block, whose commit releases the run's migration
    advisory lock (``alembic/env.py``), so a second migrator could start the
    same revision, take the index under construction for a failed build and
    drop it, then fail on the version row. The plain build blocks writes to
    ``vulnerability_findings`` while it runs, which an upgrade window allows;
    the index is partial and holds only unlinked rows.
  - No GRANT: an index needs none.
  - Forward-only per CLAUDE.md section 6: ``downgrade()`` raises.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0111"
down_revision: str | None = "0110"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CREATE = (
    "CREATE INDEX IF NOT EXISTS ix_vuln_findings_unlinked "
    "ON vulnerability_findings (scan_id) WHERE security_finding_id IS NULL"
)


def upgrade() -> None:
    op.execute(_CREATE)


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
