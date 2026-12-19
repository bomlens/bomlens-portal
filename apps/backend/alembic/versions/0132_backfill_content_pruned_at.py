"""security_check_runs: mark runs whose content retention already removed

Revision ID: 0132
Revises: 0131
Create Date: 2026-12-20

Phase: DevSecOps stage 4, unit 4-10 (G5-2)
Kind: data (batched UPDATE of security_check_runs; no schema change)
Forward-only: yes
Idempotent: yes

What:
  - Sets ``content_pruned_at`` (added by 0131) on the existing runs whose
    content the security check retention removed before 0131 recorded it.
    A ``success`` gate verdict refuses a run so marked; without this an old
    pruned run would still read as evidence with its results.

The rule, derived from step 1 of ``services.security_check_retention``
(``prune_run_content``):
  - That step only touches runs with ``source = 'sarif_upload'`` and
    ``processing_status = 'completed'``, and it leaves such a run with
    ``document_path`` and ``cleaned_document_sha256`` NULL and no row in
    ``security_check_results``. It does not change the run's counts:
    ``results_stored`` still says how many result rows ingest stored.
  - So a completed upload with no result rows is marked when either
    ``results_stored > 0`` (it had rows and they are gone), or its gate keeps
    a cleaned copy (every check type but ``secret_detection``, as
    ``integrations.sarif.cleaned.NO_DOCUMENT_CHECK_TYPES`` stood at this
    revision) and ``document_path`` is NULL (ingest always writes the copy
    for such a gate, so only the prune clears it on a completed run).
  - A completed upload with no results and no copy to keep (a clean
    ``secret_detection`` run) is never a prune candidate and is left alone,
    as is every run not completed or not an upload.

Notes:
  - The time retention removed the content is not recorded anywhere, so the
    mark is the time this revision ran (``now()``); readers only test it for
    NULL.
  - Batches of ``BATCH`` rows by id, each a short UPDATE, until one changes
    nothing. Only rows still NULL are touched, so running it again changes
    nothing. ``lock_timeout`` is 10 seconds: a worker holding a run (ingest,
    retention) makes the upgrade fail fast instead of queueing behind it.
  - No audit rows: ``security_check_runs`` updates by the retention are not
    audited either, and the column is bookkeeping, not a decision.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from alembic import op

revision: str = "0132"
down_revision: str | None = "0131"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

#: Rows changed by one UPDATE.
BATCH = 5000
#: Check types whose gate keeps no cleaned copy, frozen with this revision.
_NO_DOCUMENT_CHECK_TYPES = ("secret_detection",)

_MARK = sa.text(
    """
    UPDATE security_check_runs
       SET content_pruned_at = now()
     WHERE id IN (
           SELECT r.id
             FROM security_check_runs AS r
            WHERE r.content_pruned_at IS NULL
              AND r.source = 'sarif_upload'
              AND r.processing_status = 'completed'
              AND NOT EXISTS (
                    SELECT 1 FROM security_check_results AS res
                     WHERE res.run_id = r.id
                  )
              AND (
                    r.results_stored > 0
                    OR (r.document_path IS NULL
                        AND r.check_type <> ALL (:no_document))
                  )
            ORDER BY r.id
            LIMIT :batch
           )
    """
).bindparams(sa.bindparam("no_document", type_=sa.ARRAY(sa.String())))


def mark_pruned_runs(connection: Connection, batch: int = BATCH) -> int:
    """Mark every run the rule above matches; returns how many were marked."""
    marked = 0
    while True:
        result = connection.execute(
            _MARK, {"no_document": list(_NO_DOCUMENT_CHECK_TYPES), "batch": batch}
        )
        changed = int(result.rowcount or 0)
        marked += changed
        if changed == 0:
            return marked


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    mark_pruned_runs(op.get_bind())
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
