"""security_findings.verdict_changed_at: the SCA write token of a cut-over pair

Revision ID: 0112
Revises: 0111
Create Date: 2026-12-16

Phase: DevSecOps stage 2b, unit 2b-10e
Kind: schema (one column; no data migration)
Forward-only: yes

What:
  - ``security_findings.verdict_changed_at TIMESTAMPTZ NOT NULL DEFAULT
    now()``: when a person's verdict or ownership (assignee, committed date,
    ticket) of the finding last changed. The verdict accessor and the stage
    2a assignment write move it; a scan save, the portal observation, the
    SLA refresh and a ticket check do not.

Why:
  - The SCA API's ``If-Match`` token on a cut-over pair was the identity
    row's ``updated_at``, which every scan save and ticket check moves, so an
    open drawer's save failed with 409 after an unrelated scan, and a
    teammate could make others' saves fail by repeating scans (2b-08a
    security review, stage 2b units plan section 13, unit 2b-10e).
  - A timestamp rather than a version counter: the token is the API's
    ``updated_at`` datetime field, echoed back as ``if_match``, and a pair
    not cut over keeps the snapshot row's ``updated_at``. A timestamp keeps
    the response shape and the token type of both pair states. Writers set
    ``greatest(now, verdict_changed_at + 1 microsecond)``, so every change
    moves it strictly forward even at an equal or earlier clock reading, as
    a counter would.

Notes:
  - ``now()`` is stable, not volatile, so ``ADD COLUMN ... NOT NULL DEFAULT
    now()`` is a catalog-only change on PostgreSQL 11 and later: existing
    rows read the time of the upgrade without a table rewrite. That value is
    a valid token for every existing row, so there is no backfill revision.
    No pair can be cut over in production yet (the cutover script refuses
    to run without ``--force`` until unit 2b-10c and no beat runs it until
    2b-12); on an installation that forced one, an open drawer of a cut-over
    pair gets one 409 after the upgrade and reloads.
  - The cutover write ban function of 0110
    (``vulnerability_findings_refuse_cutover_verdict_write``) guards the
    snapshot table only; this column is on ``security_findings`` and the
    function does not need to name it.
  - ``ADD COLUMN`` takes ``ACCESS EXCLUSIVE`` on ``security_findings`` for a
    catalog change; ``lock_timeout`` is set to 10 seconds first, as in 0110,
    so an upgrade that meets a running worker fails fast and can be retried.
  - No index: the column is read with the row it belongs to, never searched.
  - No GRANT changes: column privileges follow the table.
  - Forward-only per CLAUDE.md section 6: ``downgrade()`` raises.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0112"
down_revision: str | None = "0111"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_ADD = (
    "ALTER TABLE security_findings "
    "ADD COLUMN verdict_changed_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()"
)


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.execute(_ADD)
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
