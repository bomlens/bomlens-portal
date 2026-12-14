"""security findings: where an exception paused the SLA clock

Revision ID: 0109
Revises: 0108
Create Date: 2026-12-14

Phase: DevSecOps stage 2a, unit 2a-12
Kind: schema (two columns and one CHECK on one table; no data migration)
Forward-only: yes

What:
  - ``security_findings.sla_paused_on`` (date, NULL): the UTC day an approved
    exception that pauses the SLA started covering the finding. NULL while
    the clock runs.
  - ``security_findings.sla_paused_until`` (date, NULL): the last day of the
    exception that pauses it now. A pause never counts past that day, also
    when nothing ran on the day after (the setting was off, the project was
    archived, the refresh ran late).
  - ``security_findings.sla_paused_days`` (integer, NOT NULL, default 0): the
    days of earlier pauses that ended, added to the deadline.
  - ``ck_security_findings_sla_paused_days``: not negative.
  - ``ck_security_findings_sla_paused_until``: set exactly while a pause is
    recorded.

Why:
  - Plan UI 9 and unit 2a-12: an approved exception with ``pauses_sla`` stops
    the remediation clock, and the clock goes on with the days it had left
    when the exception ends. ``due_on`` is derived from ``sla_started_at``,
    the window of the gate and severity, and these columns. An
    exception's own dates cannot tell when it began covering a finding (a
    rule exception covers findings that appear later), so the start of each
    pause is recorded on the finding.

Notes:
  - ``ADD COLUMN ... DEFAULT 0 NOT NULL`` is a catalog-only change on
    PostgreSQL 11 and later; the table is not rewritten. The CHECKs are
    added ``NOT VALID`` and validated in a second statement, so the scan of
    existing rows runs under ``SHARE UPDATE EXCLUSIVE`` rather than blocking
    writes; every existing row holds the defaults.
  - No GRANT changes: no table is added, and the app role already has
    SELECT and UPDATE on ``security_findings``.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0109"
down_revision: str | None = "0108"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_FINDINGS = "security_findings"


def upgrade() -> None:
    op.add_column(_FINDINGS, sa.Column("sla_paused_on", sa.Date(), nullable=True))
    op.add_column(_FINDINGS, sa.Column("sla_paused_until", sa.Date(), nullable=True))
    op.add_column(
        _FINDINGS,
        sa.Column("sla_paused_days", sa.Integer(), nullable=False, server_default=sa.text("0")),
    )
    # Literal statements: the SAST gate refuses formatted SQL in migrations.
    op.execute(
        "ALTER TABLE security_findings ADD CONSTRAINT ck_security_findings_sla_paused_days "
        "CHECK (sla_paused_days >= 0) NOT VALID"
    )
    op.execute(
        "ALTER TABLE security_findings VALIDATE CONSTRAINT ck_security_findings_sla_paused_days"
    )
    op.execute(
        "ALTER TABLE security_findings ADD CONSTRAINT ck_security_findings_sla_paused_until "
        "CHECK ((sla_paused_on IS NULL) = (sla_paused_until IS NULL)) NOT VALID"
    )
    op.execute(
        "ALTER TABLE security_findings VALIDATE CONSTRAINT ck_security_findings_sla_paused_until"
    )


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
