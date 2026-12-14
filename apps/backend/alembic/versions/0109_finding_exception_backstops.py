"""finding exceptions: an expiry after the request day, one open exception per finding

Revision ID: 0109
Revises: 0107
Create Date: 2026-12-14

Phase: DevSecOps stage 2a, unit 2a-11
Kind: schema (one CHECK and one partial unique index; no data migration)
Forward-only: yes

What:
  - ``ck_finding_exceptions_expiry_after_request``: ``expires_on`` is later
    than the UTC day of ``requested_at``.
  - ``uq_finding_exceptions_open_finding``: a unique index on
    ``security_finding_id`` over the rows whose status is ``requested`` or
    ``approved``.

Why:
  - Both rules are the service's (``services.finding_exception_rules.
    check_expiry`` and the duplicate check of
    ``services.finding_exception_service``). The table now holds them too, so
    a write that skips the service, or two requests that race past the
    duplicate check, cannot store an exception that ends before it starts or
    a second open exception for one finding.
  - The unique index covers the finding scope only. ``security_finding_id``
    is set by that scope alone, and a finding fixes its project and gate, so
    one open exception per finding is exactly the service rule for that
    scope. The wider scopes compare nullable columns with IS NOT DISTINCT
    FROM, which a unique index cannot express; the service's advisory lock
    stays their only guard.

Notes:
  - The CHECK is added validated: ``ADD CONSTRAINT`` scans the table once.
    Finding exceptions have been behind ``SECURITY_FINDING_STATES_ENABLED``,
    which has always been off in released installs, so the table is empty
    there and the scan is free. A row that broke the rule would stop the
    upgrade with the constraint name rather than be kept silently.
  - The index is built without CONCURRENTLY for the same reason. It does not
    replace ``ix_finding_exceptions_security_finding_id``, which covers every
    row and serves the foreign key.
  - No GRANT changes: no table is added.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0109"
down_revision: str | None = "0107"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_EXCEPTIONS = "finding_exceptions"


def upgrade() -> None:
    op.create_check_constraint(
        "ck_finding_exceptions_expiry_after_request",
        _EXCEPTIONS,
        "expires_on > (requested_at AT TIME ZONE 'UTC')::date",
    )
    op.create_index(
        "uq_finding_exceptions_open_finding",
        _EXCEPTIONS,
        ["security_finding_id"],
        unique=True,
        postgresql_where=sa.text(
            "status IN ('requested', 'approved') AND security_finding_id IS NOT NULL"
        ),
    )


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
