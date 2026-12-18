"""Reject the waiting two-person requests no decision can apply (stage 2b-17)

Revision ID: 0118
Revises: 0117
Create Date: 2026-12-18

Phase: DevSecOps stage 2b, unit 2b-17
Kind: data (one UPDATE on transition_approvals with its audit rows; no
      schema change)
Forward-only: yes

What:
  - Every ``transition_approvals`` row still ``pending`` that names a
    finding (``security_finding_id``) and asks for ``suppressed`` is closed
    as ``rejected``, with ``decided_at`` now, no decider and
    ``decision_note`` = ``DECISION_NOTE``. Each closed request gets one
    ``audit_logs`` row (``update`` on ``transition_approvals``, the request's
    group), as a decision through the portal does.

Why:
  - Up to 0.30.x a request on a pair not cut over could ask for
    ``suppressed``, and the cutover moved it onto the identity row as it
    was. The finding layer refuses ``suppressed`` on every gate
    (``services.security_finding_transition.GATE_FORBIDDEN_TARGETS``: an
    exception is the way), so approving such a request answers 422, and
    while it waits the one-open-request index
    (``uq_transition_approvals_open_security_finding``) refuses every new
    request on the finding. Rejecting it ends both; the requester can ask
    for an exception instead.

Notes:
  - Separate from 0117 (schema) per CLAUDE.md section 6. Both run in the
    same transaction of one ``alembic upgrade``, so 0117's lock on
    ``transition_approvals`` still holds.
  - Idempotent: one statement, which reads ``state = 'pending'`` and writes
    the audit rows only for the rows it closed; a second run finds none.
  - The table is small (open requests only); no chunking.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0118"
down_revision: str | None = "0117"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

#: ``decision_note`` of a request this revision closes.
DECISION_NOTE = (
    "closed without a decision by the 0.31.0 upgrade: a finding cannot be moved "
    "to 'suppressed' through a request; ask for an exception instead"
)
#: ``audit_logs.request_id`` of the rows it writes.
AUDIT_REQUEST_ID = "migration_0118"

REJECT = f"""
WITH closed AS (
    UPDATE transition_approvals
       SET state = 'rejected',
           decided_by_user_id = NULL,
           decided_at = now(),
           decision_note = '{DECISION_NOTE.replace("'", "''")}'
     WHERE state = 'pending'
       AND security_finding_id IS NOT NULL
       AND target_status = 'suppressed'
    RETURNING id, team_id, security_finding_id, decided_at
)
INSERT INTO audit_logs (actor_user_id, group_id, action, target_table, target_id,
                        request_id, diff)
SELECT NULL, closed.team_id, 'update', 'transition_approvals', closed.id::text,
       '{AUDIT_REQUEST_ID}',
       jsonb_build_object(
           'event', 'approval_closed_by_upgrade',
           'security_finding_id', closed.security_finding_id,
           'previous_state', 'pending',
           'state', 'rejected',
           'decided_at', closed.decided_at,
           'decision_note', '{DECISION_NOTE.replace("'", "''")}',
           'reason', 'target_status_suppressed'
       )
  FROM closed
"""


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.execute(REJECT)
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
