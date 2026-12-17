"""Portal runs pin who started their scan (stage 2b, unit 2b-11b)

Revision ID: 0113
Revises: 0112
Create Date: 2026-12-17

Phase: DevSecOps stage 2b, unit 2b-11b
Kind: schema (four columns, two CHECKs, one trigger; no data migration)
Forward-only: yes

What:
  - ``scans.started_by_system BOOLEAN NOT NULL DEFAULT false``: set to true
    only by the server's own scan paths with no person behind them (webhook
    receiver, webhook capacity retry). No API field writes it, and nothing
    reads it from ``scan_metadata``.
  - ``scan_schedules.last_edited_by_user_id``: who last wrote the schedule.
    A scheduled scan names that person (falling back to
    ``created_by_user_id``) as its requester, so they do not release the
    holds its run opens.
  - ``security_check_runs.scan_starter VARCHAR(8)`` (``user`` | ``system``)
    and ``security_check_runs.scan_requester_id UUID``, deliberately WITHOUT
    a foreign key: who started the scan behind a ``self_scan`` run, pinned
    when the run is recorded or first given its portal unit.
  - CHECKs: the requester is set exactly when the starter is ``user``; only
    a ``self_scan`` run has a starter.
  - A trigger refuses to change either column once ``scan_starter`` is set.
    It fires on every UPDATE (no column list), so an UPDATE that names
    neither column but rewrites the row through a rule or a later trigger
    is caught too; the WHEN clause keeps it free for every other write.
    NULL to a value is allowed once, so a run recorded before this revision
    can still be pinned when it is first marked.

Why:
  - A sudden-drop hold of a portal unit is released under separation of
    duties (contract 4.5). A portal run has no baseline key designation, so
    the person who asked for the scan takes the designator's place. Reading
    ``scans.requested_by_user_id`` at release time would not do: the scan
    row is deleted by retention (``runs.scan_id`` becomes NULL) and the
    requester column is ``ON DELETE SET NULL``, so either would quietly lift
    the exclusion. Hence a copy with no foreign key, fixed on the run.
  - Not ``run_key_principal``: its trigger (0096) refuses NULL to a value,
    so a run recorded before this revision could never be pinned, and its
    meaning (the idempotency scope of an upload's ``run_key``) is a
    different one.
  - The system marker is a column rather than a metadata key because a
    person's scan request writes ``scan_metadata``.

Notes:
  - No backfill. Runs recorded before this revision stay unpinned until they
    are marked, and an unpinned run leaves the release to a super admin, as
    before.
  - ``ADD COLUMN`` with a constant default is a catalog-only change on
    PostgreSQL 11 and later; ``lock_timeout`` is 10 seconds as in 0112.
  - The CHECKs are added ``NOT VALID`` and then validated, so the table is
    scanned under ``SHARE UPDATE EXCLUSIVE`` rather than the ``ACCESS
    EXCLUSIVE`` of the ``ADD``. Both run in the migration's transaction.
  - No GRANT changes: privileges on both tables are table-level.
  - Forward-only per CLAUDE.md section 6: ``downgrade()`` raises.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0113"
down_revision: str | None = "0112"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_STATEMENTS = (
    "ALTER TABLE scans ADD COLUMN started_by_system BOOLEAN NOT NULL DEFAULT false",
    "ALTER TABLE security_check_runs ADD COLUMN scan_starter VARCHAR(8)",
    "ALTER TABLE security_check_runs ADD COLUMN scan_requester_id UUID",
    "ALTER TABLE scan_schedules ADD COLUMN last_edited_by_user_id UUID "
    "REFERENCES users(id) ON DELETE SET NULL",
    "ALTER TABLE security_check_runs ADD CONSTRAINT ck_security_check_runs_scan_starter "
    "CHECK (scan_starter IS NULL AND scan_requester_id IS NULL "
    "OR scan_starter = 'user' AND scan_requester_id IS NOT NULL "
    "OR scan_starter = 'system' AND scan_requester_id IS NULL) NOT VALID",
    "ALTER TABLE security_check_runs ADD CONSTRAINT ck_security_check_runs_starter_self_scan "
    "CHECK (scan_starter IS NULL OR source = 'self_scan') NOT VALID",
    "ALTER TABLE security_check_runs VALIDATE CONSTRAINT ck_security_check_runs_scan_starter",
    "ALTER TABLE security_check_runs VALIDATE CONSTRAINT "
    "ck_security_check_runs_starter_self_scan",
    # The function reads no table; the search_path is pinned with pg_temp
    # last so a temporary object cannot shadow anything it names.
    """
CREATE FUNCTION security_check_runs_keep_scan_starter()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'security_check_runs.scan_starter cannot be changed once set'
        USING ERRCODE = 'check_violation',
              CONSTRAINT = 'tr_security_check_runs_scan_starter_pinned';
END
$$
""",
    """
CREATE TRIGGER tr_security_check_runs_scan_starter_pinned
BEFORE UPDATE ON security_check_runs
FOR EACH ROW
WHEN (
    OLD.scan_starter IS NOT NULL
    AND (
        OLD.scan_starter IS DISTINCT FROM NEW.scan_starter
        OR OLD.scan_requester_id IS DISTINCT FROM NEW.scan_requester_id
    )
)
EXECUTE FUNCTION security_check_runs_keep_scan_starter()
""",
)


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    for statement in _STATEMENTS:
        op.execute(statement)
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
