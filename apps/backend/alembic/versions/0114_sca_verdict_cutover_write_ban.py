"""the cutover write ban on vulnerability_findings: attach the trigger

Revision ID: 0114
Revises: 0113
Create Date: 2026-12-17

Phase: DevSecOps stage 2b, unit 2b-12
Kind: schema (one function replaced, one trigger; no data migration)
Forward-only: yes

What:
  - ``trg_vulnerability_findings_cutover_verdict_write``: ``BEFORE INSERT OR
    UPDATE ON vulnerability_findings FOR EACH ROW``, running the function 0110
    created (``vulnerability_findings_refuse_cutover_verdict_write``). Once a
    pair ``(project, package gate)`` is cut over, its verdict, assignment,
    tickets and first detection live on the identity row; a write of those
    columns on one of its snapshot rows is refused with ``check_violation``
    and this trigger's name as the constraint. An insert must leave them at
    their defaults; an update must not change them. A pair not cut over
    writes them as before.
  - The function is replaced with two changes. An update is checked against
    the pair of the row's old scan too (0110 read only the new one), so
    moving a row out of a cut-over pair while changing a moved column is
    refused. And one more allowed case: a user's deletion.
    ``analyst_user_id`` and ``assignee_user_id`` reference ``users`` with
    ``ON DELETE SET NULL``, and the referential action is an ``UPDATE`` this
    trigger sees. An update that only clears those two columns, each to NULL
    and only where the user it named no longer exists, is let through; the
    same update while the user exists is refused like any other.

Why:
  - Stage 2b units plan (2026-12-15, revision 2), section 4.3 and unit 2b-12:
    the trigger is attached once the rescan inheritance skips cut-over pairs
    (2b-10a) and the ticket status service writes the identity row (2b-08a),
    so no legitimate writer is left on a cut-over pair. The reverse sync
    (2b-10d) clears ``sca_verdict_cutover_at`` before it writes the snapshot
    rows, in the same transaction, so the trigger allows it.

Notes:
  - Plain DDL inside the revision's transaction: ``CREATE TRIGGER`` takes
    ``SHARE ROW EXCLUSIVE`` on ``vulnerability_findings`` until the upgrade
    commits, so scan saves wait for the upgrade. ``lock_timeout`` is set to
    10 seconds first, as in 0110, so an upgrade that meets a running worker
    fails fast and can be retried with the workers stopped. No
    ``CONCURRENTLY`` and no autocommit block: either would release the
    migration lock (2b-10a, 0111).
  - Cost: the function returns before its lookup for an insert at the
    defaults and for an update that leaves the moved columns alone (a link,
    a refresh of ``analysis_response``), so a cut-over pair's save pays no
    query. A pair not cut over pays one indexed lookup per row that carries a
    verdict.
  - No pair is cut over in production yet (the cutover beat is off by
    default, ``SCA_VERDICT_CUTOVER_ENABLED``), so attaching the trigger
    refuses nothing that runs today.
  - No GRANT changes: the trigger runs as the writing role, and the function
    reads ``scans``, ``security_check_judgment_states`` and ``users``, which
    the application role reads already.
  - Forward-only per CLAUDE.md section 6: ``downgrade()`` raises.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0114"
down_revision: str | None = "0113"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TRIGGER_NAME = "trg_vulnerability_findings_cutover_verdict_write"
FUNCTION_NAME = "vulnerability_findings_refuse_cutover_verdict_write"

#: The columns that move to the identity row at a cutover (0110
#: ``_MOVED_SNAPSHOT_COLUMNS``), less the two user references, which the
#: function compares on their own.
_UNCHANGED_EXCEPT_USERS = (
    "status",
    "analysis_state",
    "analysis_justification",
    "analysis_source",
    "vex_origin",
    "analyzed_at",
    "due_on",
    "ticket_url",
    "ticket_key",
    "ticket_status",
    "ticket_resolved",
    "ticket_checked_at",
    "ticket_check_error",
    "first_detected_at",
    "scan_id",
)
_USER_COLUMNS = ("analyst_user_id", "assignee_user_id")

# The function of 0110 with the user deletion case added (module docstring),
# and an update checked against the pair of the scan the row leaves as well
# as the one it joins, so a row cannot carry moved values out of a cut-over
# pair by changing its scan. The rest is unchanged: an update that changes
# none of the moved columns (nor the scan the row belongs to) and an insert
# at the defaults return before the lookup; anything else is refused when a
# pair it touches is cut over.
_CUTOVER_WRITE_BAN_FUNCTION = """
CREATE OR REPLACE FUNCTION vulnerability_findings_refuse_cutover_verdict_write()
RETURNS trigger AS $$
DECLARE
  old_scan uuid;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    old_scan := OLD.scan_id;
    IF NEW.status IS NOT DISTINCT FROM OLD.status
       AND NEW.analysis_state IS NOT DISTINCT FROM OLD.analysis_state
       AND NEW.analysis_justification IS NOT DISTINCT FROM OLD.analysis_justification
       AND NEW.analysis_source IS NOT DISTINCT FROM OLD.analysis_source
       AND NEW.vex_origin IS NOT DISTINCT FROM OLD.vex_origin
       AND NEW.analyzed_at IS NOT DISTINCT FROM OLD.analyzed_at
       AND NEW.due_on IS NOT DISTINCT FROM OLD.due_on
       AND NEW.ticket_url IS NOT DISTINCT FROM OLD.ticket_url
       AND NEW.ticket_key IS NOT DISTINCT FROM OLD.ticket_key
       AND NEW.ticket_status IS NOT DISTINCT FROM OLD.ticket_status
       AND NEW.ticket_resolved IS NOT DISTINCT FROM OLD.ticket_resolved
       AND NEW.ticket_checked_at IS NOT DISTINCT FROM OLD.ticket_checked_at
       AND NEW.ticket_check_error IS NOT DISTINCT FROM OLD.ticket_check_error
       AND NEW.first_detected_at IS NOT DISTINCT FROM OLD.first_detected_at
       AND NEW.scan_id IS NOT DISTINCT FROM OLD.scan_id THEN
      IF NEW.analyst_user_id IS NOT DISTINCT FROM OLD.analyst_user_id
         AND NEW.assignee_user_id IS NOT DISTINCT FROM OLD.assignee_user_id THEN
        RETURN NEW;
      END IF;
      -- ON DELETE SET NULL of a deleted user: each changed user column goes
      -- to NULL and the user it named is gone.
      IF (NEW.analyst_user_id IS NOT DISTINCT FROM OLD.analyst_user_id
          OR (NEW.analyst_user_id IS NULL
              AND NOT EXISTS (SELECT 1 FROM public.users u WHERE u.id = OLD.analyst_user_id)))
         AND (NEW.assignee_user_id IS NOT DISTINCT FROM OLD.assignee_user_id
          OR (NEW.assignee_user_id IS NULL
              AND NOT EXISTS (SELECT 1 FROM public.users u WHERE u.id = OLD.assignee_user_id)))
      THEN
        RETURN NEW;
      END IF;
    END IF;
  ELSIF NEW.status = 'new'
        AND NEW.analysis_state IS NULL
        AND NEW.analysis_justification IS NULL
        AND NEW.analysis_source IS NULL
        AND NEW.vex_origin IS NULL
        AND NEW.analyst_user_id IS NULL
        AND NEW.analyzed_at IS NULL
        AND NEW.assignee_user_id IS NULL
        AND NEW.due_on IS NULL
        AND NEW.ticket_url IS NULL
        AND NEW.ticket_key IS NULL
        AND NEW.ticket_status IS NULL
        AND NEW.ticket_resolved IS NULL
        AND NEW.ticket_checked_at IS NULL
        AND NEW.ticket_check_error IS NULL
        AND NEW.first_detected_at IS NULL THEN
    RETURN NEW;
  END IF;
  IF EXISTS (
    SELECT 1
      FROM public.scans s
      JOIN public.security_check_judgment_states j
        ON j.project_id = s.project_id
       AND j.check_type = public.security_check_type_of_scan_kind(s.kind::text)
     WHERE s.id IN (NEW.scan_id, old_scan)
       AND j.sca_verdict_cutover_at IS NOT NULL
  ) THEN
    RAISE EXCEPTION 'the verdict of this project and gate is kept on the finding layer'
      USING ERRCODE = 'check_violation', TABLE = 'vulnerability_findings',
            CONSTRAINT = 'trg_vulnerability_findings_cutover_verdict_write';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
"""

_CUTOVER_WRITE_BAN_TRIGGER = (
    f"CREATE TRIGGER {TRIGGER_NAME} "
    "BEFORE INSERT OR UPDATE ON vulnerability_findings "
    f"FOR EACH ROW EXECUTE FUNCTION {FUNCTION_NAME}()"
)


def upgrade() -> None:
    # Fail fast rather than queue behind a running worker (see Notes).
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.execute(_CUTOVER_WRITE_BAN_FUNCTION)
    op.execute(_CUTOVER_WRITE_BAN_TRIGGER)
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
