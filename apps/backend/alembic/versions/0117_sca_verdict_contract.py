"""SCA verdict contract: drop the scan rows' verdict columns (stage 2b-17)

Revision ID: 0117
Revises: 0116
Create Date: 2026-12-18

Phase: DevSecOps stage 2b, unit 2b-17
Kind: schema (one table added and filled from the columns it replaces,
      columns, indexes, a trigger and its function dropped, CHECKs rebuilt)
Forward-only: yes

What:
  1. A pre-check that stops the upgrade, with what to do, while
     - a pair ``(project, package gate)`` whose scans hold findings has no
       ``security_check_judgment_states.sca_verdict_cutover_at`` (neither cut
       over nor finalized; an archived project's pairs count), or
     - a ``transition_approvals`` row still names a scan finding row
       (``finding_id``).
     Both are what ``python -m scripts.sca_verdict_cutover --check`` of
     0.30.1 reports; on 0.30.1 a plain run (the move) and then
     ``--finalize`` end both (``--finalize`` leaves ``pending`` pairs to the
     move).
  2. ``vulnerability_finding_verdict_archive``: one row per scan finding row
     whose verdict, assignment or ticket columns hold anything (a status
     other than ``new``, or any of the other columns set), with the scan
     finding id, its scan, project, identity row, package and advisory, every
     dropped column (``first_detected_at`` included) and the row's own times.
     The cutover's audit rows name at most twenty losing candidates per
     finding and leave out ``analysis_source`` and ``vex_origin``; this keeps
     the values of every row. A row whose dropped columns are all at their
     defaults (``first_detected_at`` aside, which every row has and the
     identity row carries as the earliest) is not copied.
  3. Dropped from ``vulnerability_findings``: ``status``, ``analysis_state``,
     ``analysis_justification``, ``analysis_source``, ``vex_origin``,
     ``analyst_user_id``, ``analyzed_at``, ``assignee_user_id``, ``due_on``,
     ``ticket_url``, ``ticket_key``, ``ticket_status``, ``ticket_resolved``,
     ``ticket_checked_at``, ``ticket_check_error``, ``first_detected_at``
     (``services.sca_verdict.MOVED_SNAPSHOT_COLUMNS``), and their indexes
     ``ix_vuln_findings_analyst_user_id``, ``ix_vuln_findings_assignee``,
     ``ix_vuln_findings_due``, ``ix_vuln_findings_scan_status``. What the
     scan observed stays: ``analysis_response``, ``fixed_version``, the
     reachability columns, the link.
  4. The write ban of 0110/0114 (``trg_vulnerability_findings_cutover_verdict_write``
     and ``vulnerability_findings_refuse_cutover_verdict_write()``): it reads
     the dropped columns, so every write of the table would fail at run
     time once they are gone, and there is nothing left for it to guard.
  5. ``transition_approvals.finding_id`` with ``uq_transition_approvals_open``;
     ``ck_transition_approvals_one_subject`` and
     ``ck_transition_approvals_target_status`` rebuilt without it (the
     ``sca_finding`` subject kind).

Why:
  - Stage 2b units plan (2026-12-15), unit 2b-17 and its revision of 12-18:
    the verdict of an SCA or container finding lives on the identity row
    since 0.30.0 (cutover) and 0.30.1 (finalize); nothing reads the scan
    rows' columns any more.

Notes:
  - The pre-check runs first and raises before anything is written, so a
    refused upgrade leaves the database at 0116 and 0.30.1 can be started
    again on it.
  - Plain DDL inside the revision's transaction, ``lock_timeout`` 10 seconds
    as in 0114 to 0116. The revision first takes ``ACCESS EXCLUSIVE`` on
    ``vulnerability_findings`` and ``transition_approvals`` and ``SHARE`` on
    ``security_check_judgment_states`` (``LOCKS``), before the pre-check, and
    holds them until the upgrade commits: under Helm the migration runs as a
    pre-upgrade hook while 0.30.1 pods still serve, and without the locks a
    verdict one of them wrote after the archive copy read the table would be
    dropped with the column, unarchived. ``DROP COLUMN`` is a catalog
    change (no rewrite); the archive copy reads the table once. No
    ``CONCURRENTLY``, no autocommit block.
  - GRANT: none. ``trustedoss_app`` holds no privilege on the new table
    (the default SELECT and INSERT of 0014 are revoked): nothing in the
    application reads or writes it, and it keeps ``ticket_url`` and
    ``analysis_justification`` in plain text. The project's deletion
    (``ON DELETE CASCADE``) and a user's deletion (``ON DELETE SET NULL``)
    are referential actions, which run with the table owner's rights.
  - User anonymisation (ER32, ``scripts.anonymise_user``) does not touch the
    table, as it does not touch the other tables naming a user by id: it
    keeps the ``users`` row and erases its email and name, so
    ``analyst_user_id`` and ``assignee_user_id`` name an anonymised account.
    Free text (``analysis_justification``) is kept as the identity row's
    justification and the audit diffs are.
  - ``security_check_judgment_states.sca_verdict_cutover_at`` stays: it is
    when a pair's verdict moved (or was finalized), which the SLA hand-over
    and the portal judgment still read.
  - Forward-only per CLAUDE.md section 6: ``downgrade()`` raises. A backup
    taken before this revision is restored on 0.30.1 and upgraded again.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0117"
down_revision: str | None = "0116"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

#: ``services.sca_verdict.MOVED_SNAPSHOT_COLUMNS``, written out (a revision
#: does not import application code; a unit test holds the two equal).
DROPPED_COLUMNS: tuple[str, ...] = (
    "status",
    "analysis_state",
    "analysis_justification",
    "analysis_source",
    "vex_origin",
    "analyst_user_id",
    "analyzed_at",
    "assignee_user_id",
    "due_on",
    "ticket_url",
    "ticket_key",
    "ticket_status",
    "ticket_resolved",
    "ticket_checked_at",
    "ticket_check_error",
    "first_detected_at",
)
DROPPED_INDEXES: tuple[str, ...] = (
    "ix_vuln_findings_analyst_user_id",
    "ix_vuln_findings_assignee",
    "ix_vuln_findings_due",
    "ix_vuln_findings_scan_status",
)
ARCHIVE = "vulnerability_finding_verdict_archive"

#: The guidance both refusals carry.
GUIDANCE = (
    "Upgrade to 0.30.2 first, with that release's own files (an installation on "
    "0.30.1 can stay there), and run there, in this order, "
    "'python -m scripts.sca_verdict_cutover' (the move), "
    "'python -m scripts.sca_verdict_cutover --finalize', and "
    "'python -m scripts.sca_verdict_cutover --check'; continue once --check exits 0."
)

#: The refusal; each ``%`` is a count.
REFUSAL = (
    "the SCA verdict cutover is not finished: % project and gate pairs with "
    "findings are neither cut over nor finalized, % two-person requests "
    "still name a scan finding row"
)

PRE_CHECK = f"""
DO $$
DECLARE
  pairs_left bigint;
  requests_left bigint;
BEGIN
  SELECT count(*) INTO pairs_left
    FROM (
      SELECT DISTINCT s.project_id,
             public.security_check_type_of_scan_kind(s.kind::text) AS check_type
        FROM public.scans s
       WHERE EXISTS (SELECT 1 FROM public.vulnerability_findings vf WHERE vf.scan_id = s.id)
    ) p
    LEFT JOIN public.security_check_judgment_states j
      ON j.project_id = p.project_id AND j.check_type = p.check_type
   WHERE j.sca_verdict_cutover_at IS NULL;
  SELECT count(*) INTO requests_left
    FROM public.transition_approvals
   WHERE finding_id IS NOT NULL;
  IF pairs_left > 0 OR requests_left > 0 THEN
    RAISE EXCEPTION '{REFUSAL}', pairs_left, requests_left
      USING HINT = '{GUIDANCE.replace("'", "''")}';
  END IF;
END
$$;
"""

#: Taken first, in this order, and held until the upgrade commits. A 0.30.1
#: pod still serving during a Helm pre-upgrade hook could otherwise write a
#: verdict to a scan finding row after the archive copy read the table, and
#: ``DROP COLUMN`` would drop it with no trace; or open a request on a scan
#: row, or clear a pair's cutover time, after the pre-check counted them.
#: ``SHARE`` on the judgment states lets the pre-check read them and keeps
#: every write out.
LOCKS: tuple[str, ...] = (
    "LOCK TABLE vulnerability_findings, transition_approvals IN ACCESS EXCLUSIVE MODE",
    "LOCK TABLE security_check_judgment_states IN SHARE MODE",
)

_CHANGED = " OR ".join(
    ["vf.status <> 'new'"]
    + [f"vf.{c} IS NOT NULL" for c in DROPPED_COLUMNS if c not in ("status", "first_detected_at")]
)

STATEMENTS: tuple[str, ...] = (
    f"""
    CREATE TABLE {ARCHIVE} (
        vulnerability_finding_id UUID NOT NULL,
        scan_id UUID NOT NULL,
        project_id UUID NOT NULL,
        security_finding_id UUID,
        component_version_id UUID NOT NULL,
        vulnerability_id UUID NOT NULL,
        status vuln_finding_status NOT NULL,
        analysis_state VARCHAR(32),
        analysis_justification TEXT,
        analysis_source TEXT,
        vex_origin JSONB,
        analyst_user_id UUID,
        analyzed_at TIMESTAMPTZ,
        assignee_user_id UUID,
        due_on DATE,
        ticket_url VARCHAR(2048),
        ticket_key VARCHAR(255),
        ticket_status VARCHAR(64),
        ticket_resolved BOOLEAN,
        ticket_checked_at TIMESTAMPTZ,
        ticket_check_error TEXT,
        first_detected_at TIMESTAMPTZ,
        row_created_at TIMESTAMPTZ NOT NULL,
        row_updated_at TIMESTAMPTZ NOT NULL,
        archived_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        CONSTRAINT pk_{ARCHIVE} PRIMARY KEY (vulnerability_finding_id),
        CONSTRAINT fk_{ARCHIVE}_project_id_projects
            FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
        CONSTRAINT fk_{ARCHIVE}_analyst_user_id_users
            FOREIGN KEY (analyst_user_id) REFERENCES users (id) ON DELETE SET NULL,
        CONSTRAINT fk_{ARCHIVE}_assignee_user_id_users
            FOREIGN KEY (assignee_user_id) REFERENCES users (id) ON DELETE SET NULL
    )
    """,
    f"""
    INSERT INTO {ARCHIVE} (
        vulnerability_finding_id, scan_id, project_id, security_finding_id,
        component_version_id, vulnerability_id, {", ".join(DROPPED_COLUMNS)},
        row_created_at, row_updated_at
    )
    SELECT vf.id, vf.scan_id, s.project_id, vf.security_finding_id,
           vf.component_version_id, vf.vulnerability_id,
           {", ".join("vf." + c for c in DROPPED_COLUMNS)},
           vf.created_at, vf.updated_at
      FROM vulnerability_findings vf
      JOIN scans s ON s.id = vf.scan_id
     WHERE {_CHANGED}
    """,
    f"CREATE INDEX ix_vuln_finding_verdict_archive_project_id ON {ARCHIVE} (project_id)",
    (
        "CREATE INDEX ix_vuln_finding_verdict_archive_security_finding_id "
        f"ON {ARCHIVE} (security_finding_id) WHERE security_finding_id IS NOT NULL"
    ),
    (
        "CREATE INDEX ix_vuln_finding_verdict_archive_analyst_user_id "
        f"ON {ARCHIVE} (analyst_user_id) WHERE analyst_user_id IS NOT NULL"
    ),
    (
        "CREATE INDEX ix_vuln_finding_verdict_archive_assignee_user_id "
        f"ON {ARCHIVE} (assignee_user_id) WHERE assignee_user_id IS NOT NULL"
    ),
    f"""
    DO $$
    BEGIN
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
            REVOKE ALL ON {ARCHIVE} FROM trustedoss_app;
        ELSE
            RAISE NOTICE 'trustedoss_app role not found - single-role legacy mode (no-op)';
        END IF;
    END
    $$;
    """,
    # The write ban reads the columns dropped below (0110, 0114).
    "DROP TRIGGER IF EXISTS trg_vulnerability_findings_cutover_verdict_write "
    "ON vulnerability_findings",
    "DROP FUNCTION IF EXISTS vulnerability_findings_refuse_cutover_verdict_write()",
    *(f"DROP INDEX IF EXISTS {name}" for name in DROPPED_INDEXES),
    "ALTER TABLE vulnerability_findings "
    + ", ".join(f"DROP COLUMN {c}" for c in DROPPED_COLUMNS),
    # transition_approvals: the scan finding row subject.
    "ALTER TABLE transition_approvals DROP CONSTRAINT ck_transition_approvals_one_subject",
    "ALTER TABLE transition_approvals DROP CONSTRAINT ck_transition_approvals_target_status",
    "DROP INDEX IF EXISTS uq_transition_approvals_open",
    "ALTER TABLE transition_approvals DROP COLUMN finding_id",
    (
        "ALTER TABLE transition_approvals ADD CONSTRAINT ck_transition_approvals_one_subject "
        "CHECK (num_nonnulls(security_finding_id, hold_id, exception_id) = 1)"
    ),
    (
        "ALTER TABLE transition_approvals ADD CONSTRAINT ck_transition_approvals_target_status "
        "CHECK ((security_finding_id IS NULL OR target_status IN ('new', 'analyzing', "
        "'exploitable', 'not_affected', 'false_positive', 'suppressed', 'fixed')) "
        "AND (hold_id IS NULL OR target_status IN ('fixed')) "
        "AND (exception_id IS NULL OR target_status IN ('approved')))"
    ),
)


def upgrade() -> None:
    # Fail fast rather than queue behind a running worker (see Notes).
    op.execute("SET LOCAL lock_timeout = '10s'")
    # Before the pre-check: nothing may write what it and the archive read
    # until the columns are gone (see Notes).
    for statement in LOCKS:
        op.execute(statement)
    # PRE_CHECK is built from module constants only, with no outside input.
    # nosemgrep: sqlalchemy-execute-raw-query
    op.execute(PRE_CHECK)
    for statement in STATEMENTS:
        op.execute(statement)
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
