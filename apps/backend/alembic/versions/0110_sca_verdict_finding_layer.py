"""finding layer expand for the SCA verdict: verdict columns, scan links, cutover state

Revision ID: 0110
Revises: 0109
Create Date: 2026-12-15

Phase: DevSecOps stage 2b, unit 2b-01
Kind: schema (columns, constraints, indexes, triggers and two functions; no
data migration)
Forward-only: yes

What:
  - ``security_findings`` (expand): the person's verdict on a package finding,
    apart from the lifecycle ``status``: ``verdict_status`` (the
    ``vuln_finding_status`` enum), ``analysis_state``, ``analysis_source``,
    ``vex_origin`` (JSONB object of at most 4096 bytes) and
    ``committed_due_on`` (the deadline a person committed to). Where a finding
    was observed: ``observed_by`` (a set of ``sarif`` and ``portal``,
    ``{sarif}`` for every existing row and by default), and the portal's own
    last observation ``portal_last_seen_at`` and ``portal_last_seen_scan_id``
    (SET NULL when the scan goes), apart from the ``last_seen_*`` columns the
    SARIF ingest and retention own. The verdict and portal columns are for
    the package gates (``sca``, ``container``) only.
  - ``resolution_context`` gains ``advisory_withdrawn`` (D2b-8).
  - ``ix_security_findings_open_due`` is rebuilt with the stage 2b open set:
    ``new``, ``analyzing``, ``exploitable``, and ``suppressed`` while
    ``resolved_at`` is NULL. The stage 2a gates never hold ``suppressed``, so
    for them the index means what it meant.
  - ``vulnerability_findings.security_finding_id``: the identity row a scan
    snapshot row belongs to. Nullable, ``ON DELETE NO ACTION DEFERRABLE
    INITIALLY DEFERRED`` (checked at commit), a partial index. Triggers keep
    the link inside one project and the gate of the scan's kind (source and
    sbom scans link ``sca``, container scans ``container``), on every path
    that could move either side: linking, re-pointing a row to another scan,
    moving the identity row, changing the scan's project or kind. The portal
    observation scan is held to the same rule. Each check locks the row it
    reads on the other side (``FOR SHARE``), so a concurrent move of that row
    either waits for the link or sees it.
  - ``security_check_judgment_states.sca_verdict_cutover_at``: when the pair
    moved its verdict to the finding layer. Package gates only.
  - ``security_check_type_of_scan_kind(text)``: the scan kind to gate mapping
    the triggers share (``services.security_check_self_scan.
    CHECK_TYPE_BY_SCAN_KIND``).
  - ``vulnerability_findings_refuse_cutover_verdict_write()``: the function of
    the trigger that will refuse writes to the moved verdict, assignment,
    ticket and ``first_detected_at`` columns of a snapshot row once its pair
    is cut over. No trigger uses it yet; unit 2b-12 attaches it after the
    rescan inheritance and the ticket status service stop writing those
    columns.

Why:
  - Stage 2b units plan (2026-12-15, revision 2) unit 2b-01; section 4.0 (a
    person's verdict and the lifecycle are two states), D2b-4, D2b-5, D2b-8,
    D2b-18, D2b-19, D2b-22, D2b-24 and section 12 (H3, M2, M4).

Notes:
  - Every new column is nullable except ``observed_by``, whose constant
    default makes ``ADD COLUMN ... NOT NULL`` a catalog-only change on
    PostgreSQL 11 and later: existing rows read ``{sarif}`` without a rewrite,
    which is true of them, since only the SARIF ingest has written the table.
  - Locks. The revision runs in one transaction and ``ADD COLUMN`` takes
    ``ACCESS EXCLUSIVE`` on ``security_findings``, ``vulnerability_findings``
    and ``security_check_judgment_states``; the FK to ``scans`` and the
    trigger on it take ``SHARE ROW EXCLUSIVE`` on ``scans``. These locks are
    held to the end, so the ``VALIDATE`` steps below also run under them:
    splitting ``NOT VALID`` from ``VALIDATE`` keeps the old rows' check a
    plain scan, not a shorter lock. Writes to these tables wait for the
    upgrade. ``lock_timeout`` is set to 10 seconds first, so an upgrade that
    meets a running worker fails fast and can be retried with the workers
    stopped, instead of queueing behind it and blocking everything after.
  - Every existing row passes the new constraints: the new columns are NULL
    or the default, and the widened resolution context CHECK accepts every
    value the old one did.
  - The two indexes are built in the transaction, as earlier index revisions
    were. ``ix_vuln_findings_security_finding_id`` is partial on a column
    that is NULL everywhere, so the build reads the table once and writes
    nothing; an operator with a very large table can create it
    ``CONCURRENTLY`` with the same name and predicate before upgrading.
    ``ix_security_findings_open_due`` is dropped and created in the same
    transaction.
  - Retention: ``delete_old_findings`` skips identity rows a snapshot row
    links to (D2b-24); without it the FK would fail the batch's commit.
    ``services.security_check_retention.RESTRICT_FOREIGN_KEYS`` lists the new
    FK and a test compares that list with ``pg_constraint``.
  - Why deferred rather than ``RESTRICT``: deleting a project or an
    organization removes the snapshot rows (through ``scans``) and the
    identity rows (directly) by cascades of one statement. A ``RESTRICT``
    check runs when its identity row goes, so whether it found the snapshot
    rows already gone would depend on the order in which PostgreSQL fires
    the cascade triggers. Checked at commit, the delete succeeds whatever
    that order, and a delete of a linked identity row alone still fails
    (pinned by ``tests/integration/test_sca_verdict_schema.py``).
  - SQL is written out as literals: the SAST gate refuses formatted SQL in
    migrations. The vocabularies below are frozen with this revision; the
    same values live in ``models.security_finding_vocab`` and contract tests
    hold them together.
  - No GRANT changes: no table is added, column privileges follow the table
    grants the app role already holds, and trigger functions run with the
    privileges of the writing role, which reads ``scans``,
    ``security_findings`` and ``security_check_judgment_states`` already.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0110"
down_revision: str | None = "0109"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Frozen vocabularies of this revision. The SQL below spells them out; the
# contract tests compare both the tuples and the SQL with the vocabulary module.
_RESOLUTION_CONTEXTS = (
    "general",
    "tool_version_changed",
    "rules_listing_hold",
    "drop_hold",
    "unit_retired_hold",
    "initial_calc",
    "superseded",
    "advisory_withdrawn",
)
_OBSERVED_BY = ("sarif", "portal")
_PACKAGE_CHECK_TYPES = ("sca", "container")
_SLA_OPEN_STATUSES = ("new", "analyzing", "exploitable")
_OPEN_WHILE_UNRESOLVED_STATUSES = ("suppressed",)
_CHECK_TYPE_BY_SCAN_KIND = {"source": "sca", "sbom": "sca", "container": "container"}
_VEX_ORIGIN_MAX_BYTES = 4096
#: The snapshot columns a cut-over pair no longer writes (plan 4.3):
#: ``_TRIAGE_FIELDS`` without ``analysis_response`` (a Trivy observation, not
#: a verdict), the assignment columns, the ticket check columns and
#: ``first_detected_at``.
_MOVED_SNAPSHOT_COLUMNS = (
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

_FINDINGS = "security_findings"
_SNAPSHOTS = "vulnerability_findings"
_STATES = "security_check_judgment_states"

# ---------------------------------------------------------------------------
# security_findings
# ---------------------------------------------------------------------------

_RESOLUTION_CONTEXT_CHECK = (
    "ALTER TABLE security_findings ADD CONSTRAINT ck_security_findings_resolution_context "
    "CHECK (resolution_context IS NULL OR resolution_context IN ('general', "
    "'tool_version_changed', 'rules_listing_hold', 'drop_hold', 'unit_retired_hold', "
    "'initial_calc', 'superseded', 'advisory_withdrawn')) NOT VALID"
)
_OBSERVED_BY_CHECK = (
    "ALTER TABLE security_findings ADD CONSTRAINT ck_security_findings_observed_by "
    "CHECK (cardinality(observed_by) >= 1 "
    "AND observed_by <@ ARRAY['sarif', 'portal']::varchar[]) NOT VALID"
)
_VEX_ORIGIN_CHECK = (
    "ALTER TABLE security_findings ADD CONSTRAINT ck_security_findings_vex_origin_size "
    "CHECK (vex_origin IS NULL OR (jsonb_typeof(vex_origin) = 'object' "
    "AND octet_length(vex_origin::text) <= 4096)) NOT VALID"
)
_VERDICT_PACKAGE_ONLY_CHECK = (
    "ALTER TABLE security_findings ADD CONSTRAINT ck_security_findings_verdict_package_only "
    "CHECK (check_type IN ('sca', 'container') OR (verdict_status IS NULL "
    "AND analysis_state IS NULL AND analysis_source IS NULL AND vex_origin IS NULL "
    "AND committed_due_on IS NULL)) NOT VALID"
)
_PORTAL_PACKAGE_ONLY_CHECK = (
    "ALTER TABLE security_findings ADD CONSTRAINT ck_security_findings_portal_package_only "
    "CHECK (check_type IN ('sca', 'container') OR (NOT observed_by @> "
    "ARRAY['portal']::varchar[] AND portal_last_seen_at IS NULL "
    "AND portal_last_seen_scan_id IS NULL)) NOT VALID"
)
# The scan id may be cleared by the scan's deletion while the time stays.
_PORTAL_SEEN_PAIR_CHECK = (
    "ALTER TABLE security_findings ADD CONSTRAINT ck_security_findings_portal_seen_pair "
    "CHECK (portal_last_seen_scan_id IS NULL OR portal_last_seen_at IS NOT NULL) NOT VALID"
)
_PORTAL_SCAN_FK = (
    "ALTER TABLE security_findings ADD CONSTRAINT fk_security_findings_portal_last_seen_scan "
    "FOREIGN KEY (portal_last_seen_scan_id) REFERENCES scans (id) ON DELETE SET NULL NOT VALID"
)
_FINDING_VALIDATIONS = (
    "ALTER TABLE security_findings VALIDATE CONSTRAINT ck_security_findings_resolution_context",
    "ALTER TABLE security_findings VALIDATE CONSTRAINT ck_security_findings_observed_by",
    "ALTER TABLE security_findings VALIDATE CONSTRAINT ck_security_findings_vex_origin_size",
    "ALTER TABLE security_findings VALIDATE CONSTRAINT ck_security_findings_verdict_package_only",
    "ALTER TABLE security_findings VALIDATE CONSTRAINT ck_security_findings_portal_package_only",
    "ALTER TABLE security_findings VALIDATE CONSTRAINT ck_security_findings_portal_seen_pair",
    "ALTER TABLE security_findings VALIDATE CONSTRAINT "
    "fk_security_findings_portal_last_seen_scan",
)

# Stage 2b open set (D2b-5, D2b-19, section 12 M2). The predicate of
# services.security_finding_sla.open_condition() for a package gate.
_OPEN_DUE_INDEX = (
    "CREATE INDEX ix_security_findings_open_due ON security_findings (due_on) "
    "WHERE due_on IS NOT NULL AND (status IN ('new', 'analyzing', 'exploitable') "
    "OR (status = 'suppressed' AND resolved_at IS NULL))"
)

# ---------------------------------------------------------------------------
# vulnerability_findings
# ---------------------------------------------------------------------------

_SNAPSHOT_LINK_FK = (
    "ALTER TABLE vulnerability_findings ADD CONSTRAINT "
    "fk_vulnerability_findings_security_finding FOREIGN KEY (security_finding_id) "
    "REFERENCES security_findings (id) ON DELETE NO ACTION "
    "DEFERRABLE INITIALLY DEFERRED NOT VALID"
)
_SNAPSHOT_LINK_VALIDATE = (
    "ALTER TABLE vulnerability_findings VALIDATE CONSTRAINT "
    "fk_vulnerability_findings_security_finding"
)
# Serves the FK check and "the snapshot rows of an identity".
_SNAPSHOT_LINK_INDEX = (
    "CREATE INDEX ix_vuln_findings_security_finding_id ON vulnerability_findings "
    "(security_finding_id) WHERE security_finding_id IS NOT NULL"
)

# ---------------------------------------------------------------------------
# security_check_judgment_states
# ---------------------------------------------------------------------------

_CUTOVER_PACKAGE_ONLY_CHECK = (
    "ALTER TABLE security_check_judgment_states ADD CONSTRAINT "
    "ck_security_check_judgment_states_cutover_package_only "
    "CHECK (sca_verdict_cutover_at IS NULL OR check_type IN ('sca', 'container')) NOT VALID"
)
_CUTOVER_PACKAGE_ONLY_VALIDATE = (
    "ALTER TABLE security_check_judgment_states VALIDATE CONSTRAINT "
    "ck_security_check_judgment_states_cutover_package_only"
)

# ---------------------------------------------------------------------------
# Functions and triggers
# ---------------------------------------------------------------------------

# One mapping for every trigger below. NULL for a kind that has no gate, so a
# comparison with a gate is never true by accident.
_SCAN_KIND_FUNCTION = """
CREATE FUNCTION security_check_type_of_scan_kind(kind text)
RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT CASE kind
    WHEN 'source' THEN 'sca'
    WHEN 'sbom' THEN 'sca'
    WHEN 'container' THEN 'container'
  END
$$;
"""

# A snapshot row links only to an identity row of its scan's project and of
# the gate of its scan's kind. A plain FK cannot say this: the snapshot row
# has no project column and the gate is derived from the scan.
_SNAPSHOT_LINK_SCOPE = """
CREATE FUNCTION vulnerability_findings_check_security_finding()
RETURNS trigger AS $$
DECLARE
  scan_project uuid;
  scan_kind text;
  f record;
BEGIN
  -- FOR SHARE: a concurrent move of either row waits for this link to
  -- commit (and then sees it), or this read waits for the move and reads
  -- the moved row.
  SELECT x.project_id, x.check_type INTO f
    FROM public.security_findings x
   WHERE x.id = NEW.security_finding_id
     FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'a scan finding links to a finding that does not exist'
      USING ERRCODE = 'check_violation', TABLE = 'vulnerability_findings',
            CONSTRAINT = 'trg_vulnerability_findings_security_finding_scope';
  END IF;
  SELECT s.project_id, s.kind::text INTO scan_project, scan_kind
    FROM public.scans s
   WHERE s.id = NEW.scan_id
     FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'a scan finding belongs to a scan that does not exist'
      USING ERRCODE = 'check_violation', TABLE = 'vulnerability_findings',
            CONSTRAINT = 'trg_vulnerability_findings_security_finding_scope';
  END IF;
  IF scan_project IS DISTINCT FROM f.project_id
     OR public.security_check_type_of_scan_kind(scan_kind) IS DISTINCT FROM f.check_type THEN
    RAISE EXCEPTION 'a scan finding links only to a finding of its project and gate'
      USING ERRCODE = 'check_violation', TABLE = 'vulnerability_findings',
            CONSTRAINT = 'trg_vulnerability_findings_security_finding_scope';
  END IF;
  RETURN NULL;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;

CREATE CONSTRAINT TRIGGER trg_vulnerability_findings_security_finding_scope_insert
  AFTER INSERT ON vulnerability_findings
  FOR EACH ROW
  WHEN (NEW.security_finding_id IS NOT NULL)
  EXECUTE FUNCTION vulnerability_findings_check_security_finding();

CREATE CONSTRAINT TRIGGER trg_vulnerability_findings_security_finding_scope_update
  AFTER UPDATE OF security_finding_id, scan_id ON vulnerability_findings
  FOR EACH ROW
  WHEN (NEW.security_finding_id IS NOT NULL)
  EXECUTE FUNCTION vulnerability_findings_check_security_finding();
"""

# The portal observation scan is of the finding's project and gate.
_PORTAL_SCAN_SCOPE = """
CREATE FUNCTION security_findings_check_portal_scan()
RETURNS trigger AS $$
DECLARE
  scan_project uuid;
  scan_kind text;
BEGIN
  SELECT s.project_id, s.kind::text INTO scan_project, scan_kind
    FROM public.scans s
   WHERE s.id = NEW.portal_last_seen_scan_id
     FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the portal observation scan does not exist'
      USING ERRCODE = 'check_violation', TABLE = 'security_findings',
            CONSTRAINT = 'trg_security_findings_portal_scan_scope';
  END IF;
  IF scan_project <> NEW.project_id
     OR public.security_check_type_of_scan_kind(scan_kind) IS DISTINCT FROM NEW.check_type THEN
    RAISE EXCEPTION 'the portal observation scan is of another project or gate'
      USING ERRCODE = 'check_violation', TABLE = 'security_findings',
            CONSTRAINT = 'trg_security_findings_portal_scan_scope';
  END IF;
  RETURN NULL;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;

CREATE CONSTRAINT TRIGGER trg_security_findings_portal_scan_scope_insert
  AFTER INSERT ON security_findings
  FOR EACH ROW
  WHEN (NEW.portal_last_seen_scan_id IS NOT NULL)
  EXECUTE FUNCTION security_findings_check_portal_scan();

CREATE CONSTRAINT TRIGGER trg_security_findings_portal_scan_scope_update
  AFTER UPDATE OF portal_last_seen_scan_id, project_id, check_type ON security_findings
  FOR EACH ROW
  WHEN (NEW.portal_last_seen_scan_id IS NOT NULL)
  EXECUTE FUNCTION security_findings_check_portal_scan();
"""

# The other side of the link rule: an identity row with linked snapshot rows
# keeps its project and gate.
_LINKED_FINDING_SCOPE = """
CREATE FUNCTION security_findings_keep_linked_scope()
RETURNS trigger AS $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM public.vulnerability_findings v
     WHERE v.security_finding_id = NEW.id
  ) THEN
    RAISE EXCEPTION 'a finding that scan findings link to keeps its project and gate'
      USING ERRCODE = 'check_violation', TABLE = 'security_findings',
            CONSTRAINT = 'trg_vulnerability_findings_security_finding_scope';
  END IF;
  RETURN NULL;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;

CREATE CONSTRAINT TRIGGER trg_security_findings_keep_linked_scope
  AFTER UPDATE OF project_id, check_type ON security_findings
  FOR EACH ROW
  WHEN (OLD.project_id IS DISTINCT FROM NEW.project_id
        OR OLD.check_type IS DISTINCT FROM NEW.check_type)
  EXECUTE FUNCTION security_findings_keep_linked_scope();
"""

# And the scan side: a scan with linked rows, or one a finding names as its
# portal observation, keeps a project and kind that still match.
_LINKED_SCAN_SCOPE = """
CREATE FUNCTION scans_keep_linked_scope()
RETURNS trigger AS $$
DECLARE
  gate text := public.security_check_type_of_scan_kind(NEW.kind::text);
BEGIN
  IF EXISTS (
    SELECT 1
      FROM public.vulnerability_findings v
      JOIN public.security_findings f ON f.id = v.security_finding_id
     WHERE v.scan_id = NEW.id
       AND (f.project_id <> NEW.project_id OR f.check_type IS DISTINCT FROM gate)
  ) THEN
    RAISE EXCEPTION 'a scan whose findings are linked keeps its project and kind'
      USING ERRCODE = 'check_violation', TABLE = 'scans',
            CONSTRAINT = 'trg_vulnerability_findings_security_finding_scope';
  END IF;
  IF EXISTS (
    SELECT 1 FROM public.security_findings f
     WHERE f.portal_last_seen_scan_id = NEW.id
       AND (f.project_id <> NEW.project_id OR f.check_type IS DISTINCT FROM gate)
  ) THEN
    RAISE EXCEPTION 'a scan named as a portal observation keeps its project and kind'
      USING ERRCODE = 'check_violation', TABLE = 'scans',
            CONSTRAINT = 'trg_security_findings_portal_scan_scope';
  END IF;
  RETURN NULL;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;

CREATE CONSTRAINT TRIGGER trg_scans_keep_linked_scope
  AFTER UPDATE OF project_id, kind ON scans
  FOR EACH ROW
  WHEN (OLD.project_id IS DISTINCT FROM NEW.project_id OR OLD.kind IS DISTINCT FROM NEW.kind)
  EXECUTE FUNCTION scans_keep_linked_scope();
"""

# Created now, attached by unit 2b-12 (BEFORE INSERT OR UPDATE ON
# vulnerability_findings FOR EACH ROW). Once a pair is cut over its verdict,
# assignment, tickets and first detection live on the identity row; a write
# to the snapshot copy would be a second truth. An insert must leave the
# columns at their defaults; an update must not change them. The reverse sync
# (2b-10d) clears ``sca_verdict_cutover_at`` before it writes the snapshot.
_CUTOVER_WRITE_BAN_FUNCTION = """
CREATE FUNCTION vulnerability_findings_refuse_cutover_verdict_write()
RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.status IS NOT DISTINCT FROM OLD.status
       AND NEW.analysis_state IS NOT DISTINCT FROM OLD.analysis_state
       AND NEW.analysis_justification IS NOT DISTINCT FROM OLD.analysis_justification
       AND NEW.analysis_source IS NOT DISTINCT FROM OLD.analysis_source
       AND NEW.vex_origin IS NOT DISTINCT FROM OLD.vex_origin
       AND NEW.analyst_user_id IS NOT DISTINCT FROM OLD.analyst_user_id
       AND NEW.analyzed_at IS NOT DISTINCT FROM OLD.analyzed_at
       AND NEW.assignee_user_id IS NOT DISTINCT FROM OLD.assignee_user_id
       AND NEW.due_on IS NOT DISTINCT FROM OLD.due_on
       AND NEW.ticket_url IS NOT DISTINCT FROM OLD.ticket_url
       AND NEW.ticket_key IS NOT DISTINCT FROM OLD.ticket_key
       AND NEW.ticket_status IS NOT DISTINCT FROM OLD.ticket_status
       AND NEW.ticket_resolved IS NOT DISTINCT FROM OLD.ticket_resolved
       AND NEW.ticket_checked_at IS NOT DISTINCT FROM OLD.ticket_checked_at
       AND NEW.ticket_check_error IS NOT DISTINCT FROM OLD.ticket_check_error
       AND NEW.first_detected_at IS NOT DISTINCT FROM OLD.first_detected_at
       AND NEW.scan_id IS NOT DISTINCT FROM OLD.scan_id THEN
      RETURN NEW;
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
     WHERE s.id = NEW.scan_id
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


def _expand_findings() -> None:
    status_enum = postgresql.ENUM(name="vuln_finding_status", create_type=False)
    for column in (
        sa.Column("verdict_status", status_enum, nullable=True),
        sa.Column("analysis_state", sa.String(32), nullable=True),
        sa.Column("analysis_source", sa.Text(), nullable=True),
        sa.Column("vex_origin", postgresql.JSONB(), nullable=True),
        sa.Column("committed_due_on", sa.Date(), nullable=True),
        sa.Column(
            "observed_by",
            postgresql.ARRAY(sa.String(16)),
            nullable=False,
            server_default=sa.text("'{sarif}'::character varying[]"),
        ),
        sa.Column("portal_last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("portal_last_seen_scan_id", sa.UUID(as_uuid=True), nullable=True),
    ):
        op.add_column(_FINDINGS, column)

    op.execute(
        "ALTER TABLE security_findings DROP CONSTRAINT ck_security_findings_resolution_context"
    )
    op.execute(_RESOLUTION_CONTEXT_CHECK)
    op.execute(_OBSERVED_BY_CHECK)
    op.execute(_VEX_ORIGIN_CHECK)
    op.execute(_VERDICT_PACKAGE_ONLY_CHECK)
    op.execute(_PORTAL_PACKAGE_ONLY_CHECK)
    op.execute(_PORTAL_SEEN_PAIR_CHECK)
    op.execute(_PORTAL_SCAN_FK)
    for statement in _FINDING_VALIDATIONS:
        op.execute(statement)
    # SET NULL has to find the rows when a scan is deleted.
    op.execute(
        "CREATE INDEX ix_security_findings_portal_last_seen_scan_id ON security_findings "
        "(portal_last_seen_scan_id) WHERE portal_last_seen_scan_id IS NOT NULL"
    )
    op.execute("DROP INDEX ix_security_findings_open_due")
    op.execute(_OPEN_DUE_INDEX)


def _link_snapshots() -> None:
    op.add_column(
        _SNAPSHOTS, sa.Column("security_finding_id", sa.UUID(as_uuid=True), nullable=True)
    )
    op.execute(_SNAPSHOT_LINK_FK)
    op.execute(_SNAPSHOT_LINK_VALIDATE)
    op.execute(_SNAPSHOT_LINK_INDEX)


def _cutover_state() -> None:
    op.add_column(
        _STATES, sa.Column("sca_verdict_cutover_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.execute(_CUTOVER_PACKAGE_ONLY_CHECK)
    op.execute(_CUTOVER_PACKAGE_ONLY_VALIDATE)


def upgrade() -> None:
    # Fail fast rather than queue behind a running worker (see Notes).
    op.execute("SET LOCAL lock_timeout = '10s'")
    _expand_findings()
    _link_snapshots()
    _cutover_state()
    op.execute(_SCAN_KIND_FUNCTION)
    op.execute(_SNAPSHOT_LINK_SCOPE)
    op.execute(_PORTAL_SCAN_SCOPE)
    op.execute(_LINKED_FINDING_SCOPE)
    op.execute(_LINKED_SCAN_SCOPE)
    op.execute(_CUTOVER_WRITE_BAN_FUNCTION)
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
