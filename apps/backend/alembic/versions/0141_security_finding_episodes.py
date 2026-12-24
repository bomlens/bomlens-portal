"""security_finding_episodes (stage 5)

Revision ID: 0141
Revises: 0140
Create Date: 2026-12-22

Phase: DevSecOps stage 5, unit 5-01a (D5-5, D5-6, D5-7)
Kind: schema (one new empty table and its trigger; no data migration)
Forward-only: yes

What:
  - ``security_finding_episodes``: one row per time a finding was open::

        finding_id           UUID NOT NULL   -- no FK
        project_id           UUID NOT NULL   -- no FK
        group_id             UUID NOT NULL   -- no FK, the group at close
        check_type           VARCHAR(32)
        episode_no           SMALLINT        -- 1, 2, ... per finding
        opened_at            TIMESTAMPTZ
        open_cause           VARCHAR(24)     -- first_detected, recurred,
                                             -- reversed_by_person,
                                             -- reversed_by_config, seeded
        opened_by_rematch    BOOLEAN
        measured_from        TIMESTAMPTZ NULL
        paused_days_at_open  INTEGER
        paused_days          INTEGER NULL
        severity_at_close    vuln_severity NULL
        resolved_at          TIMESTAMPTZ NULL
        recorded_at          TIMESTAMPTZ NULL  -- NULL while open
        close_kind           VARCHAR(24) NULL  -- fixed_by_scan,
                                               -- fixed_by_person,
                                               -- closed_by_person,
                                               -- closed_by_config,
                                               -- closed_unrecorded
        resolution_context   VARCHAR(32) NULL
        reversed_at          TIMESTAMPTZ NULL
        project_deleted_at   TIMESTAMPTZ NULL

  - Unique ``(finding_id, episode_no)`` and a partial unique index on
    ``finding_id`` of the open rows (at most one open episode per finding).
    Indexes on ``(project_id, recorded_at)``, ``recorded_at`` (the retention
    prune and organization periods) and the rows of deleted projects.
  - Trigger ``security_finding_episodes_closed_immutable`` (BEFORE UPDATE):
    the opening (``finding_id``, ``episode_no``, ``opened_at``,
    ``open_cause``, ``measured_from``, ``paused_days_at_open``) never
    changes, open row or closed; once ``recorded_at`` is set, a row changes
    only by setting
    ``reversed_at`` or ``project_deleted_at`` where it was NULL. DELETE stays
    allowed for the retention prune. The function pins ``search_path`` to
    ``pg_catalog, public, pg_temp`` (0080, 0082).
  - GRANT SELECT, INSERT, UPDATE, DELETE to ``trustedoss_app``: a close and a
    reversal update the row, the group delete marks it, the retention beat
    (run as the app role) removes old rows.

Why:
  - Stage 5 units plan (2026-12-21), section 4: a recurrence clears the
    finding's resolution, so mean time to remediate and the deadline record
    need their own history, kept from the day the record starts.

Notes:
  - No foreign keys: the record outlives the finding (finding retention is
    two years, the record three) and the projects of a deleted group.
  - Plain DDL inside the revision's transaction. The table is new and has no
    foreign key, so no other table is locked. ``lock_timeout`` is 10 seconds,
    as in 0133.
  - The vocabularies are frozen with this revision; a contract test holds
    them equal to ``models.security_finding_episode``.
  - Audit: written by Core statements only, which pass no ORM listener; the
    finding's own audit rows record the change that opened or closed an
    episode.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0141"
down_revision: str | None = "0140"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NOW = sa.text("now()")
GEN_UUID = sa.text("gen_random_uuid()")

T = "security_finding_episodes"

# Frozen with this revision; a change is a new revision replacing the CHECK.
_CHECK_TYPES = ("secret_detection", "sast", "sca", "container", "iac", "dast")
_OPEN_CAUSES = (
    "first_detected",
    "recurred",
    "reversed_by_person",
    "reversed_by_config",
    "seeded",
)
_CLOSE_KINDS = (
    "fixed_by_scan",
    "fixed_by_person",
    "closed_by_person",
    "closed_by_config",
    "closed_unrecorded",
)
_REVERSIBLE_CLOSE_KINDS = ("fixed_by_person", "closed_by_person", "closed_by_config")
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


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{v}'" for v in values) + ")"


#: CHECKs of the new table by name, read by the contract tests.
CHECKS: dict[str, str] = {
    f"ck_{T}_check_type": _in("check_type", _CHECK_TYPES),
    f"ck_{T}_open_cause": _in("open_cause", _OPEN_CAUSES),
    f"ck_{T}_close_kind": "close_kind IS NULL OR " + _in("close_kind", _CLOSE_KINDS),
    f"ck_{T}_resolution_context": (
        "resolution_context IS NULL OR " + _in("resolution_context", _RESOLUTION_CONTEXTS)
    ),
    f"ck_{T}_episode_no": "episode_no >= 1",
    f"ck_{T}_closed_together": (
        "(recorded_at IS NULL) = (resolved_at IS NULL) "
        "AND (recorded_at IS NULL) = (close_kind IS NULL) "
        "AND (recorded_at IS NULL) = (paused_days IS NULL) "
        "AND (severity_at_close IS NULL OR recorded_at IS NOT NULL) "
        "AND (severity_at_close IS NOT NULL OR recorded_at IS NULL "
        "OR close_kind = 'closed_unrecorded') "
        "AND (resolution_context IS NULL OR recorded_at IS NOT NULL)"
    ),
    f"ck_{T}_resolved_after_open": "resolved_at IS NULL OR resolved_at >= opened_at",
    f"ck_{T}_reversed_after_close": (
        "reversed_at IS NULL OR (recorded_at IS NOT NULL "
        "AND " + _in("close_kind", _REVERSIBLE_CLOSE_KINDS) + " "
        "AND reversed_at >= resolved_at)"
    ),
    f"ck_{T}_measured_from": (
        "measured_from IS NOT NULL "
        "OR open_cause IN ('seeded', 'reversed_by_person', 'reversed_by_config')"
    ),
    f"ck_{T}_paused_days": (
        "paused_days_at_open >= 0 AND (paused_days IS NULL OR paused_days >= 0)"
    ),
}


def _create_table() -> None:
    severity = postgresql.ENUM(name="vuln_severity", create_type=False)
    tz = sa.DateTime(timezone=True)
    op.create_table(
        T,
        sa.Column("id", sa.UUID(as_uuid=True), primary_key=True, server_default=GEN_UUID),
        sa.Column("finding_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("group_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("check_type", sa.String(32), nullable=False),
        sa.Column("episode_no", sa.SmallInteger(), nullable=False),
        sa.Column("opened_at", tz, nullable=False),
        sa.Column("open_cause", sa.String(24), nullable=False),
        sa.Column(
            "opened_by_rematch", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column("measured_from", tz, nullable=True),
        sa.Column("paused_days_at_open", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("paused_days", sa.Integer(), nullable=True),
        sa.Column("severity_at_close", severity, nullable=True),
        sa.Column("resolved_at", tz, nullable=True),
        sa.Column("recorded_at", tz, nullable=True),
        sa.Column("close_kind", sa.String(24), nullable=True),
        sa.Column("resolution_context", sa.String(32), nullable=True),
        sa.Column("reversed_at", tz, nullable=True),
        sa.Column("project_deleted_at", tz, nullable=True),
        sa.Column("created_at", tz, nullable=False, server_default=NOW),
        *(sa.CheckConstraint(condition, name=name) for name, condition in CHECKS.items()),
        sa.UniqueConstraint("finding_id", "episode_no", name=f"uq_{T}_finding_no"),
    )
    op.create_index(
        f"uq_{T}_open_finding",
        T,
        ["finding_id"],
        unique=True,
        postgresql_where=sa.text("recorded_at IS NULL"),
    )
    op.create_index(f"ix_{T}_project_recorded", T, ["project_id", "recorded_at"])
    op.create_index(f"ix_{T}_recorded_at", T, ["recorded_at"])
    op.create_index(
        f"ix_{T}_project_deleted_at",
        T,
        ["project_deleted_at"],
        postgresql_where=sa.text("project_deleted_at IS NOT NULL"),
    )


#: The row's guard (Notes). The opening is compared on every update; on a
#: closed row every column but the two marks is compared
#: as a whole row, so a column added later is guarded without a change here.
_IMMUTABLE_FUNCTION = """
CREATE FUNCTION security_finding_episodes_closed_immutable()
RETURNS trigger AS $$
BEGIN
  IF NEW.finding_id IS DISTINCT FROM OLD.finding_id
     OR NEW.episode_no IS DISTINCT FROM OLD.episode_no
     OR NEW.opened_at IS DISTINCT FROM OLD.opened_at
     OR NEW.open_cause IS DISTINCT FROM OLD.open_cause
     OR NEW.measured_from IS DISTINCT FROM OLD.measured_from
     OR NEW.paused_days_at_open IS DISTINCT FROM OLD.paused_days_at_open THEN
    RAISE EXCEPTION 'the opening of a finding episode is not changed'
      USING ERRCODE = 'check_violation', TABLE = 'security_finding_episodes';
  END IF;
  IF OLD.recorded_at IS NULL THEN
    RETURN NEW;
  END IF;
  IF OLD.reversed_at IS NOT NULL AND NEW.reversed_at IS DISTINCT FROM OLD.reversed_at THEN
    RAISE EXCEPTION 'a closed finding episode is reversed once'
      USING ERRCODE = 'check_violation', TABLE = 'security_finding_episodes';
  END IF;
  IF OLD.project_deleted_at IS NOT NULL
     AND NEW.project_deleted_at IS DISTINCT FROM OLD.project_deleted_at THEN
    RAISE EXCEPTION 'a closed finding episode is marked deleted once'
      USING ERRCODE = 'check_violation', TABLE = 'security_finding_episodes';
  END IF;
  IF (to_jsonb(NEW) - 'reversed_at' - 'project_deleted_at')
     IS DISTINCT FROM (to_jsonb(OLD) - 'reversed_at' - 'project_deleted_at') THEN
    RAISE EXCEPTION 'a closed finding episode is not changed'
      USING ERRCODE = 'check_violation', TABLE = 'security_finding_episodes';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
""".strip()

_IMMUTABLE_TRIGGER = """
CREATE TRIGGER trg_security_finding_episodes_closed_immutable
BEFORE UPDATE ON security_finding_episodes
FOR EACH ROW EXECUTE FUNCTION security_finding_episodes_closed_immutable();
""".strip()


def _grant() -> None:
    # 0014's default privileges give SELECT and INSERT on new tables.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE
                    ON security_finding_episodes TO trustedoss_app;
            ELSE
                RAISE NOTICE 'trustedoss_app role not found - '
                    'single-role legacy mode (no-op)';
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    # Fail fast rather than queue behind a running worker (see Notes).
    op.execute("SET LOCAL lock_timeout = '10s'")
    _create_table()
    op.execute(_IMMUTABLE_FUNCTION)
    op.execute(_IMMUTABLE_TRIGGER)
    _grant()
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
