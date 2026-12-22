"""security_finding_deadline_outcomes (stage 5)

Revision ID: 0142
Revises: 0141
Create Date: 2026-12-22

Phase: DevSecOps stage 5, unit 5-01b (D5-7, D5-8)
Kind: schema (one new empty table and its trigger, two new nullable columns
and a trigger on the episodes; no data migration)
Forward-only: yes

What:
  - ``security_finding_deadline_outcomes``: how each finding episode ended
    against its remediation deadline, at most one row per episode::

        episode_id        UUID NOT NULL   -- FK security_finding_episodes,
                                          -- ON DELETE CASCADE, unique
        project_id        UUID NOT NULL   -- no FK
        group_id          UUID NOT NULL   -- no FK, the group at the decision
        check_type        VARCHAR(32)
        severity          vuln_severity
        due_on            DATE NULL       -- NULL only for paused
        outcome           VARCHAR(24)     -- met, missed, closed_by_person,
                                          -- paused
        overdue_at_start  BOOLEAN         -- only with missed
        decided_on        DATE            -- the UTC day it was written
        created_at        TIMESTAMPTZ

  - Unique ``episode_id``; indexes on ``(project_id, decided_on)`` and
    ``decided_on`` (organization periods).
  - Trigger ``trg_security_finding_deadline_outcomes_immutable`` (BEFORE
    UPDATE): every update is refused. The function pins ``search_path`` to
    ``pg_catalog, public, pg_temp`` (0080, 0082).
  - GRANT SELECT, INSERT to ``trustedoss_app``; no UPDATE and no DELETE: a
    row leaves only with its episode (the foreign key's cascade).
  - ``security_finding_episodes.due_on_at_close DATE NULL``: the deadline in
    force when a baseline source switch closed the episode
    (``closed_by_config``), which a switch back judges the reopened episode
    on. CHECK ``ck_security_finding_episodes_due_on_at_close``: set only on
    such a close. 0141's trigger compares a closed row as a whole, so the
    column is written by the closing update and never after.
  - ``security_finding_episodes.due_on_held DATE NULL``: the deadline in
    force when it passed while the finding waited for a held resolution and
    a refresh was about to move it; the dismissal or release of the hold
    judges the episode on it. Trigger
    ``trg_security_finding_episodes_due_on_held_once`` (BEFORE UPDATE)
    refuses to change it once set (written once, the first time); a closed
    row is fixed by 0141's trigger.

Why:
  - Stage 5 units plan (2026-12-21), section 4 and D5-8: the SLA compliance
    ratio of a past period must not move when the SLA days, a severity or an
    exception change later, so each decision is written once.

Notes:
  - The foreign key's ``ON DELETE CASCADE`` removes a row with its episode
    (the episode retention, which keeps a reversal chain whole); the cascade
    runs as the table owner, so the app role needs no DELETE.
  - Plain DDL inside the revision's transaction. The new column and its
    CHECK take an ACCESS EXCLUSIVE lock on ``security_finding_episodes``
    (the column has no default, so no rewrite; the CHECK reads a table
    written only while the default-off switch is on); ``lock_timeout`` is
    10 seconds, as in 0141, so a busy record fails the upgrade fast instead
    of queueing writers behind it.
  - The vocabularies are frozen with this revision; a contract test holds
    them equal to ``models.security_finding_deadline_outcome``.
  - Audit: written by Core statements only; the finding's own audit rows
    record the change that closed an episode.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0142"
down_revision: str | None = "0141"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NOW = sa.text("now()")
GEN_UUID = sa.text("gen_random_uuid()")

T = "security_finding_deadline_outcomes"

# Frozen with this revision; a change is a new revision replacing the CHECK.
_CHECK_TYPES = ("secret_detection", "sast", "sca", "container", "iac", "dast")
_OUTCOMES = ("met", "missed", "closed_by_person", "paused")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{v}'" for v in values) + ")"


#: CHECKs of the new table by name, read by the contract tests.
CHECKS: dict[str, str] = {
    f"ck_{T}_check_type": _in("check_type", _CHECK_TYPES),
    f"ck_{T}_outcome": _in("outcome", _OUTCOMES),
    f"ck_{T}_due_on": "(due_on IS NULL) = (outcome = 'paused')",
    f"ck_{T}_overdue_at_start": "NOT overdue_at_start OR outcome = 'missed'",
}


E = "security_finding_episodes"

#: The CHECK this revision adds to ``security_finding_episodes``.
EPISODE_CHECKS: dict[str, str] = {
    f"ck_{E}_due_on_at_close": (
        "due_on_at_close IS NULL OR close_kind IS NOT DISTINCT FROM 'closed_by_config'"
    ),
}


def _add_episode_column() -> None:
    op.add_column(E, sa.Column("due_on_at_close", sa.Date(), nullable=True))
    op.add_column(E, sa.Column("due_on_held", sa.Date(), nullable=True))
    for name, condition in EPISODE_CHECKS.items():
        op.create_check_constraint(name, E, condition)


def _create_table() -> None:
    severity = postgresql.ENUM(name="vuln_severity", create_type=False)
    op.create_table(
        T,
        sa.Column("id", sa.UUID(as_uuid=True), primary_key=True, server_default=GEN_UUID),
        sa.Column(
            "episode_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey(
                "security_finding_episodes.id",
                ondelete="CASCADE",
                name=f"fk_{T}_episode",
            ),
            nullable=False,
        ),
        sa.Column("project_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("group_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("check_type", sa.String(32), nullable=False),
        sa.Column("severity", severity, nullable=False),
        sa.Column("due_on", sa.Date(), nullable=True),
        sa.Column("outcome", sa.String(24), nullable=False),
        sa.Column(
            "overdue_at_start", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column("decided_on", sa.Date(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        *(sa.CheckConstraint(condition, name=name) for name, condition in CHECKS.items()),
        sa.UniqueConstraint("episode_id", name=f"uq_{T}_episode"),
    )
    op.create_index(f"ix_{T}_project_decided", T, ["project_id", "decided_on"])
    op.create_index(f"ix_{T}_decided_on", T, ["decided_on"])


_IMMUTABLE_FUNCTION = """
CREATE FUNCTION security_finding_deadline_outcomes_immutable()
RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'a finding deadline outcome is not changed'
    USING ERRCODE = 'check_violation', TABLE = 'security_finding_deadline_outcomes';
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
""".strip()

_IMMUTABLE_TRIGGER = """
CREATE TRIGGER trg_security_finding_deadline_outcomes_immutable
BEFORE UPDATE ON security_finding_deadline_outcomes
FOR EACH ROW EXECUTE FUNCTION security_finding_deadline_outcomes_immutable();
""".strip()


_HELD_ONCE_FUNCTION = """
CREATE FUNCTION security_finding_episodes_due_on_held_once()
RETURNS trigger AS $$
BEGIN
  IF OLD.due_on_held IS NOT NULL AND NEW.due_on_held IS DISTINCT FROM OLD.due_on_held THEN
    RAISE EXCEPTION 'the deadline kept for a held resolution is not changed'
      USING ERRCODE = 'check_violation', TABLE = 'security_finding_episodes';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;
""".strip()

_HELD_ONCE_TRIGGER = """
CREATE TRIGGER trg_security_finding_episodes_due_on_held_once
BEFORE UPDATE ON security_finding_episodes
FOR EACH ROW EXECUTE FUNCTION security_finding_episodes_due_on_held_once();
""".strip()


def _grant() -> None:
    # 0014's default privileges give SELECT and INSERT on new tables.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT
                    ON security_finding_deadline_outcomes TO trustedoss_app;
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
    _add_episode_column()
    _create_table()
    op.execute(_IMMUTABLE_FUNCTION)
    op.execute(_IMMUTABLE_TRIGGER)
    op.execute(_HELD_ONCE_FUNCTION)
    op.execute(_HELD_ONCE_TRIGGER)
    _grant()
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
