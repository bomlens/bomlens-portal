"""gate_verdicts: the stored build-gate verdict of a commit (stage 4)

Revision ID: 0131
Revises: 0130
Create Date: 2026-12-20

Phase: DevSecOps stage 4, unit 4-10 (G5-2)
Kind: schema (two new empty tables and one nullable column; no data
migration)
Forward-only: yes

What:
  - ``gate_verdicts``: one row per verdict the portal decided for a commit
    and a status name::
        project_id            UUID NOT NULL  -- FK projects, CASCADE
        commit_sha            VARCHAR(64)    -- 40 or 64 lower-case hex
        status_name           VARCHAR(255)   -- bomlens-portal/<slug>[-<id>]
                                             -- (D4-9), ASCII
        is_head               BOOLEAN        -- the verdict in force for
                                             -- (project, commit, status name)
        checks                JSONB          -- the per-gate results, a list
        overall               VARCHAR(16)    -- pass, fail, pending
        target_state          VARCHAR(16)    -- success, failure, pending,
                                             -- error: what the host is told
        evidence_scan_id      UUID NULL      -- FK scans, SET NULL
        evidence_run_ids      UUID[]         -- security_check_runs ids
        sha_source            VARCHAR(16)    -- how the commit was learnt
        exception_ids         UUID[]         -- finding exceptions that
                                             -- released findings
        delivery_connection_id      UUID NULL  -- code host connection
        delivery_app_credential_id  UUID NULL  -- app credential
        delivery_posted       BOOLEAN        -- the host accepted the status
        delivery_posted_at    TIMESTAMPTZ    -- set exactly when posted
        delivery_response_code INTEGER NULL  -- last host HTTP status
        delivery_attempts     INTEGER >= 0
        delivery_poster_user_id VARCHAR(64)  -- host account that posted
        created_by_user_id    UUID NULL      -- FK users, SET NULL
        created_by_api_key_id UUID NULL      -- FK api_keys, SET NULL
        created_at, updated_at
  - Partial unique index ``uq_gate_verdicts_head``: one head per
    (project_id, commit_sha, status_name) WHERE is_head. The writer demotes
    the previous head in the transaction that inserts the new one.
  - Size bounds: at most 32 per-gate entries and 256 KiB of ``checks``, at
    most 500 run ids and 1000 exception ids, no NULL in either array.
  - Indexes: the history of a project, the scan FK (also the scan retention
    pin lookup), ``created_at`` for the retention prune, the two creator FKs.
  - ``gate_verdict_status_names``: the status name each project posts under,
    unique per repository (``repository_key``, ``host/path`` of the clone
    URL, ``project/<id>`` without one) among live reservations, and one live
    reservation per project. Claimed under an advisory lock on the
    repository, so two projects of one repository never take one name. When
    a project's clone URL moves to another repository it reserves again
    there and the old row is kept as history with ``released_at`` set::
        project_id            UUID NOT NULL  -- FK projects, CASCADE
        repository_key        VARCHAR(2048)
        status_name           VARCHAR(255)   -- same CHECK as above
        created_at
        released_at           TIMESTAMPTZ NULL
  - ``security_check_runs.content_pruned_at`` (TIMESTAMPTZ NULL, no
    default, so no table rewrite): set by the security check retention when
    it removes a run's results and copy. A ``success`` verdict refuses a run
    whose content is gone.
  - GRANT SELECT, INSERT, UPDATE, DELETE on ``gate_verdicts`` to
    ``trustedoss_app``: rows are demoted and their delivery updated, and the
    retention beat (run as the app role) removes old rows. SELECT, INSERT,
    UPDATE on ``gate_verdict_status_names``: a reservation is released, never
    removed (it goes only with its project; the FK action runs as the table
    owner).

Why:
  - Stage 4 units plan (2026-12-18), unit 4-10, with revision 1 of the stage
    3 plan. Unit 4-11 writes a verdict, posts it as a commit status and
    records the delivery; 4-13 re-evaluates and reposts. The row is the
    evidence of what the portal told the code host and why (D4-13).

Notes:
  - The delivery ids carry no foreign key: a verdict is evidence and must
    keep naming the connection or credential that posted it after that is
    removed (SET NULL would erase it, CASCADE would erase the verdict).
  - ``evidence_scan_id`` is SET NULL: retention never removes a scan a
    current head verdict stands on, but a person may still delete a scan,
    and the verdict then keeps its target_state (it never turns success).
    A non-success verdict citing a scan already gone is stored with NULL
    here and the id in ``checks``; ``evidence_run_ids`` likewise lists only
    runs that existed.
  - The vocabularies are written out below and frozen with this revision;
    the same tuples live in ``models.gate_verdict`` and a contract test holds
    the copies and the live CHECKs together.
  - Plain DDL inside the revision's transaction on a new table; the FKs take
    short ``SHARE ROW EXCLUSIVE`` locks on ``projects``, ``scans``, ``users``
    and ``api_keys``. ``lock_timeout`` is 10 seconds, as in 0122.
  - Audit: the table is audited by the ORM flush listener (``core.audit``),
    like every table not listed in ``_NON_AUDITED_TABLES``.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0131"
down_revision: str | None = "0130"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NOW = sa.text("now()")
GEN_UUID = sa.text("gen_random_uuid()")

# Frozen with this revision; a change is a new revision replacing the CHECK.
_OVERALL = ("pass", "fail", "pending")
_TARGET_STATES = ("success", "failure", "pending", "error")
_SHA_SOURCES = ("pinned", "ref_head", "default_branch", "ref_fallback", "caller")
_COMMIT_SHA_PATTERN = "^([0-9a-f]{40}|[0-9a-f]{64})$"
_STATUS_NAME_PATTERN = "^bomlens-portal/[a-z0-9]([a-z0-9._-]*[a-z0-9])?$"
# Size bounds, frozen with this revision (``models.gate_verdict`` holds the
# same numbers and a unit test compares them).
_MAX_CHECKS = 32
_MAX_CHECKS_BYTES = 262144
_MAX_RUN_IDS = 500
_MAX_EXCEPTION_IDS = 1000

#: Vocabulary CHECKs by name, read by the contract tests.
_VOCAB_CHECKS: dict[str, tuple[str, ...]] = {
    "ck_gate_verdicts_overall": _OVERALL,
    "ck_gate_verdicts_target_state": _TARGET_STATES,
    "ck_gate_verdicts_sha_source": _SHA_SOURCES,
}


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{v}'" for v in values) + ")"


def _create_gate_verdicts() -> None:
    t = "gate_verdicts"
    uuid_array = postgresql.ARRAY(sa.UUID(as_uuid=True))
    empty_array = sa.text("'{}'::uuid[]")
    op.create_table(
        t,
        sa.Column("id", sa.UUID(as_uuid=True), primary_key=True, server_default=GEN_UUID),
        sa.Column(
            "project_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("commit_sha", sa.String(64), nullable=False),
        sa.Column("status_name", sa.String(255), nullable=False),
        sa.Column("is_head", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("checks", postgresql.JSONB(), nullable=False),
        sa.Column("overall", sa.String(16), nullable=False),
        sa.Column("target_state", sa.String(16), nullable=False),
        sa.Column(
            "evidence_scan_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("scans.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("evidence_run_ids", uuid_array, nullable=False, server_default=empty_array),
        sa.Column("sha_source", sa.String(16), nullable=True),
        sa.Column("exception_ids", uuid_array, nullable=False, server_default=empty_array),
        sa.Column("delivery_connection_id", sa.UUID(as_uuid=True), nullable=True),
        sa.Column("delivery_app_credential_id", sa.UUID(as_uuid=True), nullable=True),
        sa.Column("delivery_posted", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("delivery_posted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("delivery_response_code", sa.Integer(), nullable=True),
        sa.Column("delivery_attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("delivery_poster_user_id", sa.String(64), nullable=True),
        sa.Column(
            "created_by_user_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_by_api_key_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("api_keys.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        sa.CheckConstraint(f"commit_sha ~ '{_COMMIT_SHA_PATTERN}'", name=f"ck_{t}_commit_sha"),
        sa.CheckConstraint(f"status_name ~ '{_STATUS_NAME_PATTERN}'", name=f"ck_{t}_status_name"),
        sa.CheckConstraint(_in("overall", _OVERALL), name=f"ck_{t}_overall"),
        sa.CheckConstraint(_in("target_state", _TARGET_STATES), name=f"ck_{t}_target_state"),
        sa.CheckConstraint(
            "sha_source IS NULL OR " + _in("sha_source", _SHA_SOURCES),
            name=f"ck_{t}_sha_source",
        ),
        sa.CheckConstraint("jsonb_typeof(checks) = 'array'", name=f"ck_{t}_checks_array"),
        sa.CheckConstraint(
            f"CASE WHEN jsonb_typeof(checks) = 'array' "
            f"THEN jsonb_array_length(checks) <= {_MAX_CHECKS} ELSE true END "
            f"AND octet_length(checks::text) <= {_MAX_CHECKS_BYTES}",
            name=f"ck_{t}_checks_size",
        ),
        sa.CheckConstraint(
            f"cardinality(evidence_run_ids) <= {_MAX_RUN_IDS} "
            "AND array_position(evidence_run_ids, NULL) IS NULL",
            name=f"ck_{t}_evidence_run_ids",
        ),
        sa.CheckConstraint(
            f"cardinality(exception_ids) <= {_MAX_EXCEPTION_IDS} "
            "AND array_position(exception_ids, NULL) IS NULL",
            name=f"ck_{t}_exception_ids",
        ),
        sa.CheckConstraint(
            "delivery_posted = (delivery_posted_at IS NOT NULL)",
            name=f"ck_{t}_posted_at_when_posted",
        ),
        sa.CheckConstraint("delivery_attempts >= 0", name=f"ck_{t}_delivery_attempts"),
        sa.CheckConstraint(
            "delivery_response_code IS NULL OR delivery_response_code BETWEEN 100 AND 599",
            name=f"ck_{t}_delivery_response_code",
        ),
        sa.CheckConstraint(
            "delivery_connection_id IS NULL OR delivery_app_credential_id IS NULL",
            name=f"ck_{t}_one_delivery_credential",
        ),
        sa.CheckConstraint(
            "created_by_user_id IS NULL OR created_by_api_key_id IS NULL",
            name=f"ck_{t}_one_creator",
        ),
    )
    op.create_index(
        "uq_gate_verdicts_head",
        t,
        ["project_id", "commit_sha", "status_name"],
        unique=True,
        postgresql_where=sa.text("is_head"),
    )
    # A project's history, newest first; leads with project_id, so it also
    # serves the projects FK.
    op.create_index(f"ix_{t}_project_created_at", t, ["project_id", "created_at"])
    # The scans FK, and the scan retention's "a head stands on it" lookup.
    op.create_index(f"ix_{t}_evidence_scan_id", t, ["evidence_scan_id"])
    # The old rows the retention beat prunes.
    op.create_index(f"ix_{t}_created_at", t, ["created_at"])
    op.create_index(f"ix_{t}_created_by_user_id", t, ["created_by_user_id"])
    op.create_index(f"ix_{t}_created_by_api_key_id", t, ["created_by_api_key_id"])


def _create_status_names() -> None:
    t = "gate_verdict_status_names"
    op.create_table(
        t,
        sa.Column("id", sa.UUID(as_uuid=True), primary_key=True, server_default=GEN_UUID),
        sa.Column(
            "project_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("repository_key", sa.String(2048), nullable=False),
        sa.Column("status_name", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        sa.Column("released_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(f"status_name ~ '{_STATUS_NAME_PATTERN}'", name=f"ck_{t}_status_name"),
        sa.CheckConstraint("btrim(repository_key) <> ''", name=f"ck_{t}_repository_key"),
    )
    live = sa.text("released_at IS NULL")
    op.create_index(f"uq_{t}_project_id", t, ["project_id"], unique=True, postgresql_where=live)
    op.create_index(
        f"uq_{t}_repository_name",
        t,
        ["repository_key", "status_name"],
        unique=True,
        postgresql_where=live,
    )


def _add_content_pruned_at() -> None:
    # Nullable without a default: a catalog change, no rewrite of the table.
    op.add_column(
        "security_check_runs",
        sa.Column("content_pruned_at", sa.DateTime(timezone=True), nullable=True),
    )


def _grant() -> None:
    # 0014's default privileges give SELECT and INSERT on new tables.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON gate_verdicts TO trustedoss_app;
                GRANT SELECT, INSERT, UPDATE ON gate_verdict_status_names TO trustedoss_app;
                REVOKE DELETE ON gate_verdict_status_names FROM trustedoss_app;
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
    _create_gate_verdicts()
    _create_status_names()
    _add_content_pruned_at()
    _grant()
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
