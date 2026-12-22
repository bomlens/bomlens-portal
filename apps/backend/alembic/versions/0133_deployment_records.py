"""deployment_records, and the reason code of priority model p2 (stage 3)

Revision ID: 0133
Revises: 0132
Create Date: 2026-12-20

Phase: DevSecOps stage 3, unit 3-14 (D3-11)
Kind: schema (one new empty table, one CHECK replaced; no data migration)
Forward-only: yes

What:
  - ``deployment_records``: one row per deployment a person or CI reported::

        service_id              UUID NOT NULL  -- FK services, CASCADE
        project_id              UUID NOT NULL  -- FK projects, CASCADE
        environment             VARCHAR(16)    -- production, non_production
        scan_id                 UUID NULL      -- the reported scan, no FK
        release_label           VARCHAR(255) NULL
        source                  VARCHAR(8)     -- human, ci
        reported_by_user_id     UUID NULL      -- FK users, SET NULL
        reported_by_api_key_id  UUID NULL      -- FK api_keys, SET NULL
        reported_at             TIMESTAMPTZ

    A row names a scan, a release label or both. A person's row has no key,
    a CI row no user. The newest row of one (service, project, environment)
    is the current one.
  - Indexes: the current row per (service, project, environment), the
    current rows of a project, ``reported_at`` for the retention prune, the
    two reporter FKs.
  - ``security_findings.ck_security_findings_priority_reasons`` is replaced
    by the same CHECK with one more code, ``deployed_production`` (model
    p2). Added ``NOT VALID`` and the old one dropped in the same statement:
    the new list holds every code of the old one, so no stored row can fail
    it.
  - GRANT SELECT, INSERT, DELETE on ``deployment_records`` to
    ``trustedoss_app``: rows are written once, and the retention beat (run
    as the app role) removes old history. No UPDATE.

Why:
  - Stage 3 units plan (2026-12-18), unit 3-14 and D3-11: the results of the
    version running in production rank first. The record is a reported
    value (D3-8): it only raises a priority.

Notes:
  - ``scan_id`` has no foreign key, like the delivery ids of 0131: the
    record keeps the reported reference after retention or a person deletes
    the scan (SET NULL would erase what was reported, CASCADE the record).
  - Plain DDL inside the revision's transaction. The new table's FKs take
    short ``SHARE ROW EXCLUSIVE`` locks on ``services``, ``projects``,
    ``users`` and ``api_keys``. Replacing the CHECK takes ``ACCESS
    EXCLUSIVE`` on ``security_findings`` for a catalogue change only (``NOT
    VALID`` reads no row). ``lock_timeout`` is 10 seconds, as in 0131.
  - The vocabularies are frozen with this revision; contract tests hold
    them equal to ``models.deployment_record`` and
    ``models.security_finding_vocab``.
  - Audit: the table is audited by the ORM flush listener (``core.audit``),
    like every table not listed in ``_NON_AUDITED_TABLES``.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0133"
down_revision: str | None = "0132"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NOW = sa.text("now()")
GEN_UUID = sa.text("gen_random_uuid()")

T = "deployment_records"

# Frozen with this revision; a change is a new revision replacing the CHECK.
_ENVIRONMENTS = ("production", "non_production")
_SOURCES = ("human", "ci")
_REASONS = (
    "kev",
    "secret",
    "epss_high",
    "reachable",
    "internet_exposed",
    "exposure_unknown",
    "production",
    "environment_unknown",
    "deployed_production",
    "unreachable",
    "severity_unknown",
    "kev_unknown",
    "epss_unknown",
    "reachability_unknown",
    "fix_available",
    "fix_unknown",
)

REASONS_CHECK = "ck_security_findings_priority_reasons"


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{v}'" for v in values) + ")"


#: CHECKs of the new table by name, read by the contract tests.
CHECKS: dict[str, str] = {
    f"ck_{T}_environment": _in("environment", _ENVIRONMENTS),
    f"ck_{T}_source": _in("source", _SOURCES),
    f"ck_{T}_names_a_version": "scan_id IS NOT NULL OR release_label IS NOT NULL",
    f"ck_{T}_release_label_not_blank": "release_label IS NULL OR btrim(release_label) <> ''",
    f"ck_{T}_human_has_no_key": "source = 'ci' OR reported_by_api_key_id IS NULL",
    f"ck_{T}_ci_has_no_user": "source = 'human' OR reported_by_user_id IS NULL",
}

REASONS_CONDITION = (
    "priority_reasons IS NULL OR priority_reasons <@ ARRAY["
    + ", ".join(f"'{v}'" for v in _REASONS)
    + "]::varchar[]"
)


def _create_table() -> None:
    op.create_table(
        T,
        sa.Column("id", sa.UUID(as_uuid=True), primary_key=True, server_default=GEN_UUID),
        sa.Column(
            "service_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("services.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "project_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("environment", sa.String(16), nullable=False),
        sa.Column("scan_id", sa.UUID(as_uuid=True), nullable=True),
        sa.Column("release_label", sa.String(255), nullable=True),
        sa.Column("source", sa.String(8), nullable=False),
        sa.Column(
            "reported_by_user_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "reported_by_api_key_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("api_keys.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("reported_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        *(sa.CheckConstraint(condition, name=name) for name, condition in CHECKS.items()),
    )
    op.create_index(
        f"ix_{T}_service_current",
        T,
        [
            "service_id",
            "project_id",
            "environment",
            sa.text("reported_at DESC"),
            sa.text("id DESC"),
        ],
    )
    op.create_index(
        f"ix_{T}_project_current",
        T,
        [
            "project_id",
            "environment",
            "service_id",
            sa.text("reported_at DESC"),
            sa.text("id DESC"),
        ],
    )
    op.create_index(f"ix_{T}_reported_at", T, ["reported_at"])
    op.create_index(
        f"ix_{T}_reported_by_user_id",
        T,
        ["reported_by_user_id"],
        postgresql_where=sa.text("reported_by_user_id IS NOT NULL"),
    )
    op.create_index(
        f"ix_{T}_reported_by_api_key_id",
        T,
        ["reported_by_api_key_id"],
        postgresql_where=sa.text("reported_by_api_key_id IS NOT NULL"),
    )


def _replace_reasons_check() -> None:
    # Built from the frozen module constants above, with no outside input.
    # nosemgrep: sqlalchemy-execute-raw-query
    op.execute(
        f"ALTER TABLE security_findings DROP CONSTRAINT IF EXISTS {REASONS_CHECK}, "
        f"ADD CONSTRAINT {REASONS_CHECK} CHECK ({REASONS_CONDITION}) NOT VALID"
    )


def _grant() -> None:
    # 0014's default privileges give SELECT and INSERT on new tables.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, DELETE ON deployment_records TO trustedoss_app;
                REVOKE UPDATE ON deployment_records FROM trustedoss_app;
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
    _replace_reasons_check()
    _grant()
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
