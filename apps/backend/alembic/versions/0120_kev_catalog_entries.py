"""kev_catalog_entries: the full CISA KEV list, kept apart from the catalogue

Revision ID: 0120
Revises: 0119
Create Date: 2026-12-18

Phase: DevSecOps stage 3, unit 3-03
Kind: schema (one new empty table; no data migration)
Forward-only: yes

What:
  - ``kev_catalog_entries``: one row per CVE in the KEV feed::
        cve_id                VARCHAR(64) PK   -- upper case, as the feed parser keys it
        date_added            DATE             -- feed ``dateAdded``
        due_date              DATE             -- feed ``dueDate``
        known_ransomware_use  BOOLEAN          -- feed ``knownRansomwareCampaignUse``:
                                               -- "Known" true, "Unknown" false,
                                               -- anything else NULL
        fetched_at            TIMESTAMPTZ NOT NULL DEFAULT now()
                                               -- last refresh that saw the entry
  - CHECK ``ck_kev_catalog_entries_cve_id_format``: ``cve_id`` is a CVE id in
    ASCII (``^CVE-[0-9]{4}-[0-9]{4,}$``). The task drops other feed ids before
    writing, so one odd id cannot fail the whole store.
  - GRANT SELECT, INSERT, UPDATE, DELETE to ``trustedoss_app`` where that
    role exists. The KEV refresh task is the only writer; it upserts the feed
    and deletes entries the feed no longer carries.

Why:
  - Stage 3 units plan (2026-12-18), unit 3-03 and D3-10: KEV is the
    strongest priority input and must reach findings whose CVE is not in the
    global ``vulnerabilities`` catalogue (upload-only results). The refresh
    task only flags catalogue rows, and creating catalogue rows from the feed
    or from uploads would let one tenant's upload shape a shared table. The
    whole feed (about 1,600 entries) goes into this small table instead.
  - Nothing reads it yet; unit 3-06 does, through
    ``services.vulnerability_ref_resolution``.

Notes:
  - No FK to ``vulnerabilities``: the point is to hold CVEs the catalogue
    does not have.
  - Audit: the task writes with Core statements, which the ORM flush
    listener (``core.audit``) does not see, the same as the catalogue's
    other feed-maintained data. The table mirrors a public feed.
  - Plain DDL inside the revision's transaction, on a new table only, so no
    existing table is locked. ``lock_timeout`` is set anyway, as 0119 does.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0120"
down_revision: str | None = "0119"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NOW = sa.text("now()")

#: Frozen with this revision. The live pattern is
#: ``services.vulnerability_ref_resolution.CVE_ID_PATTERN``; a contract test
#: keeps the two equal.
CVE_ID_PATTERN = "CVE-[0-9]{4}-[0-9]{4,}"


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    t = "kev_catalog_entries"
    op.create_table(
        t,
        sa.Column("cve_id", sa.String(64), primary_key=True),
        sa.Column("date_added", sa.Date(), nullable=True),
        sa.Column("due_date", sa.Date(), nullable=True),
        sa.Column("known_ransomware_use", sa.Boolean(), nullable=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False, server_default=NOW),
        sa.CheckConstraint(f"cve_id ~ '^{CVE_ID_PATTERN}$'", name=f"ck_{t}_cve_id_format"),
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE
                    ON kev_catalog_entries TO trustedoss_app;
            ELSE
                RAISE NOTICE 'trustedoss_app role not found - '
                    'single-role legacy mode (no-op)';
            END IF;
        END
        $$;
        """
    )
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
