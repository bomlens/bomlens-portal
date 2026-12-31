# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""source_match_items, source_match_decisions and source_match_bundles

Revision ID: 0160
Revises: 0159
Create Date: 2026-12-31

Kind: schema (three tables, six columns, two CHECK constraints, one trigger)
Forward-only: yes

What:
  - ``source_match_items``: what there is to decide in a source match review.
  - ``source_match_decisions``: what people decided. A trigger refuses an UPDATE
    that does more than take the person or the review off a row: the default
    install migrates and runs as one role, so grants alone do not keep it
    append-only. DELETE is not refused, or a project could not be deleted.
  - ``source_match_bundles``: decisions that are previewed, approved and applied
    together. One effective and one waiting for approval for each project, ref,
    origin and generation.
  - ``source_match_results``: ``bundle_id``, ``review_outcome`` and
    ``review_detail``. ``source_match_evidence``: ``excluded``.
    ``source_match_reviews``: ``problem`` and ``repository_sha256``.
  - GRANT to ``trustedoss_app``: DELETE on the items and UPDATE on the bundles.
    0014's default privileges give SELECT and INSERT, and the decisions get no
    more than that.

Notes:
  - Additions only. The tables start empty and the previous release does not
    read them. The new columns are nullable or have a constant default, so no
    table is rewritten.
  - The CHECKs on tables that have rows are added NOT VALID and validated in the
    same transaction, as in 0157. That does not shorten the lock, which is held
    until the commit; the tables have one row for each matched scan or ref.
    ``lock_timeout`` is 10 seconds.
"""

from __future__ import annotations

from typing import Any

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0160"
down_revision: str | None = "0159"
branch_labels: str | None = None
depends_on: str | None = None

# Frozen with this revision; a change is a new revision replacing the CHECK.
_ORIGINS = "origin IN ('branch', 'other_ref', 'upload', 'fallback', 'unreadable')"
_KINDS = "('group', 'contest')"
_DECISIONS = "('ours', 'coincidence', 'declared', 'add', 'version', 'origin', 'later')"
_STATES = (
    "('queued', 'computing', 'ready', 'pending_approval', 'effective', 'superseded',"
    " 'rejected', 'cancelled', 'expired', 'failed')"
)
_KEY = ("project_id", "ref", "origin", "generation")

_TRIGGER_FUNCTION = """
CREATE FUNCTION source_match_decisions_refuse_update() RETURNS trigger AS $$
BEGIN
    IF (to_jsonb(NEW) - 'decided_by_user_id' - 'review_id')
           = (to_jsonb(OLD) - 'decided_by_user_id' - 'review_id')
       AND (NEW.decided_by_user_id IS NULL
            OR NEW.decided_by_user_id IS NOT DISTINCT FROM OLD.decided_by_user_id)
       AND (NEW.review_id IS NULL
            OR NEW.review_id IS NOT DISTINCT FROM OLD.review_id)
    THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'source_match_decisions is append-only'
        USING ERRCODE = '23000';
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
"""


def _uuid(name: str, target: str | None = None, ondelete: str = "SET NULL") -> sa.Column[Any]:
    keys = [] if target is None else [sa.ForeignKey(target, ondelete=ondelete)]
    return sa.Column(
        name, postgresql.UUID(as_uuid=True), *keys, nullable=ondelete == "SET NULL"
    )


def _id() -> sa.Column[Any]:
    return sa.Column(
        "id",
        postgresql.UUID(as_uuid=True),
        primary_key=True,
        server_default=sa.text("gen_random_uuid()"),
    )


def _json(name: str, *, nullable: bool = False) -> sa.Column[Any]:
    kind = postgresql.JSONB()  # type: ignore[no-untyped-call]
    return sa.Column(name, kind, nullable=nullable)


def _moment(name: str, *, now: bool = False) -> sa.Column[Any]:
    default = sa.text("now()") if now else None
    return sa.Column(
        name, sa.DateTime(timezone=True), nullable=not now, server_default=default
    )


def _of_a_ref() -> tuple[sa.Column[Any], ...]:
    return (
        _id(),
        _uuid("project_id", "projects.id", "CASCADE"),
        sa.Column("ref", sa.String(255), nullable=True),
        sa.Column("origin", sa.String(16), nullable=False),
        sa.Column("generation", sa.Integer(), nullable=False),
    )


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")

    op.create_table(
        "source_match_items",
        _id(),
        _uuid("review_id", "source_match_reviews.id", "CASCADE"),
        sa.Column("item_number", sa.String(1000), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("key", sa.String(1000), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("tier", sa.String(16), nullable=False),
        _json("reasons"),
        _json("licenses"),
        _json("versions"),
        _json("candidates"),
        sa.Column("file_count", sa.Integer(), nullable=False),
        _json("files"),
        sa.Column("blocked", sa.String(32), nullable=True),
        sa.CheckConstraint(f"kind IN {_KINDS}", name="ck_source_match_items_kind"),
        sa.CheckConstraint(
            "tier IN ('decide', 'auto', 'reference')", name="ck_source_match_items_tier"
        ),
        sa.CheckConstraint(
            "blocked IN ('no_key', 'file_too_large', 'partial', 'candidates_differ')",
            name="ck_source_match_items_blocked",
        ),
    )
    op.create_index(
        "uq_source_match_items_review_number",
        "source_match_items",
        ["review_id", "item_number"],
        unique=True,
    )

    op.create_table(
        "source_match_decisions",
        *_of_a_ref(),
        sa.Column("sequence", sa.Integer(), nullable=False),
        _uuid("review_id", "source_match_reviews.id"),
        sa.Column("item_number", sa.String(1000), nullable=False),
        sa.Column("item_kind", sa.String(16), nullable=False),
        sa.Column("item_name", sa.Text(), nullable=False),
        sa.Column("decision", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(2000), nullable=True),
        sa.Column("version", sa.String(200), nullable=True),
        sa.Column("declared_as", sa.String(500), nullable=True),
        sa.Column("choice", sa.String(1000), nullable=True),
        _json("files"),
        _json("premises"),
        _uuid("decided_by_user_id", "users.id"),
        _moment("created_at", now=True),
        sa.CheckConstraint(_ORIGINS, name="ck_source_match_decisions_origin"),
        sa.CheckConstraint(f"item_kind IN {_KINDS}", name="ck_source_match_decisions_kind"),
        sa.CheckConstraint(
            f"decision IN {_DECISIONS}", name="ck_source_match_decisions_decision"
        ),
        sa.CheckConstraint("sequence > 0", name="ck_source_match_decisions_sequence"),
    )
    op.create_index(
        "uq_source_match_decisions_sequence",
        "source_match_decisions",
        [*_KEY, "sequence"],
        unique=True,
        postgresql_nulls_not_distinct=True,
    )
    for column in ("review_id", "decided_by_user_id"):
        op.create_index(
            f"ix_source_match_decisions_{column}", "source_match_decisions", [column]
        )
    op.execute(_TRIGGER_FUNCTION)
    op.execute(
        "CREATE TRIGGER source_match_decisions_append_only"
        " BEFORE UPDATE ON source_match_decisions"
        " FOR EACH ROW EXECUTE FUNCTION source_match_decisions_refuse_update()"
    )

    op.create_table(
        "source_match_bundles",
        *_of_a_ref(),
        sa.Column("last_sequence", sa.Integer(), nullable=False),
        _uuid("review_id", "source_match_reviews.id"),
        _json("input_sha256"),
        _json("document"),
        _json("premises"),
        sa.Column("pinned_sha256", sa.String(64), nullable=False),
        _uuid("base_bundle_id", "source_match_bundles.id"),
        _json("before_libraries", nullable=True),
        _json("base_libraries", nullable=True),
        _json("after_libraries", nullable=True),
        _json("allowed", nullable=True),
        _json("newly_blocking", nullable=True),
        _json("recheck", nullable=True),
        _json("approval_settings", nullable=True),
        sa.Column("approved", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("state", sa.String(16), nullable=False, server_default=sa.text("'queued'")),
        sa.Column("failure_reason", sa.String(32), nullable=True),
        sa.Column("attempt", sa.Integer(), nullable=False, server_default=sa.text("0")),
        _moment("queued_at", now=True),
        _moment("started_at"),
        _moment("lease_expires_at"),
        _uuid("requested_by_user_id", "users.id"),
        _uuid("change_request_id", "change_requests.id"),
        _moment("confirmed_at"),
        _moment("expires_at"),
        sa.CheckConstraint(_ORIGINS, name="ck_source_match_bundles_origin"),
        sa.CheckConstraint(f"state IN {_STATES}", name="ck_source_match_bundles_state"),
        sa.CheckConstraint(
            "last_sequence > 0 AND attempt >= 0", name="ck_source_match_bundles_numbers"
        ),
        sa.CheckConstraint(
            "state <> 'ready' OR expires_at IS NOT NULL", name="ck_source_match_bundles_ready"
        ),
        sa.CheckConstraint(
            "state NOT IN ('ready', 'pending_approval', 'effective')"
            " OR (before_libraries IS NOT NULL AND base_libraries IS NOT NULL"
            " AND after_libraries IS NOT NULL AND allowed IS NOT NULL"
            " AND newly_blocking IS NOT NULL AND recheck IS NOT NULL)",
            name="ck_source_match_bundles_computed",
        ),
        sa.CheckConstraint(
            "state <> 'effective' OR approval_settings IS NOT NULL",
            name="ck_source_match_bundles_confirmed",
        ),
    )
    op.create_index(
        "uq_source_match_bundles_one_effective",
        "source_match_bundles",
        list(_KEY),
        unique=True,
        postgresql_nulls_not_distinct=True,
        postgresql_where=sa.text("state = 'effective'"),
    )
    op.create_index(
        "uq_source_match_bundles_one_pending_approval",
        "source_match_bundles",
        list(_KEY),
        unique=True,
        postgresql_nulls_not_distinct=True,
        postgresql_where=sa.text("state = 'pending_approval'"),
    )
    op.create_index(
        "ix_source_match_bundles_project_ref", "source_match_bundles", ["project_id", "ref"]
    )
    for column in ("review_id", "base_bundle_id", "requested_by_user_id", "change_request_id"):
        op.create_index(f"ix_source_match_bundles_{column}", "source_match_bundles", [column])

    op.add_column("source_match_results", _uuid("bundle_id", "source_match_bundles.id"))
    op.create_index("ix_source_match_results_bundle_id", "source_match_results", ["bundle_id"])
    op.add_column(
        "source_match_results",
        sa.Column(
            "review_outcome", sa.String(16), nullable=False, server_default=sa.text("'none'")
        ),
    )
    op.add_column("source_match_results", _json("review_detail", nullable=True))
    op.add_column(
        "source_match_evidence",
        sa.Column(
            "excluded",
            postgresql.JSONB(),  # type: ignore[no-untyped-call]
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )
    op.add_column("source_match_reviews", sa.Column("problem", sa.String(16), nullable=True))
    op.add_column(
        "source_match_reviews", sa.Column("repository_sha256", sa.String(64), nullable=True)
    )
    for table, name, condition in (
        (
            "source_match_results",
            "ck_source_match_results_review_outcome",
            "review_outcome IN ('none', 'applied', 'held', 'failed')",
        ),
        (
            "source_match_reviews",
            "ck_source_match_reviews_problem",
            "problem IN ('too_large', 'unreadable', 'ambiguous')",
        ),
    ):
        # Built from the literals above, with no outside input.
        # nosemgrep: sqlalchemy-execute-raw-query
        op.execute(f"ALTER TABLE {table} ADD CONSTRAINT {name} CHECK ({condition}) NOT VALID")
        # nosemgrep: sqlalchemy-execute-raw-query
        op.execute(f"ALTER TABLE {table} VALIDATE CONSTRAINT {name}")

    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, DELETE ON source_match_items TO trustedoss_app;
                GRANT SELECT, INSERT ON source_match_decisions TO trustedoss_app;
                GRANT SELECT, INSERT, UPDATE ON source_match_bundles TO trustedoss_app;
            ELSE
                RAISE NOTICE 'trustedoss_app role not found - '
                    'single-role legacy mode (no-op)';
            END IF;
        END
        $$;
        """
    )
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
