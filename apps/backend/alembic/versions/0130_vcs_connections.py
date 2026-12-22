"""code host connections and the commit-status switch on app credentials (stage 4)

Revision ID: 0130
Revises: 0129
Create Date: 2026-12-19

Phase: DevSecOps stage 4, unit 4-07
Kind: schema (two new tables, one new column with a constant default; no data
migration)
Forward-only: yes

What:
  - ``vcs_connections``: one token a super_admin registered for one code host.
    ``host_kind`` (``github`` or ``gitlab``), ``base_url`` (the web address a
    project's ``git_url`` must match), ``api_base_url`` (derived from the two,
    never typed), ``name``, ``token_encrypted`` (Fernet ciphertext from
    ``core.crypto``), ``token_user_id`` and ``token_username`` (the account the
    token posts as, read back from the host when the token is stored),
    ``token_rotated_at``, ``created_by_user_id``, ``created_at``, ``updated_at``.
  - ``vcs_connection_groups``: the groups a connection serves. One row per
    (connection, group). A group is bound to at most one connection per code
    host; the service checks that under an advisory lock.
    ``allowed_namespaces`` TEXT[] NOT NULL DEFAULT '{}' narrows the
    repositories the binding serves (PR #861 review): when it is not empty, a
    project resolves the connection only if its derived repository equals a
    listed namespace or sits under one. ``updated_at`` records the last change
    to the list.
  - ``github_app_credentials.post_commit_statuses`` BOOLEAN NOT NULL DEFAULT
    false: whether a super_admin allowed this app credential to post commit
    statuses (D4-7).
  - ``github_app_credentials.commit_status_namespaces`` TEXT[] NOT NULL
    DEFAULT '{}': the namespaces an account-wide installation of the
    credential may post to. Empty means an account-wide installation posts
    only to the repositories linked to it by name.
  - GRANT SELECT, INSERT, UPDATE, DELETE on both new tables to
    ``trustedoss_app``.

Why:
  - Stage 4 posts commit statuses with a credential the portal holds. Token
    connections are bound to groups by a super_admin, because a broad host
    token attached by a group admin would let that admin write to any
    repository the token reaches (plan risk G5-1).

Notes:
  - Additive only. The new columns have constant defaults, so Postgres 11+
    adds it without a table rewrite; ``lock_timeout`` is 10 seconds as in
    0125 to 0127.
  - Nothing writes to the new tables while ``VCS_CONNECTIONS_ENABLED`` is off.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0130"
down_revision: str | None = "0129"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _grant(table: str) -> None:
    # ``table`` is one of two literals in this file; no outside input.
    # nosemgrep: sqlalchemy-execute-raw-query
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO trustedoss_app;
            ELSE
                RAISE NOTICE 'trustedoss_app role not found - '
                    'single-role legacy mode (no-op)';
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.create_table(
        "vcs_connections",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("host_kind", sa.String(16), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("base_url", sa.String(2048), nullable=False),
        sa.Column("api_base_url", sa.String(2048), nullable=False),
        sa.Column("token_encrypted", sa.Text(), nullable=False),
        sa.Column("token_user_id", sa.String(64), nullable=False),
        sa.Column("token_username", sa.String(255), nullable=True),
        sa.Column(
            "token_rotated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "created_by_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey(
                "users.id", ondelete="SET NULL", name="fk_vcs_connections_created_by_user_id"
            ),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            "host_kind IN ('github', 'gitlab')", name="ck_vcs_connections_host_kind"
        ),
        sa.UniqueConstraint("name", name="uq_vcs_connections_name"),
    )
    op.create_index("ix_vcs_connections_base_url", "vcs_connections", ["base_url"])
    op.create_index(
        "ix_vcs_connections_created_by_user_id", "vcs_connections", ["created_by_user_id"]
    )
    _grant("vcs_connections")

    op.create_table(
        "vcs_connection_groups",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "connection_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey(
                "vcs_connections.id",
                ondelete="CASCADE",
                name="fk_vcs_connection_groups_connection_id",
            ),
            nullable=False,
        ),
        sa.Column(
            "group_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey(
                "groups.id", ondelete="CASCADE", name="fk_vcs_connection_groups_group_id"
            ),
            nullable=False,
        ),
        sa.Column(
            "allowed_namespaces",
            postgresql.ARRAY(sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::text[]"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint(
            "connection_id", "group_id", name="uq_vcs_connection_groups_connection_group"
        ),
    )
    op.create_index("ix_vcs_connection_groups_group_id", "vcs_connection_groups", ["group_id"])
    _grant("vcs_connection_groups")

    op.add_column(
        "github_app_credentials",
        sa.Column(
            "post_commit_statuses",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )
    op.add_column(
        "github_app_credentials",
        sa.Column(
            "commit_status_namespaces",
            postgresql.ARRAY(sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::text[]"),
        ),
    )
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
