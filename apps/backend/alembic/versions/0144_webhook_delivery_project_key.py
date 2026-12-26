# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""webhook_deliveries: the duplicate check is per project

Revision ID: 0144
Revises: 0143
Create Date: 2026-12-26

Phase: webhook receivers
Kind: schema (one unique index replaced by two, no data migration)
Forward-only: yes

What:
  - The unique index ``ix_webhook_deliveries_provider_id`` on
    ``(provider, delivery_id)`` is replaced by
    ``uq_webhook_deliveries_provider_project_delivery`` on
    ``(provider, project_id, delivery_id)``.
  - ``uq_webhook_deliveries_app_delivery``, unique on ``delivery_id``, covers
    the GitHub App deliveries only: ``provider = 'github'``, no project, and an
    id with the ``app:`` prefix.

Why:
  - GitHub sends one ``X-GitHub-Delivery`` to every webhook of a repository.
    With several projects on one repository each project has its own webhook,
    and each has to be scanned.
  - An app delivery serves several projects, so its row names none. NULLs are
    distinct in a unique index, so the first index does not see a repeat of
    one; the second does.
  - ``NULLS NOT DISTINCT`` instead of the second index would be wrong:
    ``project_id`` is ``ON DELETE SET NULL``, and deleting two projects that
    received the same delivery would collide.

Notes:
  - No existing row can violate either index: the old one was stricter.
  - The new indexes are built before the old one is dropped, in the revision's
    transaction, without ``CONCURRENTLY`` (the note in 0111). The table keeps
    ``WEBHOOK_DELIVERY_RETENTION_DAYS`` (90) days of rows.
  - ``lock_timeout`` is 10 seconds, as in 0126.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0144"
down_revision = "0143"
branch_labels = None
depends_on = None

_TABLE = "webhook_deliveries"


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.create_index(
        "uq_webhook_deliveries_provider_project_delivery",
        _TABLE,
        ["provider", "project_id", "delivery_id"],
        unique=True,
    )
    op.create_index(
        "uq_webhook_deliveries_app_delivery",
        _TABLE,
        ["delivery_id"],
        unique=True,
        postgresql_where=sa.text(
            "provider = 'github' AND project_id IS NULL AND delivery_id LIKE 'app:%'"
        ),
    )
    op.drop_index("ix_webhook_deliveries_provider_id", table_name=_TABLE)
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
