# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a scan needs to apply source match decisions

Revision ID: 0161
Revises: 0160
Create Date: 2026-12-31

Kind: schema (two columns, one new CHECK and two that allow one more value)
Forward-only: yes

What:
  - ``source_match_items.first_state``: where an item starts in a review, from
    the decisions the scan found. NULL when nothing said so.
  - ``source_match_evidence.excluded_scan_id``: the scan ``excluded`` is of. An
    older release replaces the evidence without knowing that column, so the list
    counts only while the two scans are the same.
  - ``resolution_context`` of ``security_findings`` and
    ``security_finding_episodes`` allows ``identification_review``.

Notes:
  - The CHECKs are added NOT VALID and validated afterwards, as in 0129;
    ``lock_timeout`` is 10 seconds.
  - The validation runs in the same transaction (``env.py``), so ``security_findings``
    and ``security_finding_episodes`` stay locked until the upgrade is committed.
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0161"
down_revision: str | None = "0160"
branch_labels: str | None = None
depends_on: str | None = None

# Frozen with this revision. The contract tests compare them with the code.
_FIRST_STATES = ("decide", "recheck", "decided", "auto", "reference")
_RESOLUTION_CONTEXTS = (
    "general",
    "tool_version_changed",
    "rules_listing_hold",
    "drop_hold",
    "unit_retired_hold",
    "initial_calc",
    "superseded",
    "advisory_withdrawn",
    "identification_review",
)


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.add_column("source_match_items", sa.Column("first_state", sa.String(16), nullable=True))
    op.execute(
        "ALTER TABLE source_match_items ADD CONSTRAINT ck_source_match_items_first_state CHECK ("
        "first_state IN ('decide', 'recheck', 'decided', 'auto', 'reference')) NOT VALID"
    )
    op.execute(
        "ALTER TABLE source_match_items VALIDATE CONSTRAINT ck_source_match_items_first_state"
    )
    op.add_column(
        "source_match_evidence",
        sa.Column("excluded_scan_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.execute(
        "ALTER TABLE security_findings DROP CONSTRAINT ck_security_findings_resolution_context"
    )
    op.execute(
        "ALTER TABLE security_findings ADD CONSTRAINT ck_security_findings_resolution_context "
        "CHECK (resolution_context IS NULL OR resolution_context IN ('general', "
        "'tool_version_changed', 'rules_listing_hold', 'drop_hold', 'unit_retired_hold', "
        "'initial_calc', 'superseded', 'advisory_withdrawn', 'identification_review')) NOT VALID"
    )
    op.execute(
        "ALTER TABLE security_findings VALIDATE CONSTRAINT ck_security_findings_resolution_context"
    )
    op.execute(
        "ALTER TABLE security_finding_episodes "
        "DROP CONSTRAINT ck_security_finding_episodes_resolution_context"
    )
    op.execute(
        "ALTER TABLE security_finding_episodes "
        "ADD CONSTRAINT ck_security_finding_episodes_resolution_context "
        "CHECK (resolution_context IS NULL OR resolution_context IN ('general', "
        "'tool_version_changed', 'rules_listing_hold', 'drop_hold', 'unit_retired_hold', "
        "'initial_calc', 'superseded', 'advisory_withdrawn', 'identification_review')) NOT VALID"
    )
    op.execute(
        "ALTER TABLE security_finding_episodes "
        "VALIDATE CONSTRAINT ck_security_finding_episodes_resolution_context"
    )
    # Later revisions in the same run keep the server's setting.
    op.execute("RESET lock_timeout")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
