"""security checks: the baseline source setting of the SCA and container gates

Revision ID: 0107
Revises: 0106
Create Date: 2026-12-13

Phase: DevSecOps stage 2a, unit 2a-13
Kind: schema (columns added to two tables, CHECKs; no data migration)
Forward-only: yes

What:
  - ``project_security_check_settings``: ``baseline_source`` (``sarif_upload``
    or ``self_scan``, NULL while the automatic rule decides), allowed on the
    ``sca`` and ``container`` rows only; ``baseline_source_origin``
    (``pinned`` by a Group Admin, or ``automatic``: the automatic rule's
    answer, recorded when the gate's judging started or when a Group Admin
    went back to the rule after that); ``baseline_source_reason``,
    ``baseline_source_changed_at`` and ``baseline_source_changed_by_user_id``
    (FK to ``users``, SET NULL, with a partial index).
  - ``reason`` of the same table becomes nullable. It is the reason of the
    last applicability change, and a row made only for the baseline source
    has none. ``ck_project_security_check_settings_reason`` now allows NULL,
    and ``ck_project_security_check_settings_na_reason`` keeps a declaration
    from standing without one.
  - ``security_findings.source_switched_at``: when a change of the baseline
    source brought the finding into the workflow.

Why:
  - Upload contract version 1, section 10, and posture plan decision D1-3:
    a Group Admin can change which source of the SCA or container gate is
    the baseline; findings that only the new baseline source had come up
    marked as switched and their SLA starts at the switch.
  - Once a gate is judged, the source in effect is recorded and stays until a
    Group Admin changes it. A later scan, SBOM ingest, deletion or retention
    no longer moves it, so a person who can only run scans cannot make the
    gate's uploads secondary.

Notes:
  - Every new column is nullable without a default, so the ALTERs only touch
    the catalog. Dropping NOT NULL on ``reason`` is an expand step: every
    existing row keeps its value, and the CHECKs validate in one pass over a
    table of at most six rows per project.
  - The vocabulary literals are frozen here. ``models.security_check_vocab``
    holds the same tuples; ``tests/unit/test_security_check_vocab_contract.py``
    and ``tests/integration/test_security_check_schema.py`` hold the copies
    together.
  - No GRANT changes: no table is added, and the app role already has
    INSERT, SELECT and UPDATE on both tables.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

from alembic import op

revision: str = "0107"
down_revision: str | None = "0106"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

BASELINE_SOURCE_VALUES: tuple[str, ...] = ("sarif_upload", "self_scan")
BASELINE_SOURCE_CHECK_TYPES: tuple[str, ...] = ("sca", "container")
BASELINE_SOURCE_ORIGIN_VALUES: tuple[str, ...] = ("automatic", "pinned")

_SETTINGS = "project_security_check_settings"


def _list(values: tuple[str, ...]) -> str:
    return "(" + ", ".join(f"'{v}'" for v in values) + ")"


def upgrade() -> None:
    t = _SETTINGS
    op.alter_column(t, "reason", existing_type=sa.String(500), nullable=True)
    op.drop_constraint(f"ck_{t}_reason", t, type_="check")
    op.create_check_constraint(f"ck_{t}_reason", t, "reason IS NULL OR btrim(reason) <> ''")
    op.create_check_constraint(f"ck_{t}_na_reason", t, "NOT not_applicable OR reason IS NOT NULL")

    op.add_column(t, sa.Column("baseline_source", sa.String(16), nullable=True))
    op.add_column(t, sa.Column("baseline_source_origin", sa.String(16), nullable=True))
    op.add_column(t, sa.Column("baseline_source_reason", sa.String(500), nullable=True))
    op.add_column(
        t, sa.Column("baseline_source_changed_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        t,
        sa.Column(
            "baseline_source_changed_by_user_id",
            UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_check_constraint(
        f"ck_{t}_baseline_source",
        t,
        f"baseline_source IS NULL OR baseline_source IN {_list(BASELINE_SOURCE_VALUES)}",
    )
    op.create_check_constraint(
        f"ck_{t}_baseline_source_gate",
        t,
        f"baseline_source IS NULL OR check_type IN {_list(BASELINE_SOURCE_CHECK_TYPES)}",
    )
    op.create_check_constraint(
        f"ck_{t}_baseline_source_origin",
        t,
        "baseline_source_origin IS NULL OR baseline_source_origin IN "
        f"{_list(BASELINE_SOURCE_ORIGIN_VALUES)}",
    )
    op.create_check_constraint(
        f"ck_{t}_baseline_source_origin_set",
        t,
        "(baseline_source IS NULL) = (baseline_source_origin IS NULL)",
    )
    op.create_check_constraint(
        f"ck_{t}_baseline_source_pinned",
        t,
        "baseline_source_origin IS DISTINCT FROM 'pinned' OR baseline_source_reason IS NOT NULL",
    )
    op.create_check_constraint(
        f"ck_{t}_baseline_source_reason",
        t,
        "baseline_source_reason IS NULL OR btrim(baseline_source_reason) <> ''",
    )
    op.create_check_constraint(
        f"ck_{t}_baseline_source_changed",
        t,
        "baseline_source_changed_at IS NOT NULL "
        "OR (baseline_source IS NULL AND baseline_source_reason IS NULL)",
    )
    op.create_index(
        f"ix_{t}_baseline_source_by",
        t,
        ["baseline_source_changed_by_user_id"],
        postgresql_where=sa.text("baseline_source_changed_by_user_id IS NOT NULL"),
    )

    op.add_column(
        "security_findings",
        sa.Column("source_switched_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
