"""security_findings priority columns and the open-row priority index (stage 3)

Revision ID: 0123
Revises: 0122
Create Date: 2026-12-19

Phase: DevSecOps stage 3, unit 3-06
Kind: schema (five nullable columns, four CHECKs, one partial index; no
      data migration)
Forward-only: yes

What:
  - ``security_findings`` gets the stored priority of model p1 (3-02):
    ``priority_tier`` (``urgent``, ``high``, ``medium``, ``low``),
    ``priority_key`` (one BIGINT that orders findings across tiers, layout
    in ``services.finding_priority_store.encode_priority_key``),
    ``priority_reasons`` (the reason codes, in rule order),
    ``priority_model`` (``p1``) and ``priority_computed_at``. All NULL until
    the recompute (``services.finding_priority_store``) first writes a row;
    nothing writes them while ``PRIORITY_STORAGE_ENABLED`` is off.
  - CHECKs: the five columns are all NULL or all set, the tier and the
    reason codes are from the vocabularies frozen below, the key is not
    negative.
  - ``ix_security_findings_open_priority``: ``(project_id, priority_key,
    first_seen_at, id)`` over rows with a priority that are open under any
    gate's open set (``SLA_OPEN_STATUSES_BY_GATE``: the auto-resolvable
    statuses, and ``suppressed`` while unresolved). It serves the keyset
    page of the findings list sorted by priority (unit 3-07): measured on
    10,000 open findings, 0.24 ms a page against 45 to 79 ms when the
    priority is computed at query time (D3-1 measurement, 2026-12-19).

Why:
  - Stage 3 units plan, D3-1 as decided after the measurement: the priority
    is stored on the finding row and recomputed when an input changes.
    Revision 1: the row holds the service-independent base tier only; a
    service's tier is computed when it is read.

Notes:
  - The CHECKs are added ``NOT VALID``: every existing row holds NULL in the
    new columns and passes them, so a validating scan of a large table
    under the ``ACCESS EXCLUSIVE`` lock of ``ALTER TABLE`` buys nothing. New
    writes are checked from this revision on.
  - Plain DDL inside the revision's transaction, no ``CONCURRENTLY`` (the
    0111 lesson: an autocommit block releases the migration advisory lock).
    The first ``ADD COLUMN`` takes ``ACCESS EXCLUSIVE`` on
    ``security_findings``, and the lock is held until the revision commits,
    so everything after it, the ``NOT VALID`` CHECKs and the index build
    included, runs under it: reads and writes of the table wait for the
    whole revision. ``ADD COLUMN`` with no default changes the catalogue
    only; the index build reads the table once, and the partial predicate
    holds no row yet (every key is NULL), so the index starts empty.
  - Measured (PostgreSQL 16, local, warm cache) on a table of 1,000,000
    rows (587 MB): the revision held the lock for 108 ms, of which the
    index build took 89 ms and the five ``ADD COLUMN`` statements 16 ms;
    ``alembic upgrade 0123`` took 0.66 s including start-up. A cold cache
    adds one sequential read of the table. It runs in the upgrade window
    with the workers stopped, as ``scripts/upgrade.sh`` does it.
    ``lock_timeout`` is set to 10 seconds first, so an upgrade that meets a
    running worker or a long read fails fast and can be retried with the
    workers stopped.
  - No data migration: the first values come from the recompute task and
    the daily backfill beat once the setting is on (units plan section 2,
    "3-06의 첫 계산은 멱등 Celery 태스크로").
  - No GRANT: the app role already has UPDATE on the table.
  - The vocabularies are copies frozen with this revision; contract tests
    hold them equal to ``models.security_finding_vocab``. A new model
    version with new codes is a new revision replacing the CHECK.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0123"
down_revision: str | None = "0122"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

T = "security_findings"

# Frozen with this revision.
_TIERS = ("urgent", "high", "medium", "low")
_REASONS = (
    "kev",
    "secret",
    "epss_high",
    "reachable",
    "internet_exposed",
    "exposure_unknown",
    "production",
    "environment_unknown",
    "unreachable",
    "severity_unknown",
    "kev_unknown",
    "epss_unknown",
    "reachability_unknown",
    "fix_available",
    "fix_unknown",
)
#: The open statuses of any gate: ``AUTO_RESOLVABLE_STATUSES`` always, and
#: ``OPEN_WHILE_UNRESOLVED_STATUSES`` while ``resolved_at`` is NULL.
_ALWAYS_OPEN = ("new", "analyzing", "exploitable")
_OPEN_WHILE_UNRESOLVED = ("suppressed",)

_COLUMNS = (
    "priority_tier",
    "priority_key",
    "priority_reasons",
    "priority_model",
    "priority_computed_at",
)


def _quoted(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{v}'" for v in values)


#: CHECKs by name, read by the contract tests.
CHECKS: dict[str, str] = {
    "ck_security_findings_priority_all_or_none": (
        f"num_nulls({', '.join(_COLUMNS)}) IN (0, {len(_COLUMNS)})"
    ),
    "ck_security_findings_priority_tier": (
        f"priority_tier IS NULL OR priority_tier IN ({_quoted(_TIERS)})"
    ),
    "ck_security_findings_priority_reasons": (
        "priority_reasons IS NULL OR priority_reasons <@ " f"ARRAY[{_quoted(_REASONS)}]::varchar[]"
    ),
    "ck_security_findings_priority_key": "priority_key IS NULL OR priority_key >= 0",
}

INDEX_PREDICATE = (
    f"priority_key IS NOT NULL AND (status IN ({_quoted(_ALWAYS_OPEN)}) OR "
    f"(status IN ({_quoted(_OPEN_WHILE_UNRESOLVED)}) AND resolved_at IS NULL))"
)


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    op.execute(
        f"ALTER TABLE {T} "
        "ADD COLUMN IF NOT EXISTS priority_tier VARCHAR(16), "
        "ADD COLUMN IF NOT EXISTS priority_key BIGINT, "
        "ADD COLUMN IF NOT EXISTS priority_reasons VARCHAR(32)[], "
        "ADD COLUMN IF NOT EXISTS priority_model VARCHAR(8), "
        "ADD COLUMN IF NOT EXISTS priority_computed_at TIMESTAMP WITH TIME ZONE"
    )
    for name, condition in CHECKS.items():
        # Built from the frozen module constants above, with no outside input.
        # nosemgrep: sqlalchemy-execute-raw-query
        op.execute(f"ALTER TABLE {T} ADD CONSTRAINT {name} CHECK ({condition}) NOT VALID")
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_security_findings_open_priority "
        f"ON {T} (project_id, priority_key, first_seen_at, id) WHERE {INDEX_PREDICATE}"
    )


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
