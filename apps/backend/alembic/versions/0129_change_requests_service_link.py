"""change requests: a ``service_link`` target kind (stage 4, D3-9)

Revision ID: 0129
Revises: 0128
Create Date: 2026-12-19

Phase: DevSecOps stage 4, unit D3-9 (PR #858 review)
Kind: schema (a CHECK constraint replaced; no data migration)
Forward-only: yes

What:
  - ``ck_change_requests_target_kind`` allows ``service_link`` besides the
    six kinds of 0122.

Why:
  - Under ``loosening_only`` or ``all`` a link or unlink that lowers a
    project's effective service tier opens a change request of kind
    ``service_link`` instead of applying. Without it a Team Admin could
    create a low-ranked service, link another service's projects to it and
    unlink them there, lowering their tier with no request.

Notes:
  - The CHECK is added NOT VALID and validated afterwards, so the
    ``ACCESS EXCLUSIVE`` lock of the swap is short; ``lock_timeout`` is 10
    seconds, as in 0122, 0124 and 0125.
  - Revises 0128 (3-09), which revises 0127 (4-06); both merged first.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0129"
down_revision: str | None = "0128"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Frozen with this revision; a change is a new revision replacing the CHECK.
_TARGET_KINDS = (
    "check_policy",
    "gate_policy",
    "not_applicable",
    "baseline_key",
    "org_setting",
    "service_attribute",
    "service_link",
)

#: Vocabulary CHECKs by name, read by the contract tests.
_VOCAB_CHECKS: dict[str, tuple[str, ...]] = {
    "ck_change_requests_target_kind": _TARGET_KINDS,
}

_NAME = "ck_change_requests_target_kind"


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{v}'" for v in values) + ")"


def upgrade() -> None:
    op.execute("SET LOCAL lock_timeout = '10s'")
    # Built from the frozen _NAME and _TARGET_KINDS constants above, with no
    # outside input.
    # nosemgrep: sqlalchemy-execute-raw-query
    op.execute(f"ALTER TABLE change_requests DROP CONSTRAINT {_NAME}")
    op.execute(
        f"ALTER TABLE change_requests ADD CONSTRAINT {_NAME} "
        f"CHECK ({_in('target_kind', _TARGET_KINDS)}) NOT VALID"
    )
    # nosemgrep: sqlalchemy-execute-raw-query
    op.execute(f"ALTER TABLE change_requests VALIDATE CONSTRAINT {_NAME}")


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
