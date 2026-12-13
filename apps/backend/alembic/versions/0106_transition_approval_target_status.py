"""transition approvals: what each kind of subject may ask for

Revision ID: 0106
Revises: 0105
Create Date: 2026-12-13

Phase: DevSecOps stage 2a, unit 2a-07
Kind: schema (one CHECK on transition_approvals; no data migration)
Forward-only: yes

What:
  - ``ck_transition_approvals_target_status``: a request naming an SCA finding
    or a security finding asks for a status of the ``vuln_finding_status``
    vocabulary, a request naming a hold asks for ``fixed``, and a request
    naming an exception asks for ``approved``.

Why:
  - Stage 2a units plan, section 6 (2a-07 done criteria): a target status
    vocabulary and a CHECK per subject kind. Without it a hold could carry a
    request for ``suppressed``, which no release of a hold can mean, and the
    service would be the only thing standing between the row and the queue.

Notes:
  - Every existing row names an SCA finding (nothing writes the other subjects
    before this unit), and the SCA service has always checked the target
    against the status enum, so validation passes. Validation reads the table
    once; it is small (one row per request).
  - The literals are frozen here. ``models.transition_approval`` holds the
    same sets; ``tests/unit/test_security_finding_vocab_contract.py`` and the
    live ``pg_constraint`` test hold the copies together.
  - No GRANT changes: no table is added.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0106"
down_revision: str | None = "0105"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_FINDING_STATUSES = (
    "new",
    "analyzing",
    "exploitable",
    "not_affected",
    "false_positive",
    "suppressed",
    "fixed",
)

#: Subject column and the target statuses a request naming it may ask for.
_TARGET_STATUSES: dict[str, tuple[str, ...]] = {
    "finding_id": _FINDING_STATUSES,
    "security_finding_id": _FINDING_STATUSES,
    "hold_id": ("fixed",),
    "exception_id": ("approved",),
}


def _list(values: tuple[str, ...]) -> str:
    return "(" + ", ".join(f"'{v}'" for v in values) + ")"


def _check_sql() -> str:
    return " AND ".join(
        f"({column} IS NULL OR target_status IN {_list(values)})"
        for column, values in _TARGET_STATUSES.items()
    )


def upgrade() -> None:
    op.create_check_constraint(
        "ck_transition_approvals_target_status", "transition_approvals", _check_sql()
    )


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
