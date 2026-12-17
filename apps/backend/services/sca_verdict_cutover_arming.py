# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Arming the SCA verdict cutover beat (stage 2b-12b).

The cutover beat (:mod:`tasks.sca_verdict_cutover`) moves nothing until an
operator has previewed the cutover over every project on this installation
and asked to arm: ``python -m scripts.sca_verdict_cutover --dry-run --arm``
without ``--project`` (stage 2b-13 made the ``--arm`` explicit, so a preview
read for its counts arms nothing). That preview writes the one row of ``sca_verdict_cutover_arming``
(:func:`arm`): when, who (``--operator``), and what it counted. Until it
exists the beat returns ``skipped_reason="not_armed"``. A preview narrowed to
some projects does not arm: the point is to have seen every pair.

What arming means: once per installation. Pairs that become movable later
(a new project, a default branch set later, a new baseline scan) are moved
without a preview of their own, as their verdict history is short; an
operator who wants a fresh preview runs ``--dry-run --arm`` again, which records
the marker again. A preview arms nothing while any pair was busy, ran out of
its time budget or failed, or while ``SECURITY_FINDING_STATES_ENABLED`` is
off (``scripts.sca_verdict_cutover``). The marker records the setting's
value (``pair_counts.states_enabled``); the beat takes a marker recorded
with another value than the current one as not armed (:func:`is_armed`).

Each arming writes one system audit row in its transaction (target
``sca_verdict_cutover_arming`` / ``1``, event ``cutover_armed``) with the
previous marker's time and operator.

The row is replaced by each later full preview; nothing removes it (the
application role has no DELETE on the table).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final

from sqlalchemy import func, insert, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from core.config import security_finding_states_enabled
from models import AuditLog, ScaVerdictCutoverArming

#: The one row's key.
ROW_ID: Final = 1
#: The longest operator name kept.
OPERATOR_MAX: Final = 128
#: ``audit_logs.diff.event`` of an arming.
AUDIT_EVENT: Final = "cutover_armed"


@dataclass(frozen=True)
class Arming:
    armed_at: datetime
    operator: str
    pair_counts: dict[str, Any]


def arm(session: Session, *, operator: str, pair_counts: dict[str, Any]) -> Arming:
    """Write (or replace) the marker and its audit row in the session's
    transaction; the caller commits."""
    name = operator.strip()[:OPERATOR_MAX] or "unknown"
    previous = load_arming(session)
    row = session.execute(
        pg_insert(ScaVerdictCutoverArming)
        .values(id=ROW_ID, operator=name, pair_counts=pair_counts, armed_at=func.now())
        .on_conflict_do_update(
            index_elements=[ScaVerdictCutoverArming.id],
            set_={"operator": name, "pair_counts": pair_counts, "armed_at": func.now()},
        )
        .returning(
            ScaVerdictCutoverArming.armed_at,
            ScaVerdictCutoverArming.operator,
            ScaVerdictCutoverArming.pair_counts,
        )
    ).one()
    armed = Arming(row[0], str(row[1]), dict(row[2]))
    session.execute(
        insert(AuditLog).values(
            actor_user_id=None,
            group_id=None,
            action="update",
            target_table=ScaVerdictCutoverArming.__tablename__,
            target_id=str(ROW_ID),
            diff={
                "event": AUDIT_EVENT,
                "operator": armed.operator,
                "armed_at": armed.armed_at.isoformat(),
                "previous_armed_at": previous.armed_at.isoformat() if previous else None,
                "previous_operator": previous.operator if previous else None,
                "pair_counts": pair_counts,
                "system_action": True,
            },
        )
    )
    return armed


def is_armed(session: Session) -> bool:
    """Whether a marker exists and was recorded with the current value of
    ``SECURITY_FINDING_STATES_ENABLED`` (module docstring)."""
    armed = load_arming(session)
    if armed is None:
        return False
    return armed.pair_counts.get("states_enabled") is security_finding_states_enabled()


def _select() -> Any:
    return select(
        ScaVerdictCutoverArming.armed_at,
        ScaVerdictCutoverArming.operator,
        ScaVerdictCutoverArming.pair_counts,
    ).where(ScaVerdictCutoverArming.id == ROW_ID)


def load_arming(session: Session) -> Arming | None:
    row = session.execute(_select()).one_or_none()
    return None if row is None else Arming(row[0], str(row[1]), dict(row[2]))


async def load_arming_async(session: AsyncSession) -> Arming | None:
    row = (await session.execute(_select())).one_or_none()
    return None if row is None else Arming(row[0], str(row[1]), dict(row[2]))


__all__ = [
    "AUDIT_EVENT",
    "Arming",
    "OPERATOR_MAX",
    "ROW_ID",
    "arm",
    "is_armed",
    "load_arming",
    "load_arming_async",
]
