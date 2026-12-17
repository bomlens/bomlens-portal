# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Arming the SCA verdict cutover beat (stage 2b-12b).

The cutover beat (:mod:`tasks.sca_verdict_cutover`) moves nothing until an
operator has previewed the cutover over every project on this installation:
``python -m scripts.sca_verdict_cutover --dry-run`` without ``--project``.
That preview writes the one row of ``sca_verdict_cutover_arming``
(:func:`arm`): when, who (``--operator``), and what it counted. Until it
exists the beat returns ``skipped_reason="not_armed"``. A preview narrowed to
some projects does not arm: the point is to have seen every pair.

The row is replaced by each later full preview; nothing removes it (the
application role has no DELETE on the table).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from models import ScaVerdictCutoverArming

#: The one row's key.
ROW_ID: Final = 1
#: The longest operator name kept.
OPERATOR_MAX: Final = 128


@dataclass(frozen=True)
class Arming:
    armed_at: datetime
    operator: str
    pair_counts: dict[str, Any]


def arm(session: Session, *, operator: str, pair_counts: dict[str, Any]) -> Arming:
    """Write (or replace) the marker in the session's transaction; the caller
    commits."""
    name = operator.strip()[:OPERATOR_MAX] or "unknown"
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
    return Arming(row[0], str(row[1]), dict(row[2]))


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


__all__ = ["Arming", "OPERATOR_MAX", "ROW_ID", "arm", "load_arming", "load_arming_async"]
