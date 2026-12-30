# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Whether and where one scan's source is matched, for the engine worker.

:func:`plan_match` when the scan starts, :func:`withdrawn_reason` again right
before the container that would send. A scan that is not to be matched reads no
key and looks no name up.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.config import demo_read_only, scan_engine
from core.crypto import decrypt_secret
from core.db import sync_session_scope
from integrations.bomlens.source_match import MatchTarget
from models import Scan
from models.source_match import SourceMatchEvidence
from models.source_match_registration import SourceMatchRegistration
from services.source_match_switch import matching_on


@dataclass(frozen=True)
class MatchLeftOut:
    """Matching is off, and the project still has evidence of an earlier match:
    the scan is judged on that (``withdrawn``)."""

    #: One of ``models.source_match.WITHDRAWN_REASONS``.
    reason: str
    generation: int
    host: str


def _live(session: Session) -> SourceMatchRegistration | None:
    return session.scalars(
        select(SourceMatchRegistration)
        .where(SourceMatchRegistration.deleted_at.is_(None))
        .execution_options(populate_existing=True)
    ).one_or_none()


def _why_off(session: Session, project_id: uuid.UUID, generation: int) -> str | None:
    """Why ``project_id`` is not matched under ``generation``, if it is not."""
    live = _live(session)
    if live is None or live.generation != generation:
        return "registration_deleted"
    if not live.enabled:
        return "registration_disabled"
    if not session.scalar(select(matching_on(project_id))):
        return "project_disabled"
    return None


def withdrawn_reason(project_id: uuid.UUID, generation: int) -> str | None:
    """Read the switches again, in a session of its own."""
    if demo_read_only():
        return "registration_disabled"
    with sync_session_scope() as session:
        return _why_off(session, project_id, generation)


def _key_reader(registration_id: uuid.UUID) -> Callable[[], str]:
    """Reads the key when the engine asks for it. The row's address never
    changes, so this cannot be the key of another one."""

    def read() -> str:
        with sync_session_scope() as session:
            stored = session.scalar(
                select(SourceMatchRegistration.api_key_encrypted).where(
                    SourceMatchRegistration.id == registration_id
                )
            )
        # Nothing when it was closed or its key removed since: refused as no key.
        return "" if stored is None else decrypt_secret(stored)

    return read


def plan_match(session: Session, scan: Scan) -> MatchTarget | MatchLeftOut | None:
    """The target to match ``scan`` under, why it is left out, or ``None`` when
    the scan has nothing to do with matching."""
    if scan.kind != "source" or scan_engine() != "bomlens":
        return None
    live = _live(session)
    if (
        live is not None
        and not demo_read_only()
        and session.scalar(select(matching_on(scan.project_id)))
    ):
        return MatchTarget(
            generation=live.generation,
            url=live.url,
            read_key=None if live.api_key_encrypted is None else _key_reader(live.id),
            secret_name=live.secret_name,
            secret_has_key=live.secret_has_key,
        )
    left = session.scalar(
        select(SourceMatchEvidence.generation)
        .where(SourceMatchEvidence.project_id == scan.project_id)
        .order_by(SourceMatchEvidence.scan_created_at.desc(), SourceMatchEvidence.id)
        .limit(1)
    )
    if left is None:
        return None
    host = session.scalar(
        select(SourceMatchRegistration.host).where(SourceMatchRegistration.generation == left)
    )
    return MatchLeftOut(
        reason=_why_off(session, scan.project_id, left) or "registration_disabled",
        generation=left,
        host=host or "",
    )


__all__ = ["MatchLeftOut", "plan_match", "withdrawn_reason"]
