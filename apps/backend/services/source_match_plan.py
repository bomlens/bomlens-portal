# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Whether and where one scan's source is matched, for the engine worker.

:func:`plan_match` when the scan starts, :func:`withdrawn_reason` again right
before the container that sends and for as long as it runs. A scan that is not to
be matched reads no key and looks no name up.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.config import demo_read_only, scan_engine
from core.crypto import decrypt_secret
from core.db import limit_statements, sync_session_scope
from integrations.bomlens.source_match import MatchTarget
from models import Scan
from models.source_match import SourceMatchEvidence
from models.source_match_registration import SourceMatchRegistration
from services.source_match_switch import live_registration, matching_on, why_off

#: The registration is the same one, with another key or Secret than the scan has.
KEY_CHANGED: Final = "key_changed"
#: What one query may take that decides whether files are still sent.
QUERY_SECONDS: Final = 3


@dataclass(frozen=True)
class MatchLeftOut:
    """Matching is off, and the project still has evidence of an earlier match:
    the scan is judged on that (``withdrawn``)."""

    #: One of ``models.source_match.WITHDRAWN_REASONS``.
    reason: str
    generation: int
    host: str


def _login(row: SourceMatchRegistration) -> tuple[str | None, str | None, bool]:
    """What a scan identifies itself with, as it is stored."""
    return row.api_key_encrypted, row.secret_name, row.secret_has_key


def withdrawn_reason(project_id: uuid.UUID, target: MatchTarget) -> str | None:
    """Read the switches again, in a session of its own: one of
    ``WITHDRAWN_REASONS``, :data:`KEY_CHANGED`, or ``None`` when the scan may go on
    under ``target``."""
    if demo_read_only():
        return "registration_disabled"
    with sync_session_scope() as session:
        limit_statements(session, QUERY_SECONDS)
        reason = why_off(session, project_id, target.generation)
        if reason is not None:
            return reason
        live = live_registration(session)
        return None if live is not None and _login(live) == target.login else KEY_CHANGED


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
    live = live_registration(session)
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
            login=_login(live),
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
        reason=why_off(session, scan.project_id, left) or "registration_disabled",
        generation=left,
        host=host or "",
    )


__all__ = ["KEY_CHANGED", "QUERY_SECONDS", "MatchLeftOut", "plan_match", "withdrawn_reason"]
