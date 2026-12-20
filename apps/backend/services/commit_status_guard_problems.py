# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Configuration problems the forgery check meets, kept for the admin view.

One today: the host refused to list a commit's check runs (an app without
the checks read permission answers 403). The check goes on without them,
which hides a check run named like the gate, so the admin health panel
lists the projects affected. Kept in a Redis hash (project id to the time
it was last seen), cleared for a project when a listing works again, and
read for the last :data:`SEEN_WITHIN`. Redis being away loses the note,
never the check.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Final

import redis as _redis
import structlog

from core.config import redis_url

log = structlog.get_logger(__name__)

REDIS_KEY: Final = "commit_status_guard:check_runs_refused"
#: Older notes are not shown (the project may no longer be checked).
SEEN_WITHIN: Final = timedelta(days=7)
REDIS_SOCKET_TIMEOUT_SECONDS: Final = 1.0


def _client() -> Any:
    return _redis.Redis.from_url(
        redis_url(),
        decode_responses=True,
        socket_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
        socket_connect_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
    )


def note_check_runs(project_id: uuid.UUID, *, refused: bool) -> None:
    """Record (``refused``) or clear the note for a project. Never raises."""
    try:
        client = _client()
        try:
            if refused:
                client.hset(REDIS_KEY, str(project_id), datetime.now(tz=UTC).isoformat())
            else:
                client.hdel(REDIS_KEY, str(project_id))
        finally:
            client.close()
    except Exception as exc:  # noqa: BLE001 - a lost note must not stop the check
        log.warning("commit_status_guard.problem_note_failed", error=type(exc).__name__)


def check_runs_refused() -> dict[uuid.UUID, datetime]:
    """Projects whose check runs could not be listed within
    :data:`SEEN_WITHIN`, with when; empty when Redis is away (logged)."""
    try:
        client = _client()
        try:
            raw = client.hgetall(REDIS_KEY)
        finally:
            client.close()
    except Exception as exc:  # noqa: BLE001 - the panel shows none
        log.warning("commit_status_guard.problem_read_failed", error=type(exc).__name__)
        return {}
    since = datetime.now(tz=UTC) - SEEN_WITHIN
    found: dict[uuid.UUID, datetime] = {}
    for key, value in dict(raw).items():
        try:
            project_id, seen = uuid.UUID(str(key)), datetime.fromisoformat(str(value))
        except ValueError:
            continue
        if seen >= since:
            found[project_id] = seen
    return found


__all__ = ["REDIS_KEY", "SEEN_WITHIN", "check_runs_refused", "note_check_runs"]
