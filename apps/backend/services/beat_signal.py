# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""When beat last put a scheduled task on a queue.

``task_runs`` cannot say that beat has stopped: with no worker running, a
healthy beat and a dead one both leave no rows. So the beat process notes the
time itself, each time a scheduled message has been handed to the broker.

One Redis key, for these reasons. Beat already needs that Redis to publish, so
the note adds no way to fail; it has no database connection, and gets none for
this. And a lost key reads as "not known", never as a time that is wrong.

The busiest entries run every five minutes and are always scheduled, so a
time much older than that means beat is not publishing. The judgment belongs
to the reader; no threshold is kept here.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Final

import redis as _redis
import structlog

from core.config import redis_url

log = structlog.get_logger("services.beat_signal")

#: ISO 8601, UTC, by beat's clock. No expiry: an old time is the finding.
REDIS_KEY: Final = "bomlens_portal:beat:last_published_at"
#: How long a Redis call may wait.
_SOCKET_TIMEOUT_SECONDS: Final = 1.0


def _client() -> Any:
    return _redis.Redis.from_url(
        redis_url(),
        decode_responses=True,
        socket_timeout=_SOCKET_TIMEOUT_SECONDS,
        socket_connect_timeout=_SOCKET_TIMEOUT_SECONDS,
    )


def record_beat_publish() -> None:
    """Note that beat has just published. Never raises: beat must go on."""
    try:
        with _client() as client:
            client.set(REDIS_KEY, datetime.now(UTC).isoformat())
    except Exception as exc:  # noqa: BLE001 - a note must not stop the schedule
        log.warning("beat_signal.record_failed", error_type=type(exc).__name__)


def last_beat_publish() -> datetime | None:
    """The time noted last; ``None`` when there is none.

    Raises ``redis.RedisError`` when Redis cannot be read, so that a reader
    does not take that for a beat that never published.
    """
    with _client() as client:
        value = client.get(REDIS_KEY)
    try:
        return datetime.fromisoformat(value) if value else None
    except ValueError:
        return None


__all__ = ["REDIS_KEY", "last_beat_publish", "record_beat_publish"]
