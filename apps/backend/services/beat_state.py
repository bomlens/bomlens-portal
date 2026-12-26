# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What beat has done since it started, for judging that a run is late.

``services.beat_signal`` holds when beat last published anything. Lateness
needs two more facts, and both live in Redis for the same reasons:

* **When beat started.** An interval entry counts from there again after a
  restart, and a crontab time that passed before beat was up was never going
  to be sent.
* **When each entry was last published.** It separates "beat did not send this
  entry" from "beat sent it and nothing ran it".

Both are written by the beat process. A flushed Redis loses them; the next
publish writes a start time again (``SET NX``), later than the real one, which
can only hide lateness for one period and never invent it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Final

import redis as _redis
import structlog

from core.config import redis_url
from services.beat_signal import REDIS_KEY as LAST_PUBLISHED_KEY

log = structlog.get_logger("services.beat_state")

#: ISO 8601, UTC, by beat's clock.
STARTED_KEY: Final = "bomlens_portal:beat:started_at"
#: Hash of beat entry name to the ISO time it was last published.
PUBLISHED_KEY: Final = "bomlens_portal:beat:published"
_SOCKET_TIMEOUT_SECONDS: Final = 1.0


@dataclass(frozen=True)
class BeatState:
    started_at: datetime | None = None
    published_at: datetime | None = None
    entries: dict[str, datetime] = field(default_factory=dict)


def _client() -> Any:
    return _redis.Redis.from_url(
        redis_url(),
        decode_responses=True,
        socket_timeout=_SOCKET_TIMEOUT_SECONDS,
        socket_connect_timeout=_SOCKET_TIMEOUT_SECONDS,
    )


def record_beat_start() -> None:
    """Note that beat has just started. Never raises: beat must go on.

    The entries of the previous beat go too: an entry that is no longer in the
    schedule must not look as if this beat sent it.
    """
    try:
        with _client() as client:
            pipe = client.pipeline()
            pipe.delete(PUBLISHED_KEY)
            pipe.set(STARTED_KEY, datetime.now(UTC).isoformat())
            pipe.execute()
    except Exception as exc:  # noqa: BLE001 - a note must not stop the schedule
        log.warning("beat_state.start_failed", error_type=type(exc).__name__)


def record_entry_publish(name: str) -> None:
    """Note that beat has just published ``name``. Never raises."""
    try:
        with _client() as client:
            now = datetime.now(UTC).isoformat()
            pipe = client.pipeline()
            pipe.hset(PUBLISHED_KEY, name, now)
            pipe.set(STARTED_KEY, now, nx=True)
            pipe.execute()
    except Exception as exc:  # noqa: BLE001 - a note must not stop the schedule
        log.warning("beat_state.publish_failed", error_type=type(exc).__name__)


def _parse(value: str | None) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value) if value else None
    except ValueError:
        return None
    return parsed.astimezone(UTC) if parsed else None


def read_beat_state() -> BeatState:
    """Everything noted. Raises ``redis.RedisError`` when Redis cannot be read,
    so a reader does not take that for a beat that never ran."""
    with _client() as client:
        pipe = client.pipeline()
        pipe.get(STARTED_KEY)
        pipe.get(LAST_PUBLISHED_KEY)
        pipe.hgetall(PUBLISHED_KEY)
        started, published, entries = pipe.execute()
    parsed = {name: _parse(value) for name, value in entries.items()}
    return BeatState(
        started_at=_parse(started),
        published_at=_parse(published),
        entries={name: at for name, at in parsed.items() if at is not None},
    )


__all__ = [
    "PUBLISHED_KEY",
    "STARTED_KEY",
    "BeatState",
    "read_beat_state",
    "record_beat_start",
    "record_entry_publish",
]
