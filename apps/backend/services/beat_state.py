# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What beat has done since it started, for judging that a run is late.

``services.beat_signal`` holds when beat last published anything. Judging needs
three more facts, and all live in Redis for the same reasons:

* **When beat started.** A crontab time that passed before beat was up is only
  sent if beat kept its schedule file.
* **Where beat counts each entry from.** A restart of the container keeps the
  schedule file, and an interval entry keeps its rhythm; a new container loses
  it and counts from the start. Beat's scheduler knows which happened.
* **When each entry was last published.** It separates "beat did not send this
  entry" from "beat sent it and nothing ran it". A publish stays true after a
  restart, so only entries that left the schedule are removed.

All are written by the beat process. A flushed Redis loses them; the next
publish writes a start time again (``SET NX``), later than the real one. That
hides lateness for one period, and a run lost before the flush then reads as
due before beat was up.

A value this module cannot make sense of makes the whole state unreadable,
because a judgement on half of it would claim something.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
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
#: Hash of beat entry name to the ISO time beat counts its interval from,
#: as of beat's start.
ANCHORS_KEY: Final = "bomlens_portal:beat:anchors"
#: ``task_runs.schedule_name`` holds this much; a longer or unprintable name is
#: not one of the portal's.
_NAME_LENGTH: Final = 128
#: A time further ahead than this was not written by a clock near ours.
_FUTURE: Final = timedelta(days=1)
_SOCKET_TIMEOUT_SECONDS: Final = 1.0


@dataclass(frozen=True)
class BeatState:
    started_at: datetime | None = None
    published_at: datetime | None = None
    entries: dict[str, datetime] = field(default_factory=dict)
    anchors: dict[str, datetime] = field(default_factory=dict)


class BeatStateUnreadable(ValueError):
    """Redis answered with something beat did not write."""


def _client() -> Any:
    return _redis.Redis.from_url(
        redis_url(),
        decode_responses=True,
        socket_timeout=_SOCKET_TIMEOUT_SECONDS,
        socket_connect_timeout=_SOCKET_TIMEOUT_SECONDS,
    )


def record_beat_start(anchors: Mapping[str, datetime] | None = None) -> None:
    """Note that beat has just started. Never raises: beat must go on.

    ``anchors`` is where the scheduler counts each entry from. An entry that
    is no longer in the schedule must not look as if this beat sends it.
    """
    try:
        with _client() as client:
            pipe = client.pipeline()
            gone: list[str] = []
            try:
                gone = [n for n in client.hkeys(PUBLISHED_KEY) if anchors and n not in anchors]
            except UnicodeDecodeError:
                # Not written by the portal, and it makes every read fail.
                pipe.delete(PUBLISHED_KEY)
            if gone:
                pipe.hdel(PUBLISHED_KEY, *gone)
            pipe.delete(ANCHORS_KEY)
            if anchors:
                pipe.hset(
                    ANCHORS_KEY,
                    mapping={n: at.astimezone(UTC).isoformat() for n, at in anchors.items()},
                )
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
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value).astimezone(UTC)
    except (ValueError, OverflowError) as exc:
        raise BeatStateUnreadable("time") from exc
    if parsed > datetime.now(UTC) + _FUTURE:
        raise BeatStateUnreadable("time in the future")
    return parsed


def _parse_entries(values: Mapping[str, str]) -> dict[str, datetime]:
    found: dict[str, datetime] = {}
    for name, value in values.items():
        at = _parse(value)
        if at is not None and name.isprintable() and 0 < len(name) <= _NAME_LENGTH:
            found[name] = at
    return found


def read_beat_state() -> BeatState:
    """Everything noted. Raises ``redis.RedisError`` when Redis cannot be read
    and ``BeatStateUnreadable`` when it holds something else, so a reader does
    not take either for a beat that never ran."""
    try:
        with _client() as client:
            pipe = client.pipeline()
            pipe.get(STARTED_KEY)
            pipe.get(LAST_PUBLISHED_KEY)
            pipe.hgetall(PUBLISHED_KEY)
            pipe.hgetall(ANCHORS_KEY)
            started, published, entries, anchors = pipe.execute()
    except UnicodeDecodeError as exc:
        raise BeatStateUnreadable("encoding") from exc
    return BeatState(
        started_at=_parse(started),
        published_at=_parse(published),
        entries=_parse_entries(entries),
        anchors=_parse_entries(anchors),
    )


__all__ = [
    "ANCHORS_KEY",
    "PUBLISHED_KEY",
    "STARTED_KEY",
    "BeatState",
    "BeatStateUnreadable",
    "read_beat_state",
    "record_beat_start",
    "record_entry_publish",
]
