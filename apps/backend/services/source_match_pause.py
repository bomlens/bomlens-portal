# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Leave the source match out for a while when its service keeps failing.

Three failures in a row pause it for half an hour; after that, one more failure
pauses it again and one answer clears the count. Counted for each generation of
the registration, so a new one starts clean.

Kept in Redis and nowhere else. When Redis cannot be read nothing is paused: the
check before each match still keeps a dead service from holding a scan up.
"""

from __future__ import annotations

from typing import Final

import redis
import structlog

from core.config import redis_url

log = structlog.get_logger("services.source_match_pause")

FAILURES_BEFORE_PAUSE: Final = 3
PAUSE_SECONDS: Final = 30 * 60
#: Failures further apart than this do not count as in a row.
_COUNT_SECONDS: Final = 24 * 3600
_TIMEOUT_SECONDS: Final = 2.0


def _client() -> redis.Redis:
    return redis.Redis.from_url(
        redis_url(),
        decode_responses=True,
        socket_timeout=_TIMEOUT_SECONDS,
        socket_connect_timeout=_TIMEOUT_SECONDS,
    )


def _keys(generation: int) -> tuple[str, str]:
    base = f"source_match:{generation}"
    return f"{base}:failures", f"{base}:paused"


def is_paused(generation: int) -> bool:
    try:
        with _client() as client:
            return bool(client.exists(_keys(generation)[1]))
    except redis.RedisError:
        log.warning("source_match_pause_unreadable")
        return False


def record_failure(generation: int) -> None:
    failures, paused = _keys(generation)
    try:
        with _client() as client:
            with client.pipeline() as pipe:
                pipe.incr(failures)
                pipe.expire(failures, _COUNT_SECONDS)
                count = int(pipe.execute()[0])
            # A scan that was already under way must not make the pause longer.
            if count >= FAILURES_BEFORE_PAUSE and client.set(
                paused, "1", ex=PAUSE_SECONDS, nx=True
            ):
                log.error("source_match_paused", generation=generation, failures=count)
    except redis.RedisError:
        log.warning("source_match_pause_not_recorded")


def record_success(generation: int) -> None:
    try:
        with _client() as client:
            client.delete(*_keys(generation))
    except redis.RedisError:
        log.warning("source_match_pause_not_recorded")


__all__ = [
    "FAILURES_BEFORE_PAUSE",
    "PAUSE_SECONDS",
    "is_paused",
    "record_failure",
    "record_success",
]
