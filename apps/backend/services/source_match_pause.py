# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Leave the source match out for a while when it keeps failing.

* Everywhere, for half an hour: failures of the service in three projects with no
  answer in between, and in two groups when more than one uses matching. How
  often one project fails says nothing, as it can be its own files that the
  service cannot take, and one group must not turn the match off for the others.
* In one place, for a day: three matches in a row that used up the time or the
  memory of stage 2. Each costs a second run of the scan. A place is a ref and
  origin of a project (``services.source_match.evidence_key``), so that a change
  request from outside does not turn the match off for the default branch.

A pause starts with the count cleared, so the next one takes as many failures
again, and what ends during one is not counted. A confirmed match clears the
first, and a match that ended within its time and memory the count of its place,
whatever it said. Counted for each generation of the registration, so a new one
starts clean.

Kept in Redis and nowhere else. When Redis cannot be read nothing is paused: the
check before each match still keeps a dead service from holding a scan up.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Final

import redis
import structlog

from core.config import redis_url

log = structlog.get_logger("services.source_match_pause")

PROJECTS_BEFORE_PAUSE: Final = 3
PAUSE_SECONDS: Final = 30 * 60
#: Failures further apart than this do not count as in a row.
_COUNT_SECONDS: Final = 24 * 3600
SCANS_BEFORE_PLACE_PAUSE: Final = 3
PLACE_PAUSE_SECONDS: Final = 24 * 3600
#: Long enough for a branch that is scanned once a week.
_PLACE_COUNT_SECONDS: Final = 30 * 24 * 3600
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


def place_of(project_id: uuid.UUID, ref: str | None, origin: str) -> str:
    return f"{project_id}:{origin}:{ref or ''}"


def _place_keys(generation: int, place: str) -> tuple[str, str]:
    base = f"source_match:{generation}:place:{place}"
    return f"{base}:exhausted", f"{base}:paused"


def _is_there(key: str) -> bool:
    try:
        with _client() as client:
            return bool(client.exists(key))
    except redis.RedisError:
        log.warning("source_match_pause_unreadable")
        return False


def is_paused(generation: int) -> bool:
    return _is_there(_keys(generation)[1])


def is_place_paused(generation: int, place: str) -> bool:
    return _is_there(_place_keys(generation, place)[1])


def record_failure(
    generation: int,
    project_id: uuid.UUID,
    group_id: uuid.UUID,
    *,
    several_groups: Callable[[], bool],
) -> None:
    """The service failed in a scan of the project. ``several_groups`` says
    whether more than one group uses matching; asked only when it matters."""
    failures, paused = _keys(generation)
    try:
        with _client() as client:
            if client.exists(paused):
                # Of a scan that was already under way.
                return
            with client.pipeline() as pipe:
                pipe.sadd(failures, f"{group_id}:{project_id}")
                pipe.expire(failures, _COUNT_SECONDS)
                pipe.smembers(failures)
                seen = pipe.execute()[2]
            groups, projects = (len({name.split(":")[n] for name in seen}) for n in (0, 1))
            if projects < PROJECTS_BEFORE_PAUSE or (groups < 2 and several_groups()):
                return
            if client.set(paused, "1", ex=PAUSE_SECONDS, nx=True):
                client.delete(failures)
                log.error("source_match_paused", generation=generation, projects=projects)
    except redis.RedisError:
        log.warning("source_match_pause_not_recorded")


def record_exhausted(generation: int, place: str) -> None:
    """A match of the place used up the time or the memory of stage 2."""
    exhausted, paused = _place_keys(generation, place)
    try:
        with _client() as client:
            if client.exists(paused):
                # Of a scan that was already under way.
                return
            with client.pipeline() as pipe:
                pipe.incr(exhausted)
                pipe.expire(exhausted, _PLACE_COUNT_SECONDS)
                count = int(pipe.execute()[0])
            if count >= SCANS_BEFORE_PLACE_PAUSE and client.set(
                paused, "1", ex=PLACE_PAUSE_SECONDS, nx=True
            ):
                client.delete(exhausted)
                log.warning("source_match_place_paused", generation=generation, place=place)
    except redis.RedisError:
        log.warning("source_match_pause_not_recorded")


def record_ended(generation: int, place: str) -> None:
    """A match of the place ended within the time and the memory of stage 2."""
    _forget(_place_keys(generation, place)[0])


def record_success(generation: int) -> None:
    """The service answered, and the match is confirmed."""
    _forget(*_keys(generation))


def _forget(*keys: str) -> None:
    try:
        with _client() as client:
            client.delete(*keys)
    except redis.RedisError:
        log.warning("source_match_pause_not_recorded")


__all__ = [
    "PAUSE_SECONDS",
    "PLACE_PAUSE_SECONDS",
    "PROJECTS_BEFORE_PAUSE",
    "SCANS_BEFORE_PLACE_PAUSE",
    "is_paused",
    "is_place_paused",
    "place_of",
    "record_ended",
    "record_exhausted",
    "record_failure",
    "record_success",
]
