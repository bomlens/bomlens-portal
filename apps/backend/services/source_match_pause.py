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
  request from outside does not turn the match off for the default branch. Scans
  of a commit that is not the tip of its ref have a place beside it.
* Everywhere in a project but on its default branch, for a day: more than ten
  such matches in a day. Each place counts by itself, so new ones could go on
  for ever. The default branch is neither counted here nor paused.

A pause starts with the count cleared, so the next one takes as many failures
again, and what ends during one is not counted. A confirmed match clears the
first, and a match that ended within its time and memory the count of its place,
whatever it said. Nothing clears the count of a day. Counted for each generation
of the registration, so a new one starts clean.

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
OTHER_REFS_A_DAY: Final = 10
OTHER_REFS_PAUSE_SECONDS: Final = 24 * 3600
_OTHER_REFS_COUNT_SECONDS: Final = 24 * 3600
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


def _other_refs_keys(generation: int, project_id: uuid.UUID) -> tuple[str, str]:
    base = f"source_match:{generation}:other_refs:{project_id}"
    return f"{base}:exhausted", f"{base}:paused"


def _is_there(*keys: str) -> bool | None:
    """``None`` when Redis cannot be read."""
    try:
        with _client() as client:
            return bool(client.exists(*keys))
    except redis.RedisError:
        log.warning("source_match_pause_unreadable")
        return None


def read_paused(generation: int) -> bool | None:
    """Whether matching is paused everywhere; ``None`` when that cannot be read."""
    return _is_there(_keys(generation)[1])


def is_paused(generation: int) -> bool:
    return bool(read_paused(generation))


def is_place_paused(generation: int, place: str, *, other_ref_of: uuid.UUID | None) -> bool:
    """``other_ref_of`` is the project of a place that is not its default branch."""
    keys = [_place_keys(generation, place)[1]]
    if other_ref_of is not None:
        keys.append(_other_refs_keys(generation, other_ref_of)[1])
    return bool(_is_there(*keys))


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


def record_exhausted(generation: int, place: str, *, other_ref_of: uuid.UUID | None) -> None:
    """A match of the place used up the time or the memory of stage 2.
    ``other_ref_of`` is the project of a place that is not its default branch."""
    _record_exhausted_place(generation, place)
    if other_ref_of is not None:
        _record_exhausted_other_ref(generation, other_ref_of)


def _record_exhausted_other_ref(generation: int, project_id: uuid.UUID) -> None:
    exhausted, paused = _other_refs_keys(generation, project_id)
    try:
        with _client() as client:
            if client.exists(paused):
                # Of a scan that was already under way.
                return
            with client.pipeline() as pipe:
                # The day starts with the first one and does not move on with each.
                pipe.set(exhausted, 0, ex=_OTHER_REFS_COUNT_SECONDS, nx=True)
                pipe.incr(exhausted)
                count = int(pipe.execute()[1])
            if count > OTHER_REFS_A_DAY and client.set(
                paused, "1", ex=OTHER_REFS_PAUSE_SECONDS, nx=True
            ):
                client.delete(exhausted)
                log.warning(
                    "source_match_other_refs_paused",
                    generation=generation,
                    project_id=str(project_id),
                )
    except redis.RedisError:
        log.warning("source_match_pause_not_recorded")


def _record_exhausted_place(generation: int, place: str) -> None:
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
    "OTHER_REFS_A_DAY",
    "OTHER_REFS_PAUSE_SECONDS",
    "PAUSE_SECONDS",
    "PLACE_PAUSE_SECONDS",
    "PROJECTS_BEFORE_PAUSE",
    "SCANS_BEFORE_PLACE_PAUSE",
    "is_paused",
    "is_place_paused",
    "place_of",
    "record_ended",
    "read_paused",
    "record_exhausted",
    "record_failure",
    "record_success",
]
