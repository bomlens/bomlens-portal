# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Admin disk-telemetry service — Phase 4 PR #14.

Returns the storage footprint of the backends the operator cares about:

  - ``workspace``  — host filesystem mount under ``WORKSPACE_HOST_PATH``
                     (cdxgen / scancode scratch dirs + preserved tarballs).
  - ``trivy_db``   — the Trivy vulnerability-DB cache volume under
                     ``TRIVY_CACHE_DIR`` (M-32). Shared with the worker
                     (H-6); freshness detail lives on the admin/health
                     panel, this card covers the bytes.
  - ``root_fs``    : the container's own root filesystem. Every card above
                     can sit on network storage, and once the workspace does,
                     none of them reports the volume that the toolchain
                     caches (Maven, npm, Go, the license index, all pinned
                     under the worker's ``HOME``) actually fill. Nothing was
                     watching it: a 26 GB root partition reached 100% with
                     the workspace card reporting 12%, which took the
                     container runtime down with it. The scan disk guard
                     grew the same blind spot at the same time; see
                     ``core.config.disk_guard_extra_paths``, which is
                     configurable where this card is deliberately not: the
                     card names a fixed, always-present filesystem so the
                     panel keeps a stable layout.
  - ``postgres``   — total PostgreSQL DB size via ``pg_database_size``.
  - ``redis``      — Redis memory usage via ``INFO memory``.

W6-#43a (ADR-0001): the ``dt_volume`` entry was removed when DT was replaced
by Trivy.

Threshold model:
  - Each item carries a static 80% warn / 90% critical threshold pair.
  - The ``status`` field is computed per item: ok / degraded (≥80%) /
    down (≥90%). For DB-backed entries (Postgres bytes used, Redis bytes
    used) we have no canonical "total" — those entries get ``used_pct =
    None`` and ``status = "ok"`` unconditionally; the UI renders absolute
    bytes only.

Path traversal is not a threat because every path is read from environment
variables that only super-admin operators can set. We DO catch every OS
error and convert it to a typed exception so a missing mount cannot crash
the endpoint.

CLAUDE.md core rule #11: every accessor reads the env at call time — no
module-level caching.
"""

from __future__ import annotations

import asyncio
import math
import os
import re
import shutil
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import redis as _redis
import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import redis_url
from integrations.trivy import trivy_cache_dir
from schemas.admin_ops import (
    AdminDiskItem,
    AdminDiskOut,
    HealthStatus,
)
from services.bounded_reads import blocking_read

log = structlog.get_logger("admin.disk.service")

# G4: strip credentials from exception messages before surfacing them in
# API responses. asyncpg / redis-py / httpx errors can embed the full
# connection string (postgresql://user:pass@host/db, redis://:pass@host)
# in the exception message.
_CREDENTIAL_PATTERN = re.compile(
    r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+\-.]*://)"
    r"(?:[^:@/\s]*:[^@/\s]+@)",  # * for username: handles redis://:pass@host
    re.IGNORECASE,
)


def _strip_credentials(text_: str) -> str:
    """Replace user:password@ in connection-string fragments with ****@."""
    return _CREDENTIAL_PATTERN.sub(r"\g<scheme>****@", text_)


# ---------------------------------------------------------------------------
# Domain exceptions
# ---------------------------------------------------------------------------


class AdminDiskError(Exception):
    """Base class for admin disk telemetry errors mapped to RFC 7807."""

    status_code: int = 500
    title: str = "Admin Disk Error"
    type_uri: str = "about:blank"
    extensions: dict[str, object] = {}


# ---------------------------------------------------------------------------
# Configuration accessors (read env at call time per CLAUDE.md core rule #11)
# ---------------------------------------------------------------------------


def _workspace_path() -> str:
    """Container-side workspace mount; ``WORKSPACE_HOST_PATH`` is the same path."""
    return os.getenv("WORKSPACE_HOST_PATH", "/opt/trustedoss/workspace")


def _threshold(name: str, default: float) -> float:
    """A value that is no percentage falls back, with a warning: it must not
    take every volume's reading down with it."""
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        value = math.nan
    if not math.isfinite(value):
        log.warning("admin.disk.threshold_invalid", env_var=name, fell_back_to=default)
        return default
    return value


def _threshold_warning() -> float:
    return _threshold("DISK_THRESHOLD_WARNING_PCT", 80.0)


def _threshold_critical() -> float:
    return _threshold("DISK_THRESHOLD_CRITICAL_PCT", 90.0)


def _now() -> datetime:
    return datetime.now(tz=UTC)


# ---------------------------------------------------------------------------
# Per-backend probes
# ---------------------------------------------------------------------------


def _classify(used_pct: float | None, *, warn: float, crit: float) -> HealthStatus:
    """Map a percent-used reading to the ok / degraded / down trichotomy."""
    if used_pct is None:
        return "ok"
    if used_pct >= crit:
        return "down"
    if used_pct >= warn:
        return "degraded"
    return "ok"


#: Longer than any of these reads takes on a volume or a Redis that answers.
_READ_SECONDS = 5.0
_REDIS_TIMEOUT_SECONDS = 1.0
#: ``error`` of a volume that did not answer within ``_READ_SECONDS``.
TIMED_OUT = "did not answer in time"


def _unread(name: str, path: str | None, error: str) -> AdminDiskItem:
    return AdminDiskItem(
        name=name,  # type: ignore[arg-type]
        path=path,
        total_bytes=None,
        used_bytes=0,
        free_bytes=None,
        used_pct=None,
        threshold_warning=_threshold_warning(),
        threshold_critical=_threshold_critical(),
        status="down",
        error=error,
    )


def _probe_filesystem(*, name: str, path: str) -> AdminDiskItem:
    """
    Read filesystem capacity for a host path.

    On any OS error (path missing, permission denied, NFS hiccup) we return
    an item with ``error`` set and ``status = "down"`` so the dashboard
    flags the issue without surfacing a 500.
    """
    warn = _threshold_warning()
    crit = _threshold_critical()
    try:
        usage = shutil.disk_usage(path)
    except OSError as exc:
        # The volume's name and the errno say what is wrong; the path is the
        # installation's own and stays out of the log. The API/UI gets a
        # stable, non-revealing reason.
        log.warning(
            "admin.disk.probe_failed",
            name=name,
            error_type=type(exc).__name__,
            errno=exc.errno,
        )
        return _unread(name, path, "path not found or inaccessible")

    total = int(usage.total)
    used = int(usage.used)
    free = int(usage.free)
    used_pct: float | None = round(used / total * 100, 1) if total > 0 else None

    return AdminDiskItem(
        name=name,  # type: ignore[arg-type]
        path=path,
        total_bytes=total,
        used_bytes=used,
        free_bytes=free,
        used_pct=used_pct,
        threshold_warning=warn,
        threshold_critical=crit,
        status=_classify(used_pct, warn=warn, crit=crit),
    )


async def read_database_size(session: AsyncSession) -> int:
    row = await session.execute(text("SELECT pg_database_size(current_database())"))
    return int(row.scalar_one())


async def _probe_postgres(session: AsyncSession) -> AdminDiskItem:
    """
    Return the active database's total size as ``used_bytes``.

    There is no "total bytes available" for a managed Postgres process —
    the DB grows until the underlying filesystem fills. We therefore only
    report ``used_bytes`` and leave the percent unset; the operator
    correlates against the workspace / DT volume cards above.
    """
    warn = _threshold_warning()
    crit = _threshold_critical()
    try:
        used_bytes = await read_database_size(session)
    except Exception as exc:  # noqa: BLE001 — DB outage shouldn't 500 the endpoint
        log.warning("admin.disk.postgres_probe_failed", error_type=type(exc).__name__)
        return _unread("postgres", None, _strip_credentials(f"{type(exc).__name__}: {exc}"))

    return AdminDiskItem(
        name="postgres",
        path=None,
        total_bytes=None,
        used_bytes=used_bytes,
        free_bytes=None,
        used_pct=None,
        threshold_warning=warn,
        threshold_critical=crit,
        status="ok",
    )


def _probe_redis() -> AdminDiskItem:
    """Read ``INFO memory`` from Redis and return ``used_memory`` as bytes."""
    warn = _threshold_warning()
    crit = _threshold_critical()
    try:
        client = _redis.Redis.from_url(
            redis_url(),
            decode_responses=True,
            socket_timeout=_REDIS_TIMEOUT_SECONDS,
            socket_connect_timeout=_REDIS_TIMEOUT_SECONDS,
        )
        # ``info()`` returns a dict at runtime; mypy sees ``Awaitable | Any``
        # because the redis-py stubs union sync + async paths. The cast is
        # narrow and only runs when the call has already returned.
        raw_info: Any = client.info("memory")
        info: dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
        used_bytes = int(info.get("used_memory") or 0)
        # ``maxmemory`` may be 0 when the operator has not capped Redis;
        # in that case there is no meaningful percent.
        max_bytes_raw = info.get("maxmemory") or 0
        max_bytes = int(max_bytes_raw)
        client.close()  # type: ignore[no-untyped-call]
    except Exception as exc:  # noqa: BLE001
        log.warning("admin.disk.redis_probe_failed", error_type=type(exc).__name__)
        return _unread("redis", None, _strip_credentials(f"{type(exc).__name__}: {exc}"))

    used_pct: float | None
    total: int | None
    free: int | None
    if max_bytes > 0:
        used_pct = round(used_bytes / max_bytes * 100, 1)
        total = max_bytes
        free = max(max_bytes - used_bytes, 0)
    else:
        used_pct = None
        total = None
        free = None

    return AdminDiskItem(
        name="redis",
        path=None,
        total_bytes=total,
        used_bytes=used_bytes,
        free_bytes=free,
        used_pct=used_pct,
        threshold_warning=warn,
        threshold_critical=crit,
        status=_classify(used_pct, warn=warn, crit=crit),
    )


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


async def _read(name: str, path: str | None, probe: Callable[[], AdminDiskItem]) -> AdminDiskItem:
    try:
        return await blocking_read(f"disk.{name}", probe, seconds=_READ_SECONDS)
    except TimeoutError:
        log.warning("admin.disk.probe_timed_out", name=name)
        return _unread(name, path, TIMED_OUT)


async def read_workspace_volume() -> AdminDiskItem:
    """The workspace mount alone, for a caller that needs no other volume."""
    workspace = _workspace_path()
    return await _read(
        "workspace", workspace, lambda: _probe_filesystem(name="workspace", path=workspace)
    )


async def read_volumes() -> list[AdminDiskItem]:
    """The workspace, ``trivy_db``, ``root_fs`` and Redis, which need no database.

    These are blocking calls (``shutil.disk_usage`` is a statvfs; redis-py's
    sync client does network I/O), so they run in threads. A network volume
    that hangs keeps its thread for as long as it hangs, whatever limit is set
    here, so the reads go through ``blocking_read``, which never starts a
    second one meanwhile.
    """
    # M-32: the Trivy DB cache volume (shared with the worker, H-6).
    trivy = str(trivy_cache_dir())
    return list(
        await asyncio.gather(
            read_workspace_volume(),
            _read("trivy_db", trivy, lambda: _probe_filesystem(name="trivy_db", path=trivy)),
            # The filesystem every other card can be mounted away from. Fixed
            # at ``/`` rather than read from config: this is the one volume
            # that is always there, and a card whose path moved would take the
            # panel's stable layout with it.
            _read("root_fs", "/", lambda: _probe_filesystem(name="root_fs", path="/")),
            _read("redis", None, _probe_redis),
        )
    )


async def get_disk_telemetry(session: AsyncSession) -> AdminDiskOut:
    """
    Return all five storage backends' current usage in one payload.

    Order is fixed (workspace, trivy_db, root_fs, postgres, redis) so the UI
    can render a stable card layout without mapping by name. Each probe is
    independent: a failure in one is reported via the per-item ``error``
    field, never raised.
    """
    *filesystems, redis = await read_volumes()
    postgres = await _probe_postgres(session)
    return AdminDiskOut(items=[*filesystems, postgres, redis], collected_at=_now())


__all__ = [
    "AdminDiskError",
    "_strip_credentials",
    "TIMED_OUT",
    "get_disk_telemetry",
    "read_database_size",
    "read_volumes",
    "read_workspace_volume",
]
