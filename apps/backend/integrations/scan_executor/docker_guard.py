# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Keep a scanned project's code and the Docker API on different workers.

The in-process pipeline runs code from the scanned repository: build
preparation (``bundle lock``, Gradle, ``dotnet restore``, ``npm install``
scripts), cdxgen's own resolvers, and govulncheck's module loading. If that
code can reach a Docker API, it can create a privileged container and become
root on the host. The Docker API is meant for the BomLens engine worker only
(compose service ``worker-engine``), which never runs that code. Both
directions are enforced (security review on #522, H1 and N-L1):

* :func:`refuse_build_with_docker_access` - build preparation, cdxgen and
  govulncheck refuse to start where the API is reachable.
* :func:`refuse_task_with_docker_access` - on a worker that can reach the API,
  every Celery task but the engine's own is refused (``tasks.celery_app``
  installs it as the task base class).

A worker counts as reaching the Docker API when ``DOCKER_HOST`` is set (any
scheme, ``unix://`` included), when a Docker socket exists at a standard path
(a raw socket mount, as ``SCAN_EXECUTOR=local_docker`` used to need), or when
the proxy's service name (``docker-socket-proxy``) resolves.

Every task call passes through the task guard, and where the resolver does
not answer (no reachable DNS server, as in an air-gapped host) one lookup
waits out the resolver's full timeout, about 10 seconds with the glibc
defaults. Paid per task, that delayed every notification by 10 seconds. So
the task guard caches the lookup:

* the name resolves - cached for the process. A worker that has reached the
  proxy once keeps refusing other tasks.
* the resolver says the name does not exist (``EAI_NONAME``, ``EAI_NODATA``) -
  cached for the process.
* no answer either way (``EAI_AGAIN``, ``EAI_FAIL``, a timeout) - treated as
  unreachable, as before, but only for :data:`INCONCLUSIVE_LOOKUP_TTL_SECONDS`,
  then looked up again. An operator can attach a running container to the
  proxy's network (``docker network connect``), so an unanswered lookup is
  not taken as the answer for good; 300 s bounds the window while costing at
  most one slow lookup per five minutes.

The build guard runs before scanned repository code and once per scan, so it
looks the name up fresh every time; only a cached "resolves" is reused there.
"""

from __future__ import annotations

import os
import socket
import stat
from collections.abc import Iterable
from time import monotonic as _monotonic
from typing import Final

import structlog

log = structlog.get_logger("integrations.scan_executor.docker_guard")

#: The compose service name of the BomLens engine's Docker API proxy.
PROXY_SERVICE_NAME: Final = "docker-socket-proxy"

#: Where a Docker socket is mounted into a container. A module attribute so
#: the test suite can point it away from a CI runner's own socket.
DOCKER_SOCKET_PATHS: tuple[str, ...] = ("/var/run/docker.sock", "/run/docker.sock")

#: How long an unanswered proxy name lookup counts as "unreachable".
INCONCLUSIVE_LOOKUP_TTL_SECONDS: Final = 300.0

#: ``getaddrinfo`` errors that mean the name does not exist (EAI_NODATA is
#: not defined on every platform).
_NAME_DOES_NOT_EXIST: Final = frozenset(
    code
    for code in (getattr(socket, "EAI_NONAME", None), getattr(socket, "EAI_NODATA", None))
    if code is not None
)

# The task guard's cached lookup: the answer, and until when it holds
# (``None`` for the process lifetime). ``_warned_inconclusive`` keeps the
# inconclusive warning to one per process.
_cached_resolves: bool | None = None
_cached_until: float | None = None
_warned_inconclusive = False


class DockerApiReachable(RuntimeError):
    """The worker can reach the Docker API, so it must not run a scanned build."""


def _socket_at(paths: Iterable[str]) -> str | None:
    for path in paths:
        try:
            mode = os.stat(path).st_mode
        except OSError:
            continue
        if stat.S_ISSOCK(mode):
            return path
    return None


def _reset_proxy_lookup_cache() -> None:
    """Forget the cached proxy name lookup (for tests)."""
    global _cached_resolves, _cached_until, _warned_inconclusive
    _cached_resolves = None
    _cached_until = None
    _warned_inconclusive = False


def _error_name(exc: OSError) -> str:
    if isinstance(exc, socket.gaierror):
        for name in dir(socket):
            if name.startswith("EAI_") and getattr(socket, name) == exc.errno:
                return name
    return type(exc).__name__


def _resolve_proxy_name() -> None:
    """Look the proxy's name up; raises :class:`OSError` when it does not
    resolve. A module attribute so the test suite can pin the answer."""
    socket.getaddrinfo(PROXY_SERVICE_NAME, 2375)


def _proxy_name_resolves(*, fresh: bool = False) -> bool:
    """Whether the proxy's service name resolves, under the cache policy in
    the module docstring. ``fresh`` ignores a cached "unreachable"."""
    global _cached_resolves, _cached_until, _warned_inconclusive
    if _cached_resolves is not None and (_cached_resolves or not fresh):
        if _cached_until is None or _monotonic() < _cached_until:
            return _cached_resolves
    try:
        _resolve_proxy_name()
    except socket.gaierror as exc:
        if exc.errno in _NAME_DOES_NOT_EXIST:
            _cached_resolves, _cached_until = False, None
            return False
        inconclusive: OSError = exc
    except OSError as exc:
        inconclusive = exc
    else:
        _cached_resolves, _cached_until = True, None
        return True
    _cached_resolves = False
    _cached_until = _monotonic() + INCONCLUSIVE_LOOKUP_TTL_SECONDS
    if not _warned_inconclusive:
        _warned_inconclusive = True
        log.warning(
            "docker_proxy_lookup_inconclusive",
            detail=(
                f"proxy name lookup inconclusive ({_error_name(inconclusive)}); "
                f"treating as unreachable for {INCONCLUSIVE_LOOKUP_TTL_SECONDS:.0f} s"
            ),
        )
    return False


def docker_api_reachable(*, fresh: bool = False) -> str | None:
    """Why this worker can reach the Docker API, or ``None`` when it cannot.

    ``fresh`` looks the proxy name up again unless it is known to resolve.
    """
    if os.getenv("DOCKER_HOST", "").strip():
        return "DOCKER_HOST is set"
    found = _socket_at(DOCKER_SOCKET_PATHS)
    if found is not None:
        return f"a Docker socket is mounted at {found}"
    if not _proxy_name_resolves(fresh=fresh):
        return None
    return f"the Docker API proxy ({PROXY_SERVICE_NAME}) is reachable by name"


def refuse_build_with_docker_access(what: str) -> None:
    """Raise :class:`DockerApiReachable` when the Docker API is reachable."""
    reason = docker_api_reachable(fresh=True)
    if reason is not None:
        raise DockerApiReachable(
            f"refusing to run {what} on a worker that can reach the Docker API ({reason}); "
            "in-process scans belong on worker-scan, which has no Docker access"
        )


def refuse_task_with_docker_access(task_name: str, allowed: Iterable[str]) -> None:
    """Raise unless ``task_name`` is allowed, when the Docker API is reachable."""
    if task_name in set(allowed):
        return
    reason = docker_api_reachable()
    if reason is not None:
        raise DockerApiReachable(
            f"refusing task {task_name} on a worker that can reach the Docker API ({reason}); "
            "this worker runs the BomLens engine's tasks only"
        )


__all__ = [
    "DOCKER_SOCKET_PATHS",
    "INCONCLUSIVE_LOOKUP_TTL_SECONDS",
    "PROXY_SERVICE_NAME",
    "DockerApiReachable",
    "docker_api_reachable",
    "refuse_build_with_docker_access",
    "refuse_task_with_docker_access",
]
