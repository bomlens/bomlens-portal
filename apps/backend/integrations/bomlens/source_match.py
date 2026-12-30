# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The source match of a BomLens run: where it asks, and when it is left out.

Stage 2 sends file paths, names and hashes of the scanned tree to a match
service. It is the only step of stage 2 that needs a network, so a run without a
:class:`MatchTarget` builds the policy it always did and touches nothing here.

The address and the key reach the engine as references only. On Docker the
runner asks for their values when it creates the container
(:meth:`SourceMatchRun.resolver`); on Kubernetes the Pod names a Secret an
operator made, which neither the worker nor BomLens Portal can read.

Whether to match is decided right before the container that would send
(:meth:`SourceMatchRun.admit`), not when the scan starts: stage 1 can take half
an hour, and by then the registration may be gone or the service down. While that
container runs, turning the match off stops it (:meth:`SourceMatchRun.watch`).
"""

from __future__ import annotations

import asyncio
import contextvars
import os
import queue
import re
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

import structlog
from bomlens_runner import SecretRef
from bomlens_runner.backend import LABEL_NETWORK, NETWORK_NONE, ContainerSpec
from bomlens_runner.errors import BomLensError as PackageError
from bomlens_runner.masking import MAX_VALUE_LENGTH, MIN_VALUE_LENGTH, url_host_forms
from bomlens_runner.orchestrator import EXTRA_CA_TARGET
from celery.exceptions import SoftTimeLimitExceeded

from core.config import app_env
from core.url_guard import UrlValidationError, screen_code_host, screen_code_host_name
from integrations.bomlens.engine_util import PROXY_ENV, BomLensEngineError, passable_value
from integrations.vcs.pinning import environment_proxy_for, pinned_client, proxied_client

log = structlog.get_logger("integrations.bomlens.source_match")

#: The secret store name the values of one scan's match answer to (Docker).
SECRET_STORE: Final = "source-match"  # noqa: S105 - a name, not a secret
URL_ENV: Final = "SCANOSS_API_URL"
KEY_ENV: Final = "SCANOSS_API_KEY"
#: How the runner names the private CA bundle it mounted.
CA_ENV: Final = "BOMLENS_EXTRA_CA_CERTS"

#: What stage 2 gets on top when it matches. With a network it would also ask
#: the CocoaPods trunk about every pod. An address nobody answers at keeps that
#: lookup as it is without a network (a time budget of 0 still sends one name).
SWITCHES: Final = {
    "IDENTIFY_VENDORED": "true",
    "BOMLENS_KEEP_MATCHES": "true",
    "COCOAPODS_CDN_URL": "https://127.0.0.1:1",
}
#: The tools of the image ask their makers for a newer version when there is a
#: network. The runner has no setting for it, so it is turned off in the
#: container's environment.
NO_UPDATE_CHECKS: Final = {
    "SYFT_CHECK_FOR_APP_UPDATE": "false",
    "TRIVY_SKIP_VERSION_CHECK": "true",
}

#: Everything the check before the match may take, name lookup included.
CHECK_SECONDS: Final = 10.0
#: How long a container goes on sending without word that it may.
WATCH_SECONDS: Final = 5.0
SWITCH_UNREADABLE: Final = "BomLens Portal could not read whether it is still turned on"
#: The path the engine's client posts to, whatever path it was given.
SCAN_PATH: Final = "/scan/direct"

#: Kept free after stage 2 for storing the result.
PERSIST_SECONDS: Final = 300
#: A match with less time than this is not started.
MIN_MATCH_SECONDS: Final = 60
#: One that ends with less time than this, or than twice what stage 2 takes
#: without a match, says nothing about the service.
FAIR_MATCH_SECONDS: Final = 600

#: What ``source_match_results.host`` holds.
_HOST_MAX: Final = 255

#: The largest private CA file handed to the engine's containers.
_CA_MAX_BYTES: Final = 8 * 1024 * 1024

# Reasons of ``models.source_match.UNVERIFIED_REASONS``.
PRECHECK_FAILED: Final = "precheck_failed"
TIMED_OUT: Final = "timed_out"
#: Not started, or given less time than a match may need. It says nothing of
#: the service.
NO_TIME_LEFT: Final = "no_time_left"
NO_RESULT: Final = "no_result"


class MatchAddressRefused(ValueError):
    """The address is not one a match service may have. The text names no part of it."""


class MatchNotSetUp(ValueError):
    """The registration does not fit the engine's settings. The text names no value."""


class MatchServiceUnreachable(Exception):
    """The service did not answer the check. The text names no part of the address."""


def match_origin(url: str) -> str:
    """``scheme://host[:port]`` of a match service address, or refuse it.

    The engine's client keeps no more than that, so another path is refused
    rather than dropped in silence.
    """
    text = (url or "").strip()
    if not text or len(text) > 1024 or re.search(r"[\s\x00-\x1f\x7f\\]", text):
        raise MatchAddressRefused("the match service address is not a plain URL")
    try:
        parts = urlsplit(text)
        host, port = parts.hostname or "", parts.port
        if not host.isascii():
            host = host.encode("idna").decode("ascii")
    except ValueError:
        raise MatchAddressRefused("the match service address is not a valid URL") from None
    if parts.scheme != "https" and not (parts.scheme == "http" and app_env() == "dev"):
        raise MatchAddressRefused("the match service address must start with https://")
    if "@" in parts.netloc:
        raise MatchAddressRefused("the match service address must not hold a login")
    if "?" in text or "#" in text or parts.path.rstrip("/") not in ("", SCAN_PATH):
        raise MatchAddressRefused("the match service address must be a host and a port only")
    host = host.removesuffix(".").lower()
    if not host:
        raise MatchAddressRefused("the match service address names no host")
    if len(host) > 253 or any(not 0 < len(label) < 64 for label in host.split(".")):
        # No name server can answer for it, and Python fails to look it up.
        raise MatchAddressRefused("the match service address does not name a valid host")
    shown = f"[{host}]" if ":" in host else host
    default = {"https": 443, "http": 80}[parts.scheme]
    shown += f":{port}" if port not in (None, default) else ""
    if len(shown) > _HOST_MAX:
        raise MatchAddressRefused("the match service address is too long")
    return f"{parts.scheme}://{shown}"


@dataclass(frozen=True)
class MatchTarget:
    """The registration a scan is matched under, fixed when the scan starts.

    One of the two: ``read_key`` (Docker, ``None`` for a service without a key)
    or ``secret_name`` (Kubernetes), a Secret holding :data:`URL_ENV` and, with
    ``secret_has_key``, :data:`KEY_ENV`. ``url`` is the address people agreed
    to; on Kubernetes nothing here can tell whether the Secret holds another.
    """

    generation: int
    url: str = field(repr=False)
    read_key: Callable[[], str] | None = field(default=None, repr=False)
    secret_name: str | None = None
    secret_has_key: bool = False
    #: The stored form of the key or the name of the Secret, to tell that it was
    #: changed (``services.source_match_plan``).
    login: tuple[str | None, str | None, bool] | None = field(default=None, repr=False)

    @property
    def host(self) -> str:
        """What is shown and stored: the host, with a port that is not the
        scheme's. Empty for an address that is refused, which can hold a login."""
        try:
            return urlsplit(match_origin(self.url)).netloc
        except MatchAddressRefused:
            return ""


def _by_scheme(proxies: Mapping[str, str]) -> dict[str, str]:
    """Proxy variables as a client that starts with only these reads them: the
    lower-case name wins."""
    found: dict[str, str] = {}
    for name in sorted(proxies):  # capitals sort first
        found[name.lower().removesuffix("_proxy")] = proxies[name]
    return found


def match_proxy(origin: str, proxies: Mapping[str, str] | None = None) -> str | None:
    """The proxy the engine's container reaches ``origin`` through, or ``None``.

    ``proxies`` are the variables the container has; without them, the ones a
    container started by this process would get.
    """
    if proxies is None:
        given = {name: passable_value(name) for name in PROXY_ENV}
        proxies = {name: value for name, value in given.items() if value is not None}
    return environment_proxy_for(origin, _by_scheme(proxies))


def _check(origin: str, proxies: Mapping[str, str]) -> None:
    parts = urlsplit(origin)
    host = parts.hostname or ""
    proxy = match_proxy(origin, proxies)
    if proxy is not None:
        screen_code_host_name(host, what="match service")
        client = proxied_client(proxy=proxy, timeout=CHECK_SECONDS)
    else:
        address = screen_code_host(host, what="match service")
        client = pinned_client(host=host, address=address, timeout=CHECK_SECONDS)

    async def ask() -> int:
        async with client, client.stream("GET", origin + SCAN_PATH) as answer:
            return int(answer.status_code)

    status = asyncio.run(ask())
    if 300 <= status < 400:
        # The engine would follow it, with the hashes, to a host nobody agreed to.
        raise MatchServiceUnreachable("the match service answers with a redirect")
    if status in (502, 503, 504):
        raise MatchServiceUnreachable(f"the match service answers HTTP {status}")


def check_service(url: str, proxies: Mapping[str, str]) -> None:
    """Refuse an address that may not be asked, and a service that does not answer.

    ``proxies`` are the proxy variables the engine's container gets, so that the
    check takes the way the match will.

    Sends one request without a key and without anything about the scan. Any
    other answer will do: what the service thinks of the request is not asked.
    """
    failure: list[Exception] = []

    def run() -> None:
        try:
            _check(match_origin(url), proxies)
        except Exception as exc:  # noqa: BLE001 - handed to the caller below
            failure.append(exc)

    # In a thread because a name lookup has no time limit of its own.
    thread = threading.Thread(target=run, name="source-match-check", daemon=True)
    thread.start()
    thread.join(CHECK_SECONDS)
    if thread.is_alive():
        raise MatchServiceUnreachable("the match service did not answer in time")
    if not failure:
        return
    if isinstance(failure[0], MatchServiceUnreachable | MatchAddressRefused):
        raise failure[0]
    if isinstance(failure[0], UrlValidationError):
        # Its text names the host.
        raise MatchAddressRefused("the match service address is not allowed or not known") from None
    raise MatchServiceUnreachable(
        f"the match service could not be reached ({type(failure[0]).__name__})"
    ) from None


@dataclass
class SourceMatchRun:
    """One scan's match, from the policy to what came of it."""

    target: MatchTarget
    #: Asked right before stage 2, with the proxy variables it has: a reason to
    #: leave the match out, or ``None``.
    refusal: Callable[[Mapping[str, str]], str | None]
    #: Seconds until the scan task is stopped.
    seconds_left: Callable[[], float]
    #: Asked while the container that sends runs, about once a second: a reason to
    #: stop it, or ``None``.
    withdrawn: Callable[[], str | None] = lambda: None
    #: Whether the scan was cancelled, asked together with ``withdrawn``. ``None``
    #: to ask as the other containers do.
    scan_ended: Callable[[], bool] | None = None
    #: What stage 2 took without a match in an earlier scan. ``None`` without one.
    expected_seconds: float | None = None
    #: What running out of time or memory counts for (``services.source_match_pause``).
    #: ``None`` when that could not be read.
    place: str | None = None
    #: The project, when the place is not its default branch.
    other_ref_of: uuid.UUID | None = None
    #: Why the result says nothing about a match; ``None`` when stage 2 matched.
    reason: str | None = None
    #: Whether a container was given the service's address.
    attempted: bool = False
    #: Whether that container had time enough to blame the service for using it up.
    fair_time: bool = False
    #: What stage 2 ran out of with the match: ``time``, ``memory`` or nothing.
    ran_out_of: str | None = None
    #: Whether the container was stopped for the match being turned off.
    stopped: bool = False
    #: Why the match is left out, for the scan log, when the reason says too little.
    problem: str | None = None
    _values: dict[str, str] = field(default_factory=dict, repr=False)
    _proxies: dict[str, str] = field(default_factory=dict, repr=False)
    _added: frozenset[str] = frozenset()
    _started: float = 0.0

    def begin(self) -> None:
        self._started = time.monotonic()

    def set_up(self, *, on_kubernetes: bool, has_network: bool) -> None:
        """Check the registration against the engine's settings, and read the key
        once. What raises here leaves the match out."""
        values = {URL_ENV: match_origin(self.target.url)}
        if on_kubernetes != (self.target.secret_name is not None):
            raise MatchNotSetUp(
                "the match service is registered for another container platform than the engine's"
            )
        if not (on_kubernetes or has_network):
            raise MatchNotSetUp("SCAN_BOMLENS_NETWORK names no network to reach it on")
        if self.target.secret_name is not None:
            try:
                SecretRef(self.target.secret_name, URL_ENV)
            except PackageError:
                raise MatchNotSetUp("the name of its Secret is not valid") from None
        if self.target.secret_name is None and self.target.read_key is not None:
            key = self.target.read_key()
            if not key or len(key) > MAX_VALUE_LENGTH or any(c in key for c in "\0\n\r"):
                raise MatchAddressRefused("the match service key is not a plain string")
            values[KEY_ENV] = key
        self._values = values

    def env(self, proxies: dict[str, object]) -> dict[str, object]:
        """What stage 2 gets on top of its own settings. ``proxies`` are the
        worker's proxy variables it may have, a login as a reference."""
        self._proxies = {name: os.environ.get(name, "") for name in proxies}
        store = self.target.secret_name or SECRET_STORE
        names = [URL_ENV]
        if KEY_ENV in self._values or self.target.secret_has_key:
            names.append(KEY_ENV)
        env = {**proxies, **SWITCHES, **{name: SecretRef(store, name) for name in names}}
        self._added = frozenset(env)
        return env

    def resolver(self, others: Callable[[SecretRef], str]) -> Callable[[SecretRef], str]:
        """Answers for this scan's address and key; ``others`` for the rest."""

        def resolve(ref: SecretRef) -> str:
            if ref.name != SECRET_STORE:
                return others(ref)
            try:
                return self._values[ref.key]
            except KeyError:
                raise BomLensEngineError(
                    "the source match has no value for one of its settings"
                ) from None

        return resolve

    def mask_values(self) -> tuple[str, ...]:
        """What no container's output may show."""
        origin = self._values[URL_ENV]
        found = [*self._values.values(), *url_host_forms(origin)]
        return tuple(dict.fromkeys(v for v in found if len(v) >= MIN_VALUE_LENGTH))

    def admit(self, spec: ContainerSpec) -> ContainerSpec:
        """Stage 2 as it is to run: with the match and a time limit, or without.
        The other stages run as they do in a scan without a match."""
        if URL_ENV not in spec.env:
            return _without_ca(spec)
        reason = self.reason or self.refusal(self._proxies)
        limit = spec.timeout
        if reason is None:
            # A match that uses up its time is followed by the same scan without
            # it, which must still fit: everything so far, and a full stage 2.
            again = (time.monotonic() - self._started) + spec.timeout + PERSIST_SECONDS
            limit = min(limit, int(self.seconds_left() - again))
            if limit < (self.expected_seconds or 0) + MIN_MATCH_SECONDS:
                log.warning("source_match_no_time_left", stage="stage2")
                reason = NO_TIME_LEFT
        if reason is not None:
            self.reason = reason
            return self.without(spec)
        self.attempted = True
        self.fair_time = limit >= min(
            spec.timeout, max(FAIR_MATCH_SECONDS, 2 * (self.expected_seconds or 0))
        )
        return replace(spec, timeout=limit, env={**spec.env, **NO_UPDATE_CHECKS})

    def watch(self, cancelled: Callable[[], bool]) -> Callable[[], bool]:
        """``cancelled`` for the container that sends, which also has to end when
        the match is turned off. What it sent until then cannot be taken back, so
        it ends as well when there is no answer in time."""
        ended = self.scan_ended or cancelled

        def ask() -> tuple[bool, str | None]:
            return (True, None) if ended() else (False, self.withdrawn())

        def end() -> bool:
            if self.stopped:
                return True
            try:
                over, reason = _in_time(ask, WATCH_SECONDS)
            except SoftTimeLimitExceeded:
                raise
            except Exception as exc:  # noqa: BLE001 - whatever it is, stop sending
                log.warning("source_match_switch_unreadable", problem=type(exc).__name__)
                over, reason = False, PRECHECK_FAILED
                self.problem = SWITCH_UNREADABLE
            if reason is not None:
                self.reason, self.stopped = reason, True
            return over or self.stopped

        return end

    def without(self, spec: ContainerSpec) -> ContainerSpec:
        """``spec`` as a scan that does not match runs it."""
        return replace(
            _without_ca(spec),
            env={
                name: value
                for name, value in spec.env.items()
                if name not in self._added and name != CA_ENV
            },
            network=NETWORK_NONE,
            labels={**spec.labels, LABEL_NETWORK: NETWORK_NONE},
        )

    def record(self) -> dict[str, object]:
        """For the scan's run record. Not the host: the match result has it."""
        return {"attempted": self.attempted, "reason": self.reason}


def _in_time[T](ask: Callable[[], T], seconds: float) -> T:
    """What ``ask`` returns or raises, or ``TimeoutError``. A database that takes
    the query and never answers would hold the caller for as long as it likes; the
    thread that waits for it is left behind."""
    answers: queue.SimpleQueue[tuple[T, None] | tuple[None, Exception]] = queue.SimpleQueue()

    def run() -> None:
        try:
            answers.put((ask(), None))
        except Exception as exc:  # noqa: BLE001 - raised again where it is waited for
            answers.put((None, exc))

    context = contextvars.copy_context()
    threading.Thread(
        target=context.run, args=(run,), name="source-match-watch", daemon=True
    ).start()
    try:
        answer = answers.get(timeout=seconds)
    except queue.Empty:
        raise TimeoutError(f"no answer within {seconds:g} seconds") from None
    if answer[1] is not None:
        raise answer[1]
    return answer[0]


def _without_ca(spec: ContainerSpec) -> ContainerSpec:
    if CA_ENV not in spec.env:
        return spec
    return replace(
        spec,
        env={name: value for name, value in spec.env.items() if name != CA_ENV},
        mounts=tuple(mount for mount in spec.mounts if mount.target != EXTRA_CA_TARGET),
    )


def copy_ca(scan_dir: Path) -> Path | None:
    """The worker's own CA bundle (``SSL_CERT_FILE``) where the runner can mount it.

    The engine adds it to the roots its image has. ``None`` without one.
    """
    source = os.environ.get("SSL_CERT_FILE")
    if not source:
        return None
    try:
        with open(source, "rb") as handle:
            data = handle.read(_CA_MAX_BYTES + 1)
        if len(data) > _CA_MAX_BYTES or b"-----BEGIN CERTIFICATE-----" not in data:
            log.warning("source_match_ca_not_passed", reason="not a PEM bundle of 8 MiB or less")
            return None
        path = scan_dir / "bomlens-ca.pem"
        path.unlink(missing_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as out:
            out.write(data)
        path.chmod(0o644)
    except OSError as exc:
        log.warning("source_match_ca_not_passed", reason=type(exc).__name__)
        return None
    return path


__all__ = [
    "CHECK_SECONDS",
    "KEY_ENV",
    "MIN_MATCH_SECONDS",
    "NO_RESULT",
    "PERSIST_SECONDS",
    "PRECHECK_FAILED",
    "SECRET_STORE",
    "SWITCH_UNREADABLE",
    "NO_TIME_LEFT",
    "TIMED_OUT",
    "URL_ENV",
    "WATCH_SECONDS",
    "MatchAddressRefused",
    "MatchNotSetUp",
    "MatchServiceUnreachable",
    "MatchTarget",
    "SourceMatchRun",
    "check_service",
    "match_proxy",
    "copy_ca",
    "match_origin",
]
