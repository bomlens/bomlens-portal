# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The scan worker's side of ``worker-build``.

There is no way back to running the tools here: without ``worker-build`` a
source scan of the in-process engine fails and says so, and a reachability
analysis leaves its findings as they were.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import secrets
import socket
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import IO, Any, Final
from urllib.parse import urlsplit

import structlog
from celery.exceptions import SoftTimeLimitExceeded

from core.config import secret_key, worker_build_url
from integrations import cdxgen, json_size
from integrations._line_streamer import LineCallback
from integrations._secret_scrub import scrubbed_head
from integrations.build_worker import archive, protocol
from integrations.govulncheck import ReachabilityResult
from integrations.scan_executor.base import (
    CancelCheck,
    PrepHook,
    PrepOutcomeHook,
    SbomGenRequest,
    SbomGenResult,
    ScanExecutor,
    StageHook,
)
from services.scan_outcome import STAGE_REASONS

log = structlog.get_logger("integrations.build_worker.client")

_CONNECT_SECONDS: Final = 5
#: Longer than the server's heartbeat, so silence means it is gone.
_SILENCE_SECONDS: Final = 60
_BUSY_POLL_SECONDS: Final = 3
#: Tries before an address that does not answer counts as missing: a container
#: that has just ended is started again by its restart policy.
_MISSING_SECONDS: Final = 30
#: How often an offer may be dropped or left without an answer before that
#: counts as a problem of the worker rather than as a worker that is busy.
_UNANSWERED_OFFERS: Final = 5
#: How often a wait is written to the log of the scan, and how soon at the
#: earliest when its reason changes.
_SAY_SECONDS: Final = 300
_SAY_CHANGE_SECONDS: Final = 60
#: How often one job is begun when its container ends during it.
_ATTEMPTS: Final = 2
_ENDED: Final = (
    "worker-build was restarted during the build, or the build used more memory than "
    "WORKER_BUILD_MEMORY_LIMIT allows"
)


class BuildWorkerError(RuntimeError):
    """The build did not run in worker-build."""


class BuildWorkerUnavailable(BuildWorkerError):
    """worker-build is not there, does not answer, or refused the request."""


class _NoAnswer(BuildWorkerUnavailable):
    """worker-build took the connection and gave no answer: it is there, and
    may answer later."""


class BuildWorkerCancelled(BuildWorkerError):
    """The scan was cancelled while it waited for worker-build."""


class BuildWorkerTimeout(BuildWorkerError):
    """The analysis ran past its time limit in worker-build."""


class BuildWorkerBusy(BuildWorkerError):
    """Every worker-build stayed busy for as long as the caller would wait."""


_ERRORS: Final[dict[str, type[Exception]]] = {
    "not_installed": cdxgen.CdxgenNotInstalled,
    "timeout": cdxgen.CdxgenTimeout,
    "failed": cdxgen.CdxgenFailed,
}


@dataclass(frozen=True)
class Status:
    address: str
    port: int
    instance: str
    busy: bool
    #: The fingerprint of the key it has, or None before its first job.
    key: str | None
    #: Whether it was started with that key.
    preset: bool


@dataclass
class _Answer:
    """What one job sent back, checked frame by frame."""

    folder: Path
    names: frozenset[str]
    files: dict[str, Path] = field(default_factory=dict)
    verdicts: dict[str, Any] | None = None


# ---------------------------------------------------------------------------
# Finding a free worker
# ---------------------------------------------------------------------------


def _addresses() -> list[tuple[str, int]]:
    url = worker_build_url()
    if not url:
        raise BuildWorkerUnavailable(
            "This worker has no address of a worker-build service to run the build tools. "
            "Use the compose files (or Helm chart) and the image version of one release"
        )
    parts = urlsplit(url)
    if parts.scheme != "http" or not parts.hostname:
        raise BuildWorkerUnavailable("the address of worker-build must be http://<host>:<port>")
    port = parts.port or protocol.PORT
    try:
        found = socket.getaddrinfo(parts.hostname, port, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return sorted({(str(entry[4][0]), port) for entry in found})


def _connect(address: str, port: int, seconds: float) -> http.client.HTTPConnection:
    """Raises OSError when nothing takes the connection."""
    connection = http.client.HTTPConnection(address, port, timeout=_CONNECT_SECONDS)
    connection.connect()
    connection.sock.settimeout(seconds)
    return connection


def _status(address: str, port: int) -> Status | None:
    """None when nothing takes the connection, or what does is no worker-build
    of this release or no HTTP server. Raises :class:`_NoAnswer`."""
    try:
        connection = _connect(address, port, _CONNECT_SECONDS)
    except OSError:
        return None
    try:
        connection.request("GET", protocol.STATUS_PATH)
        answer = connection.getresponse()
        body = protocol.object_of(answer.read(4096))
        instance = body.get("instance")
        if (
            answer.status != 200
            or body.get("version") != protocol.PROTOCOL_VERSION
            or not isinstance(instance, str)
            or not instance.isalnum()
            or len(instance) > 64
        ):
            return None
        key = body.get("key")
        return Status(
            address,
            port,
            instance,
            busy=body.get("busy") is not False,
            key=key if isinstance(key, str) else None,
            preset=body.get("preset") is True,
        )
    except (OSError, http.client.IncompleteRead) as exc:
        # A connection closed without a word is an OSError too.
        raise _NoAnswer(f"worker-build gave no answer: {type(exc).__name__}") from exc
    except (protocol.ProtocolError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def _look() -> tuple[list[Status], bool]:
    """Every worker-build that answers now, and whether another one took the
    connection without an answer."""
    found, silent = [], False
    for address, port in _addresses():
        try:
            status = _status(address, port)
        except _NoAnswer:
            silent = True
            continue
        if status is not None:
            found.append(status)
    return found, silent


def statuses() -> list[Status]:
    """Every worker-build that answers now."""
    return _look()[0]


def _give_key(status: Status, *, alone: bool) -> None:
    """Give a worker that has none the public half of the signing key. Only when
    it is ``alone``: with others beside it, a build in one of them could give it
    a key first, so of several only those started with the key are used."""
    if not alone and not status.preset:
        raise BuildWorkerUnavailable(
            "more than one worker-build runs, and one of them was started without "
            "WORKER_BUILD_PUBLIC_KEY: set it, or run a single worker-build"
        )
    text = protocol.public_key_text(protocol.signing_key(secret_key()))
    if status.key == protocol.fingerprint(text):
        return
    if status.key is None:
        try:
            connection = _connect(status.address, status.port, _CONNECT_SECONDS)
        except OSError as exc:
            raise BuildWorkerUnavailable(
                f"worker-build did not take the request key: {type(exc).__name__}"
            ) from exc
        try:
            connection.request("POST", protocol.KEY_PATH, body=text)
            if connection.getresponse().status == 200:
                return
        except (OSError, http.client.HTTPException) as exc:
            raise _NoAnswer(
                f"worker-build did not take the request key: {type(exc).__name__}"
            ) from exc
        finally:
            connection.close()
    raise BuildWorkerUnavailable(
        "worker-build has the request key of another SECRET_KEY. Set WORKER_BUILD_PUBLIC_KEY "
        "for this SECRET_KEY if you use it, then replace the container, because a restart "
        "keeps its settings: docker-compose rm -sf worker-build, then docker-compose up -d "
        "worker-build (on Helm, delete the worker-build pod)"
    )


def _alone(found: list[Status]) -> bool:
    """One container can answer at an IPv4 and an IPv6 address."""
    return len({status.instance for status in found}) == 1


def usable_workers() -> int:
    """How many worker-build containers answer and take this worker's requests."""
    usable = 0
    found = statuses()
    for status in found:
        with contextlib.suppress(BuildWorkerUnavailable):
            _give_key(status, alone=_alone(found))
            usable += 1
    return usable


# ---------------------------------------------------------------------------
# One job
# ---------------------------------------------------------------------------


def _send(
    status: Status, job: str, body: Path, sha256: str, size: int
) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse] | None:
    """Offer the job to one worker; None when it took another one first. Raises
    :class:`BuildWorkerUnavailable` when it was refused and :class:`_NoAnswer`
    when it was not answered; the build has not begun then, so the caller may
    offer it again."""
    timestamp, nonce = str(int(time.time())), secrets.token_hex(16)
    message = protocol.signed_bytes(
        instance=status.instance,
        timestamp=timestamp,
        nonce=nonce,
        job=job,
        body_sha256=sha256,
        length=size,
    )
    headers = {
        "Content-Type": "application/x-tar",
        "Content-Length": str(size),
        protocol.HEADER_INSTANCE: status.instance,
        protocol.HEADER_TIMESTAMP: timestamp,
        protocol.HEADER_NONCE: nonce,
        protocol.HEADER_JOB: job,
        protocol.HEADER_BODY_SHA256: sha256,
        protocol.HEADER_SIGNATURE: protocol.sign(protocol.signing_key(secret_key()), message),
    }
    try:
        connection = _connect(status.address, status.port, _SILENCE_SECONDS)
    except OSError as exc:
        raise BuildWorkerUnavailable(
            f"worker-build did not take the request: {type(exc).__name__}"
        ) from exc
    try:
        with body.open("rb") as source:
            # A refusal can arrive while the body is still going out.
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                connection.request("POST", protocol.JOB_PATH, body=source, headers=headers)
            answer = connection.getresponse()
        if answer.status == 503:
            connection.close()
            return None
        if answer.status != 200:
            text = answer.read(4096).decode("utf-8", "replace")
            raise BuildWorkerUnavailable(
                f"worker-build refused the request ({answer.status}): {scrubbed_head(text, 300)}"
            )
    except (OSError, http.client.HTTPException) as exc:
        connection.close()
        raise _NoAnswer(f"worker-build did not take the request: {type(exc).__name__}") from exc
    except BaseException:
        connection.close()
        raise
    return connection, answer


def _waiting_for(*, found: bool, problem: Exception | None) -> str:
    if not found:
        return "worker-build does not answer. The scan waits for it."
    if problem is not None:
        return "worker-build did not take the build. It is asked again."
    return "worker-build is busy with other builds. The scan waits for its turn."


def _asked(cancelled: CancelCheck) -> CancelCheck:
    """``cancelled``, with a check that fails taken as "not cancelled": a scan
    goes on waiting while the database restarts."""
    logged_at: float | None = None

    def ask() -> bool:
        nonlocal logged_at
        try:
            return cancelled()
        except SoftTimeLimitExceeded:
            raise
        except Exception as exc:  # noqa: BLE001 - the next look asks again
            now = time.monotonic()
            if logged_at is None or now - logged_at >= _SAY_SECONDS:
                log.warning("build_worker_cancel_check_failed", error=type(exc).__name__)
                logged_at = now
            return False

    return ask


def _offer(
    job: str,
    body: Path,
    sha256: str,
    size: int,
    *,
    wait_seconds: float,
    cancelled: CancelCheck,
    say: Callable[[str], None] = lambda _text: None,
) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
    """Give the job to the first free worker, waiting while all are busy. One
    that takes a connection and does not answer is waited for as well.
    ``say`` is told what is waited for, now and then."""
    begun = time.monotonic()
    last_good = begun
    answered: float | None = None
    hung = False
    unanswered = 0
    said, said_at = "", begun
    is_cancelled = _asked(cancelled)
    while True:
        found, silent = _look()
        problem: Exception | None = None
        if found:
            answered, hung = time.monotonic(), False
        elif silent:
            hung = True
        elif hung:
            problem = _NoAnswer(
                "worker-build took connections without an answer and takes no more of them. "
                "See its log and replace the container"
            )
        else:
            problem = BuildWorkerUnavailable(
                "the worker-build service does not answer. Source scans of the "
                "in-process engine need it: start the worker-build service"
            )
        for status in found:
            if status.busy:
                continue
            try:
                _give_key(status, alone=_alone(found))
                taken = _send(status, job, body, sha256, size)
            except _NoAnswer as exc:
                unanswered += 1
                if unanswered > _UNANSWERED_OFFERS:
                    problem = exc
                continue
            except BuildWorkerUnavailable as exc:
                # It may have ended between the two calls; it starts again.
                problem = exc
                continue
            if taken is not None:
                return taken
        now = time.monotonic()
        if problem is None:
            last_good = now
        elif now - last_good >= _MISSING_SECONDS:
            raise problem
        if (found or silent) and now - begun >= wait_seconds:
            # Silent for a moment is a restart, not a hang.
            silent_for = now - (begun if answered is None else answered)
            if not found and silent_for >= _MISSING_SECONDS:
                raise _NoAnswer(
                    "worker-build takes connections but did not answer for "
                    f"{int(silent_for)} s. See its log and replace the container"
                )
            raise BuildWorkerBusy(
                f"worker-build was busy with other builds for {int(now - begun)} s. Run more "
                "worker-build containers (Docker Compose installation guide, Tuning) or fewer "
                "scans at a time (CELERY_CONCURRENCY)"
            )
        if is_cancelled():
            raise BuildWorkerCancelled("the scan was cancelled")
        waiting = _waiting_for(found=bool(found), problem=problem)
        gap = _SAY_SECONDS if waiting == said else _SAY_CHANGE_SECONDS
        if not said or now - said_at >= gap:
            say(waiting)
            said, said_at = waiting, now
        time.sleep(_BUSY_POLL_SECONDS)


def _receive(
    answer: http.client.HTTPResponse,
    into: _Answer,
    *,
    on_line: LineCallback | None,
    on_stage: Callable[[str], None] | None,
    on_outcome: Callable[[str], None] | None,
) -> None:
    """Read the answer to its end. Nothing in it is trusted."""
    events = 0
    stages = iter(protocol.STAGES)
    current: tuple[str, int, IO[bytes]] | None = None
    try:
        while True:
            kind, payload = protocol.read_frame(answer.read)
            if current is not None and kind != protocol.FRAME_DATA and current[1] > 0:
                raise protocol.ProtocolError("a file ended early")
            if kind == protocol.FRAME_DATA:
                if current is None or len(payload) > current[1]:
                    raise protocol.ProtocolError("data outside a file")
                name, left, target = current
                target.write(payload)
                current = (name, left - len(payload), target)
                continue
            events += len(payload) + 5
            if events > protocol.MAX_EVENT_BYTES:
                raise protocol.ProtocolError("too much output")
            if kind == protocol.FRAME_HEARTBEAT:
                continue
            if kind == protocol.FRAME_FILE:
                if current is not None:
                    current[2].close()
                current = _open_file(protocol.object_of(payload), into)
            elif kind == protocol.FRAME_LINE:
                if on_line is not None:
                    value = protocol.object_of(payload)
                    stream = "stderr" if value.get("stream") == "stderr" else "stdout"
                    on_line(stream, str(value.get("line", ""))[: protocol.MAX_LINE_CHARS])
            elif kind == protocol.FRAME_STAGE:
                # In order, each once, so progress never goes back.
                expected = next(stages, None)
                if expected is None or protocol.object_of(payload).get("stage") != expected:
                    raise protocol.ProtocolError("an unexpected stage")
                if on_stage is not None:
                    on_stage(expected)
            elif kind == protocol.FRAME_OUTCOME:
                reason = protocol.object_of(payload).get("reason")
                if not isinstance(reason, str) or reason not in protocol.OUTCOME_REASONS:
                    raise protocol.ProtocolError("an unexpected outcome")
                if on_outcome is not None:
                    on_outcome(reason)
            elif kind == protocol.FRAME_VERDICTS:
                into.verdicts = protocol.object_of(payload)
            elif kind == protocol.FRAME_ERROR:
                value = protocol.object_of(payload)
                raised = _ERRORS.get(str(value.get("kind")), cdxgen.CdxgenFailed)
                raise raised(
                    scrubbed_head(str(value.get("message", "")), protocol.MAX_MESSAGE_CHARS)
                )
            elif kind == protocol.FRAME_DONE:
                return
            else:
                raise protocol.ProtocolError("an unknown frame")
    except protocol.AnswerEnded as exc:
        raise BuildWorkerUnavailable("worker-build ended during the build") from exc
    except protocol.ProtocolError as exc:
        raise BuildWorkerError(f"worker-build sent an answer that was refused: {exc}") from exc
    except (OSError, http.client.HTTPException) as exc:
        raise BuildWorkerUnavailable(
            f"worker-build stopped answering during the build: {type(exc).__name__}"
        ) from exc
    finally:
        if current is not None:
            current[2].close()


def _open_file(value: dict[str, Any], into: _Answer) -> tuple[str, int, IO[bytes]]:
    name, size = value.get("name"), value.get("size")
    if not isinstance(name, str) or name not in into.names or name in into.files:
        raise protocol.ProtocolError("a file that was not asked for")
    if (
        not isinstance(size, int)
        or isinstance(size, bool)
        or not 0 <= size <= protocol.max_file_bytes(name)
    ):
        raise protocol.ProtocolError("a file outside the size limit")
    path = into.folder / name
    into.files[name] = path
    return name, size, path.open("xb")


def _run(
    job: dict[str, Any],
    source: Path,
    *,
    names: frozenset[str],
    folder: Path,
    wait_seconds: float,
    on_line: LineCallback | None = None,
    on_stage: Callable[[str], None] | None = None,
    on_outcome: Callable[[str], None] | None = None,
    cancelled: CancelCheck | None = None,
) -> _Answer:
    body = folder / "source.tar"
    try:
        sha256, size = archive.pack_source(source, body)
    except (archive.ArchiveRefused, OSError) as exc:
        raise BuildWorkerError(f"the source could not be sent to worker-build: {exc}") from exc
    described = protocol.encode_job(job)

    def say(text: str) -> None:
        log.info("build_worker_waiting", reason=text)
        if on_line is not None:
            on_line("stdout", text)

    waited = 0.0
    for attempt in range(1, _ATTEMPTS + 1):
        begun = time.monotonic()
        try:
            connection, answer = _offer(
                described,
                body,
                sha256,
                size,
                # A second try gets what the first left of the wait, not a new one.
                wait_seconds=max(0.0, wait_seconds - waited),
                cancelled=cancelled or (lambda: False),
                say=say,
            )
        except (BuildWorkerUnavailable, BuildWorkerBusy) as exc:
            if attempt == 1:
                raise
            raise type(exc)(f"{_ENDED}, and could not be used again: {exc}") from exc
        waited += time.monotonic() - begun
        into = _Answer(folder=folder / f"answer-{attempt}", names=names)
        into.folder.mkdir()
        try:
            _receive(answer, into, on_line=on_line, on_stage=on_stage, on_outcome=on_outcome)
            return into
        except BuildWorkerUnavailable as exc:
            # The container ended during the build: restarted, or out of memory.
            # A build that keeps ending it fails the scan.
            if attempt == _ATTEMPTS:
                raise BuildWorkerUnavailable(f"{_ENDED}, {_ATTEMPTS} times: {exc}") from exc
            log.warning("build_worker_lost", attempt=attempt, error=str(exc)[:300])
        finally:
            connection.close()
    raise AssertionError("unreachable")


# ---------------------------------------------------------------------------
# Callers
# ---------------------------------------------------------------------------


def _relative_root(request: SbomGenRequest) -> str:
    relative = request.effective_root.relative_to(request.source_dir).as_posix()
    return "" if relative == "." else relative


def _refuse_an_oversized_sbom(path: Path) -> None:
    """Before it is parsed."""
    size = path.stat().st_size
    if size > protocol.MAX_SBOM_BYTES:
        raise cdxgen.CdxgenFailed(protocol.sbom_too_large(size, "bytes", protocol.MAX_SBOM_BYTES))
    with path.open("rb") as source:
        marks = json_size.marks(iter(partial(source.read, 1024 * 1024), b""))
    if marks > protocol.MAX_SBOM_MARKS:
        what = "JSON separators"
        raise cdxgen.CdxgenFailed(protocol.sbom_too_large(marks, what, protocol.MAX_SBOM_MARKS))


def load_sbom(path: Path) -> dict[str, Any]:
    _refuse_an_oversized_sbom(path)
    try:
        with path.open("r", encoding="utf-8") as source:
            sbom = json.load(source)
    except (ValueError, RecursionError) as exc:
        raise cdxgen.CdxgenFailed("cdxgen wrote an SBOM that cannot be read") from exc
    if not isinstance(sbom, dict):
        raise cdxgen.CdxgenFailed("cdxgen wrote an SBOM that is not an object")
    components = sbom.get("components")
    if isinstance(components, list) and len(components) > protocol.MAX_COMPONENTS:
        raise cdxgen.CdxgenFailed(
            protocol.sbom_too_large(len(components), "components", protocol.MAX_COMPONENTS)
        )
    if json_size.deeper_than(sbom, protocol.MAX_SBOM_DEPTH):
        raise cdxgen.CdxgenFailed(
            f"the SBOM is nested more than {protocol.MAX_SBOM_DEPTH} levels deep"
        )
    return sbom


class BuildWorkerExecutor(ScanExecutor):
    """Run build preparation and cdxgen in ``worker-build``."""

    name = "worker_build"

    def generate_sbom(
        self,
        request: SbomGenRequest,
        *,
        prep: PrepHook | None = None,  # noqa: ARG002 - worker-build prepares the source itself
        stage: StageHook | None = None,
        line_callback: LineCallback | None = None,
        cancel_check: CancelCheck | None = None,
        on_prep_outcome: PrepOutcomeHook | None = None,
    ) -> SbomGenResult:
        # Imported here: core.config's limits are read when the scan runs.
        from core.config import scan_soft_time_limit_seconds

        request.output_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=request.output_dir, prefix="build-") as name:
            answer = _run(
                {
                    "kind": protocol.KIND_SBOM,
                    "scan_id": str(request.scan_uuid),
                    "project_root": _relative_root(request),
                    "detected_env": request.detected_env,
                    "spec_version": request.spec_version,
                    "fetch_license": request.fetch_license,
                    "verbose": request.verbose,
                    "repository": (request.effective_root / ".git").exists(),
                    "timeout_seconds": request.timeout_seconds,
                },
                request.source_dir,
                names=protocol.RESULT_NAMES,
                folder=Path(name),
                # What is left of the task's time limit is for the build.
                wait_seconds=scan_soft_time_limit_seconds() / 2,
                on_line=line_callback,
                on_stage=stage,
                on_outcome=on_prep_outcome,
                cancelled=cancel_check,
            )
            sent = answer.files.get(protocol.SBOM_NAME)
            if sent is None:
                raise BuildWorkerError("worker-build sent no SBOM")
            sbom = load_sbom(sent)
            for lockfile in protocol.LOCKFILE_NAMES:
                if lockfile in answer.files:
                    archive.put_file(answer.files[lockfile], request.effective_root / lockfile)
            sbom_path = request.output_dir / protocol.SBOM_NAME
            os.replace(sent, sbom_path)
        log.info(
            "build_worker_sbom_received",
            scan_id=str(request.scan_uuid),
            components=len(sbom.get("components") or []),
        )
        return SbomGenResult(
            sbom_path=sbom_path,
            sbom=sbom,
            executor=self.name,
            image=None,
            detected_env=request.detected_env,
        )


def analyse_go_module(
    *, scan_id: str, source_dir: Path, module_dir: Path, wait_seconds: float
) -> ReachabilityResult:
    """govulncheck on ``module_dir``, run in ``worker-build``. The whole source
    goes with it: a module can name others beside it."""
    root = module_dir.relative_to(source_dir).as_posix()
    with tempfile.TemporaryDirectory(dir=source_dir.parent, prefix="build-") as name:
        try:
            answer = _run(
                {
                    "kind": protocol.KIND_GOVULNCHECK,
                    "scan_id": scan_id,
                    "project_root": "" if root == "." else root,
                },
                source_dir,
                names=frozenset(),
                folder=Path(name),
                wait_seconds=wait_seconds,
            )
        except cdxgen.CdxgenTimeout as exc:
            raise BuildWorkerTimeout(str(exc)) from exc
        except cdxgen.CdxgenError as exc:
            raise BuildWorkerError(str(exc)) from exc
    value = answer.verdicts or {}
    verdicts = value.get("verdicts")
    if not isinstance(verdicts, dict) or len(verdicts) > protocol.MAX_VERDICTS * 65:
        raise BuildWorkerError("worker-build sent no usable analysis")
    reason = value.get("reason")
    left_out = value.get("left_out")
    return ReachabilityResult(
        verdicts={
            str(key)[:128].upper(): reached
            for key, reached in verdicts.items()
            if isinstance(reached, bool)
        },
        analysed=value.get("analysed") is True,
        reason=reason if reason in STAGE_REASONS else None,
        left_out=frozenset(
            str(key)[:128].upper()
            for key in (left_out if isinstance(left_out, list) else [])[: protocol.MAX_VERDICTS]
        ),
    )


__all__ = [
    "BuildWorkerBusy",
    "BuildWorkerCancelled",
    "BuildWorkerError",
    "BuildWorkerExecutor",
    "BuildWorkerTimeout",
    "BuildWorkerUnavailable",
    "analyse_go_module",
    "statuses",
    "usable_workers",
]
