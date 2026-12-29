# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Process 1 of ``worker-build``: one job at a time, nothing kept.

The tools it starts run the scanned project's code under the same user, so this
process relies on what that user cannot do to process 1 of a container: end it
(the kernel drops signals process 1 does not handle, and the two it does handle
count only from outside the container), read its memory or open files
(``PR_SET_DUMPABLE``), or change its code (read-only root file system). It
checks those conditions at start and does not start without them.

After a job every other process is killed and every writable folder emptied,
and that is checked. When either cannot be done the container ends rather than
take another job; its restart policy starts a clean one.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import hashlib
import json
import os
import re
import resource
import secrets
import signal
import socket
import subprocess  # noqa: S404 - fixed argument lists, no shell
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import IO, Any, Final

import structlog

from integrations.build_worker import archive, protocol

log = structlog.get_logger("integrations.build_worker.server")

_PR_SET_DUMPABLE: Final = 4
_REQUEST_TIMEOUT_SECONDS: Final = 60
_HEADER_TIMEOUT_SECONDS: Final = 10
#: In all, from one other address, and from this container itself: its health
#: check and whatever a build opens. The last two leave room for scan workers.
_MAX_CONNECTIONS: Final = 128
_MAX_FROM_ONE: Final = 16
_MAX_FROM_HERE: Final = 2
_KILL_SECONDS: Final = 15
_EXIT_UNCLEAN: Final = 70
_END_SIGNALS: Final = frozenset({signal.SIGTERM, signal.SIGINT})

_SCAN_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_SPEC_VERSION = re.compile(r"\d\.\d\Z")
_NAME = re.compile(r"[a-z0-9_.-]{1,64}\Z")

#: Settings that belong to the portal's other services. One of them here means
#: the container was given their environment by mistake.
FORBIDDEN_SETTINGS: Final = (
    "SECRET_KEY",
    "DATABASE_URL",
    "DATABASE_URL_APP",
    "DATABASE_URL_OWNER",
    "DB_PASSWORD",
    "PGPASSWORD",
    "REDIS_URL",
    "CELERY_BROKER_URL",
    "CELERY_RESULT_BACKEND",
    "API_KEY_HMAC_SECRET",
    "GITHUB_APP_ENCRYPTION_KEY",
    "AUDIT_HASH_KEY",
    "POSTGRES_PASSWORD",
    "POSTGRES_APP_PASSWORD",
    "DEMO_SUPER_ADMIN_PASSWORD",
    "SMTP_PASSWORD",
    "COSIGN_PASSWORD",
    "SIGSTORE_ID_TOKEN",
    "GITHUB_TOKEN",
    "GITLAB_TOKEN",
    "TRUSTEDOSS_GITHUB_TOKEN",
    "TRUSTEDOSS_GITLAB_TOKEN",
    "GITHUB_CLIENT_SECRET",
    "GOOGLE_CLIENT_SECRET",
    "OIDC_CLIENT_SECRET",
    "SLACK_WEBHOOK_URL",
    "TEAMS_WEBHOOK_URL",
    "TICKET_WEBHOOK_URL",
    "TICKET_WEBHOOK_TOKEN",
    "AUDIT_EXPORT_TOKEN",
    "METRICS_TOKEN",
    "SCANOSS_API_KEY",
    "DOCKER_HOST",
)

#: Mounts a container always has, writable or not, that keep nothing a later
#: job reads.
_SYSTEM_MOUNTS: Final = ("/proc", "/sys", "/dev/pts", "/dev/console", "/dev/termination-log")

#: Where Kubernetes mounts a service account token.
_SERVICE_ACCOUNT: Final = "/var/run/secrets/kubernetes.io"


class _Stopping(ConnectionError):
    """The container was told to stop. Its scan worker gets no more of the
    answer and gives the job to the next container."""


class Unsafe(RuntimeError):
    """The container does not give the conditions this process relies on."""


# ---------------------------------------------------------------------------
# Conditions
# ---------------------------------------------------------------------------


def _mount_points() -> list[str]:
    points = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        path = line.split()[4]
        points.append(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), path))
    return points


def scratch_folders() -> list[Path]:
    """Every folder a job can write to, emptied before and after it."""
    home = str(Path.home())
    work = os.environ.get("WORKSPACE_HOST_PATH", "/workspace")
    folders = [work, home, "/tmp", "/dev/shm", "/dev/mqueue"]  # noqa: S108 - emptied here
    return [Path(folder) for folder in folders if os.path.isdir(folder)]


# Kubernetes gives every container this file, writable by its user.
_TERMINATION_LOG = "/dev/termination-log"


def _clear_termination_log() -> bool:
    """Empty the file; it is a mount, so it cannot be removed."""
    try:
        if os.path.getsize(_TERMINATION_LOG):
            os.truncate(_TERMINATION_LOG, 0)
    except FileNotFoundError:
        return True
    except OSError:
        log.error("build_worker_termination_log_not_empty")
        return False
    return True


def check_conditions() -> None:
    """Raise :class:`Unsafe` unless the container is set up as documented."""
    if os.getpid() != 1:
        raise Unsafe("worker-build must be process 1 of its container (no init, no shared pids)")
    if os.getuid() == 0:
        raise Unsafe("worker-build must not run as root")
    found = [name for name in FORBIDDEN_SETTINGS if os.environ.get(name)]
    if found:
        raise Unsafe(f"worker-build must not be given {', '.join(found)}")
    if os.path.exists(_SERVICE_ACCOUNT):
        raise Unsafe("worker-build must not be given a Kubernetes service account token")
    code = Path(__file__).resolve().parents[2]
    if os.access(code, os.W_OK) or os.access(__file__, os.W_OK):
        raise Unsafe(f"{code} is writable: run worker-build with a read-only root file system")
    scratch = {str(folder) for folder in scratch_folders()}
    for point in _mount_points():
        if point in scratch or any(
            point == system or point.startswith(f"{system}/") for system in _SYSTEM_MOUNTS
        ):
            continue
        if os.access(point, os.W_OK):
            raise Unsafe(f"{point} is writable and would be kept between jobs")
    for folder in scratch:
        if not os.access(folder, os.W_OK):
            raise Unsafe(f"{folder} is not writable")


def _protect_self() -> None:
    if ctypes.CDLL(None, use_errno=True).prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise Unsafe("could not close this process to the ones it starts")


def _settings() -> list[Any]:
    """What another process of the same user can change about this one, and the
    next job would inherit."""
    threads = sorted(int(name) for name in os.listdir("/proc/self/task"))
    names = [name for name in dir(resource) if name.startswith("RLIMIT_")]
    per_thread = set()
    for thread in threads:
        with contextlib.suppress(ProcessLookupError):
            read = (
                os.getpriority(os.PRIO_PROCESS, thread),
                os.sched_getscheduler(thread),
                frozenset(os.sched_getaffinity(thread)),
                _io_priority(thread),
            )
            # One that answered a status request can end while it is read.
            if os.path.exists(f"/proc/self/task/{thread}"):
                per_thread.add(read)
    return [[resource.getrlimit(getattr(resource, name)) for name in names], per_thread]


def _io_priority(thread: int) -> int:
    number = {"x86_64": 252, "aarch64": 31}.get(os.uname().machine)
    if number is None:
        return 0
    return int(ctypes.CDLL(None).syscall(number, 1, thread))


# ---------------------------------------------------------------------------
# Cleaning up
# ---------------------------------------------------------------------------


def _only_in_the_container() -> None:
    """Both steps below reach everything this user owns, so neither runs
    anywhere but as process 1."""
    if os.getpid() != 1:
        raise Unsafe("not process 1 of a container")


def _kill_all() -> None:
    _only_in_the_container()
    with contextlib.suppress(ProcessLookupError):
        os.kill(-1, signal.SIGKILL)


def _reap() -> None:
    with contextlib.suppress(ChildProcessError):
        while os.waitpid(-1, os.WNOHANG)[0]:
            pass


def _others() -> list[int]:
    """Live processes of this container other than this one."""
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == os.getpid():
            continue
        try:
            state = Path("/proc", entry, "stat").read_text().rpartition(")")[2].split()[0]
        except (OSError, IndexError):
            continue
        if state not in ("Z", "X"):
            found.append(int(entry))
    return found


def kill_everything() -> bool:
    """End every other process. ``kill(-1)`` reaches all of them at once, new
    sessions and process groups included."""
    deadline = time.monotonic() + _KILL_SECONDS
    while True:
        _kill_all()
        _reap()
        if not _others():
            return True
        if time.monotonic() > deadline:
            return False
        time.sleep(0.05)


def _own_entries(folder: str, mounted: set[str]) -> list[str]:
    """What is in ``folder`` apart from the read-only files mounted below it
    (.netrc, .m2/settings.xml) and the folders that lead to them."""
    found = []
    for name in os.listdir(folder):
        path = os.path.join(folder, name)
        if path in mounted:
            continue
        if any(point.startswith(f"{path}/") for point in mounted):
            found += _own_entries(path, mounted)
        else:
            found.append(path)
    return found


def empty_folders() -> bool:
    """Remove what is in the scratch folders; True when nothing is left.

    ``chmod`` first: a build can leave a folder it cannot list itself. Both
    commands stay in the folder they are given and do not follow links."""
    _only_in_the_container()
    mounted = set(_mount_points())
    clean = True
    for folder in scratch_folders():
        entries = _own_entries(str(folder), mounted)
        for start in range(0, len(entries), 500):
            some = entries[start : start + 500]
            own = [path for path in some if not os.path.islink(path)]
            for command, paths in (
                (["/usr/bin/chmod", "-R", "u+rwX"], own),
                (["/usr/bin/rm", "-rf"], some),
            ):
                if not paths:
                    continue
                subprocess.run(  # noqa: S603 - fixed command, absolute paths
                    [*command, "--", *paths],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                    env={},
                )
        left = _own_entries(str(folder), mounted)
        if left:
            log.error("build_worker_folder_not_empty", folder=str(folder), entries=len(left))
            clean = False
    subprocess.run(  # noqa: S603 - fixed command
        ["/usr/bin/ipcrm", "--all"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        env={},
    )
    return _clear_termination_log() and clean


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------


def _relative(value: Any) -> str:
    """A folder inside the source, as the request names it."""
    if not isinstance(value, str) or "\0" in value or value.startswith("/"):
        raise protocol.ProtocolError("project_root is not a relative path")
    if ".." in value.split("/"):
        raise protocol.ProtocolError("project_root leaves the source")
    return value


def checked_job(job: dict[str, Any], work: Path) -> dict[str, Any]:
    """The child's instructions, built from a request field by field."""
    kind, scan_id = job.get("kind"), job.get("scan_id")
    if kind not in protocol.JOB_KINDS or not isinstance(scan_id, str):
        raise protocol.ProtocolError("unknown job")
    if not _SCAN_ID.match(scan_id):
        raise protocol.ProtocolError("scan_id is not a UUID")
    timeout = job.get("timeout_seconds")
    if timeout is not None and (not isinstance(timeout, int) or not 0 < timeout <= 86400):
        raise protocol.ProtocolError("timeout_seconds is out of range")
    spec, env = str(job.get("spec_version", "1.5")), str(job.get("detected_env", "unknown"))
    if not _SPEC_VERSION.match(spec) or not _NAME.match(env):
        raise protocol.ProtocolError("unknown spec_version or detected_env")
    source = work / scan_id / "source"
    return {
        "kind": kind,
        "scan_id": scan_id,
        "source_dir": str(source),
        "project_root": os.path.normpath(source / _relative(job.get("project_root", ""))),
        "output_dir": str(work / scan_id / "cdxgen"),
        "detected_env": env,
        "spec_version": spec,
        "fetch_license": job.get("fetch_license") is True,
        "verbose": job.get("verbose") is True,
        "repository": job.get("repository") is True,
        "timeout_seconds": timeout,
    }


def _event_frame(line: bytes) -> bytes | None:
    """The frame for one line of the child, or None for one not understood."""
    try:
        event = protocol.object_of(line)
    except protocol.ProtocolError:
        return None
    name = event.get("event")
    if name == "line":
        text = str(event.get("line", ""))[: protocol.MAX_LINE_CHARS]
        stream = "stderr" if event.get("stream") == "stderr" else "stdout"
        return protocol.json_frame(protocol.FRAME_LINE, {"stream": stream, "line": text})
    if name == "stage" and event.get("stage") in protocol.STAGES:
        return protocol.json_frame(protocol.FRAME_STAGE, {"stage": event["stage"]})
    reason = event.get("reason")
    if name == "outcome" and isinstance(reason, str) and reason in protocol.OUTCOME_REASONS:
        return protocol.json_frame(protocol.FRAME_OUTCOME, {"reason": reason})
    return None


class _Pulse:
    """While it is open, says that the job goes on. Ends what the job started
    when its time is over or the scan worker went away. Closed before a file is
    sent: nothing else may come between the parts of one."""

    def __init__(self, handler: Handler, seconds: int, end: Callable[[], None]) -> None:
        self._handler = handler
        self._end = end
        self._seconds = seconds
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self.timed_out = False

    def __enter__(self) -> _Pulse:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        self._thread.join()

    def _run(self) -> None:
        deadline = time.monotonic() + self._seconds
        while not self._stop.wait(protocol.HEARTBEAT_SECONDS):
            try:
                self._handler.send(protocol.frame(protocol.FRAME_HEARTBEAT))
                if time.monotonic() < deadline:
                    continue
                if not self.timed_out:
                    log.warning("build_worker_job_timeout", seconds=self._seconds)
                self.timed_out = True
            except _Stopping:
                return  # ``Worker.stop`` ends the build.
            except OSError:
                log.info("build_worker_caller_gone")
            # Again at every beat: the build may not have started yet.
            self._end()


class Worker:
    """The state of this container: the job lock and what identifies it."""

    def __init__(self, job_seconds: int, key: str | None = None) -> None:
        self.instance = secrets.token_hex(16)
        self.job_seconds = job_seconds
        self.key = key
        self.preset = key is not None
        self._key_lock = threading.Lock()
        self.busy = threading.Lock()
        #: Set when the container is told to stop, before anything is ended.
        self.stopping = threading.Event()
        #: Held to end processes or empty folders. Two threads doing that would
        #: end each other's commands and find each other's files.
        self._cleaning = threading.Lock()
        self._nonces: dict[str, float] = {}
        self._nonce_lock = threading.Lock()
        self._settings = _settings()
        self._mounts = _mount_points()

    # -- requests ----------------------------------------------------------

    def take_key(self, text: str) -> bool:
        """Keep the first key given, when the settings held none. A different one
        is refused after that."""
        protocol.public_key_from(text)
        with self._key_lock:
            if self.key is None:
                self.key = text
            return self.key == text

    def authentic(self, headers: Any) -> bool:
        """Whether the scan worker signed this request, for this container."""
        values = [
            headers.get(name, "")
            for name in (
                protocol.HEADER_INSTANCE,
                protocol.HEADER_TIMESTAMP,
                protocol.HEADER_NONCE,
                protocol.HEADER_JOB,
                protocol.HEADER_BODY_SHA256,
            )
        ]
        instance, timestamp, nonce, job, body_sha256 = values
        try:
            length = int(headers.get("Content-Length", ""))
            sent = int(timestamp)
        except ValueError:
            return False
        if self.key is None:
            return False
        key = protocol.public_key_from(self.key)
        now = time.time()
        if instance != self.instance or abs(now - sent) > protocol.MAX_CLOCK_SKEW_SECONDS:
            return False
        message = protocol.signed_bytes(
            instance=instance,
            timestamp=timestamp,
            nonce=nonce,
            job=job,
            body_sha256=body_sha256,
            length=length,
        )
        if not protocol.verify(key, message, headers.get(protocol.HEADER_SIGNATURE, "")):
            return False
        with self._nonce_lock:
            keep = now - 2 * protocol.MAX_CLOCK_SKEW_SECONDS
            self._nonces = {n: at for n, at in self._nonces.items() if at > keep}
            if nonce in self._nonces:
                return False
            self._nonces[nonce] = now
        return True

    # -- the job -----------------------------------------------------------

    def run(self, handler: Handler, headers: Any) -> None:
        """Run one job with the lock held, then clean up or end the container."""
        try:
            self._job(handler, headers)
        except (OSError, protocol.ProtocolError, archive.ArchiveRefused) as exc:
            log.warning("build_worker_job_ended", error=type(exc).__name__, reason=str(exc)[:300])
            with contextlib.suppress(OSError):
                handler.fail("failed", f"worker-build: {exc}")
        finally:
            self._clean_or_end()

    def stop(self) -> None:
        """Take no more jobs, end the one that runs and remove what it left.

        Emptying has no time limit, so a large folder can outlast the 60 second
        ``stop_grace_period`` and the container is then killed. The next start
        empties the folders before it takes a job, so no build sees the rest."""
        self.stopping.set()
        with self._cleaning:
            try:
                left = "processes" if not kill_everything() else ""
                if not left and not empty_folders():
                    left = "files"
            except Exception as exc:  # noqa: BLE001 - the container ends either way
                left = type(exc).__name__
        if left:
            log.warning("build_worker_stop_not_clean", left=left)

    @contextlib.contextmanager
    def _unless_stopping(self) -> Iterator[None]:
        """Around what starts, ends or writes something for a job. ``stop``
        waits for it, and after ``stop`` it raises."""
        with self._cleaning:
            if self.stopping.is_set():
                raise _Stopping("the container was told to stop")
            yield

    def _end_build(self) -> bool:
        with self._unless_stopping():
            return kill_everything()

    def _end_late_build(self) -> None:
        with contextlib.suppress(_Stopping), self._unless_stopping():
            _kill_all()

    def _clean_or_end(self) -> None:
        """Leave nothing of the job, or end the container. No way past it."""
        with self._cleaning:
            # After ``stop`` no job is taken, and ``main`` ends the container.
            if not self.stopping.is_set():
                self._clean()

    def _clean(self) -> None:
        left = "cleaning"
        try:
            # Order matters: folders are emptied when nothing can write to them.
            if not kill_everything():
                left = "processes"
            elif _mount_points() != self._mounts:
                left = "mounts"
            elif not empty_folders():
                left = "files"
            elif _settings() != self._settings:
                left = "limits and priorities"
            else:
                make_home()
                left = ""
        except BaseException as exc:  # noqa: BLE001 - whatever it was, the state is unknown
            left = type(exc).__name__
        finally:
            if left:
                log.error("build_worker_not_clean", left=left, detail="ending the container")
                os._exit(_EXIT_UNCLEAN)

    def _job(self, handler: Handler, headers: Any) -> None:
        work = Path(os.environ.get("WORKSPACE_HOST_PATH", "/workspace"))
        job = checked_job(protocol.decode_job(headers[protocol.HEADER_JOB]), work)
        source = Path(job["source_dir"])
        source.mkdir(parents=True)
        temporary = work / ".tmp"
        temporary.mkdir()
        with tempfile.TemporaryFile(dir=work) as body:
            handler.receive(body, headers[protocol.HEADER_BODY_SHA256])
            body.seek(0)
            handler.begin()
            with _Pulse(handler, self.job_seconds, self._end_late_build) as pulse:
                archive.unpack_source(body, source, self._unless_stopping)
                project = Path(job["project_root"])
                before = {
                    name: archive.read_beneath(work, project / name, protocol.MAX_LOCKFILE_BYTES)
                    for name in protocol.LOCKFILE_NAMES
                }
                final = self._child(handler, job, pulse)
        # Nothing of the build is left running while its files are read.
        if not self._end_build():
            raise protocol.ProtocolError("the build left processes that could not be ended")
        if final.get("event") == "error":
            kind = final.get("kind")
            handler.fail(
                kind if kind in ("failed", "timeout", "not_installed") else "failed",
                str(final.get("message", ""))[: protocol.MAX_MESSAGE_CHARS],
            )
            return
        if job["kind"] == protocol.KIND_GOVULNCHECK:
            handler.send(protocol.json_frame(protocol.FRAME_VERDICTS, final))
        else:
            for name in protocol.LOCKFILE_NAMES:
                data = archive.read_beneath(work, project / name, protocol.MAX_LOCKFILE_BYTES)
                if data is not None and data != before[name]:
                    handler.send_file(name, len(data), iter([data]))
            self._send_sbom(handler, work, Path(job["output_dir"]) / protocol.SBOM_NAME)
        handler.send(protocol.frame(protocol.FRAME_DONE))

    def _send_sbom(self, handler: Handler, work: Path, path: Path) -> None:
        found = archive.open_beneath(work, path)
        if found is None:
            raise protocol.ProtocolError("cdxgen left no SBOM")
        with os.fdopen(found, "rb") as source:
            size = os.fstat(source.fileno()).st_size
            if size > protocol.MAX_SBOM_BYTES:
                raise protocol.ProtocolError(
                    protocol.sbom_too_large(size, "bytes", protocol.MAX_SBOM_BYTES)
                )
            chunks = iter(lambda: source.read(protocol.MAX_FRAME_BYTES), b"")
            handler.send_file(protocol.SBOM_NAME, size, chunks)

    def _child(self, handler: Handler, job: dict[str, Any], pulse: _Pulse) -> dict[str, Any]:
        """Run the job's process and pass its events on; return the last one."""
        with self._unless_stopping():
            child = subprocess.Popen(  # noqa: S603 - fixed command
                [sys.executable, "-s", "-m", "integrations.build_worker.job"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                cwd=Path(__file__).resolve().parents[2],
                # /tmp is memory; what the tools unpack goes to the disk.
                env={**os.environ, "TMPDIR": str(Path(job["source_dir"]).parents[1] / ".tmp")},
                start_new_session=True,
            )
        assert child.stdin is not None and child.stdout is not None
        final: dict[str, Any] = {
            "event": "error",
            "kind": "failed",
            "message": "the build ended without a result",
        }
        try:
            with contextlib.suppress(BrokenPipeError):
                child.stdin.write(json.dumps(job).encode("utf-8"))
                child.stdin.close()
            pending: dict[str, Any] | None = None
            for line in _lines(child.stdout, child):
                made = _event_frame(line)
                if made is not None:
                    handler.send(made)
                    continue
                with contextlib.suppress(protocol.ProtocolError):
                    event = protocol.object_of(line)
                    if event.get("event") == "error":
                        final = event
                    elif event.get("event") == "verdicts":
                        pending = event
                    elif event.get("event") == "done":
                        final = pending or event
        finally:
            with contextlib.suppress(ProcessLookupError):
                child.kill()
            child.wait()
        if pulse.timed_out:
            return {
                "event": "error",
                "kind": "timeout",
                "message": f"the build ran longer than {self.job_seconds} s "
                "(WORKER_BUILD_JOB_SECONDS)",
            }
        return final


def _lines(stream: IO[bytes], child: subprocess.Popen[bytes]) -> Iterator[bytes]:
    """Lines of the child until it ends, even when something it started keeps
    the pipe open."""
    limit = protocol.MAX_FRAME_BYTES
    reader = os.fdopen(os.dup(stream.fileno()), "rb", buffering=0)
    os.set_blocking(reader.fileno(), False)
    held = b""
    with reader:
        while True:
            ended = child.poll() is not None
            part = reader.read(65536)
            if part == b"" or (part is None and ended):
                break
            if part is None:
                time.sleep(0.05)
                continue
            held += part
            *full, held = held.split(b"\n")
            yield from (line for line in full if len(line) <= limit)
            if len(held) > limit:
                held = b""


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------


class Handler(BaseHTTPRequestHandler):
    server: Server
    protocol_version = "HTTP/1.0"
    timeout = _HEADER_TIMEOUT_SECONDS

    def setup(self) -> None:
        super().setup()
        self._send_lock = threading.Lock()
        self._begun = False

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - the base's name
        return

    def _reply(self, status: int, body: dict[str, Any]) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802 - the base's name
        if self.path != protocol.STATUS_PATH:
            self._reply(404, {"error": "not found"})
            return
        worker = self.server.worker
        self._reply(
            200,
            {
                "version": protocol.PROTOCOL_VERSION,
                "instance": worker.instance,
                "busy": worker.busy.locked() or worker.stopping.is_set(),
                "key": None if worker.key is None else protocol.fingerprint(worker.key),
                "preset": worker.preset,
            },
        )

    def do_POST(self) -> None:  # noqa: N802 - the base's name
        worker = self.server.worker
        if self.path == protocol.KEY_PATH:
            self._take_key()
            return
        if self.path != protocol.JOB_PATH:
            self._reply(404, {"error": "not found"})
            return
        # The signature first: an unsigned request learns nothing and holds nothing.
        if not worker.authentic(self.headers):
            log.warning("build_worker_request_refused")
            self._reply(401, {"error": "the request is not signed for this worker"})
            return
        if not worker.busy.acquire(blocking=False):
            self._reply(503, {"error": "busy"})
            return
        try:
            if worker.stopping.is_set():
                self._reply(503, {"error": "busy"})
                return
            self.connection.settimeout(_REQUEST_TIMEOUT_SECONDS)
            worker.run(self, self.headers)
        finally:
            worker.busy.release()

    def _take_key(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", ""))
            if not 0 < length <= 256:
                raise protocol.ProtocolError("not a public key")
            kept = self.server.worker.take_key(self.rfile.read(length).decode("ascii"))
        except (ValueError, protocol.ProtocolError):
            self._reply(400, {"error": "not a public key"})
            return
        if kept:
            self._reply(200, {})
        else:
            log.warning("build_worker_other_key_refused")
            self._reply(409, {"error": "worker-build already has another key"})

    # -- used by Worker ----------------------------------------------------

    def receive(self, target: IO[bytes], sha256: str) -> None:
        left = int(self.headers["Content-Length"])
        if left > archive.MAX_SOURCE_BYTES:
            raise archive.ArchiveRefused("the source is larger than worker-build accepts")
        digest = hashlib.sha256()
        while left:
            part = self.rfile.read(min(left, 1024 * 1024))
            if not part:
                raise protocol.ProtocolError("the source ended early")
            digest.update(part)
            target.write(part)
            left -= len(part)
        if digest.hexdigest() != sha256:
            raise protocol.ProtocolError("the source is not the one that was signed")

    def begin(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.end_headers()
        self._begun = True

    def send(self, data: bytes) -> None:
        # What a build says after the stop is about the stop, not about itself.
        if self.server.worker.stopping.is_set():
            raise _Stopping("the container was told to stop")
        with self._send_lock:
            self.wfile.write(data)

    def send_file(self, name: str, size: int, chunks: Iterator[bytes]) -> None:
        self.send(protocol.json_frame(protocol.FRAME_FILE, {"name": name, "size": size}))
        for chunk in chunks:
            for start in range(0, len(chunk), protocol.MAX_FRAME_BYTES):
                part = chunk[start : start + protocol.MAX_FRAME_BYTES]
                self.send(protocol.frame(protocol.FRAME_DATA, part))

    def fail(self, kind: str, message: str) -> None:
        if not self._begun:
            self._reply(400, {"error": message})
            return
        self.send(protocol.json_frame(protocol.FRAME_ERROR, {"kind": kind, "message": message}))


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # Never SO_REUSEPORT: a build could then listen on the same port.
    allow_reuse_port = False
    request_queue_size = 64

    def __init__(self, port: int, worker: Worker) -> None:
        self.worker = worker
        self._open: dict[str, int] = {}
        #: Whom each open connection counts for, found out once.
        self._counted: dict[Any, str] = {}
        self._open_lock = threading.Lock()
        # One socket for IPv4 and IPv6, so neither half of the port is free.
        self.address_family = socket.AF_INET6 if _has_ipv6() else socket.AF_INET
        host = "::" if _has_ipv6() else "0.0.0.0"  # noqa: S104 - its own container and network
        super().__init__((host, port), Handler)

    def server_bind(self) -> None:
        if self.address_family == socket.AF_INET6:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        # Not HTTPServer's: it looks the host's name up.
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind(self.server_address)
        self.server_name, self.server_port = "worker-build", self.socket.getsockname()[1]

    def process_request(self, request: Any, client_address: Any) -> None:
        peer = _peer(client_address)
        with self._open_lock:
            here = self._open.get(peer, 0)
            limit = _MAX_FROM_HERE if peer == _HERE else _MAX_FROM_ONE
            taken = here < limit and sum(self._open.values()) < _MAX_CONNECTIONS
            if taken:
                self._open[peer] = here + 1
                self._counted[request] = peer
        if not taken:
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._closed(request)
            raise

    def _closed(self, request: Any) -> None:
        with self._open_lock:
            peer = self._counted.pop(request)
            self._open[peer] -= 1
            if not self._open[peer]:
                del self._open[peer]

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._closed(request)

    def handle_error(self, request: Any, client_address: Any) -> None:
        log.warning("build_worker_connection_failed", exc_info=True)


_HERE: Final = "here"


def _peer(client_address: Any) -> str:
    """Who a connection counts for. One name for every address of this
    container: a process in it can use any of them. An address that could not
    be tried counts as its own."""
    address = str(client_address[0]).removeprefix("::ffff:")
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            # Only an address of this container can be bound.
            probe.bind((address, 0, *client_address[2:]) if ":" in address else (address, 0))
    except OSError as exc:
        if exc.errno == errno.EADDRNOTAVAIL:
            return address
    return _HERE


def _has_ipv6() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
            probe.bind(("::1", 0))
    except OSError:
        return False
    return True


def wait_for_the_end() -> None:
    """Return when the container is told to stop. The same signal sent by a
    process of the container is dropped: a build could send it."""
    while True:
        got = signal.sigwaitinfo(_END_SIGNALS)
        # The sender's id is 0 when it is outside this container. A process can
        # write that id itself, but only into a signal with a negative code.
        if got.si_pid == 0 and got.si_code >= 0:
            return


def _given_key() -> str | None:
    """The public key of the requests, when the settings name one."""
    text = os.getenv("WORKER_BUILD_PUBLIC_KEY", "").strip()
    if not text:
        return None
    try:
        protocol.public_key_from(text)
    except protocol.ProtocolError as exc:
        raise Unsafe(
            "WORKER_BUILD_PUBLIC_KEY is not a public key: use what "
            "python -m integrations.build_worker.public_key prints on worker-scan"
        ) from exc
    return text


def make_home() -> None:
    """The folders the image's tool settings point into."""
    home = Path.home()
    for name in (".cache", ".gradle", ".m2", ".npm", ".nuget/packages", "go"):
        (home / name).mkdir(parents=True, exist_ok=True)


def main() -> int:
    from core.logging import configure_logging

    configure_logging()
    # Before any thread starts, so each of them blocks these too.
    signal.pthread_sigmask(signal.SIG_BLOCK, _END_SIGNALS)
    try:
        check_conditions()
        key = _given_key()
        _protect_self()
        if not (kill_everything() and empty_folders()):
            raise Unsafe("the folders of an earlier run could not be emptied")
    except Unsafe as exc:
        log.error("build_worker_not_started", reason=str(exc))
        return _EXIT_UNCLEAN
    make_home()
    worker = Worker(int(os.getenv("WORKER_BUILD_JOB_SECONDS", "5400")), key)
    server = Server(protocol.PORT, worker)
    log.info("build_worker_ready", port=protocol.PORT, host=socket.gethostname())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    wait_for_the_end()
    # What a build left does not stay on the disk with the stopped container.
    worker.stop()
    # Not a return: that would wait for the job's threads.
    os._exit(0)


if __name__ == "__main__":
    raise SystemExit(main())
