# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""worker-build: what a request must carry and what an answer may hold."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import http.client
import io
import json
import os
import re
import runpy
import socket
import subprocess
import tarfile
import threading
import time
import uuid
import zipfile
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from celery.exceptions import SoftTimeLimitExceeded
from structlog.testing import capture_logs

from core.config import sbom_ingest_max_components
from integrations import cdxgen
from integrations.build_worker import archive, client, protocol, server
from integrations.scan_executor.base import SbomGenRequest

_KEY = protocol.signing_key("a-secret-only-the-scan-worker-has")
_OTHER = protocol.signing_key("another-secret")


# ---------------------------------------------------------------------------
# The source archive
# ---------------------------------------------------------------------------


def _packed(root: Path, tmp_path: Path) -> list[tarfile.TarInfo]:
    target = tmp_path / "source.tar"
    archive.pack_source(root, target)
    with tarfile.open(target) as tar:
        return tar.getmembers()


def test_version_control_folders_are_not_sent(tmp_path: Path) -> None:
    root = tmp_path / "source"
    for folder in (".git", "sub/.git", "sub/.hg", "src"):
        (root / folder).mkdir(parents=True)
        (root / folder / "file").write_text("x")
    # A submodule's .git is a file.
    (root / "module").mkdir()
    (root / "module" / ".git").write_text("gitdir: ../.git/modules/module")
    names = {member.name for member in _packed(root, tmp_path)}
    assert names == {"sub", "src", "src/file", "module"}


def test_only_files_folders_and_inner_links_are_sent(tmp_path: Path) -> None:
    root = tmp_path / "source"
    root.mkdir()
    (tmp_path / "outside").write_text("outside")
    (root / "a").write_text("a")
    os.link(root / "a", root / "b")
    os.symlink("a", root / "inner")
    os.symlink("../outside", root / "leaves")
    os.symlink("/etc/passwd", root / "absolute")
    os.mkfifo(root / "pipe")
    members = {member.name: member for member in _packed(root, tmp_path)}
    assert set(members) == {"a", "b", "inner"}
    assert members["a"].isreg() and members["b"].isreg() and members["inner"].issym()


def test_what_is_packed_is_unpacked(tmp_path: Path) -> None:
    root, target = tmp_path / "source", tmp_path / "copy"
    (root / "bin").mkdir(parents=True)
    target.mkdir()
    (root / "bin" / "run").write_text("#!/bin/sh\n")
    (root / "bin" / "run").chmod(0o755)
    packed = tmp_path / "source.tar"
    archive.pack_source(root, packed)
    with packed.open("rb") as body:
        archive.unpack_source(body, target)
    assert (target / "bin" / "run").read_text() == "#!/bin/sh\n"
    assert os.access(target / "bin" / "run", os.X_OK)


def _unpacked(root: Path, tmp_path: Path) -> Path:
    packed, target = tmp_path / "source.tar", tmp_path / "unpacked"
    archive.pack_source(root, packed)
    target.mkdir()
    with packed.open("rb") as body:
        archive.unpack_source(body, target)
    return target


@pytest.mark.parametrize(
    ("changed", "kept"),
    [
        (1_700_000_000.75, 1_700_000_000),
        (0, 315_619_200),
        (-5, 315_619_200),
        (2**40, 4_102_444_800),
    ],
)
def test_a_file_keeps_its_time_within_what_a_zip_can_hold(
    changed: float, kept: int, tmp_path: Path
) -> None:
    root = tmp_path / "source"
    (root / "package").mkdir(parents=True)
    file = root / "package" / "module.py"
    file.write_text("x = 1")
    os.utime(file, (changed, changed))
    copy = _unpacked(root, tmp_path) / "package" / "module.py"
    assert copy.stat().st_mtime == kept
    with zipfile.ZipFile(tmp_path / "wheel.zip", "w") as wheel:
        wheel.write(copy)


@pytest.mark.parametrize("kind", ["hard link", "device", "pipe", "parent path"])
def test_an_archive_with_another_kind_of_entry_is_refused(kind: str, tmp_path: Path) -> None:
    info = tarfile.TarInfo("../out" if kind == "parent path" else "entry")
    info.type = {
        "hard link": tarfile.LNKTYPE,
        "device": tarfile.CHRTYPE,
        "pipe": tarfile.FIFOTYPE,
        "parent path": tarfile.REGTYPE,
    }[kind]
    info.linkname = "/etc/passwd" if kind == "hard link" else ""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        tar.addfile(info)
    raw.seek(0)
    target = tmp_path / "copy"
    target.mkdir()
    with pytest.raises((archive.ArchiveRefused, tarfile.FilterError)):
        archive.unpack_source(raw, target)
    assert list(tmp_path.iterdir()) == [target] and not list(target.iterdir())


def test_a_second_name_for_a_file_is_refused(tmp_path: Path) -> None:
    """Inside the archive, so tarfile's own filter would take it."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        tar.addfile(tarfile.TarInfo("first"))
        second = tarfile.TarInfo("second")
        second.type, second.linkname = tarfile.LNKTYPE, "first"
        tar.addfile(second)
    raw.seek(0)
    with pytest.raises(archive.ArchiveRefused, match="not a file"):
        archive.unpack_source(raw, tmp_path)


def test_the_source_limits_hold(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "source"
    root.mkdir()
    for name in "abc":
        (root / name).write_text(name)
    monkeypatch.setattr(archive, "MAX_SOURCE_ENTRIES", 2)
    with pytest.raises(archive.ArchiveRefused):
        archive.pack_source(root, tmp_path / "source.tar")
    monkeypatch.setattr(archive, "MAX_SOURCE_ENTRIES", 10)
    monkeypatch.setattr(archive, "MAX_SOURCE_BYTES", 100)
    with pytest.raises(archive.ArchiveRefused):
        archive.pack_source(root, tmp_path / "source.tar")


def test_a_result_is_read_through_no_link(tmp_path: Path) -> None:
    root = tmp_path / "work"
    (root / "real").mkdir(parents=True)
    (tmp_path / "secret").write_text("secret")
    (root / "real" / "file").write_text("result")
    os.symlink(tmp_path / "secret", root / "link")
    os.symlink(tmp_path, root / "folder")
    os.mkfifo(root / "pipe")
    assert archive.read_beneath(root, root / "real" / "file", 100) == b"result"
    assert archive.read_beneath(root, root / "real" / "file", 3) is None
    for name in ("link", "folder/secret", "pipe", "real", "missing"):
        assert archive.read_beneath(root, root / name, 100) is None, name


def test_a_lockfile_never_replaces_a_link(tmp_path: Path) -> None:
    source, outside, target = (tmp_path / name for name in ("new", "outside", "go.sum"))
    source.write_text("new")
    outside.write_text("old")
    os.symlink(outside, target)
    archive.put_file(source, target)
    assert outside.read_text() == "old" and target.is_symlink()
    target.unlink()
    archive.put_file(source, target)
    assert target.read_text() == "new"


# ---------------------------------------------------------------------------
# Who may send a job
# ---------------------------------------------------------------------------


def _worker() -> server.Worker:
    worker = server.Worker(job_seconds=60)
    assert worker.take_key(protocol.public_key_text(_KEY))
    return worker


def _headers(worker: server.Worker, key: Any = _KEY, **changes: str) -> dict[str, str]:
    values = {
        protocol.HEADER_INSTANCE: worker.instance,
        protocol.HEADER_TIMESTAMP: str(int(time.time())),
        protocol.HEADER_NONCE: uuid.uuid4().hex,
        protocol.HEADER_JOB: protocol.encode_job({"kind": "sbom"}),
        protocol.HEADER_BODY_SHA256: "0" * 64,
        "Content-Length": "10",
    }
    signed_first = changes.pop("after", "")
    if not signed_first:
        values.update(changes)
    message = protocol.signed_bytes(
        instance=values[protocol.HEADER_INSTANCE],
        timestamp=values[protocol.HEADER_TIMESTAMP],
        nonce=values[protocol.HEADER_NONCE],
        job=values[protocol.HEADER_JOB],
        body_sha256=values[protocol.HEADER_BODY_SHA256],
        length=int(values["Content-Length"]),
    )
    values[protocol.HEADER_SIGNATURE] = protocol.sign(key, message)
    values.update(changes)
    return values


def test_a_signed_request_is_taken_once() -> None:
    worker = _worker()
    headers = _headers(worker)
    assert worker.authentic(headers)
    assert not worker.authentic(headers)


@pytest.mark.parametrize(
    "header",
    [
        protocol.HEADER_INSTANCE,
        protocol.HEADER_TIMESTAMP,
        protocol.HEADER_NONCE,
        protocol.HEADER_JOB,
        protocol.HEADER_BODY_SHA256,
        "Content-Length",
        protocol.HEADER_SIGNATURE,
    ],
)
def test_every_signed_part_counts(header: str) -> None:
    worker = _worker()
    value = str(int(time.time()) - 1) if header == protocol.HEADER_TIMESTAMP else "11"
    assert not worker.authentic(_headers(worker, after="signing", **{header: value}))


def test_a_request_signed_for_another_time_worker_or_key_is_refused() -> None:
    worker = _worker()
    old = str(int(time.time()) - protocol.MAX_CLOCK_SKEW_SECONDS - 5)
    assert not worker.authentic(_headers(worker, **{protocol.HEADER_TIMESTAMP: old}))
    assert not worker.authentic(_headers(worker, **{protocol.HEADER_INSTANCE: "other"}))
    assert not worker.authentic(_headers(worker, key=_OTHER))
    assert not server.Worker(job_seconds=60).authentic(_headers(worker))


def test_the_first_key_stays() -> None:
    worker = _worker()
    assert not worker.take_key(protocol.public_key_text(_OTHER))
    assert worker.take_key(protocol.public_key_text(_KEY))
    assert worker.authentic(_headers(worker))


@pytest.mark.parametrize(
    "change",
    [
        {"kind": "shell"},
        {"scan_id": "../x"},
        {"project_root": "/etc"},
        {"project_root": "a/../../b"},
        {"project_root": 3},
        {"timeout_seconds": 0},
        {"timeout_seconds": "9"},
        {"spec_version": "1.5 --exec"},
        {"detected_env": "a b"},
    ],
)
def test_a_job_is_checked_field_by_field(change: dict[str, Any], tmp_path: Path) -> None:
    job = {"kind": "sbom", "scan_id": str(uuid.uuid4()), "project_root": "repo"}
    checked = server.checked_job(job, tmp_path)
    assert checked["project_root"] == str(tmp_path / str(job["scan_id"]) / "source" / "repo")
    with pytest.raises(protocol.ProtocolError):
        server.checked_job({**job, **change}, tmp_path)


def test_killing_and_emptying_run_only_as_process_1(monkeypatch: pytest.MonkeyPatch) -> None:
    def never(*_a: Any, **_k: Any) -> None:
        raise AssertionError("ran outside a container")

    monkeypatch.setattr(os, "kill", never)
    monkeypatch.setattr(subprocess, "run", never)
    for step in (server.kill_everything, server.empty_folders):
        with pytest.raises(server.Unsafe):
            step()


@pytest.mark.parametrize("name", server.FORBIDDEN_SETTINGS)
def test_the_portals_settings_stop_the_start(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "getpid", lambda: 1)
    monkeypatch.setattr(os, "getuid", lambda: 1000)
    monkeypatch.setenv(name, "value")
    with pytest.raises(server.Unsafe, match=name):
        server.check_conditions()


def test_every_credential_of_the_env_example_stops_the_start() -> None:
    example = (Path(__file__).resolve().parents[5] / ".env.example").read_text()
    names = set(re.findall(r"^#? ?([A-Z][A-Z0-9_]*)=", example, re.M))
    credentials = {
        name
        for name in names
        if re.search(r"(SECRET|PASSWORD|TOKEN|_KEY|WEBHOOK_URL)$|^(DATABASE|REDIS)_URL", name)
    }
    # The one key made for worker-build, which is public.
    credentials.remove("WORKER_BUILD_PUBLIC_KEY")
    assert len(credentials) > 20
    assert credentials <= set(server.FORBIDDEN_SETTINGS)


def test_the_termination_log_is_emptied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kept = tmp_path / "termination-log"
    monkeypatch.setattr(server, "_TERMINATION_LOG", str(kept))
    assert server._clear_termination_log()
    assert not kept.exists()
    kept.write_text("left by a build")
    assert server._clear_termination_log()
    assert kept.read_text() == ""


def test_files_mounted_below_a_folder_are_left(tmp_path: Path) -> None:
    (tmp_path / ".m2" / "repository").mkdir(parents=True)
    (tmp_path / ".m2" / "settings.xml").write_text("mounted")
    (tmp_path / ".netrc").write_text("mounted")
    (tmp_path / ".cache").mkdir()
    mounted = {str(tmp_path / ".m2" / "settings.xml"), str(tmp_path / ".netrc")}
    assert sorted(server._own_entries(str(tmp_path), mounted)) == [
        str(tmp_path / ".cache"),
        str(tmp_path / ".m2" / "repository"),
    ]


class _Sink:
    """What a job sends, without a connection."""

    def __init__(self) -> None:
        self.sent: list[bytes] = []

    def receive(self, _target: Any, _sha256: str) -> None: ...

    def begin(self) -> None: ...

    def send(self, data: bytes) -> None:
        self.sent.append(data)

    def fail(self, kind: str, message: str) -> None:
        self.sent.append(protocol.json_frame(protocol.FRAME_ERROR, {"kind": kind, "is": message}))


@pytest.fixture
def job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    monkeypatch.setattr(protocol, "HEARTBEAT_SECONDS", 0.01)
    monkeypatch.setattr(server, "kill_everything", lambda: True)
    monkeypatch.setattr(server, "_kill_all", lambda: None)
    described = protocol.encode_job({"kind": "sbom", "scan_id": str(uuid.uuid4())})
    return {protocol.HEADER_JOB: described, protocol.HEADER_BODY_SHA256: ""}


def test_a_job_shows_that_it_goes_on_while_the_source_is_unpacked(
    job: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    sink = _Sink()
    during: list[bytes] = []

    def slow(_body: Any, _target: Path, _around: Any) -> None:
        end = time.monotonic() + 5
        while not sink.sent and time.monotonic() < end:
            time.sleep(0.005)
        during.extend(sink.sent)
        raise archive.ArchiveRefused("enough")

    monkeypatch.setattr(archive, "unpack_source", slow)
    with pytest.raises(archive.ArchiveRefused):
        server.Worker(job_seconds=60)._job(sink, job)  # type: ignore[arg-type]
    assert during and set(during) == {protocol.frame(protocol.FRAME_HEARTBEAT)}


def test_a_build_past_its_time_is_reported_as_a_timeout(
    job: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    ended = threading.Event()
    monkeypatch.setattr(server, "_kill_all", ended.set)
    monkeypatch.setattr(archive, "unpack_source", lambda *_a: None)

    def lines(*_a: Any) -> Iterator[bytes]:
        assert ended.wait(5)
        return iter(())

    monkeypatch.setattr(server, "_lines", lines)
    sink = _Sink()
    server.Worker(job_seconds=0)._job(sink, job)  # type: ignore[arg-type]
    kind, payload = sink.sent[-1][:1], protocol.object_of(sink.sent[-1][5:])
    assert kind == protocol.FRAME_ERROR and payload["kind"] == "timeout"
    assert "WORKER_BUILD_JOB_SECONDS" in payload["is"]


# ---------------------------------------------------------------------------
# What an answer may hold
# ---------------------------------------------------------------------------

F = protocol.json_frame
_SBOM = b'{"bomFormat": "CycloneDX", "components": []}'
_GOOD = [
    F(b"S", {"stage": "prep"}),
    F(b"O", {"reason": "failed"}),
    F(b"S", {"stage": "cdxgen"}),
    F(b"L", {"stream": "stdout", "line": "hello"}),
    F(b"F", {"name": "go.sum", "size": 3}),
    protocol.frame(b"D", b"sum"),
    F(b"F", {"name": protocol.SBOM_NAME, "size": len(_SBOM)}),
    protocol.frame(b"D", _SBOM),
    protocol.frame(b"Z"),
]


class _Fake:
    """A worker-build that takes the key and answers with what a test gives."""

    def __init__(self) -> None:
        self.answers: list[bytes] = []
        self.jobs: list[dict[str, Any]] = []

        fake = self

        class Handler(server.Handler):
            def do_POST(self) -> None:  # noqa: N802
                if self.path == protocol.KEY_PATH:
                    super().do_POST()
                    return
                assert self.server.worker.authentic(self.headers)
                self.receive(io.BytesIO(), self.headers[protocol.HEADER_BODY_SHA256])
                fake.jobs.append(protocol.decode_job(self.headers[protocol.HEADER_JOB]))
                self.begin()
                self.send(fake.answers.pop(0))

        self.worker = server.Worker(job_seconds=60)
        self.http = server.Server(0, self.worker)
        self.http.RequestHandlerClass = Handler
        threading.Thread(target=self.http.serve_forever, daemon=True).start()


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> Iterator[_Fake]:
    started = _Fake()
    monkeypatch.setenv("WORKER_BUILD_URL", f"http://127.0.0.1:{started.http.server_port}")
    monkeypatch.setattr(client, "_BUSY_POLL_SECONDS", 0.01)
    monkeypatch.setattr(client, "_MISSING_SECONDS", 0.05)
    # The client of these tests connects from the same machine.
    monkeypatch.setattr(server, "_MAX_FROM_HERE", 64)
    yield started
    started.http.shutdown()
    started.http.server_close()


@pytest.fixture
def request_(tmp_path: Path) -> SbomGenRequest:
    source = tmp_path / "scan" / "source"
    (source / "repo" / ".git").mkdir(parents=True)
    return SbomGenRequest(
        scan_uuid=uuid.uuid4(),
        source_dir=source,
        output_dir=tmp_path / "scan" / "cdxgen",
        project_root=source / "repo",
    )


def test_a_build_comes_back(fake: _Fake, request_: SbomGenRequest) -> None:
    fake.answers = [b"".join(_GOOD)]
    stages: list[str] = []
    reasons: list[str] = []
    lines: list[tuple[str, str]] = []
    result = client.BuildWorkerExecutor().generate_sbom(
        request_,
        stage=stages.append,
        line_callback=lambda stream, line: lines.append((stream, line)),
        on_prep_outcome=reasons.append,
    )
    assert result.sbom_path.read_bytes() == _SBOM and result.executor == "worker_build"
    assert (request_.effective_root / "go.sum").read_text() == "sum"
    assert stages == ["prep", "cdxgen"] and reasons == ["failed"]
    assert lines == [("stdout", "hello")]
    assert fake.jobs[0]["project_root"] == "repo" and fake.jobs[0]["repository"] is True
    assert [path.name for path in request_.output_dir.iterdir()] == [protocol.SBOM_NAME]


def _with(change: Callable[[list[bytes]], None]) -> bytes:
    frames = list(_GOOD)
    change(frames)
    return b"".join(frames)


@pytest.mark.parametrize(
    "answer",
    [
        _with(lambda f: f.insert(4, F(b"F", {"name": "../../x", "size": 0}))),
        _with(lambda f: f.insert(4, F(b"F", {"name": "pom.xml", "size": 0}))),
        _with(lambda f: f.insert(6, F(b"F", {"name": "go.sum", "size": 0}))),
        _with(lambda f: f.__setitem__(4, F(b"F", {"name": "go.sum", "size": 2}))),
        _with(lambda f: f.__setitem__(4, F(b"F", {"name": "go.sum", "size": 9}))),
        _with(lambda f: f.__setitem__(4, F(b"F", {"name": "go.sum", "size": 2**40}))),
        _with(lambda f: f.__setitem__(0, F(b"S", {"stage": "sign"}))),
        _with(lambda f: f.insert(3, F(b"S", {"stage": "cdxgen"}))),
        _with(lambda f: f.__setitem__(1, F(b"O", {"reason": "<b>"}))),
        _with(lambda f: f.__setitem__(1, F(b"O", {"reason": ["failed"]}))),
        _with(lambda f: f.insert(0, protocol.frame(b"D", b"x"))),
        _with(lambda f: f.insert(0, protocol.frame(b"?"))),
        _with(lambda f: f.insert(0, protocol.frame(b"S", b"[" * 100_000))),
        b"L" + (2**31).to_bytes(4, "big"),
    ],
)
def test_an_answer_outside_the_protocol_is_refused(
    answer: bytes, fake: _Fake, request_: SbomGenRequest
) -> None:
    fake.answers = [answer]
    # Refused, not taken for a container that ended: that would be tried again.
    with pytest.raises(client.BuildWorkerError, match="was refused"):
        client.BuildWorkerExecutor().generate_sbom(request_)
    assert not (request_.output_dir / protocol.SBOM_NAME).exists()
    assert not (request_.effective_root / "go.sum").exists()


def test_a_file_over_its_size_limit_is_refused_before_its_data(
    fake: _Fake, request_: SbomGenRequest
) -> None:
    fake.answers = [F(b"F", {"name": "go.sum", "size": protocol.MAX_LOCKFILE_BYTES + 1})]
    with pytest.raises(client.BuildWorkerError, match="size limit"):
        client.BuildWorkerExecutor().generate_sbom(request_)


def test_too_much_output_is_refused(
    fake: _Fake, request_: SbomGenRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(protocol, "MAX_EVENT_BYTES", 100)
    fake.answers = [b"".join([F(b"L", {"line": "x" * 60})] * 3 + _GOOD)]
    with pytest.raises(client.BuildWorkerError, match="too much output"):
        client.BuildWorkerExecutor().generate_sbom(request_)


def test_too_many_components_are_refused(
    fake: _Fake, request_: SbomGenRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(protocol, "MAX_COMPONENTS", 1)
    body = b'{"components": [{}, {}]}'
    fake.answers = [
        F(b"F", {"name": protocol.SBOM_NAME, "size": len(body)})
        + protocol.frame(b"D", body)
        + protocol.frame(b"Z")
    ]
    with pytest.raises(cdxgen.CdxgenFailed, match="2 components and the limit is 1: register"):
        client.BuildWorkerExecutor().generate_sbom(request_)


def test_an_sbom_is_measured_before_it_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent = tmp_path / "sbom.json"
    sent.write_text('{"components": [' + ",".join(["{}"] * 200) + "]}")
    monkeypatch.setattr(protocol, "MAX_SBOM_MARKS", 402)
    assert len(client.load_sbom(sent)["components"]) == 200

    def never(*_a: Any, **_k: Any) -> None:
        raise AssertionError("read into memory")

    monkeypatch.setattr("json.load", never)
    monkeypatch.setattr(protocol, "MAX_SBOM_MARKS", 401)
    with pytest.raises(cdxgen.CdxgenFailed, match="402 JSON separators and the limit is 401:"):
        client.load_sbom(sent)
    monkeypatch.setattr(protocol, "MAX_SBOM_MARKS", 402)
    monkeypatch.setattr(protocol, "MAX_SBOM_BYTES", sent.stat().st_size - 1)
    with pytest.raises(cdxgen.CdxgenFailed, match="bytes and the limit is .*: register"):
        client.load_sbom(sent)


def test_the_limits_leave_room_for_as_many_components_as_an_upload_may_have() -> None:
    fixtures = Path(__file__).parents[2] / "fixtures" / "sbom_ingest"
    fixture = fixtures / "real_cyclonedx_large_js_2544.cdx.json"
    data = fixture.read_bytes()
    count = len(client.load_sbom(fixture)["components"])
    marks = sum(data.count(mark) for mark in (b"{", b"[", b",", b":"))
    assert protocol.MAX_SBOM_BYTES / (len(data) / count) > sbom_ingest_max_components()
    assert protocol.MAX_SBOM_MARKS / (marks / count) > sbom_ingest_max_components()


@pytest.mark.parametrize(
    ("kind", "raised"),
    [
        ("timeout", cdxgen.CdxgenTimeout),
        ("not_installed", cdxgen.CdxgenNotInstalled),
        ("anything", cdxgen.CdxgenFailed),
    ],
)
def test_a_failed_build_fails_as_before(
    kind: str, raised: type[Exception], fake: _Fake, request_: SbomGenRequest
) -> None:
    fake.answers = [F(b"E", {"kind": kind, "message": "https://u:hunter2@h.example/x"})]
    with pytest.raises(raised) as caught:
        client.BuildWorkerExecutor().generate_sbom(request_)
    assert "hunter2" not in str(caught.value)


def test_a_worker_that_ends_during_the_build_is_tried_again_once(
    fake: _Fake, request_: SbomGenRequest
) -> None:
    broken = b"".join(_GOOD[:5])
    fake.answers = [broken, b"".join(_GOOD)]
    assert client.BuildWorkerExecutor().generate_sbom(request_).sbom["components"] == []
    fake.answers = [broken, broken, b"".join(_GOOD)]
    with pytest.raises(client.BuildWorkerUnavailable, match="restarted during the build.*2 times"):
        client.BuildWorkerExecutor().generate_sbom(request_)
    assert len(fake.answers) == 1


@pytest.mark.parametrize("then", ["missing", "busy"])
def test_a_worker_that_does_not_come_back_is_said_to_have_restarted(
    then: str, fake: _Fake, request_: SbomGenRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.answers = [b"".join(_GOOD[:5])]
    receive = client._receive

    def and_then(*args: Any, **kwargs: Any) -> None:
        try:
            receive(*args, **kwargs)
        finally:
            if then == "busy":
                fake.worker.stopping.set()
            else:
                monkeypatch.setattr(client, "_addresses", lambda: [])

    monkeypatch.setattr(client, "_receive", and_then)
    monkeypatch.setattr("core.config.scan_soft_time_limit_seconds", lambda: 0.2)
    raised = client.BuildWorkerBusy if then == "busy" else client.BuildWorkerUnavailable
    with pytest.raises(raised, match="restarted during the build.*not be used again"):
        client.BuildWorkerExecutor().generate_sbom(request_)


def test_a_build_ended_by_a_stop_of_the_container_is_done_again(
    fake: _Fake, request_: SbomGenRequest, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The first container is told to stop during the build and answers a while
    longer; then the next one is there."""
    (tmp_path / "work").mkdir()
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "work"))
    monkeypatch.setattr(server, "kill_everything", lambda: True)
    monkeypatch.setattr(server.Worker, "_clean_or_end", lambda _self: None)
    old = server.Server(0, server.Worker(job_seconds=60))
    looks_after_the_stop: list[int] = []
    builds: list[int] = []

    def told_to_stop(*_a: Any) -> Iterator[bytes]:
        builds.append(1)
        old.worker.stopping.set()
        # What the build reports about the tools that were ended.
        yield b'{"event": "outcome", "stage": "prep", "reason": "failed"}'
        yield b'{"event": "error", "kind": "failed", "message": "cdxgen ended with -9"}'

    def addresses() -> list[tuple[str, int]]:
        if old.worker.stopping.is_set():
            looks_after_the_stop.append(1)
        port = fake.http if len(looks_after_the_stop) > 5 else old
        return [("127.0.0.1", port.server_port)]

    monkeypatch.setattr(server, "_lines", told_to_stop)
    monkeypatch.setattr(client, "_addresses", addresses)
    threading.Thread(target=old.serve_forever, daemon=True).start()
    fake.answers = [b"".join([_GOOD[0], *_GOOD[2:]])]
    reasons: list[str] = []
    try:
        result = client.BuildWorkerExecutor().generate_sbom(
            request_, on_prep_outcome=reasons.append
        )
    finally:
        old.shutdown()
        old.server_close()
    assert result.sbom["components"] == []
    assert builds == [1] and reasons == []


def test_a_container_that_stops_takes_no_job(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server.Worker, "_clean_or_end", lambda _self: None)
    worker = server.Worker(job_seconds=60, key=protocol.public_key_text(_KEY))
    old = server.Server(0, worker)
    threading.Thread(target=old.serve_forever, daemon=True).start()
    try:
        assert _busy(old) is False
        worker.stopping.set()
        assert _busy(old) is True
        assert _post(old, _headers(worker), b"0123456789")[0] == 503
    finally:
        old.shutdown()
        old.server_close()


def _busy(listening: server.Server) -> bool:
    status = client._status("127.0.0.1", listening.server_port)
    assert status is not None
    return status.busy


def _post(listening_server: server.Server, headers: dict[str, str], body: bytes) -> tuple[int, str]:
    connection = http.client.HTTPConnection("127.0.0.1", listening_server.server_port, timeout=10)
    try:
        connection.request("POST", protocol.JOB_PATH, body=body, headers=headers)
        answer = connection.getresponse()
        return answer.status, answer.read().decode()
    finally:
        connection.close()


@pytest.mark.parametrize("same", [True, False])
def test_a_source_other_than_the_signed_one_is_not_built(
    same: bool, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    monkeypatch.setattr(server.Worker, "_clean_or_end", lambda _self: None)
    unpacked: list[bytes] = []

    def unpack(body: Any, _target: Path, _around: Any) -> None:
        unpacked.append(body.read())
        raise archive.ArchiveRefused("enough")

    monkeypatch.setattr(archive, "unpack_source", unpack)
    worker = server.Worker(job_seconds=60, key=protocol.public_key_text(_KEY))
    listening_server = server.Server(0, worker)
    threading.Thread(target=listening_server.serve_forever, daemon=True).start()
    signed = b"0123456789"
    job = protocol.encode_job({"kind": "sbom", "scan_id": str(uuid.uuid4())})
    headers = _headers(
        worker,
        **{
            protocol.HEADER_JOB: job,
            protocol.HEADER_BODY_SHA256: hashlib.sha256(signed).hexdigest(),
        },
    )
    try:
        status, text = _post(listening_server, headers, signed if same else b"0123456780")
    finally:
        listening_server.shutdown()
        listening_server.server_close()
    if same:
        assert status == 200 and unpacked == [signed]
    else:
        assert status == 400 and "not the one that was signed" in text and unpacked == []


class _Exit(Exception):
    pass


def _exit(code: int) -> None:
    raise _Exit(code)


@pytest.mark.parametrize(
    ("left", "done"),
    [
        (None, ["kill", "mounts", "empty", "settings", "home"]),
        ("kill", ["kill"]),
        ("mounts", ["kill", "mounts"]),
        ("empty", ["kill", "mounts", "empty"]),
        ("settings", ["kill", "mounts", "empty", "settings"]),
    ],
)
def test_after_a_job_everything_is_removed_or_the_container_ends(
    left: str | None, done: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    worker = server.Worker(job_seconds=60)
    steps: list[str] = []

    def step(name: str, good: Any, bad: Any) -> Any:
        def run() -> Any:
            steps.append(name)
            return bad if name == left else good

        return run

    monkeypatch.setattr(server, "kill_everything", step("kill", True, False))
    monkeypatch.setattr(server, "_mount_points", step("mounts", worker._mounts, ["/more"]))
    monkeypatch.setattr(server, "empty_folders", step("empty", True, False))
    monkeypatch.setattr(server, "_settings", step("settings", worker._settings, ["other"]))
    monkeypatch.setattr(server, "make_home", step("home", None, None))
    monkeypatch.setattr(os, "_exit", _exit)
    ends = contextlib.nullcontext() if left is None else pytest.raises(_Exit)
    with ends as ended:
        # A job that cannot be read ends at once.
        worker.run(_Sink(), {protocol.HEADER_JOB: "?"})  # type: ignore[arg-type]
    if ended is not None:
        assert ended.value.args == (server._EXIT_UNCLEAN,)
    assert steps == done


def test_a_job_leaves_the_cleaning_to_a_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    """The container is told to stop while a job cleans up: one after the other,
    and a job that ends later ends and removes nothing."""
    worker = server.Worker(job_seconds=60)
    inside: list[str] = []
    done: list[str] = []
    waits = threading.Event()
    goes_on = threading.Event()

    def kill() -> bool:
        name = threading.current_thread().name
        inside.append(name)
        assert inside == [name], "two threads clean at once"
        if name == "job":
            waits.set()
            assert goes_on.wait(10)
        done.append(name)
        inside.remove(name)
        return True

    monkeypatch.setattr(server, "kill_everything", kill)
    monkeypatch.setattr(server, "_mount_points", lambda: worker._mounts)
    monkeypatch.setattr(server, "empty_folders", lambda: True)
    monkeypatch.setattr(server, "_settings", lambda: worker._settings)
    monkeypatch.setattr(server, "make_home", lambda: None)
    monkeypatch.setattr(os, "_exit", _exit)
    job = threading.Thread(target=worker._clean_or_end, name="job")
    stop = threading.Thread(target=worker.stop, name="stop")
    job.start()
    assert waits.wait(10)
    stop.start()
    stop.join(0.3)
    assert stop.is_alive() and done == []
    goes_on.set()
    job.join(10)
    stop.join(10)
    assert done == ["job", "stop"]
    worker._clean_or_end()
    with pytest.raises(OSError, match="told to stop"):
        worker._end_build()
    assert done == ["job", "stop"]


def test_nothing_is_unpacked_or_started_after_a_stop(
    job: dict[str, str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The container is told to stop while the source is unpacked. What is there
    then is removed, and the job adds nothing to it."""
    source = tmp_path / "from"
    source.mkdir()
    for number in range(50):
        (source / f"f{number}").write_text("x")
    archive.pack_source(source, tmp_path / "source.tar")
    packed = (tmp_path / "source.tar").read_bytes()
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "work"))
    (tmp_path / "work").mkdir()
    aside = tmp_path / "aside"
    aside.mkdir()

    def empty() -> bool:
        for entry in list((tmp_path / "work").iterdir()):
            entry.rename(aside / entry.name)
        return True

    class Sends(_Sink):
        def receive(self, target: Any, _sha256: str) -> None:
            target.write(packed)

    started: list[Any] = []
    monkeypatch.setattr(server, "empty_folders", empty)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **_k: started.append(a))
    worker = server.Worker(job_seconds=60)
    stop = threading.Thread(target=worker.stop)
    extract = tarfile.TarFile.extract
    written: list[str] = []

    def extracting(tar: Any, member: Any, *args: Any, **kwargs: Any) -> None:
        written.append(member.name)
        if len(written) == 5:
            stop.start()
            assert worker.stopping.wait(5)
        extract(tar, member, *args, **kwargs)

    monkeypatch.setattr(tarfile.TarFile, "extract", extracting)
    with pytest.raises(OSError, match="told to stop"):
        worker._job(Sends(), job)  # type: ignore[arg-type]
    stop.join(5)
    assert len(written) == 5 and started == []
    assert list((tmp_path / "work").iterdir()) == []


def test_no_build_is_started_or_ended_after_a_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(server, "kill_everything", lambda: True)
    monkeypatch.setattr(server, "empty_folders", lambda: True)
    monkeypatch.setattr(server, "_kill_all", lambda: calls.append("kill"))
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_k: calls.append("start"))
    worker = server.Worker(job_seconds=60)
    worker._end_late_build()
    assert calls == ["kill"]
    worker.stop()
    worker._end_late_build()
    with pytest.raises(OSError, match="told to stop"):
        worker._child(_Sink(), {"source_dir": "/workspace/a/source"}, SimpleNamespace())  # type: ignore[arg-type]
    assert calls == ["kill"]


@pytest.mark.parametrize(
    ("killed", "emptied", "left"),
    [
        (True, True, None),
        (False, True, "processes"),
        (True, False, "files"),
        (OSError, True, "OSError"),
    ],
)
def test_a_stop_says_what_it_could_not_remove(
    killed: Any, emptied: bool, left: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    def kill() -> bool:
        if killed is OSError:
            raise OSError("no")
        return bool(killed)

    monkeypatch.setattr(server, "kill_everything", kill)
    monkeypatch.setattr(server, "empty_folders", lambda: emptied)
    with capture_logs() as logs:
        server.Worker(job_seconds=60).stop()
    assert [entry["left"] for entry in logs] == ([] if left is None else [left])


def test_the_heartbeat_ends_nothing_after_a_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    class Stopping(_Sink):
        def send(self, _data: bytes) -> None:
            raise server._Stopping("the container was told to stop")

    ended: list[int] = []
    monkeypatch.setattr(protocol, "HEARTBEAT_SECONDS", 0.01)
    pulse = server._Pulse(Stopping(), 60, lambda: ended.append(1))  # type: ignore[arg-type]
    with pulse:
        pulse._thread.join(5)
        assert not pulse._thread.is_alive()
    assert ended == []


def test_the_container_closes_itself_first_and_says_that_it_stops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    steps: list[str] = []
    made: list[server.Worker] = []

    class Listening:
        def __init__(self, _port: int, worker: server.Worker) -> None:
            steps.append("listen")
            made.append(worker)

        def serve_forever(self) -> None: ...

    def kill() -> bool:
        steps.append("kill, stopping" if made and made[0].stopping.is_set() else "kill")
        return True

    def empty() -> bool:
        steps.append("empty")
        return True

    monkeypatch.setattr("core.logging.configure_logging", lambda: None)
    monkeypatch.setattr("signal.pthread_sigmask", lambda *_a: None)
    monkeypatch.setattr(server, "check_conditions", lambda: steps.append("check"))
    monkeypatch.setattr(server, "_protect_self", lambda: steps.append("protect"))
    monkeypatch.setattr(server, "kill_everything", kill)
    monkeypatch.setattr(server, "empty_folders", empty)
    monkeypatch.setattr(server, "make_home", lambda: None)
    monkeypatch.setattr(server, "Server", Listening)
    monkeypatch.setattr(server, "wait_for_the_end", lambda: None)
    monkeypatch.setattr(os, "_exit", _exit)
    with pytest.raises(_Exit) as ended:
        server.main()
    assert ended.value.args == (0,)
    assert steps == ["check", "protect", "kill", "empty", "listen", "kill, stopping", "empty"]


def test_a_missing_worker_is_named(
    request_: SbomGenRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("WORKER_BUILD_URL", "http://127.0.0.1:1")
    monkeypatch.setattr(client, "_BUSY_POLL_SECONDS", 0.01)
    monkeypatch.setattr(client, "_MISSING_SECONDS", 0.05)
    with pytest.raises(client.BuildWorkerUnavailable, match="start the worker-build service"):
        client.BuildWorkerExecutor().generate_sbom(request_)
    assert client.usable_workers() == 0


def test_a_busy_worker_is_waited_for_and_named(fake: _Fake, tmp_path: Path) -> None:
    (tmp_path / "source").mkdir()
    with fake.worker.busy, pytest.raises(client.BuildWorkerBusy, match="Run more worker-build"):
        client.analyse_go_module(
            scan_id=str(uuid.uuid4()),
            source_dir=tmp_path / "source",
            module_dir=tmp_path / "source",
            wait_seconds=0.05,
        )
    assert fake.jobs == []


@pytest.fixture(params=["silent", "closes"])
def unanswering(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> Iterator[socket.socket]:
    """A port that takes connections and gives no answer."""
    monkeypatch.setattr(client, "_BUSY_POLL_SECONDS", 0.01)
    monkeypatch.setattr(client, "_MISSING_SECONDS", 0.05)
    monkeypatch.setattr(client, "_CONNECT_SECONDS", 0.05)
    with socket.create_server(("127.0.0.1", 0)) as listening:

        def close_each() -> None:
            with contextlib.suppress(OSError):
                while True:
                    listening.accept()[0].close()

        if request.param == "closes":
            threading.Thread(target=close_each, daemon=True).start()
        yield listening
        listening.shutdown(socket.SHUT_RDWR)


def test_a_worker_that_takes_a_connection_and_does_not_answer_is_waited_for(
    unanswering: socket.socket, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    port = unanswering.getsockname()[1]
    monkeypatch.setattr(client, "_addresses", lambda: [("127.0.0.1", port)])
    (tmp_path / "source").mkdir()
    begun = time.monotonic()
    with pytest.raises(client.BuildWorkerUnavailable, match="did not answer for .*replace"):
        client.analyse_go_module(
            scan_id=str(uuid.uuid4()),
            source_dir=tmp_path / "source",
            module_dir=tmp_path / "source",
            wait_seconds=0.5,
        )
    assert time.monotonic() - begun >= 0.5
    assert client.usable_workers() == 0


class _Clock:
    """Time that passes only while the client sleeps between two looks."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, looks: Callable[[float], Any]) -> None:
        self.now = 0.0
        self.said: list[tuple[float, str]] = []
        self.cancelled = False
        self.failing: tuple[float, Exception] | None = None
        monkeypatch.setattr(client, "_MISSING_SECONDS", 30)
        monkeypatch.setattr(client, "_BUSY_POLL_SECONDS", 3)
        monkeypatch.setattr(client, "_look", lambda: looks(self.now))
        monkeypatch.setattr(
            client,
            "time",
            SimpleNamespace(monotonic=lambda: self.now, sleep=self.sleep, time=time.time),
        )

    def sleep(self, seconds: float) -> None:
        self.now += seconds

    def offer(self, wait_seconds: float) -> None:
        client._offer(
            "{}",
            Path("unused"),
            "0" * 64,
            0,
            wait_seconds=wait_seconds,
            cancelled=self.is_cancelled,
            say=lambda text: self.said.append((self.now, text)),
        )

    def is_cancelled(self) -> bool:
        if self.failing is not None and self.now < self.failing[0]:
            raise self.failing[1]
        return self.cancelled


_BUSY = ([client.Status("192.0.2.1", 1, "a", busy=True, key=None, preset=False)], False)
_SILENT: tuple[list[client.Status], bool] = ([], True)
_GONE: tuple[list[client.Status], bool] = ([], False)


def test_a_cancel_check_that_fails_does_not_end_the_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = _Clock(monkeypatch, lambda _now: _BUSY)
    clock.failing = (700, ConnectionError("the database restarts"))
    clock.cancelled = True
    with capture_logs() as logs, pytest.raises(client.BuildWorkerCancelled):
        clock.offer(wait_seconds=3600)
    assert 700 <= clock.now < 710
    failed = [entry for entry in logs if entry["event"] == "build_worker_cancel_check_failed"]
    assert len(failed) == 3 and {entry["error"] for entry in failed} == {"ConnectionError"}


def test_the_time_limit_of_the_scan_ends_the_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = _Clock(monkeypatch, lambda _now: _BUSY)
    clock.failing = (700, SoftTimeLimitExceeded())
    with pytest.raises(SoftTimeLimitExceeded):
        clock.offer(wait_seconds=3600)
    assert clock.now == 0


@pytest.mark.parametrize(
    ("wait", "raised"), [(0, client.BuildWorkerBusy), (60, client._NoAnswer)]
)
def test_silence_counts_as_no_answer_only_after_a_while(
    wait: float, raised: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = _Clock(monkeypatch, lambda _now: _SILENT)
    with pytest.raises(raised):
        clock.offer(wait_seconds=wait)


def test_what_a_scan_waits_for_is_said_at_once_and_every_few_minutes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _Clock(monkeypatch, lambda now: _BUSY if now < 700 else _SILENT)
    with pytest.raises(client.BuildWorkerUnavailable):
        clock.offer(900)
    assert [at for at, _ in clock.said] == [0, 300, 600, 702]
    assert ["busy" in text for _, text in clock.said] == [True, True, True, False]
    assert "does not answer" in clock.said[-1][1]


def test_a_reason_that_changes_all_the_time_does_not_fill_the_log(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _Clock(monkeypatch, lambda now: _BUSY if int(now / 3) % 2 else _SILENT)
    with pytest.raises(client.BuildWorkerBusy):
        clock.offer(600)
    assert 2 < len(clock.said) <= 11


def test_a_worker_silent_for_a_moment_at_the_end_of_the_wait_was_busy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _Clock(monkeypatch, lambda now: _BUSY if now < 50 else _SILENT)
    with pytest.raises(client.BuildWorkerBusy):
        clock.offer(60)
    clock = _Clock(monkeypatch, lambda now: _BUSY if now < 20 else _SILENT)
    with pytest.raises(client.BuildWorkerUnavailable, match="did not answer for"):
        clock.offer(60)


@pytest.mark.parametrize(
    ("before", "advice"),
    [
        (_SILENT, "replace the container"),
        (_BUSY, "start the worker-build service"),
        (_GONE, "start the worker-build service"),
    ],
)
def test_the_advice_fits_what_was_seen_before_it_was_gone(
    before: Any, advice: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = _Clock(monkeypatch, lambda now: before if now < 60 else _GONE)
    with pytest.raises(client.BuildWorkerUnavailable, match=advice):
        clock.offer(3600)
    assert clock.now < 120


def test_a_wait_ends_when_the_scan_is_cancelled(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = _Clock(monkeypatch, lambda _now: _BUSY)
    clock.cancelled = True
    with pytest.raises(client.BuildWorkerCancelled):
        clock.offer(3600)
    assert clock.now == 0


def test_a_wait_is_written_to_the_scan_log(fake: _Fake, request_: SbomGenRequest) -> None:
    lines: list[tuple[str, str]] = []

    def cancelled() -> bool:
        return True

    with fake.worker.busy, pytest.raises(client.BuildWorkerCancelled):
        client.BuildWorkerExecutor().generate_sbom(request_, cancel_check=cancelled)
    looks = iter([False, True])
    with fake.worker.busy, pytest.raises(client.BuildWorkerCancelled):
        client.BuildWorkerExecutor().generate_sbom(
            request_,
            line_callback=lambda stream, line: lines.append((stream, line)),
            cancel_check=lambda: next(looks),
        )
    assert [stream for stream, _ in lines] == ["stdout"]
    assert "busy with other builds" in lines[0][1]


@pytest.mark.parametrize("said", [b"-ERR unknown command\r\n", b"SSH-2.0-x\r\n"])
def test_a_port_that_is_no_http_server_counts_as_missing(
    said: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    with socket.create_server(("127.0.0.1", 0)) as listening:

        def answer() -> None:
            with contextlib.suppress(OSError):
                taken = listening.accept()[0]
                taken.recv(4096)
                taken.sendall(said)
                taken.close()

        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        port = listening.getsockname()[1]
        monkeypatch.setattr(client, "_addresses", lambda: [("127.0.0.1", port)])
        assert client._look() == ([], False)
        thread.join(5)


def test_a_worker_that_answers_later_gets_the_job(
    unanswering: socket.socket,
    fake: _Fake,
    request_: SbomGenRequest,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ports = [unanswering.getsockname()[1]] * 20 + [fake.http.server_port]
    monkeypatch.setattr(
        client,
        "_addresses",
        lambda: [("127.0.0.1", ports.pop(0) if len(ports) > 1 else ports[0])],
    )
    fake.answers = [b"".join(_GOOD)]
    assert client.BuildWorkerExecutor().generate_sbom(request_).sbom["components"] == []


def test_an_offer_without_an_answer_is_made_again_a_few_times(
    fake: _Fake, request_: SbomGenRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    dropped = 0
    handler = fake.http.RequestHandlerClass

    class Drops(handler):  # type: ignore[valid-type, misc]
        def do_POST(self) -> None:  # noqa: N802
            nonlocal dropped
            if self.path == protocol.JOB_PATH and dropped < limit:
                dropped += 1
                return
            super().do_POST()

    fake.http.RequestHandlerClass = Drops
    # Any other problem would end the wait at once.
    monkeypatch.setattr(client, "_MISSING_SECONDS", 0)
    limit = client._UNANSWERED_OFFERS
    fake.answers = [b"".join(_GOOD)]
    assert client.BuildWorkerExecutor().generate_sbom(request_).sbom["components"] == []
    dropped, limit = 0, client._UNANSWERED_OFFERS + 1
    with pytest.raises(client.BuildWorkerUnavailable, match="did not take the request"):
        client.BuildWorkerExecutor().generate_sbom(request_)


def test_a_worker_with_another_key_is_not_used(fake: _Fake, request_: SbomGenRequest) -> None:
    assert fake.worker.take_key(protocol.public_key_text(_OTHER))
    assert client.usable_workers() == 0
    with pytest.raises(client.BuildWorkerUnavailable, match="rm -sf worker-build, then"):
        client.BuildWorkerExecutor().generate_sbom(request_)
    assert fake.jobs == []


def _two(fake: _Fake, monkeypatch: pytest.MonkeyPatch, key: str | None) -> server.Server:
    """A second worker-build beside ``fake``, both answering for the service."""
    second = server.Server(0, server.Worker(job_seconds=60, key=key))
    threading.Thread(target=second.serve_forever, daemon=True).start()
    ports = [fake.http.server_port, second.server_port]
    monkeypatch.setattr(client, "_addresses", lambda: [("127.0.0.1", port) for port in ports])
    return second


def test_one_of_several_workers_is_used_only_when_it_was_started_with_the_key(
    fake: _Fake, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECRET_KEY", "a-secret-only-the-scan-worker-has")
    monkeypatch.setattr(client, "secret_key", lambda: "a-secret-only-the-scan-worker-has")
    ours = protocol.public_key_text(_KEY)
    second = _two(fake, monkeypatch, ours)
    try:
        assert client.usable_workers() == 1
        assert fake.worker.key is None
        with pytest.raises(client.BuildWorkerUnavailable, match="WORKER_BUILD_PUBLIC_KEY"):
            client._give_key(client.statuses()[0], alone=False)
        # Given while it ran alone, not by its settings.
        assert fake.worker.take_key(ours)
        assert client.usable_workers() == 1
        fake.worker.preset = True
        assert client.usable_workers() == 2
    finally:
        second.shutdown()
        second.server_close()


def test_a_key_from_the_settings_is_never_replaced(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WORKER_BUILD_PUBLIC_KEY", f" {protocol.public_key_text(_KEY)}\n")
    worker = server.Worker(60, server._given_key())
    assert not worker.take_key(protocol.public_key_text(_OTHER))
    assert worker.authentic(_headers(worker)) and not worker.authentic(_headers(worker, key=_OTHER))
    monkeypatch.setenv("WORKER_BUILD_PUBLIC_KEY", "")
    assert server._given_key() is None
    monkeypatch.setenv("WORKER_BUILD_PUBLIC_KEY", "a-secret-pasted-by-mistake")
    with pytest.raises(server.Unsafe) as caught:
        server._given_key()
    assert "pasted" not in str(caught.value)


def test_the_printed_key_is_the_one_requests_are_signed_with(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "a-secret-only-the-scan-worker-has"
    monkeypatch.setattr("core.config.secret_key", lambda: secret)
    runpy.run_module("integrations.build_worker.public_key", run_name="__main__")
    printed = capsys.readouterr().out
    assert printed == protocol.public_key_text(_KEY) + "\n" and secret not in printed


def test_the_wait_is_not_begun_again_for_a_second_try(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    given: list[float] = []

    def offer(*_a: Any, wait_seconds: float, **_k: Any) -> Any:
        given.append(wait_seconds)
        time.sleep(0.05)
        return SimpleNamespace(close=lambda: None), None

    def lost(*_a: Any, **_k: Any) -> None:
        raise client.BuildWorkerUnavailable("ended")

    monkeypatch.setattr(client, "_offer", offer)
    monkeypatch.setattr(client, "_receive", lost)
    (tmp_path / "source").mkdir()
    with pytest.raises(client.BuildWorkerUnavailable):
        client._run(
            {}, tmp_path / "source", names=frozenset(), folder=tmp_path, wait_seconds=10
        )
    assert given[0] == 10 and 0 < given[1] <= 9.95


def _held(port: int, count: int, address: str = "127.0.0.1") -> list[socket.socket]:
    return [socket.create_connection((address, port), timeout=5) for _ in range(count)]


def _answers(port: int, source: str) -> bool:
    connection = http.client.HTTPConnection(
        "127.0.0.1", port, timeout=5, source_address=(source, 0)
    )
    try:
        connection.request("GET", protocol.STATUS_PATH)
        return connection.getresponse().status == 200
    except OSError:
        return False
    finally:
        connection.close()


def test_one_address_leaves_connections_for_the_others(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server, "_peer", lambda address: address[0])
    monkeypatch.setattr(server, "_MAX_FROM_ONE", 3)
    started = server.Server(0, server.Worker(job_seconds=60))
    threading.Thread(target=started.serve_forever, daemon=True).start()
    held: list[socket.socket] = []
    try:
        held = _held(started.server_port, 3)
        assert not _answers(started.server_port, "127.0.0.1")
        assert _answers(started.server_port, "127.0.0.2")
        for one in held:
            one.close()
        end = time.monotonic() + 5
        while started._open and time.monotonic() < end:
            time.sleep(0.01)
        assert _answers(started.server_port, "127.0.0.1")
    finally:
        for one in held:
            one.close()
        started.shutdown()
        started.server_close()


@pytest.mark.parametrize(
    ("address", "peer"),
    [
        (("127.0.0.1", 5), server._HERE),
        (("127.9.8.7", 5), server._HERE),
        (("::ffff:127.0.0.2", 5, 0, 0), server._HERE),
        (("::1", 5, 0, 0), server._HERE),
        (("192.0.2.7", 5), "192.0.2.7"),
        (("::ffff:192.0.2.7", 5, 0, 0), "192.0.2.7"),
        (("2001:db8::7", 5, 0, 0), "2001:db8::7"),
    ],
)
def test_every_address_of_the_container_counts_as_one(address: Any, peer: str) -> None:
    assert server._peer(address) == peer
    assert server._MAX_FROM_HERE < server._MAX_FROM_ONE < server._MAX_CONNECTIONS


def test_an_address_that_cannot_be_tried_counts_as_the_containers_own(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def full(*_a: Any, **_k: Any) -> Any:
        raise OSError(errno.EMFILE, "too many open files")

    monkeypatch.setattr("integrations.build_worker.server.socket.socket", full)
    assert server._peer(("192.0.2.7", 5)) == server._HERE


def test_a_connection_is_counted_for_one_peer_until_it_closes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    names = iter(["first", "second", "third"])
    monkeypatch.setattr(server, "_peer", lambda _address: next(names))
    started = server.Server(0, server.Worker(job_seconds=60))
    threading.Thread(target=started.serve_forever, daemon=True).start()
    try:
        assert _answers(started.server_port, "127.0.0.1")
        end = time.monotonic() + 5
        while started._open and time.monotonic() < end:
            time.sleep(0.01)
        assert started._open == {} and started._counted == {}
        assert next(names) == "second"
    finally:
        started.shutdown()
        started.server_close()


def test_the_worker_names_the_size_of_an_sbom_it_does_not_send(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "sbom.json").write_bytes(b"{}" * 10)
    monkeypatch.setattr(protocol, "MAX_SBOM_BYTES", 19)
    worker = server.Worker(job_seconds=60)
    with pytest.raises(protocol.ProtocolError, match="20 bytes and the limit is 19: register"):
        worker._send_sbom(SimpleNamespace(), tmp_path, tmp_path / "sbom.json")  # type: ignore[arg-type]


@pytest.mark.parametrize("reason", [["failed"], {"failed": 1}, 1, None])
def test_an_outcome_that_is_not_a_text_is_not_passed_on(reason: Any) -> None:
    line = json.dumps({"event": "outcome", "reason": reason}).encode()
    assert server._event_frame(line) is None


def test_a_thread_that_ends_while_it_is_read_is_left_out(monkeypatch: pytest.MonkeyPatch) -> None:
    before = server._settings()
    listed = os.listdir
    monkeypatch.setattr(os, "listdir", lambda path: [*listed(path), "4194305"])
    assert server._settings() == before


def test_go_verdicts_are_read_and_the_whole_source_is_sent(fake: _Fake, tmp_path: Path) -> None:
    module = tmp_path / "source" / "service"
    module.mkdir(parents=True)
    fake.answers = [
        F(
            b"V",
            {
                "analysed": True,
                "verdicts": {"cve-2023-1": True, "GO-1": "yes"},
                "reason": "partial",
                "left_out": ["cve-2023-2"],
            },
        )
        + protocol.frame(b"Z")
    ]
    found = client.analyse_go_module(
        scan_id=str(uuid.uuid4()),
        source_dir=tmp_path / "source",
        module_dir=module,
        wait_seconds=1,
    )
    assert found.analysed and found.verdicts == {"CVE-2023-1": True}
    assert (found.reason, found.left_out) == ("partial", frozenset({"CVE-2023-2"}))
    assert fake.jobs[0]["project_root"] == "service"


# ---------------------------------------------------------------------------
# Where the tools run
# ---------------------------------------------------------------------------


def test_only_the_build_worker_starts_tools_on_the_source() -> None:
    """The scan worker has the portal's secrets, so the tools that run a
    project's code are started from the build worker's job and nowhere else."""
    import ast

    root = Path(client.__file__).parents[2]
    starts = {"run_cdxgen", "run_govulncheck", "prepare_for_cdxgen", "InProcessExecutor"}
    found: dict[str, set[str]] = {}
    for folder in ("tasks", "integrations", "services", "api", "core"):
        for path in (root / folder).rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Call):
                    called = getattr(node.func, "id", getattr(node.func, "attr", ""))
                    if called in starts:
                        found.setdefault(str(path.relative_to(root)), set()).add(called)
    assert found == {
        "integrations/build_worker/job.py": {
            "run_govulncheck",
            "prepare_for_cdxgen",
            "InProcessExecutor",
        },
        # The executor the job uses, and the two places that use it for the
        # mock backend only (test_base_and_factory.py).
        "integrations/scan_executor/inprocess.py": {"run_cdxgen"},
        "integrations/scan_executor/factory.py": {"InProcessExecutor"},
        "integrations/scan_executor/local_docker.py": {"InProcessExecutor"},
    }


def test_the_job_says_why_an_analysis_is_not_complete(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from integrations.build_worker import job as build_job
    from integrations.govulncheck import ReachabilityResult

    said: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(build_job, "refuse_build_with_docker_access", lambda _what: None)
    monkeypatch.setattr(build_job, "_say", lambda event, **values: said.append((event, values)))
    monkeypatch.setattr(
        build_job,
        "run_govulncheck",
        lambda *, module_dir: ReachabilityResult(
            verdicts={"CVE-1": True},
            analysed=module_dir == tmp_path,
            reason="partial",
            left_out=frozenset({"CVE-3", "CVE-2"}),
        ),
    )
    build_job._govulncheck({"project_root": str(tmp_path)})
    assert said == [
        (
            "verdicts",
            {
                "analysed": True,
                "verdicts": {"CVE-1": True},
                "reason": "partial",
                "left_out": ["CVE-2", "CVE-3"],
            },
        )
    ]
