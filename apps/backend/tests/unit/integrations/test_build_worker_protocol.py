# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""worker-build: what a request must carry and what an answer may hold."""

from __future__ import annotations

import io
import os
import subprocess
import tarfile
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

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
    with pytest.raises(cdxgen.CdxgenFailed, match="more than 1 components"):
        client.BuildWorkerExecutor().generate_sbom(request_)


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
    with pytest.raises(client.BuildWorkerUnavailable):
        client.BuildWorkerExecutor().generate_sbom(request_)
    assert len(fake.answers) == 1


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
    with fake.worker.busy, pytest.raises(client.BuildWorkerBusy, match="--scale worker-build=N"):
        client.analyse_go_module(
            scan_id=str(uuid.uuid4()),
            source_dir=tmp_path / "source",
            module_dir=tmp_path / "source",
            wait_seconds=0.05,
        )
    assert fake.jobs == []


def test_a_worker_with_another_key_is_not_used(fake: _Fake, request_: SbomGenRequest) -> None:
    assert fake.worker.take_key(protocol.public_key_text(_OTHER))
    assert client.usable_workers() == 0
    with pytest.raises(client.BuildWorkerUnavailable, match="restart worker-build"):
        client.BuildWorkerExecutor().generate_sbom(request_)
    assert fake.jobs == []


def test_go_verdicts_are_read_and_the_whole_source_is_sent(fake: _Fake, tmp_path: Path) -> None:
    module = tmp_path / "source" / "service"
    module.mkdir(parents=True)
    fake.answers = [
        F(b"V", {"analysed": True, "verdicts": {"cve-2023-1": True, "GO-1": "yes"}})
        + protocol.frame(b"Z")
    ]
    found = client.analyse_go_module(
        scan_id=str(uuid.uuid4()),
        source_dir=tmp_path / "source",
        module_dir=module,
        wait_seconds=1,
    )
    assert found.analysed and found.verdicts == {"CVE-2023-1": True}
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
