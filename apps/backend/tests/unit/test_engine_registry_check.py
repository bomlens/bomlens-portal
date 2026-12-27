# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The parts of ``tests/e2e/engine-registry`` that decide its result.

The checks themselves run in golden-nightly and engine-kind. A search that
misses a form, or a repository that answers without a login, would leave them
green for the wrong reason.
"""

from __future__ import annotations

import base64
import gzip
import importlib.util
import io
import re
import subprocess
import sys
import tarfile
import threading
import urllib.error
import urllib.request
import uuid
import zipfile
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
import yaml

FOLDER = Path(__file__).resolve().parents[4] / "tests" / "e2e" / "engine-registry"
USER, PASSWORD = "scan-user", uuid.uuid4().hex


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, FOLDER / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


case = _load("registry_case")
server = _load("maven_server")
NEEDLES = case.forms(USER, PASSWORD)


@pytest.mark.parametrize("before", range(6))
@pytest.mark.parametrize("after", range(4))
def test_base64_is_found_wherever_the_password_starts(before: int, after: int) -> None:
    text = b"\xff" * before + PASSWORD.encode() + b"\xfe" * after
    assert list(case.find(base64.b64encode(text), NEEDLES))
    assert list(case.find(base64.urlsafe_b64encode(text), NEEDLES))


@pytest.mark.parametrize("between", ["\n", "\r\n", "\\n", "\n2026-01-01T00:00:00Z [x/stdout] "])
@pytest.mark.parametrize("before", range(0, 90, 7))
@pytest.mark.parametrize("width", [64, 76])
def test_base64_in_lines_is_found_wherever_a_line_ends(
    width: int, before: int, between: str
) -> None:
    text = base64.b64encode(b"\xff" * before + PASSWORD.encode() + b"\xfe" * 90).decode()
    lines = between.join(text[i : i + width] for i in range(0, len(text), width))
    assert list(case.find(lines.encode(), NEEDLES))


def test_the_other_forms_are_found_and_other_text_is_not() -> None:
    login = f"{USER}:{PASSWORD}"
    for text in (PASSWORD, base64.b64encode(login.encode()).decode(), PASSWORD.encode().hex()):
        assert list(case.find(f"x {text} y".encode(), NEEDLES)), text
    other = uuid.uuid4().hex
    assert not list(case.find(f"{USER}:{other}".encode(), NEEDLES))
    assert not list(case.find(base64.b64encode(f"{USER}:{other}".encode()), NEEDLES))


def test_archives_are_searched_inside_each_other() -> None:
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("deep/settings.xml", PASSWORD * 50)
    outer = io.BytesIO()
    with tarfile.open(fileobj=outer, mode="w") as archive:
        info = tarfile.TarInfo("kept.zip")
        info.size = len(inner.getvalue())
        archive.addfile(info, io.BytesIO(inner.getvalue()))
    data = gzip.compress(outer.getvalue())
    assert PASSWORD.encode() not in data
    assert any("settings.xml" in hit for hit in case.find(data, NEEDLES, "backup"))


def test_the_settings_differ_by_the_login_alone(tmp_path: Path) -> None:
    case.settings_files(tmp_path / "with", "http://r/", USER, PASSWORD)
    case.settings_files(tmp_path / "without", "http://r/", USER, None)
    for name in ("settings.xml", "gradle.properties"):
        given = (tmp_path / "with" / name).read_text()
        bare = (tmp_path / "without" / name).read_text()
        assert PASSWORD in given and PASSWORD not in bare
        assert "http://r/" in bare or name == "gradle.properties"


@pytest.fixture
def repository() -> Iterator[str]:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.handler(USER, PASSWORD))
    thread = threading.Thread(target=httpd.serve_forever)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}{server.PREFIX}"
    httpd.shutdown()
    thread.join()
    httpd.server_close()


def _get(url: str, login: str | None) -> tuple[int, bytes]:
    request = urllib.request.Request(url)  # noqa: S310
    if login:
        request.add_header("Authorization", "Basic " + base64.b64encode(login.encode()).decode())
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:  # noqa: S310
            return answer.status, answer.read()
    except urllib.error.HTTPError as error:
        return error.code, b""


def test_the_repository_gives_nothing_without_the_login(repository: str) -> None:
    for name, content in server.repository().items():
        assert _get(repository + name, None)[0] == 401
        assert _get(repository + name, f"{USER}:wrong")[0] == 401
        assert _get(repository + name, f"{USER}:{PASSWORD}") == (200, content)


def test_only_the_repositorys_own_pom_names_the_transitive_library(tmp_path: Path) -> None:
    assert (server.GROUP, server.TRANSITIVE) == (case.GROUP, case.TRANSITIVE)
    for kind, project in case.PROJECTS.items():
        project(tmp_path / kind, "http://r/")
        text = "".join(p.read_text() for p in (tmp_path / kind).rglob("*") if p.is_file())
        assert case.DIRECT in text and case.TRANSITIVE not in text


# --------------------------------------------------------------------------
# Signing without an entry in the public transparency log
# --------------------------------------------------------------------------

ROOT = FOLDER.parents[2]
OVERRIDE = "tests/e2e/engine-registry/compose.offline-signing.yml"


@pytest.fixture
def compose_check(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    monkeypatch.setenv("GOLDEN_API", "http://localhost")
    monkeypatch.setattr(sys, "path", list(sys.path))
    return _load("check_compose")


@pytest.mark.parametrize(
    ("said", "passes"),
    [
        ("False False\n127.0.0.1  rekor.sigstore.dev\n", True),
        ("True False\n127.0.0.1  rekor.sigstore.dev\n", False),
        ("False True\n127.0.0.1  rekor.sigstore.dev\n", False),
        ("False False\n203.0.113.9  rekor.sigstore.dev\n", False),
        ("False False\n", False),
        ("", False),
    ],
)
def test_nothing_is_scanned_when_a_signature_could_be_published(
    compose_check: ModuleType, monkeypatch: pytest.MonkeyPatch, said: str, passes: bool
) -> None:
    monkeypatch.setattr(compose_check, "output", lambda *_argv: said.encode())
    if passes:
        compose_check.require_offline_signing()
    else:
        with pytest.raises(SystemExit, match="could publish"):
            compose_check.require_offline_signing()


def test_every_workflow_step_with_a_signing_key_signs_offline() -> None:
    """A key in a workflow's stack would publish an entry on every run."""
    with_key = []
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        for job in (yaml.safe_load(path.read_text()).get("jobs") or {}).values():
            for step in job.get("steps") or []:
                if "COSIGN_KEY_PATH=" in step.get("run", "") or "COSIGN_KEY" in str(
                    step.get("env", "")
                ):
                    with_key.append(step["name"])
                    assert step["env"]["COMPOSE_FILE"].split(":")[-1] == OVERRIDE
    assert with_key == ["Repositories that need a login (real engine)"]
    worker = yaml.safe_load((ROOT / OVERRIDE).read_text())["services"]["worker-engine"]
    assert worker["environment"] == {"COSIGN_KEY_REKOR_UPLOAD_ENABLED": "false"}
    assert worker["extra_hosts"] == ["rekor.sigstore.dev:127.0.0.1"]


@pytest.mark.parametrize(
    ("ended", "logged", "passes"),
    [
        ("succeeded", False, True),
        ("succeeded", True, False),
        ("succeeded", None, False),
        # The value is written before the signature: without it, none was made.
        ("failed", None, True),
        ("failed", True, False),
    ],
)
@pytest.mark.parametrize("kind", ["maven", "go"])
def test_a_scan_without_the_login_and_the_go_scan_must_not_be_in_the_log(
    compose_check: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    kind: str,
    ended: str,
    logged: bool | None,
    passes: bool,
) -> None:
    metadata: dict[str, object] = {"scan_engine_run": {"registry_files": compose_check.ROLES}}
    if logged is not None:
        metadata["signature_public_log"] = logged

    class Watch:
        inspected: dict[str, bytes] = {}

        def __init__(self, *_args: object) -> None: ...

        def __enter__(self) -> Watch:
            return self

        def __exit__(self, *_exc: object) -> None: ...

    monkeypatch.setattr(compose_check, "Watch", Watch)
    monkeypatch.setattr(compose_check, "from_git", lambda *_a: "p")
    monkeypatch.setattr(compose_check, "output", lambda *_a: b"scan.log")
    monkeypatch.setattr(compose_check, "get", lambda *_a: (404, b""))
    monkeypatch.setattr(
        compose_check.golden, "_run_scan", lambda *_a: ("s", ended, {"metadata": metadata}, None)
    )
    said: list[tuple[bool, str]] = []
    monkeypatch.setattr(compose_check, "check", lambda ok, what: said.append((ok, what)))
    if kind == "go":
        compose_check.go_scan("t", tmp_path, tmp_path)
    else:
        compose_check.scan("t", kind, "http://r/", tmp_path, tmp_path, False, {})
    assert [ok for ok, what in said if "public log" in what] == [passes]


# --------------------------------------------------------------------------
# A Git repository for the scans that may have the login, and those that may not
# --------------------------------------------------------------------------


def test_the_branch_and_the_pull_request_hold_the_same_project(
    compose_check: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Then only where the code comes from can make the two scans differ."""
    from services.engine_login import withheld_reason
    from tasks.scan_source import read_fetched_ref

    served = tmp_path / "served"
    served.mkdir()
    monkeypatch.setenv("GIT_ROOT", str(served))
    monkeypatch.setenv("GIT_URL", "git://192.88.99.7:9418")
    bodies = []

    def answer(_method: str, _url: str, **kwargs: Any) -> tuple[int, bytes, None]:
        bodies.append(kwargs["json_body"])
        return 201, b'{"id": "p"}', None

    monkeypatch.setattr(compose_check.golden, "_req", answer)
    monkeypatch.setattr(compose_check.golden, "_team", lambda *_a: "t")
    case.maven_project(tmp_path / "project", "http://r/")
    assert compose_check.from_git("token", "registry-maven", tmp_path / "project") == "p"

    name = bodies[0]["git_url"].removeprefix("git://192.88.99.7:9418/")
    work = tmp_path / "work"
    subprocess.run(["git", "init", "-q", str(work)], check=True)
    trees, reasons = [], []
    for ref in (compose_check.BRANCH, compose_check.PULL_REQUEST):
        fetch = ["git", "-C", str(work), "fetch", "-q", "--depth", "1", f"file://{served / name}"]
        subprocess.run([*fetch, ref], check=True)
        shown = ["git", "-C", str(work), "ls-tree", "-r", "FETCH_HEAD"]
        trees.append(subprocess.run(shown, check=True, capture_output=True).stdout)
        metadata = {**compose_check.of_ref(ref)["metadata"], "fetched_ref": read_fetched_ref(work)}
        scan: Any = SimpleNamespace(
            scan_metadata=metadata, sha_source="ref_head", started_by_system=False
        )
        reasons.append(withheld_reason(scan))
    assert trees[0] == trees[1]
    assert b"pom.xml" in trees[0]
    assert reasons == [None, "change_request"]


def test_the_portal_clones_from_the_address_the_workflow_serves() -> None:
    from core.url_guard import validate_git_url

    workflow = (ROOT / ".github/workflows/golden-nightly.yml").read_text()
    url = re.search(r"GIT_URL=(\S+)", workflow)
    assert url is not None
    validate_git_url(f"{url.group(1)}/registry-maven.git")
    assert f"--listen={url.group(1).split('//')[1].split(':')[0]} " in workflow
