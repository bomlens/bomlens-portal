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
from types import ModuleType

import pytest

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
