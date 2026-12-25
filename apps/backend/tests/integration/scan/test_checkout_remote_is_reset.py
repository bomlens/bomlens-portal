# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The checkout a scan works on does not hold the credential it was fetched with.

Real git against a real HTTP remote that asks for a login (``git http-backend``
behind a loopback server), for every way a scan gets its tree: the default
branch, a ref, a ref that is gone, and a pinned commit.
"""

from __future__ import annotations

import base64
import os
import subprocess
import threading
import uuid
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, urlsplit

import pytest

from tasks import scan_source

pytestmark = pytest.mark.integration

#: Characters that are percent-encoded in a URL, so both forms are searched for.
TOKEN = f"tok/{uuid.uuid4().hex}+="


def _git(*args: str, cwd: Path) -> str:
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        **{f"GIT_{who}_{what}": "t@example.invalid" for who in ("AUTHOR", "COMMITTER")
           for what in ("NAME", "EMAIL")},
    }
    done = subprocess.run(
        ["git", *args], cwd=cwd, env=env, capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


@pytest.fixture
def remote(tmp_path: Path) -> Iterator[tuple[str, dict[str, str]]]:
    """The URL of a repository that needs TOKEN, and its commits by name."""
    work = tmp_path / "work"
    work.mkdir()
    _git("init", "-b", "main", ".", cwd=work)
    commits = {}
    for name in ("old", "new"):
        (work / "which.txt").write_text(name)
        _git("add", ".", cwd=work)
        _git("commit", "-m", name, cwd=work)
        commits[name] = _git("rev-parse", "HEAD", cwd=work)
    root = tmp_path / "remotes"
    root.mkdir()
    _git("clone", "--bare", str(work), str(root / "app.git"), cwd=tmp_path)
    _git("config", "uploadpack.allowAnySHA1InWant", "true", cwd=root / "app.git")
    _git("config", "uploadpack.allowFilter", "true", cwd=root / "app.git")
    login = "Basic " + base64.b64encode(f"oauth2:{TOKEN}".encode()).decode()

    class Handler(BaseHTTPRequestHandler):
        def _serve(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if self.headers.get("Authorization") != login:
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="git"')
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            url = urlsplit(self.path)
            done = subprocess.run(
                ["git", "http-backend"],
                input=body,
                capture_output=True,
                check=False,
                env={
                    "PATH": os.environ["PATH"],
                    "GIT_PROJECT_ROOT": str(root),
                    "GIT_HTTP_EXPORT_ALL": "1",
                    "GIT_CONFIG_GLOBAL": "/dev/null",
                    "PATH_INFO": url.path,
                    "QUERY_STRING": url.query,
                    "REQUEST_METHOD": self.command,
                    "CONTENT_TYPE": self.headers.get("Content-Type", ""),
                    "CONTENT_LENGTH": str(len(body)),
                    "HTTP_CONTENT_ENCODING": self.headers.get("Content-Encoding", ""),
                    "GIT_PROTOCOL": self.headers.get("Git-Protocol", ""),
                    "REMOTE_USER": "oauth2",
                },
            )
            head, _, payload = done.stdout.partition(b"\r\n\r\n")
            self.send_response(200)
            for line in head.decode().splitlines():
                key, _, value = line.partition(": ")
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = do_POST = _serve  # noqa: N815

        def log_message(self, *_args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/app.git", commits
    server.shutdown()
    server.server_close()


def _with_login(url: str) -> str:
    return url.replace("http://", f"http://oauth2:{quote(TOKEN, safe='')}@")


def _fetch(url: str, source_dir: Path, *, ref: str | None, pinned: str | None) -> None:
    target = source_dir / "repo"
    if pinned is not None:
        scan_source.fetch_pinned_commit(
            scan_uuid=uuid.uuid4(), clone_url=url, target=target, stated_ref="main",
            resolve_option=None, credential=TOKEN, source_dir=source_dir, pinned_sha=pinned,
        )  # fmt: skip
        return
    commands = scan_source.build_git_fetch_commands(
        clone_url=url, target=target, ref=ref, resolve_option=None
    )
    scan_source.run_git_fetch_commands(
        commands, scan_uuid=uuid.uuid4(), clone_url=url, target=target, ref=ref,
        resolve_option=None, credential=TOKEN, source_dir=source_dir,
    )  # fmt: skip


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # Both write to the scan row, which is not what these tests are about.
    monkeypatch.setattr(scan_source, "_record_ref_fallback", lambda **_: None)
    monkeypatch.setattr(scan_source, "_record_scanned_sha", lambda **_: None)
    source_dir = tmp_path / "scan" / "source"
    source_dir.mkdir(parents=True)
    return source_dir


@pytest.mark.parametrize(
    ("ref", "pinned", "tree"),
    [
        (None, None, "new"),
        ("refs/heads/main", None, "new"),
        ("refs/pull/7/merge", None, "new"),  # gone: the default branch instead
        (None, "new", "new"),
        (None, "old", "old"),  # needs the ref's history
    ],
)
def test_nothing_in_the_workspace_holds_the_login(
    remote: tuple[str, dict[str, str]],
    workspace: Path,
    ref: str | None,
    pinned: str | None,
    tree: str,
) -> None:
    url, commits = remote
    _fetch(_with_login(url), workspace, ref=ref, pinned=commits[pinned] if pinned else None)

    assert (workspace / "repo" / "which.txt").read_text() == tree
    assert _git("remote", "get-url", "origin", cwd=workspace / "repo") == url
    files = [path for path in workspace.parent.rglob("*") if path.is_file()]
    assert workspace / "repo" / ".git" / "config" in files
    forms = (TOKEN.encode(), quote(TOKEN, safe="").encode())
    assert [p for p in files if any(form in p.read_bytes() for form in forms)] == []


@pytest.mark.parametrize("pinned", [None, "new"])
def test_a_checkout_that_keeps_the_login_fails_the_scan(
    remote: tuple[str, dict[str, str]],
    workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
    pinned: str | None,
) -> None:
    url, commits = remote
    run: Callable[..., scan_source.GitResult] = scan_source.run_git

    def without_reset(cmd: list[str], **kwargs: object) -> scan_source.GitResult:
        return scan_source.GitResult(0, "", "") if "set-url" in cmd else run(cmd, **kwargs)

    monkeypatch.setattr(scan_source, "run_git", without_reset)
    with pytest.raises(scan_source._FetchAborted, match="remote was not reset") as failed:
        _fetch(_with_login(url), workspace, ref=None, pinned=commits[pinned] if pinned else None)
    assert TOKEN not in str(failed.value)


@pytest.mark.parametrize(
    ("url", "clean"),
    [
        ("https://oauth2:t@git.example/a/b.git", "https://git.example/a/b.git"),
        ("https://t@git.example:8443/a", "https://git.example:8443/a"),
        ("HTTPS://u:p@git.example/a", "https://git.example/a"),
        ("https://git.example/a@b", "https://git.example/a@b"),
        ("ssh://git@git.example/a", "ssh://git@git.example/a"),
        ("/srv/a.git", "/srv/a.git"),
    ],
)
def test_only_an_http_login_is_taken_out_of_the_url(url: str, clean: str) -> None:
    assert scan_source._without_userinfo(url) == clean


@pytest.mark.parametrize(
    ("url", "credential", "clean"),
    [
        ("https://git@github.com/acme/app.git", None, "https://github.com/acme/app.git"),
        ("https://acme@dev.azure.com/acme/_git/app", None, "https://dev.azure.com/acme/_git/app"),
        ("https://jane@bitbucket.org/jane/app.git", None, "https://bitbucket.org/jane/app.git"),
        ("https://oauth2:app@github.com/acme/app.git", "app", "https://github.com/acme/app.git"),
        ("https://u:p%40ss@git.example/a", "p@ss", "https://git.example/a"),
    ],
)
def test_a_login_that_is_also_a_word_in_the_url_does_not_fail_the_scan(
    tmp_path: Path, url: str, credential: str | None, clean: str
) -> None:
    _git("init", ".", cwd=tmp_path)
    _git("remote", "add", "origin", url, cwd=tmp_path)
    scan_source.forget_remote_credential(tmp_path, clone_url=url, credential=credential)
    assert _git("remote", "get-url", "origin", cwd=tmp_path) == clean


@pytest.mark.parametrize("key", ["remote.origin.url", "remote.other.url"])
def test_a_second_copy_of_the_login_fails_the_scan(tmp_path: Path, key: str) -> None:
    url = "https://git:secret@git.example/git/app"
    _git("init", ".", cwd=tmp_path)
    _git("remote", "add", "origin", "https://git.example/git/app", cwd=tmp_path)
    _git("config", "--add", key, url, cwd=tmp_path)
    with pytest.raises(scan_source._FetchAborted, match="remote was not reset"):
        scan_source.forget_remote_credential(tmp_path, clone_url=url, credential="secret")


def test_history_that_cannot_be_removed_fails_the_scan(
    remote: tuple[str, dict[str, str]], workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    url, commits = remote
    monkeypatch.setattr("shutil.rmtree", lambda *_args, **_kwargs: None)
    with pytest.raises(scan_source._FetchAborted, match="could not be removed"):
        _fetch(_with_login(url), workspace, ref=None, pinned=commits["old"])
