# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Commit-pinned checkout with real git (DevSecOps stage 4, unit 4-06).

Same approach as ``test_git_fetch_against_a_real_repo.py``: a bare repository
on disk is the remote, and ``run_git_fetch_commands`` runs real git against
it. What this file pins:

  - a requested commit is checked out exactly, even when the ref says
    something else, and the commit is recorded as ``pinned``;
  - a requested commit that cannot be fetched fails the scan and never falls
    back to the default branch (the fallback recorder and the default-branch
    clone are both asserted untouched);
  - a HEAD that differs from the requested commit fails the scan;
  - a scan without a requested commit behaves as before and only records the
    commit it checked out, with the source that says how it got there.
"""

from __future__ import annotations

import subprocess
import uuid
from pathlib import Path
from typing import Any

import pytest

pytestmark = pytest.mark.integration

_GIT_ENV = {
    "GIT_AUTHOR_NAME": "BomLens Portal test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "BomLens Portal test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_SYSTEM": "/dev/null",
    "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
}


def _git(*args: str, cwd: Path) -> str:
    result = subprocess.run(
        ["git", *args], cwd=cwd, env=_GIT_ENV, capture_output=True, text=True, check=True
    )
    return result.stdout.strip()


class _Remote:
    def __init__(self, path: Path, shas: dict[str, str]) -> None:
        self.path = path
        self.shas = shas


@pytest.fixture
def remote(tmp_path: Path) -> _Remote:
    """``main`` has three commits; ``old`` is the first, ``main`` the last."""
    work = tmp_path / "work"
    work.mkdir()
    _git("init", "-b", "main", ".", cwd=work)
    shas: dict[str, str] = {}
    for label in ("old", "middle", "main"):
        (work / "which.txt").write_text(f"{label}\n", encoding="utf-8")
        _git("add", "which.txt", cwd=work)
        _git("commit", "-m", label, cwd=work)
        shas[label] = _git("rev-parse", "HEAD", cwd=work)
    bare = tmp_path / "remote.git"
    _git("clone", "--bare", str(work), str(bare), cwd=tmp_path)
    _git("symbolic-ref", "HEAD", "refs/heads/main", cwd=bare)
    return _Remote(bare, shas)


@pytest.fixture
def recorded(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[dict[str, Any]]]:
    """Capture what the fetch writes to the scan row, and the fallback path.

    The DB is not what this file is about (the task test covers the write);
    the calls and their arguments are.
    """
    from tasks import scan_source

    calls: dict[str, list[dict[str, Any]]] = {"sha": [], "fallback": [], "default_clone": []}

    def _sha(**kwargs: Any) -> None:
        calls["sha"].append(kwargs)

    def _fallback(**kwargs: Any) -> None:
        calls["fallback"].append(kwargs)

    real_clone = scan_source._clone_default_branch

    def _default_clone(**kwargs: Any) -> Path:
        calls["default_clone"].append(kwargs)
        return real_clone(**kwargs)

    monkeypatch.setattr(scan_source, "_record_scanned_sha", _sha)
    monkeypatch.setattr(scan_source, "_record_ref_fallback", _fallback)
    monkeypatch.setattr(scan_source, "_clone_default_branch", _default_clone)
    return calls


def _run(remote: _Remote, tmp_path: Path, *, ref: str | None, pinned_sha: str | None) -> Path:
    from tasks import scan_source

    source_dir = tmp_path / "source"
    source_dir.mkdir(exist_ok=True)
    target = source_dir / "repo"
    commands = scan_source.build_git_fetch_commands(
        clone_url=str(remote.path),
        target=target,
        ref=ref,
        resolve_option=None,
        pinned_sha=pinned_sha,
    )
    return scan_source.run_git_fetch_commands(
        commands,
        scan_uuid=uuid.uuid4(),
        clone_url=str(remote.path),
        target=target,
        ref=ref,
        resolve_option=None,
        credential=None,
        source_dir=source_dir,
        pinned_sha=pinned_sha,
    )


def _checked_out(source_dir: Path) -> str:
    return (source_dir / "repo" / "which.txt").read_text(encoding="utf-8").strip()


def test_pinned_commit_is_checked_out_exactly_and_recorded(
    remote: _Remote, tmp_path: Path, recorded: dict[str, list[dict[str, Any]]]
) -> None:
    """The ref names ``main``; the pin names an older commit; the pin wins."""
    sha = remote.shas["old"]
    source_dir = _run(remote, tmp_path, ref="refs/heads/main", pinned_sha=sha)
    assert _checked_out(source_dir) == "old"
    assert [(c["scanned_sha"], c["sha_source"], c["required"]) for c in recorded["sha"]] == [
        (sha, "pinned", True)
    ]
    assert recorded["fallback"] == []
    assert recorded["default_clone"] == []


def test_unfetchable_commit_fails_without_falling_back(
    remote: _Remote, tmp_path: Path, recorded: dict[str, list[dict[str, Any]]]
) -> None:
    """A commit the remote does not have ends the scan. The ref is valid and
    the default branch is there: either would be a working fallback, and
    neither may be used."""
    from tasks.scan_source import _FetchAborted

    missing = "1" * 40
    with pytest.raises(_FetchAborted) as caught:
        _run(remote, tmp_path, ref="refs/heads/main", pinned_sha=missing)
    message = str(caught.value)
    assert f"the requested commit {missing} could not be fetched" in message
    assert "not our ref" in message
    assert recorded["fallback"] == []
    assert recorded["default_clone"] == []
    assert recorded["sha"] == []
    assert not (tmp_path / "source" / "repo" / "which.txt").exists()


def test_head_that_differs_from_the_pin_fails_the_scan(
    remote: _Remote,
    tmp_path: Path,
    recorded: dict[str, list[dict[str, Any]]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If git ever leaves a different commit checked out, the scan stops
    there rather than scanning it under the requested commit's name."""
    from tasks import scan_source

    sha = remote.shas["old"]
    other = remote.shas["main"]
    monkeypatch.setattr(scan_source, "read_checked_out_sha", lambda _target: other)
    with pytest.raises(scan_source._FetchAborted) as caught:
        _run(remote, tmp_path, ref=None, pinned_sha=sha)
    assert str(caught.value) == (
        f"the checked-out commit {other} is not the requested commit {sha}"
    )
    assert recorded["sha"] == []


def test_unreadable_head_fails_a_pinned_scan(
    remote: _Remote,
    tmp_path: Path,
    recorded: dict[str, list[dict[str, Any]]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tasks import scan_source

    sha = remote.shas["old"]
    monkeypatch.setattr(scan_source, "read_checked_out_sha", lambda _target: None)
    with pytest.raises(scan_source._FetchAborted, match="checked-out commit unknown"):
        _run(remote, tmp_path, ref=None, pinned_sha=sha)
    assert recorded["sha"] == []


def test_unreadable_head_leaves_an_unpinned_scan_running(
    remote: _Remote,
    tmp_path: Path,
    recorded: dict[str, list[dict[str, Any]]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without a pin, not knowing the commit is not a reason to fail: the
    scan behaves as before unit 4-06 and simply records nothing."""
    from tasks import scan_source

    monkeypatch.setattr(scan_source, "read_checked_out_sha", lambda _target: None)
    source_dir = _run(remote, tmp_path, ref=None, pinned_sha=None)
    assert _checked_out(source_dir) == "main"
    assert recorded["sha"] == []


@pytest.mark.parametrize(
    ("ref", "expected_source", "expected_tree"),
    [
        (None, "default_branch", "main"),
        ("refs/heads/main", "ref_head", "main"),
        ("refs/heads/gone", "ref_fallback", "main"),
    ],
)
def test_unpinned_scans_behave_as_before_and_record_the_commit(
    remote: _Remote,
    tmp_path: Path,
    recorded: dict[str, list[dict[str, Any]]],
    ref: str | None,
    expected_source: str,
    expected_tree: str,
) -> None:
    """Golden for old calls: the same tree as before, the same fallback as
    before, and one extra fact recorded: which commit that was."""
    source_dir = _run(remote, tmp_path, ref=ref, pinned_sha=None)
    assert _checked_out(source_dir) == expected_tree
    assert [(c["scanned_sha"], c["sha_source"], c["required"]) for c in recorded["sha"]] == [
        (remote.shas["main"], expected_source, False)
    ]
    assert len(recorded["fallback"]) == (1 if expected_source == "ref_fallback" else 0)
    assert len(recorded["default_clone"]) == (1 if expected_source == "ref_fallback" else 0)


def test_read_checked_out_sha_reads_the_real_head(remote: _Remote, tmp_path: Path) -> None:
    from tasks.scan_source import read_checked_out_sha

    work = tmp_path / "clone"
    _git("clone", "-q", str(remote.path), str(work), cwd=tmp_path)
    assert read_checked_out_sha(work) == remote.shas["main"]
    assert read_checked_out_sha(tmp_path / "not-a-repo") is None
