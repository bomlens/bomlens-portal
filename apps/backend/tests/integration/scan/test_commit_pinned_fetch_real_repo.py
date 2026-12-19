# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Commit-pinned checkout with real git (DevSecOps stage 4, unit 4-06).

Same approach as ``test_git_fetch_against_a_real_repo.py``: a bare repository
on disk is the remote, and ``fetch_pinned_commit`` (or, without a pin,
``run_git_fetch_commands``) runs real git against it. What this file pins:

  - a requested commit is checked out exactly when it is on the stated ref,
    however far back, and the commit is recorded as ``pinned``;
  - a commit that is not on the stated ref (a fork's or another branch's)
    fails the scan, as does a stated ref that will not fetch;
  - a pull request's merge ref is checked as its head ref;
  - the search is bounded by ``COMMIT_PINNED_SCAN_MAX_ANCESTRY_COMMITS`` and
    fetches commit objects only, leaving no partial-clone config behind;
  - the ref tip the commit was checked against is recorded with it;
  - a 64-digit commit is fetched into a SHA-256 repository;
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


def _commit(work: Path, label: str) -> str:
    (work / "which.txt").write_text(f"{label}\n", encoding="utf-8")
    _git("add", "which.txt", cwd=work)
    _git("commit", "-q", "-m", label, cwd=work)
    return _git("rev-parse", "HEAD", cwd=work)


def _make_remote(tmp_path: Path, *, object_format: str | None = None) -> _Remote:
    """``main``: ``old``, ``middle``, ``main``. ``fork`` branches off
    ``middle`` with one commit that ``main`` does not have, the shape a fork's
    commit has (GitHub serves a fork's commits from the parent repository by
    id). ``refs/pull/7/head`` points at the fork commit and there is no merge
    ref, as when the request has conflicts."""
    work = tmp_path / "work"
    work.mkdir()
    fmt = [f"--object-format={object_format}"] if object_format else []
    _git("init", "-q", *fmt, "-b", "main", ".", cwd=work)
    shas = {label: _commit(work, label) for label in ("old", "middle", "main")}
    _git("checkout", "-q", "-b", "fork", shas["middle"], cwd=work)
    shas["fork"] = _commit(work, "fork")
    _git("checkout", "-q", "main", cwd=work)
    bare = tmp_path / "remote.git"
    _git("clone", "-q", "--bare", str(work), str(bare), cwd=tmp_path)
    _git("symbolic-ref", "HEAD", "refs/heads/main", cwd=bare)
    _git("update-ref", "refs/pull/7/head", shas["fork"], cwd=bare)
    return _Remote(bare, shas)


@pytest.fixture
def remote(tmp_path: Path) -> _Remote:
    return _make_remote(tmp_path)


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
    if pinned_sha is not None:
        stated_ref = scan_source.pinned_ref_to_check({"ref": ref})
        assert stated_ref is not None
        return scan_source.fetch_pinned_commit(
            scan_uuid=uuid.uuid4(),
            clone_url=str(remote.path),
            target=target,
            stated_ref=stated_ref,
            resolve_option=None,
            credential=None,
            source_dir=source_dir,
            pinned_sha=pinned_sha,
        )
    commands = scan_source.build_git_fetch_commands(
        clone_url=str(remote.path), target=target, ref=ref, resolve_option=None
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
    )


def _checked_out(source_dir: Path) -> str:
    return (source_dir / "repo" / "which.txt").read_text(encoding="utf-8").strip()


def test_pinned_commit_is_checked_out_exactly_and_recorded(
    remote: _Remote, tmp_path: Path, recorded: dict[str, list[dict[str, Any]]]
) -> None:
    """The ref names ``main``; the pin names an older commit on it; the pin
    is what is checked out."""
    sha = remote.shas["old"]
    source_dir = _run(remote, tmp_path, ref="refs/heads/main", pinned_sha=sha)
    assert _checked_out(source_dir) == "old"
    assert [
        (c["scanned_sha"], c["sha_source"], c["required"], c["ref_tip_sha"])
        for c in recorded["sha"]
    ] == [(sha, "pinned", True, remote.shas["main"])]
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


@pytest.mark.parametrize("ref", ["refs/heads/main", None])
def test_a_commit_that_is_not_on_the_stated_ref_fails(
    remote: _Remote,
    tmp_path: Path,
    recorded: dict[str, list[dict[str, Any]]],
    ref: str | None,
) -> None:
    """The fork commit fetches (the remote serves it by id) but ``main`` (or
    the default branch, with no ref) does not contain it. Nothing is checked
    out or recorded, and nothing falls back."""
    from tasks.scan_source import _FetchAborted

    sha = remote.shas["fork"]
    with pytest.raises(_FetchAborted) as caught:
        _run(remote, tmp_path, ref=ref, pinned_sha=sha)
    stated = ref or "HEAD"
    assert str(caught.value) == (
        f"the requested commit {sha} is not on {stated} (its tip is {remote.shas['main']})"
    )
    assert recorded == {"sha": [], "fallback": [], "default_clone": []}
    assert not (tmp_path / "source" / "repo" / "which.txt").exists()


def test_a_commit_far_behind_the_tip_is_found_by_fetching_deeper(
    tmp_path: Path, recorded: dict[str, list[dict[str, Any]]]
) -> None:
    """70 commits behind ``main``: past the first deepening step (64), so the
    check needs the second one."""
    remote = _make_remote(tmp_path)
    work = tmp_path / "work"
    for index in range(70):
        _commit(work, f"later-{index}")
    _git("push", "-q", str(remote.path), "main", cwd=work)
    sha = remote.shas["main"]
    source_dir = _run(remote, tmp_path, ref="refs/heads/main", pinned_sha=sha)
    assert _checked_out(source_dir) == "main"
    assert [(c["scanned_sha"], c["sha_source"]) for c in recorded["sha"]] == [(sha, "pinned")]


def _push_later_commits(remote: _Remote, tmp_path: Path, count: int) -> str:
    work = tmp_path / "work"
    for index in range(count):
        _commit(work, f"later-{index}")
    _git("push", "-q", str(remote.path), "main", cwd=work)
    return _git("rev-parse", "HEAD", cwd=work)


@pytest.mark.parametrize(("limit", "found"), [("50", False), ("71", True)])
def test_the_search_stops_at_the_configured_number_of_commits(
    tmp_path: Path,
    recorded: dict[str, list[dict[str, Any]]],
    monkeypatch: pytest.MonkeyPatch,
    limit: str,
    found: bool,
) -> None:
    """The pinned commit is 70 commits behind ``main``'s tip: a bound of 50
    fails with the bound in the message (not "is not on", which would claim
    the ref was searched to its root), and a bound of 71 reaches it."""
    from tasks.scan_source import _FetchAborted

    monkeypatch.setenv("COMMIT_PINNED_SCAN_MAX_ANCESTRY_COMMITS", limit)
    remote = _make_remote(tmp_path)
    tip = _push_later_commits(remote, tmp_path, 70)
    sha = remote.shas["main"]
    if found:
        source_dir = _run(remote, tmp_path, ref="refs/heads/main", pinned_sha=sha)
        assert _checked_out(source_dir) == "main"
        assert [c["ref_tip_sha"] for c in recorded["sha"]] == [tip]
        return
    with pytest.raises(_FetchAborted) as caught:
        _run(remote, tmp_path, ref="refs/heads/main", pinned_sha=sha)
    assert str(caught.value) == (
        f"the requested commit {sha} is not within 50 commits of refs/heads/main"
        f" (its tip is {tip})"
    )
    assert recorded == {"sha": [], "fallback": [], "default_clone": []}


@pytest.mark.parametrize("allow_filter", [True, False])
def test_the_history_is_fetched_as_commits_only_and_left_without_a_promisor(
    remote: _Remote, tmp_path: Path, allow_filter: bool
) -> None:
    """With a server that accepts ``--filter=tree:0`` only commits arrive (the
    tree of an old commit is missing); with one that ignores it the search
    still works. Either way no promisor config is left, so git never fetches
    a missing object later on its own, without the address pin."""
    from tasks.scan_source import find_on_ref

    _git("config", "uploadpack.allowFilter", "true" if allow_filter else "false", cwd=remote.path)
    probe = tmp_path / "probe.git"
    tip = find_on_ref(
        probe=probe,
        clone_url=f"file://{remote.path}",
        stated_ref="refs/heads/main",
        resolve_option=None,
        credential=None,
        pinned_sha=remote.shas["old"],
    )
    assert tip == remote.shas["main"]
    tree = subprocess.run(
        ["git", "-C", str(probe), "cat-file", "-e", f"{remote.shas['old']}^{{tree}}"],
        env=_GIT_ENV,
        capture_output=True,
        check=False,
    )
    assert (tree.returncode != 0) is allow_filter
    config = _git("config", "--list", "--local", cwd=probe)
    assert "promisor" not in config
    assert "partialclonefilter" not in config


def test_the_history_repository_is_removed_after_the_check(
    remote: _Remote, tmp_path: Path, recorded: dict[str, list[dict[str, Any]]]
) -> None:
    """It holds the clone URL in its config; only the scan tree stays."""
    _run(remote, tmp_path, ref="refs/heads/main", pinned_sha=remote.shas["old"])
    assert sorted(p.name for p in tmp_path.iterdir()) == ["remote.git", "source", "work"]


def test_a_pull_requests_merge_ref_is_checked_as_its_head_ref(
    remote: _Remote, tmp_path: Path, recorded: dict[str, list[dict[str, Any]]]
) -> None:
    """The remote has ``refs/pull/7/head`` and no merge ref; the pinned head
    commit passes because the head ref is what it is checked against."""
    sha = remote.shas["fork"]
    source_dir = _run(remote, tmp_path, ref="refs/pull/7/merge", pinned_sha=sha)
    assert _checked_out(source_dir) == "fork"
    assert [(c["scanned_sha"], c["sha_source"]) for c in recorded["sha"]] == [(sha, "pinned")]


def test_a_stated_ref_that_will_not_fetch_fails_without_falling_back(
    remote: _Remote, tmp_path: Path, recorded: dict[str, list[dict[str, Any]]]
) -> None:
    from tasks.scan_source import _FetchAborted

    with pytest.raises(_FetchAborted, match="the stated ref refs/heads/gone could not be fetched"):
        _run(remote, tmp_path, ref="refs/heads/gone", pinned_sha=remote.shas["old"])
    assert recorded == {"sha": [], "fallback": [], "default_clone": []}


def _git_supports_sha256(tmp_path: Path) -> bool:
    probe = tmp_path / "sha256-probe"
    completed = subprocess.run(
        ["git", "init", "-q", "--object-format=sha256", str(probe)],
        env=_GIT_ENV,
        capture_output=True,
        check=False,
    )
    return completed.returncode == 0


def test_a_sha256_commit_is_fetched_into_a_sha256_repository(
    tmp_path: Path, recorded: dict[str, list[dict[str, Any]]]
) -> None:
    if not _git_supports_sha256(tmp_path):
        pytest.skip("the installed git cannot create a SHA-256 repository")
    remote = _make_remote(tmp_path, object_format="sha256")
    sha = remote.shas["old"]
    assert len(sha) == 64
    source_dir = _run(remote, tmp_path, ref="refs/heads/main", pinned_sha=sha)
    assert _checked_out(source_dir) == "old"
    assert [(c["scanned_sha"], c["sha_source"]) for c in recorded["sha"]] == [(sha, "pinned")]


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
