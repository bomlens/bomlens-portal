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
  - GitLab's merged result commit, which is on no branch, is accepted only as
    the merge request's own current merge or train ref;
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


def _run(
    remote: _Remote,
    tmp_path: Path,
    *,
    ref: str | None,
    pinned_sha: str | None,
    merge_request_iid: object = None,
    on_gitlab: bool = True,
    event: object = "merged_result",
) -> Path:
    from tasks import scan_source

    source_dir = tmp_path / "source"
    source_dir.mkdir(exist_ok=True)
    target = source_dir / "repo"
    if pinned_sha is not None:
        metadata = {
            "ref": ref,
            "merge_request_iid": merge_request_iid,
            "merge_request_event_type": event,
        }
        stated_ref = scan_source.pinned_ref_to_check(metadata)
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
            merge_request=scan_source.merge_request_of(metadata),
            merged_result_declared=scan_source.declares_merged_result(metadata),
            on_gitlab=on_gitlab,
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
        fetched_ref="refs/heads/main",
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


@pytest.mark.parametrize("moment", ["before the history", "between two steps"])
@pytest.mark.parametrize("pinned", ["old", "fork"])
def test_a_name_that_becomes_another_ref_during_the_check_ends_the_scan(
    remote: _Remote,
    tmp_path: Path,
    recorded: dict[str, list[dict[str, Any]]],
    monkeypatch: pytest.MonkeyPatch,
    moment: str,
    pinned: str,
) -> None:
    """A branch goes away and a tag has its name, with the commit on it."""
    from tasks import scan_source

    _git("update-ref", "refs/heads/release", remote.shas["main"], cwd=remote.path)
    monkeypatch.setattr(scan_source, "ancestry_depths", lambda _limit: [2, 50])
    real, fetches = scan_source._deepen_probe, []

    def deepen(**kwargs: Any) -> None:
        fetches.append(kwargs["depth"])
        if len(fetches) == (1 if moment == "before the history" else 2):
            _git("update-ref", "-d", "refs/heads/release", cwd=remote.path)
            _git("update-ref", "refs/tags/release", remote.shas[pinned], cwd=remote.path)
        real(**kwargs)

    monkeypatch.setattr(scan_source, "_deepen_probe", deepen)
    with pytest.raises(scan_source._FetchAborted) as caught:
        _run(remote, tmp_path, ref="release", pinned_sha=remote.shas[pinned])
    assert str(caught.value) == (
        "the stated ref release was refs/heads/release at first and refs/tags/release"
        " when its history was read; start the scan again"
    )
    assert recorded == {"sha": [], "fallback": [], "default_clone": []}
    assert not (tmp_path / "source" / "ref-history.git").exists()


@pytest.mark.parametrize(
    "ref", ["main", "heads/main", "refs/heads/main", "v1", "refs/tags/v1", "pull/7/head"]
)
def test_the_same_ref_is_named_alike_in_both_fetches(
    remote: _Remote, tmp_path: Path, recorded: dict[str, list[dict[str, Any]]], ref: str
) -> None:
    """The history is read in a bare repository, which keeps the name elsewhere."""
    _git("update-ref", "refs/tags/v1", remote.shas["main"], cwd=remote.path)
    pinned = remote.shas["middle" if "pull" in ref else "old"]
    _run(remote, tmp_path, ref=ref, pinned_sha=pinned)
    full = {"main": "refs/heads/main", "heads/main": "refs/heads/main", "v1": "refs/tags/v1"}
    expected = full.get(ref, "refs/pull/7/head" if "pull" in ref else ref)
    assert [(c["scanned_sha"], c["fetched_ref"]) for c in recorded["sha"]] == [(pinned, expected)]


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


# ---------------------------------------------------------------------------
# GitLab merged results pipelines and merge trains
# ---------------------------------------------------------------------------


@pytest.fixture
def gitlab(remote: _Remote, tmp_path: Path) -> _Remote:
    """``remote`` with the refs GitLab keeps for merge requests. Request 7
    merges ``feature`` and request 8 ``other`` into ``main``. ``result-N`` is
    what GitLab made for request N and ``train-7`` its merge train commit.
    ``forged`` has the parents of ``result-7`` and other contents: anybody who
    can push can make it. Every commit can be fetched by id, on a ref or not."""
    work, bare, shas = tmp_path / "work", remote.path, remote.shas
    _git("config", "uploadpack.allowAnySHA1InWant", "true", cwd=bare)
    for name in ("feature", "other"):
        _git("checkout", "-q", "-B", name, shas["middle"], cwd=work)
        shas[f"{name}-old"] = _commit(work, f"{name}-old")
        shas[name] = _commit(work, name)

    def _merge(label: str, *parents: str) -> None:
        (work / "which.txt").write_text(f"{label}\n", encoding="utf-8")
        _git("add", "which.txt", cwd=work)
        tree = _git("write-tree", cwd=work)
        flags = [flag for parent in parents for flag in ("-p", shas[parent])]
        shas[label] = _git("commit-tree", tree, *flags, "-m", label, cwd=work)
        _git("push", "-q", str(bare), f"{shas[label]}:refs/keep/{label}", cwd=work)

    _merge("result-7", "main", "feature")
    _merge("train-7", "main", "feature")
    _merge("result-8", "main", "other")
    _merge("forged", "main", "feature")
    _merge("swapped", "feature", "main")
    _merge("three", "main", "feature", "other")
    _git("push", "-q", str(bare), "feature", "other", cwd=work)
    for number, name in ((7, "feature"), (8, "other")):
        merge_ref = f"refs/merge-requests/{number}/merge"
        _git("update-ref", f"refs/merge-requests/{number}/head", shas[name], cwd=bare)
        _git("update-ref", merge_ref, shas[f"result-{number}"], cwd=bare)
    _git("update-ref", "refs/merge-requests/7/train", shas["train-7"], cwd=bare)
    return remote


@pytest.mark.parametrize("label", ["result-7", "train-7"])
@pytest.mark.parametrize(
    ("ref", "iid"),
    [("feature", 7), ("feature", "7"), ("refs/merge-requests/7/merge", None)],
)
def test_a_merged_result_is_checked_out_and_never_the_branch_s_tip(
    gitlab: _Remote,
    tmp_path: Path,
    recorded: dict[str, list[dict[str, Any]]],
    label: str,
    ref: str,
    iid: object,
) -> None:
    """What the template sends: CI_COMMIT_REF_NAME is the source branch,
    CI_COMMIT_SHA the merged result, CI_MERGE_REQUEST_IID the request. The tip
    recorded is the branch's, so the scan is no current result of it."""
    sha = gitlab.shas[label]
    source_dir = _run(gitlab, tmp_path, ref=ref, pinned_sha=sha, merge_request_iid=iid)
    assert _checked_out(source_dir) == label
    assert [(c["scanned_sha"], c["sha_source"], c["ref_tip_sha"]) for c in recorded["sha"]] == [
        (sha, "pinned", gitlab.shas["feature"])
    ]
    assert not (tmp_path / "ref-history.git").exists()


_NOT_CURRENT = "is not the current merged result of merge request 7; start a new pipeline"


@pytest.mark.parametrize(
    ("label", "ref", "iid", "reason"),
    [
        # Commits with the right parents that GitLab did not make for 7.
        ("forged", "feature", 7, _NOT_CURRENT),
        ("swapped", "feature", 7, _NOT_CURRENT),
        ("three", "feature", 7, _NOT_CURRENT),
        ("fork", "feature", 7, _NOT_CURRENT),
        ("result-8", "feature", 7, _NOT_CURRENT),
        # A real merged result, filed under a ref its request is not on.
        ("result-8", "feature", 8, "is not on feature either"),
        ("result-7", "main", 7, "is not on main either"),
        ("result-7", None, 7, "is not on HEAD either"),
        ("result-7", "feature", 9, "the repository has no merge request 9"),
        # No usable number: the answer from before.
        ("result-7", "feature", None, ""),
        ("result-7", "feature", True, ""),
        ("result-7", "feature", "7/head x", ""),
        ("result-7", "feature", "-7", ""),
        ("result-7", "feature", "\u0667", ""),
        ("result-7", "feature", [7], ""),
        ("result-7", "refs/merge-requests/7/merge", 8, ""),
        ("result-7", "refs/pull/7/merge", None, ""),
    ],
)
def test_any_other_commit_or_ref_is_refused(
    gitlab: _Remote,
    tmp_path: Path,
    recorded: dict[str, list[dict[str, Any]]],
    label: str,
    ref: str | None,
    iid: object,
    reason: str,
) -> None:
    from tasks.scan_source import _FetchAborted

    with pytest.raises(_FetchAborted) as caught:
        _run(gitlab, tmp_path, ref=ref, pinned_sha=gitlab.shas[label], merge_request_iid=iid)
    message = str(caught.value)
    assert message.startswith(f"the requested commit {gitlab.shas[label]} is not on ")
    assert reason in message
    if not reason:
        assert message.endswith(")")
    assert recorded == {"sha": [], "fallback": [], "default_clone": []}
    assert not (tmp_path / "source" / "repo" / "which.txt").exists()
    assert not (tmp_path / "ref-history.git").exists()


@pytest.mark.parametrize("event", [None, "detached", "MERGED_RESULT", True, ["merged_result"]])
def test_a_merged_result_has_to_be_declared(
    gitlab: _Remote, tmp_path: Path, recorded: dict[str, list[dict[str, Any]]], event: object
) -> None:
    """The 0.31.0 template sends the merge request and asks for the gate by
    ref, which is another scan's answer. Its scan keeps failing."""
    from tasks.scan_source import _FetchAborted

    with pytest.raises(_FetchAborted, match="copy the GitLab template again") as caught:
        _run(
            gitlab,
            tmp_path,
            ref="feature",
            pinned_sha=gitlab.shas["result-7"],
            merge_request_iid=7,
            event=event,
        )
    assert " is not on feature (its tip is " in str(caught.value)
    assert recorded["sha"] == []


def test_a_merge_train_is_declared_too(
    gitlab: _Remote, tmp_path: Path, recorded: dict[str, list[dict[str, Any]]]
) -> None:
    sha = gitlab.shas["train-7"]
    _run(gitlab, tmp_path, ref="feature", pinned_sha=sha, merge_request_iid=7, event="merge_train")
    assert recorded["sha"][0]["scanned_sha"] == sha


def test_merge_request_refs_count_only_on_gitlab(
    gitlab: _Remote, tmp_path: Path, recorded: dict[str, list[dict[str, Any]]]
) -> None:
    """On another host whoever can push can write ``refs/merge-requests/``."""
    from tasks.scan_source import _FetchAborted

    with pytest.raises(_FetchAborted, match="does not know the repository's host as GitLab"):
        _run(
            gitlab,
            tmp_path,
            ref="feature",
            pinned_sha=gitlab.shas["result-7"],
            merge_request_iid=7,
            on_gitlab=False,
        )
    assert recorded["sha"] == []


def test_a_merge_ref_that_moved_on_asks_for_a_new_pipeline(
    gitlab: _Remote, tmp_path: Path, recorded: dict[str, list[dict[str, Any]]]
) -> None:
    from tasks.scan_source import _FetchAborted

    ref = "refs/merge-requests/7/merge"
    _git("update-ref", ref, gitlab.shas["forged"], cwd=gitlab.path)
    with pytest.raises(_FetchAborted, match=_NOT_CURRENT):
        _run(
            gitlab,
            tmp_path,
            ref="feature",
            pinned_sha=gitlab.shas["result-7"],
            merge_request_iid=7,
        )
    assert recorded["sha"] == []


def test_a_fork_s_merge_request_fails_on_its_branch(
    gitlab: _Remote, tmp_path: Path, recorded: dict[str, list[dict[str, Any]]]
) -> None:
    """The source branch of a fork's request is not in this repository."""
    from tasks.scan_source import _FetchAborted

    _git("update-ref", "-d", "refs/heads/feature", cwd=gitlab.path)
    with pytest.raises(_FetchAborted, match="the stated ref feature could not be fetched"):
        _run(
            gitlab,
            tmp_path,
            ref="feature",
            pinned_sha=gitlab.shas["result-7"],
            merge_request_iid=7,
        )
    assert recorded["sha"] == []


def test_a_look_alike_ref_is_not_the_merge_ref(
    gitlab: _Remote, tmp_path: Path, recorded: dict[str, list[dict[str, Any]]]
) -> None:
    """``git ls-remote`` matches the end of a name, and a branch may be called
    ``refs/merge-requests/7/merge``."""
    from tasks.scan_source import _FetchAborted

    sha = gitlab.shas["forged"]
    _git("update-ref", "refs/heads/refs/merge-requests/7/merge", sha, cwd=gitlab.path)
    _git("update-ref", "-d", "refs/merge-requests/7/merge", cwd=gitlab.path)
    with pytest.raises(_FetchAborted, match=_NOT_CURRENT):
        _run(gitlab, tmp_path, ref="feature", pinned_sha=sha, merge_request_iid=7)
    assert recorded["sha"] == []


def test_the_check_adds_one_request_to_the_repository(
    gitlab: _Remote,
    tmp_path: Path,
    recorded: dict[str, list[dict[str, Any]]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tasks import scan_source

    real, asked = scan_source.run_git, []

    def _record(cmd: list[str], **kwargs: Any) -> Any:
        asked.append((scan_source._git_step(cmd), kwargs["timeout"]))
        return real(cmd, **kwargs)

    monkeypatch.setattr(scan_source, "run_git", _record)
    _run(
        gitlab,
        tmp_path,
        ref="feature",
        pinned_sha=gitlab.shas["result-7"],
        merge_request_iid=7,
    )
    assert [(step, limit) for step, limit in asked if step == "ls-remote"] == [("ls-remote", 60)]
    asked.clear()
    # A commit of the branch never asks.
    target = tmp_path / "again"
    target.mkdir()
    _run(gitlab, target, ref="feature", pinned_sha=gitlab.shas["feature-old"], merge_request_iid=7)
    assert "ls-remote" not in [step for step, _ in asked]


def test_a_long_branch_is_still_recognised_by_its_tip(
    gitlab: _Remote,
    tmp_path: Path,
    recorded: dict[str, list[dict[str, Any]]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The search stops at the bound before the branch's root. The request's
    head is the branch's tip, which was fetched, so that is proof enough."""
    monkeypatch.setenv("COMMIT_PINNED_SCAN_MAX_ANCESTRY_COMMITS", "2")
    sha = gitlab.shas["result-7"]
    _run(gitlab, tmp_path, ref="feature", pinned_sha=sha, merge_request_iid=7)
    assert [c["scanned_sha"] for c in recorded["sha"]] == [sha]
