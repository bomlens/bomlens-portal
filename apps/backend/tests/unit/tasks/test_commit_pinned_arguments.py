# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Commit-pinned scans: what may reach the git command line (unit 4-06).

A requested commit travels from an API request or a webhook payload to
``git fetch``. Three layers refuse anything that is not a full hex commit id:
the request schema, the ``ck_scans_requested_sha`` constraint, and the worker
(:func:`pinned_sha_to_fetch`). Each is asserted on its own here and in the
integration tests, so removing one is visible even while the others hold
(hardening rule 8).

Refs keep their existing rules (``git_ref_to_fetch``); the cases below that
look like options pin that none of them reaches git as an option.
"""

from __future__ import annotations

import subprocess
import traceback
import uuid
from pathlib import Path
from typing import Any

import pytest

from tasks import scan_source
from tasks.scan_source import (
    ancestry_depths,
    build_git_fetch_commands,
    build_pinned_fetch_commands,
    build_ref_deepen_command,
    git_ref_to_fetch,
    pinned_ref_to_check,
    pinned_sha_to_fetch,
    run_git,
)

TARGET = Path("/w/source/repo")
SHA1 = "0123456789abcdef0123456789abcdef01234567"
SHA256 = "0123456789abcdef" * 4

#: Values a caller might use to smuggle an option or a second revision into
#: git. None is a commit id.
_HOSTILE = [
    "--upload-pack=touch /tmp/pwned",
    "-c core.sshCommand=evil",
    "--output=/etc/passwd",
    "-" + "a" * 39,
    "a" * 39 + "-",
    "a" * 20 + " " + "a" * 19,
    "a" * 40 + " --upload-pack=x",
    "a" * 40 + "\n",
    "\n" + "a" * 40,
    "a" * 19 + ".." + "a" * 19,
    "main..feature",
    "HEAD~1",
    "HEAD",
    "refs/heads/main",
    "a" * 39,
    "a" * 41,
    "a" * 63,
    "g" * 40,
    "A" * 40,
    "",
]


@pytest.mark.parametrize("value", [SHA1, SHA256])
def test_full_lowercase_ids_are_fetched(value: str) -> None:
    assert pinned_sha_to_fetch(value) == value


@pytest.mark.parametrize("value", _HOSTILE)
def test_worker_refuses_anything_but_a_full_lowercase_id(value: str) -> None:
    """The worker reads the value from the row and checks it again. Upper case
    is refused here too: the schema lowercases, so an upper-case value in the
    row means it did not come through the schema."""
    assert pinned_sha_to_fetch(value) is None


@pytest.mark.parametrize("value", [None, 40, b"a" * 40, ["a" * 40]])
def test_worker_refuses_non_strings(value: Any) -> None:
    assert pinned_sha_to_fetch(value) is None


_PIN = [
    "-c",
    "http.followRedirects=false",
    "-c",
    "http.curloptResolve=git.example.com:443:203.0.113.7",
]


def test_pinned_commands_fetch_the_stated_ref_and_the_commit() -> None:
    """The stated ref's tip (for the ancestry check) and the commit itself,
    each after ``--`` and each with the redirect refusal and the address pin."""
    commands = build_pinned_fetch_commands(
        clone_url="https://git.example.com/acme/api.git",
        target=TARGET,
        stated_ref="refs/heads/main",
        resolve_option="http.curloptResolve=git.example.com:443:203.0.113.7",
        pinned_sha=SHA1,
    )
    assert commands == [
        ["git", "init", "--quiet", str(TARGET)],
        [
            "git",
            "-C",
            str(TARGET),
            "remote",
            "add",
            "origin",
            "https://git.example.com/acme/api.git",
        ],
        [
            "git",
            "-C",
            str(TARGET),
            *_PIN,
            "fetch",
            "--depth",
            "1",
            "origin",
            "--",
            "refs/heads/main",
        ],
        ["git", "-C", str(TARGET), *_PIN, "fetch", "--depth", "1", "origin", "--", SHA1],
    ]
    assert "FETCH_HEAD" not in [arg for command in commands for arg in command]


def test_a_sha256_pin_initialises_a_sha256_repository() -> None:
    """``git init`` makes a SHA-1 repository unless told otherwise, and a
    SHA-1 repository cannot fetch a SHA-256 commit."""
    sha256 = build_pinned_fetch_commands(
        clone_url="u", target=TARGET, stated_ref="HEAD", resolve_option=None, pinned_sha=SHA256
    )
    sha1 = build_pinned_fetch_commands(
        clone_url="u", target=TARGET, stated_ref="HEAD", resolve_option=None, pinned_sha=SHA1
    )
    assert sha256[0] == ["git", "init", "--quiet", "--object-format=sha256", str(TARGET)]
    assert sha1[0] == ["git", "init", "--quiet", str(TARGET)]
    assert sha256[1:] == [[a.replace(SHA1, SHA256) for a in c] for c in sha1[1:]]


@pytest.mark.parametrize("commits_only", [True, False])
def test_the_deepen_command_keeps_the_pin_and_the_separator(commits_only: bool) -> None:
    """Commits only unless the fallback asks otherwise; the pin and ``--``
    either way."""
    assert build_ref_deepen_command(
        target=TARGET,
        stated_ref="refs/heads/main",
        resolve_option="http.curloptResolve=git.example.com:443:203.0.113.7",
        depth=64,
        commits_only=commits_only,
    ) == [
        "git",
        "-C",
        str(TARGET),
        *_PIN,
        "fetch",
        *(["--filter=tree:0"] if commits_only else []),
        "--depth",
        "64",
        "origin",
        "--",
        "refs/heads/main",
    ]


@pytest.mark.parametrize(
    ("limit", "depths"),
    [
        (1, [1]),
        (64, [64]),
        (65, [64, 65]),
        (1024, [64, 1024]),
        (10000, [64, 1024, 10000]),
    ],
)
def test_the_search_deepens_in_steps_up_to_the_bound(limit: int, depths: list[int]) -> None:
    assert ancestry_depths(limit) == depths


@pytest.mark.parametrize(
    ("raw", "value"),
    [(None, 10000), ("", 10000), ("250", 250), ("0", 1), ("-5", 1), ("junk", 10000),
     ("5000000", 1_000_000)],
)  # fmt: skip
def test_the_bound_setting(monkeypatch: pytest.MonkeyPatch, raw: str | None, value: int) -> None:
    from core.config import commit_pinned_scan_max_ancestry_commits

    if raw is None:
        monkeypatch.delenv("COMMIT_PINNED_SCAN_MAX_ANCESTRY_COMMITS", raising=False)
    else:
        monkeypatch.setenv("COMMIT_PINNED_SCAN_MAX_ANCESTRY_COMMITS", raw)
    assert commit_pinned_scan_max_ancestry_commits() == value


def test_a_server_that_refuses_the_filter_gets_a_plain_fetch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The filtered fetch fails; the same fetch without the filter follows,
    and the promisor config is cleared after the filtered attempt."""
    from tasks import scan_source

    issued: list[list[str]] = []

    def _fake(cmd: list[str], *, timeout: int, credential: str | None = None) -> Any:
        issued.append(cmd)
        refused = "--filter=tree:0" in cmd
        return scan_source.GitResult(128 if refused else 0, "", "filter refused" if refused else "")

    monkeypatch.setattr(scan_source, "run_git", _fake)
    scan_source._deepen_probe(
        probe=TARGET, stated_ref="refs/heads/main", resolve_option=None, credential=None, depth=64
    )
    fetches = [c for c in issued if "fetch" in c]
    assert ["--filter=tree:0" in c for c in fetches] == [True, False]
    unsets = [c[-1] for c in issued if "--unset-all" in c]
    assert unsets == ["remote.origin.promisor", "remote.origin.partialclonefilter"]
    assert issued.index(fetches[1]) > max(i for i, c in enumerate(issued) if "--unset-all" in c)


@pytest.mark.parametrize(("code", "ok"), [(0, True), (5, True), (1, False), (128, False)])
def test_clearing_the_promisor_config_accepts_only_removed_or_absent(
    monkeypatch: pytest.MonkeyPatch, code: int, ok: bool
) -> None:
    """``config --unset-all`` exits 0 (removed) or 5 (not set). Any other exit
    may leave the promisor config in place, which would let git fetch missing
    objects on its own later, so the scan fails."""
    from tasks import scan_source

    def _fake(cmd: list[str], *, timeout: int, credential: str | None = None) -> Any:
        if "--unset-all" in cmd:
            return scan_source.GitResult(code, "", "could not lock config file")
        return scan_source.GitResult(0, "", "")

    monkeypatch.setattr(scan_source, "run_git", _fake)
    deepen = {
        "probe": TARGET,
        "stated_ref": "refs/heads/main",
        "resolve_option": None,
        "credential": None,
        "depth": 64,
    }
    if ok:
        scan_source._deepen_probe(**deepen)
        return
    with pytest.raises(scan_source._FetchAborted) as caught:
        scan_source._deepen_probe(**deepen)
    assert str(caught.value) == (
        f"git config could not clear remote.origin.promisor (git exited {code}):"
        " could not lock config file"
    )


def test_a_server_that_refuses_both_fails_the_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    from tasks import scan_source

    # The fetches fail; the config key is simply absent (exit 5).
    monkeypatch.setattr(
        scan_source,
        "run_git",
        lambda cmd, **_k: scan_source.GitResult(5 if "--unset-all" in cmd else 128, "", "nope"),
    )
    with pytest.raises(scan_source._FetchAborted) as caught:
        scan_source._deepen_probe(
            probe=TARGET, stated_ref="refs/heads/main", resolve_option=None, credential=None,
            depth=64,
        )  # fmt: skip
    assert str(caught.value) == (
        "the stated ref refs/heads/main could not be fetched (git exited 128): nope"
    )


@pytest.mark.parametrize(
    ("metadata", "expected"),
    [
        ({}, "HEAD"),
        ({"ref": None}, "HEAD"),
        ({"ref": "  "}, "HEAD"),
        ({"ref": "refs/heads/main"}, "refs/heads/main"),
        ({"ref": "main"}, "main"),
        ({"ref": "refs/tags/v1.2.0"}, "refs/tags/v1.2.0"),
        ({"ref": "refs/pull/12/merge"}, "refs/pull/12/head"),
        ({"ref": "refs/pull/12/head"}, "refs/pull/12/head"),
        ({"ref": "refs/merge-requests/7/merge"}, "refs/merge-requests/7/head"),
        ({"ref": "refs/merge-requests/7/head"}, "refs/merge-requests/7/head"),
    ],
)
def test_the_ref_a_pin_is_checked_against(metadata: dict[str, Any], expected: str) -> None:
    assert pinned_ref_to_check(metadata) == expected


@pytest.mark.parametrize(
    "ref",
    [
        "main:refs/heads/evil",
        "+refs/heads/main",
        "refs/heads/*",
        "refs/heads/ma?n",
        "refs/heads/[m]ain",
        "main^",
        "main~1",
        "refs\\heads\\main",
        "--upload-pack=x",
        "main..feature",
        "refs/heads/a b",
        42,
    ],
)
def test_a_ref_that_is_not_plain_fails_a_pinned_scan(ref: Any) -> None:
    """Never checked against the default branch instead: the scan would be
    filed under a ref nobody verified."""
    assert pinned_ref_to_check({"ref": ref}) is None


def test_unpinned_commands_are_unchanged() -> None:
    """Golden: without a pin the commands are what they were before 4-06."""
    assert build_git_fetch_commands(
        clone_url="u", target=TARGET, ref=None, resolve_option=None
    ) == [["git", "-c", "http.followRedirects=false", "clone", "--depth", "1", "u", str(TARGET)]]
    assert build_git_fetch_commands(
        clone_url="u", target=TARGET, ref="refs/heads/main", resolve_option=None
    ) == [
        ["git", "init", "--quiet", str(TARGET)],
        ["git", "-C", str(TARGET), "remote", "add", "origin", "u"],
        [
            "git",
            "-C",
            str(TARGET),
            "-c",
            "http.followRedirects=false",
            "fetch",
            "--depth",
            "1",
            "origin",
            "--",
            "refs/heads/main",
        ],
        ["git", "-C", str(TARGET), "checkout", "--quiet", "--detach", "FETCH_HEAD"],
    ]


@pytest.mark.parametrize(
    "ref",
    [
        "--upload-pack=touch /tmp/pwned",
        "-ccore.sshCommand=evil",
        "-",
        "--",
        "refs/heads/a b",
        "refs/heads/a\tb",
        "main..feature",
        "refs/heads/../../etc",
        "x" * 256,
    ],
)
def test_option_shaped_refs_never_reach_git(ref: str) -> None:
    """Rejected refs become no ref at all (the pre-ref default clone), so the
    command list holds no trace of them."""
    assert git_ref_to_fetch({"ref": ref}) is None
    commands = build_git_fetch_commands(
        clone_url="u", target=TARGET, ref=git_ref_to_fetch({"ref": ref}), resolve_option=None
    )
    assert ref not in [arg for command in commands for arg in command]


def test_a_ref_inside_a_valid_path_stays_after_the_separator() -> None:
    """A ref whose later component starts with a dash is a legal ref name; it
    is passed, but only after ``--``, where git cannot read it as an option."""
    ref = "refs/heads/--upload-pack=x"
    assert git_ref_to_fetch({"ref": ref}) == ref
    fetch = build_git_fetch_commands(clone_url="u", target=TARGET, ref=ref, resolve_option=None)[2]
    assert fetch[-2:] == ["--", ref]


# ---------------------------------------------------------------------------
# _fetch_source refuses a bad pin before any git runs
# ---------------------------------------------------------------------------


@pytest.fixture
def no_subprocess(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    calls: list[Any] = []

    def _refuse(*args: Any, **kwargs: Any) -> Any:
        calls.append(args)
        raise AssertionError("git must not run")

    monkeypatch.setattr("tasks.scan_source.subprocess.run", _refuse)
    return calls


@pytest.mark.parametrize("value", _HOSTILE)
def test_fetch_source_fails_a_hostile_pin_without_running_git(
    value: str, tmp_path: Path, no_subprocess: list[Any]
) -> None:
    with pytest.raises(scan_source._FetchAborted, match="not a full commit id"):
        scan_source._fetch_source(
            scan_uuid=uuid.uuid4(),
            workspace=tmp_path,
            git_url="https://github.com/acme/api.git",
            requested_sha=value,
            mock_only=False,
        )
    assert no_subprocess == []


@pytest.mark.parametrize(
    ("git_url", "metadata"),
    [
        (None, {}),
        ("", {}),
        ("https://github.com/acme/api.git", {"source_type": "upload", "archive_id": "x"}),
    ],
)
def test_fetch_source_fails_a_pin_without_a_git_repository(
    git_url: str | None,
    metadata: dict[str, Any],
    tmp_path: Path,
    no_subprocess: list[Any],
) -> None:
    """Without a pin these inputs scan a placeholder or an archive. With one
    there is no commit to check out, and scanning anyway would record a pin
    nobody verified."""
    with pytest.raises(scan_source._FetchAborted, match="needs the project's git repository"):
        scan_source._fetch_source(
            scan_uuid=uuid.uuid4(),
            workspace=tmp_path,
            git_url=git_url,
            scan_metadata=metadata,
            requested_sha=SHA1,
            mock_only=False,
        )
    assert no_subprocess == []


def test_fetch_source_fails_a_pin_whose_ref_is_not_plain(
    tmp_path: Path, no_subprocess: list[Any]
) -> None:
    with pytest.raises(scan_source._FetchAborted, match="is not a plain ref"):
        scan_source._fetch_source(
            scan_uuid=uuid.uuid4(),
            workspace=tmp_path,
            git_url="https://github.com/acme/api.git",
            scan_metadata={"ref": "main:refs/heads/x"},
            requested_sha=SHA1,
            mock_only=False,
        )
    assert no_subprocess == []


# ---------------------------------------------------------------------------
# run_git: no subprocess exception carries the command line out
# ---------------------------------------------------------------------------

_TOKEN = "s3cr3t-token-value"
_URL = f"https://x-access-token:{_TOKEN}@git.example.com/acme/api.git"
_CMD = ["git", "-c", "http.followRedirects=false", "clone", "--depth", "1", _URL, "/w/repo"]


@pytest.mark.parametrize(
    ("raised", "message"),
    [
        (
            subprocess.TimeoutExpired(_CMD, 600, output=_URL, stderr=_URL),
            "git clone timed out after 600s",
        ),
        (
            subprocess.CalledProcessError(128, _CMD, output=_URL, stderr=_URL),
            "git clone could not run (CalledProcessError)",
        ),
        (FileNotFoundError(2, "No such file", _URL), "git clone could not run (FileNotFoundError)"),
    ],
)
def test_a_git_that_times_out_or_cannot_run_leaves_no_command_line(
    raised: BaseException, message: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _raise(*_args: Any, **_kwargs: Any) -> Any:
        raise raised

    monkeypatch.setattr("tasks.scan_source.subprocess.run", _raise)
    with pytest.raises(scan_source._FetchAborted) as caught:
        run_git(_CMD, timeout=600, credential=_TOKEN)
    assert str(caught.value) == message
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    rendered = "".join(traceback.format_exception(caught.value))
    assert _TOKEN not in rendered
    assert "git.example.com" not in rendered


def test_run_git_scrubs_the_credential_from_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fail(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd, 128, "", f"fatal: could not read Username for '{_URL}': {_TOKEN}\n"
        )

    monkeypatch.setattr("tasks.scan_source.subprocess.run", _fail)
    result = run_git(_CMD, timeout=600, credential=_TOKEN)
    assert result.returncode == 128
    assert _TOKEN not in result.stderr
    assert result.stderr.startswith("fatal: could not read Username for 'https://***@")


@pytest.mark.parametrize(
    ("cmd", "step"),
    [
        (["git", "init", "--quiet", "/w"], "init"),
        (["git", "-C", "/w", "-c", "a=b", "-c", "c=d", "fetch", "origin"], "fetch"),
        (["git", "-c", "a=b", "clone", "u", "/w"], "clone"),
        (["git", "-C", "/w"], "git"),
    ],
)
def test_the_step_named_in_a_git_failure(cmd: list[str], step: str) -> None:
    assert scan_source._git_step(cmd) == step
