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

import uuid
from pathlib import Path
from typing import Any

import pytest

from tasks import scan_source
from tasks.scan_source import (
    build_git_fetch_commands,
    git_ref_to_fetch,
    pinned_sha_to_fetch,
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


def test_pinned_commands_fetch_and_check_out_the_commit_itself() -> None:
    """The commit, not the ref and not FETCH_HEAD, after ``--``."""
    commands = build_git_fetch_commands(
        clone_url="https://git.example.com/acme/api.git",
        target=TARGET,
        ref="refs/heads/main",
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
            "-c",
            "http.followRedirects=false",
            "-c",
            "http.curloptResolve=git.example.com:443:203.0.113.7",
            "fetch",
            "--depth",
            "1",
            "origin",
            "--",
            SHA1,
        ],
        ["git", "-C", str(TARGET), "checkout", "--quiet", "--detach", SHA1],
    ]
    flat = [arg for command in commands for arg in command]
    assert "refs/heads/main" not in flat
    assert "FETCH_HEAD" not in flat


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
