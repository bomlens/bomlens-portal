# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Connection addresses and the repository a ``git_url`` names (unit 4-07)."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.url_guard import CodeHostValidationError, screen_code_host
from integrations.vcs.repo import (
    HostMismatch,
    RepoAddressError,
    derive_api_base,
    normalize_base_url,
    repo_full_name_from_git_url,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://GitLab.Example.com/", "https://gitlab.example.com"),
        ("https://gitlab.example.com:443", "https://gitlab.example.com"),
        ("https://gitlab.example.com:8443/", "https://gitlab.example.com:8443"),
        ("  https://example.com/gitlab/ ", "https://example.com/gitlab"),
        ("http://gitlab.internal:80", "http://gitlab.internal"),
    ],
)
def test_base_url_is_stored_in_one_form(raw: str, expected: str) -> None:
    assert normalize_base_url(raw, allow_http=True) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "ftp://gitlab.example.com",
        "https://bot:glpat-secret@gitlab.example.com",
        "https://glpat-secret@gitlab.example.com",
        "https://gitlab.example.com/?token=x",
        "https://gitlab.example.com/#x",
        "https:///nohost",
        "https://gitlab.example.com/a/../b",
        "https://gitlab.example.com:99999",
        "https://[::1]/",
        "https://exa mple.com",
        "https://" + "a" * 2050 + ".com",
    ],
)
def test_base_url_refuses_what_is_not_a_plain_address(raw: str) -> None:
    with pytest.raises(RepoAddressError) as caught:
        normalize_base_url(raw, allow_http=True)
    # A refused address may carry a token; the message never repeats it.
    assert "secret" not in str(caught.value)


def test_http_only_where_allowed() -> None:
    with pytest.raises(RepoAddressError, match="https"):
        normalize_base_url("http://gitlab.example.com", allow_http=False)


@pytest.mark.parametrize(
    ("kind", "base", "api"),
    [
        ("github", "https://github.com", "https://api.github.com"),
        ("github", "https://ghe.example.com", "https://ghe.example.com/api/v3"),
        ("github", "https://github.com/prefix", "https://github.com/prefix/api/v3"),
        ("gitlab", "https://gitlab.example.com", "https://gitlab.example.com/api/v4"),
        ("gitlab", "https://example.com/gitlab", "https://example.com/gitlab/api/v4"),
    ],
)
def test_api_base_is_derived(kind: str, base: str, api: str) -> None:
    assert derive_api_base(kind, base) == api


def test_api_base_refuses_an_unknown_kind() -> None:
    with pytest.raises(RepoAddressError):
        derive_api_base("bitbucket", "https://example.com")


@pytest.mark.parametrize(
    ("git_url", "kind", "base", "repo"),
    [
        ("https://github.com/acme/widgets.git", "github", "https://github.com", "acme/widgets"),
        ("https://github.com/acme/widgets", "github", "https://github.com", "acme/widgets"),
        ("git@github.com:acme/widgets.git", "github", "https://github.com", "acme/widgets"),
        ("ssh://git@github.com/acme/widgets.git", "github", "https://github.com", "acme/widgets"),
        (
            "https://bot:tok@gitlab.example.com/platform/sub/api.git",
            "gitlab",
            "https://gitlab.example.com",
            "platform/sub/api",
        ),
        (
            "https://example.com/gitlab/platform/api.git",
            "gitlab",
            "https://example.com/gitlab",
            "platform/api",
        ),
        (
            "ssh://git@example.com:2222/platform/api.git",
            "gitlab",
            "https://example.com/gitlab",
            "platform/api",
        ),
        (
            "https://GITLAB.example.com:443/platform/api/",
            "gitlab",
            "https://gitlab.example.com",
            "platform/api",
        ),
    ],
)
def test_repo_is_derived_from_git_url(git_url: str, kind: str, base: str, repo: str) -> None:
    assert repo_full_name_from_git_url(git_url, host_kind=kind, base_url=base) == repo


@pytest.mark.parametrize(
    ("git_url", "base"),
    [
        ("https://gitlab.other.com/platform/api.git", "https://gitlab.example.com"),
        ("https://gitlab.example.com.evil.com/platform/api.git", "https://gitlab.example.com"),
        ("https://gitlab.example.com:8443/platform/api.git", "https://gitlab.example.com"),
        ("http://gitlab.example.com/platform/api.git", "https://gitlab.example.com"),
        ("git@gitlab.other.com:platform/api.git", "https://gitlab.example.com"),
        ("https://example.com/platform/api.git", "https://example.com/gitlab"),
        ("https://example.com/gitlabx/platform/api.git", "https://example.com/gitlab"),
    ],
)
def test_a_git_url_on_another_host_is_refused(git_url: str, base: str) -> None:
    with pytest.raises(HostMismatch):
        repo_full_name_from_git_url(git_url, host_kind="gitlab", base_url=base)


@pytest.mark.parametrize(
    ("git_url", "kind"),
    [
        (None, "github"),
        ("", "github"),
        ("file:///etc/passwd", "github"),
        ("https://github.com/acme", "github"),
        ("https://github.com/acme/widgets/extra", "github"),
        ("https://github.com/acme/..", "github"),
        ("https://github.com/acme/widgets", "bitbucket"),
        ("https://github.com:notaport/acme/widgets", "github"),
        ("ssh://git@github.com:notaport/acme/widgets", "github"),
    ],
)
def test_a_git_url_that_names_no_repository_is_refused(git_url: str | None, kind: str) -> None:
    with pytest.raises(RepoAddressError):
        repo_full_name_from_git_url(git_url, host_kind=kind, base_url="https://github.com")


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1",
        "169.254.169.254",
        "169.254.10.10",
        "fe80::1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "localhost",
        "metadata",
    ],
)
def test_screen_refuses_addresses_no_code_host_has(host: str) -> None:
    with pytest.raises(CodeHostValidationError):
        screen_code_host(host)


@pytest.mark.parametrize("host", ["10.1.2.3", "192.168.0.10", "100.64.1.1", "8.8.8.8"])
def test_screen_allows_private_and_public_addresses(host: str) -> None:
    screen_code_host(host)


def test_screen_refuses_an_empty_host() -> None:
    with pytest.raises(CodeHostValidationError):
        screen_code_host("")


def test_the_name_screen_needs_no_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """What still runs when a proxy carries the request (PR #861 review)."""
    import socket

    from core.url_guard import CodeHostValidationError, screen_code_host_name

    def no_dns(*_: object, **__: object) -> None:
        raise AssertionError("the name screen must not resolve")

    monkeypatch.setattr(socket, "getaddrinfo", no_dns)
    assert screen_code_host_name(" GitLab.Example.com ") == "gitlab.example.com"
    assert screen_code_host_name("10.1.2.3") == "10.1.2.3"
    for bad in (
        "",
        "localhost",
        "a.localhost",
        "metadata",
        "127.0.0.1",
        "169.254.169.254",
        "[::1]",
    ):
        with pytest.raises(CodeHostValidationError):
            screen_code_host_name(bad)


# -- SCP form: the same split as git (PR #861 verification) -----------------


@pytest.mark.parametrize(
    "git_url",
    [
        "evil.example:x@github.com:team-a/api.git",
        "a@b@github.com:team-a/api.git",
        "us er@github.com:team-a/api.git",
        "[git]@github.com:team-a/api.git",
        "a/b@github.com:team-a/api.git",
        "git@github.com#x:team-a/api.git",
        "git@github.com?x:team-a/api.git",
        "git@github.com.:team-a/api.git",
        "git@github_com:team-a/api.git",
        "github.com.:team-a/api.git",
        "ssh://[git@github.com/team-a/api.git",
        "https://[github.com/team-a/api.git",
    ],
)
def test_scp_forms_whose_user_part_is_not_plain_are_refused(git_url: str) -> None:
    """Refuse SCP-style git URLs whose user part contains a colon, and any
    other SCP-style string git could split differently."""
    for base_url in ("https://github.com", "https://evil.example", "https://b"):
        with pytest.raises(RepoAddressError) as caught:
            repo_full_name_from_git_url(git_url, host_kind="github", base_url=base_url)
        # Refused as malformed on every host, not read as some host's path.
        assert type(caught.value) is RepoAddressError


@pytest.mark.parametrize(
    ("git_url", "user_host", "repo"),
    [
        ("git@github.com:team-a/api.git", "git@github.com", "team-a/api"),
        ("deploy-bot@github.com:team-a/api", "deploy-bot@github.com", "team-a/api"),
    ],
)
def test_accepted_scp_forms_name_the_host_git_connects_to(
    tmp_path: Path, git_url: str, user_host: str, repo: str
) -> None:
    import os
    import shutil
    import subprocess

    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    out = tmp_path / "ssh-args.txt"
    script = tmp_path / "fake-ssh.sh"
    script.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$FAKE_SSH_OUT"\nexit 1\n')
    script.chmod(0o755)
    env = {
        **os.environ,
        "GIT_SSH_COMMAND": str(script),
        "GIT_SSH_VARIANT": "simple",
        "FAKE_SSH_OUT": str(out),
        "GIT_TERMINAL_PROMPT": "0",
    }
    subprocess.run(  # noqa: S603
        ["git", "ls-remote", git_url],  # noqa: S607
        cwd=tmp_path,
        env=env,
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert out.read_text().splitlines()[-2] == user_host
    assert (
        repo_full_name_from_git_url(git_url, host_kind="github", base_url="https://github.com")
        == repo
    )
