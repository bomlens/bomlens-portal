"""
SSRF guard for git_url — Phase 2 PR #8 (M-4).

The module lives at `core.url_guard` (not `core.security.url_guard`); see the
the API layer hand-off note in the PR description. We pin:

  - Public hostnames pass through.
  - RFC 1918 / loopback / link-local / multicast / metadata IP literals reject.
  - Cloud metadata hostnames reject (DNS-level, not just IP).
  - Disallowed schemes reject (file://, gopher://, javascript:, ...).
  - Length cap at 2048.
  - Hosts that fail DNS resolution reject (closed-by-default policy).
  - Validators raise GitUrlValidationError (a ValueError subclass) so
    Pydantic surfaces the failure as 422 problem+json without rewrapping.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any

import pytest

# ---------------------------------------------------------------------------
# Successful validation
# ---------------------------------------------------------------------------


def test_public_https_url_is_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.url_guard import validate_git_url

    # Force DNS resolution to a known public IP so the test never hits the
    # network and never depends on github.com's actual addresses.
    monkeypatch.setattr(
        "core.url_guard.socket.getaddrinfo",
        lambda host, port: [(socket.AF_INET, 0, 0, "", ("140.82.121.4", 0))],
    )
    result = validate_git_url("https://github.com/foo/bar.git")
    assert result == "https://github.com/foo/bar.git"


def test_strips_whitespace(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.url_guard import validate_git_url

    monkeypatch.setattr(
        "core.url_guard.socket.getaddrinfo",
        lambda host, port: [(socket.AF_INET, 0, 0, "", ("140.82.121.4", 0))],
    )
    assert validate_git_url("  https://github.com/foo/bar.git  ").strip() == \
        "https://github.com/foo/bar.git"


def test_scp_form_is_translated_and_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    """`git@host:path` style URLs are rewritten to ssh:// internally."""
    from core.url_guard import validate_git_url

    monkeypatch.setattr(
        "core.url_guard.socket.getaddrinfo",
        lambda host, port: [(socket.AF_INET, 0, 0, "", ("140.82.121.4", 0))],
    )
    result = validate_git_url("git@github.com:foo/bar.git")
    # Returns the original string (not the rewritten ssh:// form) so the
    # value stored in the DB matches what the user typed.
    assert result == "git@github.com:foo/bar.git"


# ---------------------------------------------------------------------------
# Rejected — RFC 1918 / loopback / link-local
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://192.168.0.1/repo",       # RFC 1918 (private) IP literal
        "http://10.0.0.5/repo",          # RFC 1918
        "http://172.16.5.5/repo",        # RFC 1918
        "http://127.0.0.1/repo",         # loopback
        "http://[::1]/repo",             # IPv6 loopback
        "http://169.254.0.1/repo",       # link-local
        "http://224.0.0.1/repo",         # multicast
    ],
)
def test_rejects_non_routable_ip_literals(url: str) -> None:
    from core.url_guard import GitUrlValidationError, validate_git_url

    with pytest.raises(GitUrlValidationError):
        validate_git_url(url)


# ---------------------------------------------------------------------------
# Rejected — cloud metadata
# ---------------------------------------------------------------------------


def test_rejects_aws_metadata_ip() -> None:
    from core.url_guard import GitUrlValidationError, validate_git_url

    with pytest.raises(GitUrlValidationError):
        validate_git_url("http://169.254.169.254/latest/meta-data/")


def test_rejects_gcp_metadata_hostname() -> None:
    """Even if the hostname resolves to a public IP, the canonical name is blocked."""
    from core.url_guard import GitUrlValidationError, validate_git_url

    with pytest.raises(GitUrlValidationError):
        validate_git_url("https://metadata.google.internal/computeMetadata/v1/")


# ---------------------------------------------------------------------------
# Rejected — schemes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "gopher://example.com/data",
        "data:text/plain,hello",
        "javascript:alert(1)",
        "ftp://example.com/repo",
    ],
)
def test_rejects_disallowed_schemes(url: str) -> None:
    from core.url_guard import GitUrlValidationError, validate_git_url

    with pytest.raises(GitUrlValidationError):
        validate_git_url(url)


# ---------------------------------------------------------------------------
# Rejected — length cap
# ---------------------------------------------------------------------------


def test_rejects_url_longer_than_2048_chars() -> None:
    from core.url_guard import GitUrlValidationError, validate_git_url

    long_path = "a" * 2050
    url = f"https://example.com/{long_path}"
    with pytest.raises(GitUrlValidationError):
        validate_git_url(url)


# ---------------------------------------------------------------------------
# Rejected — DNS resolution failure (closed-by-default)
# ---------------------------------------------------------------------------


def test_rejects_unresolvable_hostname(monkeypatch: pytest.MonkeyPatch) -> None:
    """An unresolvable host is a free DNS oracle for an attacker — reject it."""
    from core.url_guard import GitUrlValidationError, validate_git_url

    def _fail(_host: str, _port: Any) -> Any:
        raise socket.gaierror("test-fail")

    monkeypatch.setattr("core.url_guard.socket.getaddrinfo", _fail)

    with pytest.raises(GitUrlValidationError):
        validate_git_url("https://this-host-does-not-exist.invalid/repo")


# ---------------------------------------------------------------------------
# Rejected — empty input
# ---------------------------------------------------------------------------


def test_rejects_empty_string() -> None:
    from core.url_guard import GitUrlValidationError, validate_git_url

    with pytest.raises(GitUrlValidationError):
        validate_git_url("")


def test_rejects_whitespace_only() -> None:
    from core.url_guard import GitUrlValidationError, validate_git_url

    with pytest.raises(GitUrlValidationError):
        validate_git_url("   \n\t ")


def test_error_class_is_value_error_subclass() -> None:
    """Pydantic field_validators rely on ValueError subclassing — guard the contract."""
    from core.url_guard import GitUrlValidationError

    assert issubclass(GitUrlValidationError, ValueError)


# ---------------------------------------------------------------------------
# Rejected — round-1 security review follow-ups (M-1, M-2)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://100.64.0.1/repo",      # RFC 6598 CGNAT — first usable
        "http://100.127.255.254/repo", # RFC 6598 CGNAT — last usable
    ],
)
def test_rejects_cgnat_rfc_6598(url: str) -> None:
    """M-1: RFC 6598 100.64.0.0/10 (CGNAT) is not covered by `is_private`.

    K8s CNIs (Calico default) and ISP NAT use this range for internal
    services; without an explicit reject, a worker could SSRF into them.
    """
    from core.url_guard import GitUrlValidationError, validate_git_url

    with pytest.raises(GitUrlValidationError):
        validate_git_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "@github.com:foo/bar.git",     # M-2: empty userinfo
        "git@github.com:",             # M-2: empty path
    ],
)
def test_rejects_degenerate_scp_form(url: str) -> None:
    """M-2: SCP-form URLs must have both a userinfo and a path."""
    from core.url_guard import GitUrlValidationError, validate_git_url

    with pytest.raises(GitUrlValidationError):
        validate_git_url(url)


# ---------------------------------------------------------------------------
# PR #9 — I-1 closure: validate_git_url_with_ip
# ---------------------------------------------------------------------------


def test_validate_git_url_with_ip_returns_normalized_and_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The IP-pin variant returns ``(url, ip_str)`` for the worker fetch path."""
    from core.url_guard import validate_git_url_with_ip

    monkeypatch.setattr(
        "core.url_guard.socket.getaddrinfo",
        lambda host, port: [(socket.AF_INET, 0, 0, "", ("140.82.121.4", 0))],
    )
    url, ip = validate_git_url_with_ip("https://github.com/foo/bar.git")
    assert url == "https://github.com/foo/bar.git"
    assert ip == "140.82.121.4"


def test_validate_git_url_with_ip_rejects_dangerous_address() -> None:
    """RFC 1918 literal still rejects when going through the IP-pin variant."""
    from core.url_guard import GitUrlValidationError, validate_git_url_with_ip

    with pytest.raises(GitUrlValidationError):
        validate_git_url_with_ip("http://192.168.0.1/repo")


def test_validate_git_url_with_ip_pins_first_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When DNS round-robin returns multiple safe IPs, we pin the first one.

    This is the documented trade-off in the module docstring: anycast / DNS
    round-robin lose their failover behaviour, but rebinding cannot land on
    a different address than the one we screened.
    """
    from core.url_guard import validate_git_url_with_ip

    monkeypatch.setattr(
        "core.url_guard.socket.getaddrinfo",
        lambda host, port: [
            (socket.AF_INET, 0, 0, "", ("140.82.121.4", 0)),
            (socket.AF_INET, 0, 0, "", ("140.82.114.4", 0)),
        ],
    )
    _url, ip = validate_git_url_with_ip("https://github.com/foo/bar.git")
    assert ip == "140.82.121.4"


def test_validate_git_url_with_ip_rejects_when_any_address_is_dangerous(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A DNS reply with one safe + one private IP rejects (defense in depth)."""
    from core.url_guard import GitUrlValidationError, validate_git_url_with_ip

    monkeypatch.setattr(
        "core.url_guard.socket.getaddrinfo",
        lambda host, port: [
            (socket.AF_INET, 0, 0, "", ("140.82.121.4", 0)),
            (socket.AF_INET, 0, 0, "", ("10.0.0.5", 0)),  # poison
        ],
    )
    with pytest.raises(GitUrlValidationError):
        validate_git_url_with_ip("https://github.com/foo/bar.git")


def test_validate_git_url_unchanged_signature() -> None:
    """Schema-layer callers see the original (str) -> str signature."""
    import inspect

    from core.url_guard import validate_git_url

    sig = inspect.signature(validate_git_url)
    assert list(sig.parameters) == ["url"]
    # Return annotation is a string after `from __future__ import annotations`
    # — verify it is the same as before (str) so schemas/scan.py still type-checks.
    assert sig.return_annotation in (str, "str")


# ---------------------------------------------------------------------------
# validate_http_url: the ticket-URL guard (#385)
#
# Shares _validate_and_resolve with validate_git_url (same IP-safety core,
# proven above), so these pin only what actually differs: the narrower
# scheme allow-list, the distinct exception type, and that the two guards
# do not answer for each other's field.
# ---------------------------------------------------------------------------


def test_http_url_public_host_is_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.url_guard import validate_http_url

    monkeypatch.setattr(
        "core.url_guard.socket.getaddrinfo",
        lambda host, port: [(socket.AF_INET, 0, 0, "", ("140.82.121.4", 0))],
    )
    assert validate_http_url("https://example.atlassian.net/browse/PROJ-1") == (
        "https://example.atlassian.net/browse/PROJ-1"
    )


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/browse/PROJ-1",
        "http://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "http://10.0.0.5/browse/PROJ-1",
    ],
)
def test_http_url_rejects_non_routable_and_metadata(url: str) -> None:
    from core.url_guard import TicketUrlValidationError, validate_http_url

    with pytest.raises(TicketUrlValidationError):
        validate_http_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "ssh://example.atlassian.net/browse/PROJ-1",
        "git://example.atlassian.net/browse/PROJ-1",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ],
)
def test_http_url_rejects_non_http_schemes(url: str) -> None:
    """`ssh` / `git` pass validate_git_url but must not pass this one."""
    from core.url_guard import TicketUrlValidationError, validate_http_url

    with pytest.raises(TicketUrlValidationError):
        validate_http_url(url)


def test_http_url_rejects_scp_form_as_missing_scheme() -> None:
    """git@host:path is git-only shorthand; validate_http_url must not translate it."""
    from core.url_guard import TicketUrlValidationError, validate_http_url

    with pytest.raises(TicketUrlValidationError):
        validate_http_url("git@example.atlassian.net:PROJ-1")


def test_http_url_rejects_url_longer_than_2048_chars() -> None:
    from core.url_guard import TicketUrlValidationError, validate_http_url

    with pytest.raises(TicketUrlValidationError):
        validate_http_url("https://example.atlassian.net/" + "a" * 2048)


def test_http_url_rejects_unresolvable_hostname(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.url_guard import TicketUrlValidationError, validate_http_url

    def _raise(host: str, port: object) -> list[object]:
        raise OSError("Name or service not known")

    monkeypatch.setattr("core.url_guard.socket.getaddrinfo", _raise)
    with pytest.raises(TicketUrlValidationError):
        validate_http_url("https://nonexistent.invalid/browse/PROJ-1")


def test_http_url_error_is_not_a_git_url_error() -> None:
    """The two guards' exceptions must not be interchangeable at a catch site.

    A caller that means to catch a ticket-URL failure and instead writes
    `except GitUrlValidationError` (or vice versa) must see the exception
    propagate, not be silently swallowed by the wrong handler.
    """
    from core.url_guard import GitUrlValidationError, TicketUrlValidationError, validate_http_url

    with pytest.raises(TicketUrlValidationError) as exc_info:
        validate_http_url("javascript:alert(1)")
    assert not isinstance(exc_info.value, GitUrlValidationError)


def test_http_url_error_is_value_error_subclass() -> None:
    from core.url_guard import TicketUrlValidationError, validate_http_url

    with pytest.raises(ValueError):
        validate_http_url("")
    with pytest.raises(TicketUrlValidationError):
        validate_http_url("")


# ---------------------------------------------------------------------------
# SCP form: our split must be git's split
# ---------------------------------------------------------------------------


def _git_ssh_target(url: str, tmp_path: Any) -> list[str] | None:
    """The arguments ``git`` hands to ssh for ``url``, or None if it calls no ssh.

    ``GIT_SSH_COMMAND`` points at a script that records its arguments and
    fails, so nothing leaves the machine. A string git reads as a local path
    never reaches ssh.
    """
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
        ["git", "ls-remote", url],  # noqa: S607
        cwd=tmp_path,
        env=env,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if not out.exists():
        return None
    lines: list[str] = out.read_text().splitlines()
    return lines


def _public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "core.url_guard.socket.getaddrinfo",
        lambda host, port: [(socket.AF_INET, 0, 0, "", ("140.82.121.4", 0))],
    )


@pytest.mark.parametrize(
    ("url", "user_host", "path"),
    [
        ("git@github.com:team-a/api.git", "git@github.com", "team-a/api.git"),
        (
            "deploy-bot@gitlab.example.com:group/sub/project.git",
            "deploy-bot@gitlab.example.com",
            "group/sub/project.git",
        ),
        (
            "org.name_1@ssh.dev.example.com:v3/org/repo",
            "org.name_1@ssh.dev.example.com",
            "v3/org/repo",
        ),
    ],
)
def test_accepted_scp_forms_split_the_same_way_in_git(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, url: str, user_host: str, path: str
) -> None:
    from urllib.parse import urlsplit

    from core.url_guard import _strip_scp_form, validate_git_url

    _public_dns(monkeypatch)
    assert validate_git_url(url) == url
    ours = urlsplit(_strip_scp_form(url) or "")
    assert f"{ours.username}@{ours.hostname}" == user_host
    args = _git_ssh_target(url, tmp_path)
    assert args is not None
    # simple variant: <user@host> <command>
    assert args[-2] == user_host
    assert args[-1] == f"git-upload-pack '{path}'"


@pytest.mark.parametrize(
    "url",
    [
        "evil.example:x@github.com:team-a/api.git",
        "a/b@github.com:team-a/api.git",
        "a@b@github.com:team-a/api.git",
        "git@github.com/x:team-a/api.git",
        "us er@github.com:team-a/api.git",
        "[git]@github.com:team-a/api.git",
        "git@github.com#x:team-a/api.git",
        "git@github.com?x:team-a/api.git",
        "git@git hub.com:team-a/api.git",
        "git@github.com.:team-a/api.git",
        "git@[github.com]:team-a/api.git",
        "git@github_com:team-a/api.git",
    ],
)
def test_refuses_scp_style_urls_whose_user_part_is_not_plain(
    monkeypatch: pytest.MonkeyPatch, url: str
) -> None:
    """Refuse SCP-style git URLs whose user part contains a colon, and any
    other SCP-style string git would split differently from this parser."""
    from core.url_guard import GitUrlValidationError, validate_git_url, validate_git_url_with_ip

    _public_dns(monkeypatch)
    with pytest.raises(GitUrlValidationError, match="SCP form"):
        validate_git_url(url)
    with pytest.raises(GitUrlValidationError, match="SCP form"):
        validate_git_url_with_ip(url)


def test_the_colon_user_part_regression(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    """A colon in the user part: git and this parser split it differently."""
    from urllib.parse import urlsplit

    from core.url_guard import GitUrlValidationError, _strip_scp_form, validate_git_url

    url = "evil.example:x@github.com:team-a/api.git"
    _public_dns(monkeypatch)
    with pytest.raises(GitUrlValidationError, match="SCP form"):
        validate_git_url(url)
    ours = urlsplit(_strip_scp_form(url) or "")
    args = _git_ssh_target(url, tmp_path)
    assert args is not None
    assert args[-2] != f"{ours.username}@{ours.hostname}"


@pytest.mark.parametrize(
    "url",
    [
        "ssh://[git@github.com/team-a/api.git",
        "https://[github.com/team-a/api.git",
        "ssh://git@[::1/team-a/api.git",
    ],
)
def test_a_malformed_bracketed_host_raises_the_guard_error(url: str) -> None:
    """urlsplit raises ValueError here; the guard turns it into its own error
    so callers that catch GitUrlValidationError abort cleanly."""
    from core.url_guard import GitUrlValidationError, validate_git_url, validate_git_url_with_ip

    with pytest.raises(GitUrlValidationError, match="not a valid URL"):
        validate_git_url(url)
    with pytest.raises(GitUrlValidationError, match="not a valid URL"):
        validate_git_url_with_ip(url)


@pytest.mark.parametrize(
    ("url", "ssh"),
    [
        ("ssh://git@github.com/org/repo.git", True),
        ("git+ssh://git@github.com/org/repo.git", True),
        (" git@github.com:org/repo.git", True),
        ("https://github.com/org/repo.git", False),
        ("https://user:token@github.com/org/repo.git", False),
        ("git://github.com/org/repo.git", False),
        ("", False),
    ],
)
def test_is_ssh_git_url(url: str, ssh: bool) -> None:
    from core.url_guard import is_ssh_git_url

    assert is_ssh_git_url(url) is ssh


# ---------------------------------------------------------------------------
# IPv6 addresses that carry an IPv4 one
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("address", "for_a_url", "for_a_code_host"),
    [
        # Mapped, 6to4 and Teredo (its server, then its client). A code host may
        # be on a private network.
        ("::ffff:127.0.0.1", False, False),
        ("::ffff:169.254.169.254", False, False),
        ("::ffff:100.100.100.200", False, False),
        ("::ffff:192.0.0.192", False, False),
        ("::ffff:100.64.0.1", False, True),
        ("::ffff:10.0.0.1", False, True),
        ("::ffff:93.184.216.34", True, True),
        ("2002:7f00:1::", False, False),
        ("2002:a9fe:a9fe::1", False, False),
        ("2002:a00:1::", False, True),
        ("2001:0:7f00:1:0:0:a247:27dd", False, False),
        ("2001:0:5db8:d822:0:0:80ff:fffe", False, False),
        # NAT64.
        ("64:ff9b::7f00:1", False, False),
        ("64:ff9b::a9fe:a9fe", False, False),
        # With a scope id, which says nothing about the address.
        ("fd00:ec2::254%1", False, False),
        # Carrying none.
        ("2606:2800:220:1:248:1893:25c8:1946", True, True),
        ("fd12::1", False, True),
    ],
)
def test_an_address_that_carries_an_ipv4_one_is_judged_by_both(
    monkeypatch: pytest.MonkeyPatch, address: str, for_a_url: bool, for_a_code_host: bool
) -> None:
    from core.url_guard import (
        CodeHostValidationError,
        GitUrlValidationError,
        screen_code_host,
        validate_git_url,
    )

    def answer(*_: Any, **__: Any) -> Any:
        return [(socket.AF_INET6, socket.SOCK_STREAM, 0, "", (address, 0, 0, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", answer)
    for host in (address, "git.example.com"):
        shown = f"[{host}]" if ":" in host else host
        if for_a_url:
            validate_git_url(f"https://{shown}/a/b.git")
        else:
            with pytest.raises(GitUrlValidationError):
                validate_git_url(f"https://{shown}/a/b.git")
        if for_a_code_host:
            assert screen_code_host(host) == str(ipaddress.ip_address(address))
        else:
            with pytest.raises(CodeHostValidationError):
                screen_code_host(host)


@pytest.mark.parametrize(
    ("address", "carried"),
    [
        ("::ffff:1.2.3.4", {"1.2.3.4"}),
        ("2002:102:304::", {"1.2.3.4"}),
        ("64:ff9b::102:304", {"1.2.3.4"}),
        ("2001:0:102:304::fafb:f9f8", {"1.2.3.4", "5.4.6.7"}),
        ("2606:4700::1111", set()),
        ("fe80::1%eth0", set()),
        ("1.2.3.4", set()),
    ],
)
def test_the_ipv4_addresses_an_address_carries(address: str, carried: set[str]) -> None:
    from core.url_guard import _with_carried_ipv4

    ip = ipaddress.ip_address(address)
    first, *others = _with_carried_ipv4(ip)
    assert str(first) == address.partition("%")[0] and {str(other) for other in others} == carried
