# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Connection addresses and the repository a project's ``git_url`` names.

Three rules, each a function, so the service and its tests share them:

- :func:`normalize_base_url` turns what a super_admin typed into the one form
  stored: ``scheme://host[:port][/prefix]``, lower-case host, no credentials,
  query, fragment or trailing slash.
- :func:`derive_api_base` is the only place the API address comes from. It is
  never input: an operator who could type it could point the token anywhere.
- :func:`repo_full_name_from_git_url` derives the repository from the
  project's ``git_url`` and refuses a URL on another host. The portal never
  takes a repository name from request input for a connection-backed call
  (plan row 4-07).

No error message here repeats a ``git_url`` or a base URL: either may carry a
token in its userinfo segment.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

_SEGMENT = r"[A-Za-z0-9][A-Za-z0-9._-]*"

#: The same shapes ``schemas.policy_gate`` accepts for the PR comment.
REPO_PATTERNS: dict[str, re.Pattern[str]] = {
    "github": re.compile(rf"\A{_SEGMENT}/{_SEGMENT}\Z"),
    "gitlab": re.compile(rf"\A{_SEGMENT}(?:/{_SEGMENT}){{1,7}}\Z"),
}

_HOST_RE = re.compile(r"\A[a-z0-9]([a-z0-9.-]*[a-z0-9])?\Z")
_PREFIX_RE = re.compile(r"\A(/[A-Za-z0-9._~-]+)*\Z")
#: The SCP form ``user@host:path``. The user part is plain (the same rule as
#: ``core.url_guard``: no ``:``, ``/``, ``@``, brackets or spaces) and the
#: host ends at the first ``:``, so the split is the one ``git`` makes.
_SCP_RE = re.compile(
    r"\A(?:(?P<user>[A-Za-z0-9._~+-]+)@)?(?P<host>[^:/@\[\]\s]+):(?P<path>[^\s]+)\Z"
)
#: The SCP host itself, as in ``core.url_guard``: letters, digits, ``.`` and
#: ``-`` only; a trailing dot is refused separately.
_SCP_HOST_RE = re.compile(r"\A[A-Za-z0-9.-]+\Z")

#: The public GitHub API lives on another host than the web address.
_GITHUB_PUBLIC_HOST = "github.com"
_GITHUB_PUBLIC_API = "https://api.github.com"
_DEFAULT_PORTS = {"http": 80, "https": 443}


class RepoAddressError(ValueError):
    """A base URL or ``git_url`` the connection rules refuse."""


class HostMismatch(RepoAddressError):
    """The ``git_url`` is on another host than the connection."""


def normalize_base_url(raw: str, *, allow_http: bool) -> str:
    """The stored form of a connection's web address."""
    value = (raw or "").strip()
    if not value or len(value) > 2048:
        raise RepoAddressError("base_url must be a non-empty URL of at most 2048 characters")
    parts = urlsplit(value)
    scheme = parts.scheme.lower()
    allowed = ("https", "http") if allow_http else ("https",)
    if scheme not in allowed:
        raise RepoAddressError("base_url must use https" + (" or http" if allow_http else ""))
    if parts.username or parts.password or "@" in parts.netloc:
        raise RepoAddressError("base_url must not carry credentials")
    if parts.query or parts.fragment:
        raise RepoAddressError("base_url must not carry a query or fragment")
    host = (parts.hostname or "").lower()
    if not host or not _HOST_RE.match(host):
        raise RepoAddressError("base_url must name a DNS host or an IPv4 address")
    try:
        port = parts.port
    except ValueError as exc:
        raise RepoAddressError("base_url has an invalid port") from exc
    prefix = parts.path.rstrip("/")
    if not _PREFIX_RE.match(prefix) or any(seg in (".", "..") for seg in prefix.split("/")):
        raise RepoAddressError("base_url path must be plain segments, such as /gitlab")
    netloc = host if port is None or port == _DEFAULT_PORTS[scheme] else f"{host}:{port}"
    return f"{scheme}://{netloc}{prefix}"


def derive_api_base(host_kind: str, base_url: str) -> str:
    """The API address for a normalized base URL."""
    parts = urlsplit(base_url)
    if host_kind == "github":
        if (parts.hostname or "") == _GITHUB_PUBLIC_HOST and not parts.path:
            return _GITHUB_PUBLIC_API
        return f"{base_url}/api/v3"
    if host_kind == "gitlab":
        return f"{base_url}/api/v4"
    raise RepoAddressError("host_kind must be github or gitlab")


def _effective_port(scheme: str, port: int | None) -> int | None:
    return port if port is not None else _DEFAULT_PORTS.get(scheme)


def repository_on_host(git_url: str | None, *, host_kind: str, base_url: str) -> bool:
    """Whether ``git_url`` names a repository on the host at ``base_url``."""
    try:
        repo_full_name_from_git_url(git_url, host_kind=host_kind, base_url=base_url)
    except RepoAddressError:
        return False
    return True


def repo_full_name_from_git_url(git_url: str | None, *, host_kind: str, base_url: str) -> str:
    """The repository path ``git_url`` names on the connection's host.

    Accepts the forms a project's ``git_url`` takes: ``https://``,
    ``http://``, ``ssh://``, ``git://`` and the SCP form ``git@host:path``.
    The host must equal the connection's host; for an http(s) ``git_url`` the
    port must match too and the connection's path prefix is removed (a GitLab
    under ``/gitlab`` clones from ``https://host/gitlab/group/project.git``).
    SSH and git URLs carry no prefix and use their own port.
    """
    if not git_url or not isinstance(git_url, str):
        raise RepoAddressError("project has no git_url")
    base = urlsplit(base_url)
    base_host = (base.hostname or "").lower()
    candidate = git_url.strip()

    scp = None if "://" in candidate else _SCP_RE.match(candidate)
    if scp is not None and scp.group("user") is None and "@" in candidate:
        # An ``@`` that is not after a plain user part: git and this parser
        # could split the string differently, so it is refused.
        raise RepoAddressError("git_url in SCP form must be user@host:path with a plain user part")
    if scp is not None and (
        not _SCP_HOST_RE.match(scp.group("host")) or scp.group("host").endswith(".")
    ):
        raise RepoAddressError("git_url in SCP form must name a plain host")
    if scp is not None:
        host = scp.group("host").lower()
        path = "/" + scp.group("path")
        strip_prefix = False
        port_ok = True
    else:
        try:
            parts = urlsplit(candidate)
            parsed_host = parts.hostname
        except ValueError as exc:
            raise RepoAddressError("git_url is not a valid URL") from exc
        scheme = parts.scheme.lower()
        if scheme not in ("https", "http", "ssh", "git", "git+ssh"):
            raise RepoAddressError("git_url scheme is not one a connection can serve")
        host = (parsed_host or "").lower()
        path = parts.path
        try:
            port = parts.port
        except ValueError as exc:
            raise RepoAddressError("git_url has an invalid port") from exc
        if scheme in ("https", "http"):
            strip_prefix = True
            port_ok = _effective_port(scheme, port) == _effective_port(base.scheme, base.port)
        else:
            strip_prefix = False
            port_ok = True

    if not host or host != base_host or not port_ok:
        raise HostMismatch("git_url is not on the connection's host")

    if strip_prefix and base.path:
        if not (path == base.path or path.startswith(base.path + "/")):
            raise HostMismatch("git_url is not under the connection's path")
        path = path[len(base.path) :]

    path = path.strip("/")
    if path.endswith(".git"):
        path = path[: -len(".git")]
    pattern = REPO_PATTERNS.get(host_kind)
    if pattern is None:
        raise RepoAddressError("host_kind must be github or gitlab")
    if not pattern.match(path):
        raise RepoAddressError(f"git_url does not name a {host_kind} repository path")
    return path


__all__ = [
    "REPO_PATTERNS",
    "HostMismatch",
    "RepoAddressError",
    "repository_on_host",
    "derive_api_base",
    "normalize_base_url",
    "repo_full_name_from_git_url",
]
