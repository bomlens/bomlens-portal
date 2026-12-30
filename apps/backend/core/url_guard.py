# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
SSRF guard for user-supplied URLs. Phase 2 PR #8, generalized for #385.

A scan worker fetches the project's `git_url` to feed cdxgen / ORT. That URL
arrives from user input (`POST /v1/projects` body, later GitHub webhook
metadata) and therefore needs to be filtered before the worker performs any
network I/O against it. #385 added a second caller with the same shape: a
finding's `ticket_url`, fetched on demand to read the ticket's state back.
Both go through the SAME resolve-and-screen core
(:func:`_validate_and_resolve`); the scheme allow-list differs (git needs
`ssh`/`git`/`git+ssh` on top of `http(s)`, a ticket URL never does), but the
IP-safety check, which is the part a mistake would actually be dangerous in,
is written once.

The git-URL guard runs at TWO layers:

1. **Schema boundary** — `schemas.scan.ProjectCreate.git_url` invokes
   :func:`validate_git_url` so a malformed or dangerous URL never reaches
   the database. Failures surface as 422 problem+json via the Pydantic
   validation handler.
2. **Worker boundary** — the source-scan task re-validates immediately
   before invoking `git clone` (defence in depth: the row could have been
   updated since creation, or a future ingest path may bypass the schema).

Reject categories (security review reviewed):

- Schemes other than http/https/ssh/git/git+ssh — blocks ``file://``,
  ``data:``, ``javascript:``, ``gopher://``, etc.
- Hostnames resolving to RFC 1918 / loopback / link-local / multicast
  ranges — blocks lateral movement to internal services.
- Cloud instance-metadata endpoints (AWS / GCP / Azure / Alibaba / OCI) by
  literal IP and by canonical hostname — blocks IMDSv1 credential theft.
- URLs longer than 2048 chars — matches the schema column cap and avoids
  pathological inputs.

DNS rebinding (PR #9 closure of I-1):

  :func:`validate_git_url` continues to behave exactly as it did in PR #8 —
  it returns the normalized URL string. For the worker fetch path we now
  expose :func:`validate_git_url_with_ip`, which returns
  ``(normalized_url, resolved_ip)`` so the caller can pin the IP into the
  ``git`` invocation (``git -c http.curloptResolve=host:port:ip clone ...``)
  and close the TOCTOU window between DNS check and connect. The DNS
  resolution happens *once*, inside the validator, and the same address is
  the one the worker forces ``git`` to dial — there is no second resolve.

  Trade-off: when DNS returns multiple A records (round-robin, anycast),
  we pin the *first* address only. Operators who need the failover
  behaviour can opt out of pinning at the call site, but the safe default
  is "one DNS answer, one connection" because anything else re-opens the
  rebinding window.

The ticket-URL guard (#385), :func:`validate_http_url`, reuses the same
resolve-and-screen core with an ``http``/``https``-only scheme allow-list
and no SCP-form parsing (a ticket URL is never written in SCP shorthand).
It does NOT yet have an IP-pinned variant: the caller (a user-triggered
"refresh ticket status" button, not an unattended poller) re-resolves and
re-screens at connect time via the same validator, which is the level of
protection :func:`validate_git_url` shipped with in PR #8, before PR #9
closed the DNS-rebinding TOCTOU window for the (higher-volume, unattended)
git-fetch path. Whether the ticket path needs the same IP-pinning treatment
before it ships is exactly the security review #385 requires before merge.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlsplit

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Match the column cap on `projects.git_url` (schemas.scan.ProjectCreate).
_MAX_URL_LENGTH = 2048

# We accept the same Git transports the schema layer permits. ``git+ssh``
# variants from Python package metadata are folded into ``ssh``.
_GIT_ALLOWED_SCHEMES = frozenset(
    {
        "http",
        "https",
        "git",
        "ssh",
        "git+ssh",
    }
)

# A ticket URL is a browser link (Jira / GitHub / GitLab issue page) or an
# API endpoint derived from one, never an SSH transport, so the allow-list
# is narrower than git's.
_HTTP_ALLOWED_SCHEMES = frozenset({"http", "https"})

# Cloud / on-prem instance-metadata endpoints that must never be reached
# from a worker. We list both the IP form (for direct IP URLs) and the
# canonical hostname (for DNS-based URLs that the resolver might miss when
# the host has a public-IP A record but resolves to a metadata route).
_METADATA_HOSTNAMES = frozenset(
    {
        "metadata.google.internal",
        "metadata",
        "metadata.aws.amazon.com",
        "metadata.azure.com",
        "metadata.oraclecloud.com",
    }
)

_METADATA_IPS = frozenset(
    {
        "169.254.169.254",  # AWS, GCP, Azure, OCI canonical
        "100.100.100.200",  # Alibaba Cloud
        "192.0.0.192",      # Oracle Cloud (legacy)
        "fd00:ec2::254",    # AWS IPv6 link-local-ish
    }
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class UrlValidationError(ValueError):
    """Raised when a URL fails the shared SSRF guard core.

    Inherits from ``ValueError`` so Pydantic field_validators can re-raise
    without wrapping; FastAPI's RequestValidationError handler (core/errors.py)
    turns the resulting 422 into RFC 7807 problem+json. Callers catch their
    OWN subclass below rather than this one, so a git-URL catch site can
    never accidentally swallow a ticket-URL failure or vice versa.
    """


class GitUrlValidationError(UrlValidationError):
    """Raised when a git URL fails the SSRF guard."""


class TicketUrlValidationError(UrlValidationError):
    """Raised when a finding's ticket URL fails the SSRF guard (#385)."""


class CodeHostValidationError(UrlValidationError):
    """Raised when a code host connection's address fails the guard (4-07)."""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _strip_scp_form(url: str) -> str | None:
    """Translate ``git@host:path`` (SCP form) to a urlsplit-friendly URL.

    Returns ``None`` if the input is not in SCP form.
    """
    if "://" in url:
        return None
    # SCP form requires `<userinfo>@<host>:<path>` with no scheme.
    if "@" not in url:
        return None
    userinfo, _, rest = url.partition("@")
    host, sep, path = rest.partition(":")
    if not sep or not host:
        return None
    # M-2 (security review round 1): SCP form requires *both* a userinfo
    # segment AND a non-empty path. `@host:foo` and `git@host:` look syntactically
    # similar to SCP but are degenerate — git would error out on the worker.
    # Reject early so the schema layer surfaces a 422 instead of letting the
    # worker burn time on a doomed clone.
    if not userinfo or not path:
        return None
    # Reject host segments that look like IPv6 (which the SCP form does not
    # support) — those should always use an explicit ssh:// scheme.
    if ":" in host:
        return None
    return f"ssh://{userinfo}@{host}/{path}"


#: What an SCP-style user part may hold. Narrow on purpose: no ``:``, ``/``,
#: ``@``, brackets or spaces, so the URL splits into user, host and path the
#: same way here as in ``git`` (see :func:`_scp_split_differs`).
_SCP_USER_RE = re.compile(r"\A[A-Za-z0-9._~+-]+\Z")

#: What an SCP-style host may hold: a DNS name or an IPv4 literal, letters,
#: digits, ``.`` and ``-`` only (no ``#``, ``?``, spaces, brackets, ``/`` or
#: ``@``). A trailing dot is refused separately.
_SCP_HOST_RE = re.compile(r"\A[A-Za-z0-9.-]+\Z")


def is_ssh_git_url(url: str) -> bool:
    """Whether ``git`` would open ``url`` over SSH: ``ssh://``, ``git+ssh://``
    or the ``user@host:path`` form."""
    candidate = url.strip()
    if "://" in candidate:
        return candidate.split("://", 1)[0].lower() in {"ssh", "git+ssh"}
    return _strip_scp_form(candidate) is not None


_DEFAULT_PORTS = {"http": 80, "https": 443, "ssh": 22, "git": 9418}


def git_url_server(url: str | None) -> tuple[str, str, int | None] | None:
    """The server an address names, as ``(scheme, host, port)``; None for no address.

    A default port and the ``user@host:path`` form compare equal to their
    written-out forms. An address that names no server equals only itself.
    """
    candidate = (url or "").strip()
    if not candidate:
        return None
    try:
        parts = urlsplit(_strip_scp_form(candidate) or candidate)
        host, port = (parts.hostname or "").lower(), parts.port
    except ValueError:
        return ("", candidate, None)
    if not host:
        return ("", candidate, None)
    scheme = parts.scheme.lower().removeprefix("git+")
    return (scheme, host, _DEFAULT_PORTS.get(scheme) if port is None else port)


def _scp_split_differs(url: str) -> bool:
    """Whether ``git`` would split this SCP-style URL differently from us.

    :func:`_strip_scp_form` takes the user part up to the first ``@`` and the
    host up to the next ``:``. ``git`` takes everything before the first
    ``:`` as ``user@host`` and reads a ``/`` before that colon as a local
    path. The two agree only when the user part is plain and the host is a
    plain name (:data:`_SCP_HOST_RE`, no trailing dot); any other SCP-style
    string is refused rather than interpreted.
    """
    if _strip_scp_form(url) is None:
        return False
    userinfo, _, rest = url.partition("@")
    host = rest.partition(":")[0]
    git_host_part = url.partition(":")[0]
    return (
        not _SCP_USER_RE.match(userinfo)
        or not _SCP_HOST_RE.match(host)
        or host.endswith(".")
        or git_host_part != f"{userinfo}@{host}"
    )


def _resolve_host_addresses(
    host: str, *, field_name: str, error_cls: type[UrlValidationError]
) -> list[ipaddress._BaseAddress]:
    """Resolve `host` to all of its IP addresses.

    A literal IP is returned directly (no DNS hit). On resolution failure we
    raise ``error_cls``; letting the caller act on an unresolvable hostname
    gives the attacker a free DNS oracle.
    """
    # If `host` is a literal IP, ip_address parses it directly.
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(host, None)
    except OSError as exc:  # gaierror, herror
        raise error_cls(
            f"{field_name} host {host!r} could not be resolved: {exc}"
        ) from exc

    out: list[ipaddress._BaseAddress] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = sockaddr[0]
        try:
            out.append(ipaddress.ip_address(ip_str))
        except ValueError:
            continue
    if not out:
        raise error_cls(
            f"{field_name} host {host!r} resolved to no usable IP addresses"
        )
    return out


_WHITE_SPACE = re.compile(r"[\s\x00-\x1f\x7f]")

# A tab or line break inside an address: ``urlsplit`` drops it and ``git`` does
# not, so the two would read different addresses.
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")

_CGNAT_V4 = ipaddress.ip_network("100.64.0.0/10")  # RFC 6598


#: The well-known prefix of NAT64 (RFC 6052): the last 32 bits are the IPv4 address.
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _with_carried_ipv4(ip: ipaddress._BaseAddress) -> list[ipaddress._BaseAddress]:
    """``ip`` without its scope id, and the IPv4 addresses it carries: where a
    connection can end."""
    found = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        found = [ipaddress.IPv6Address(int(ip))]
        carried = [ip.ipv4_mapped, ip.sixtofour, *(ip.teredo or ())]
        if ip in _NAT64:
            carried.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        found += [address for address in carried if address is not None]
    return found


def _is_dangerous_address(ip: ipaddress._BaseAddress) -> bool:
    """True if the IP, or an IPv4 address it carries, is in any non-routable /
    metadata range we reject."""
    return any(map(_is_dangerous, _with_carried_ipv4(ip)))


def _is_dangerous(ip: ipaddress._BaseAddress) -> bool:
    if ip.is_loopback:
        return True
    if ip.is_private:
        return True
    if ip.is_link_local:
        return True
    if ip.is_multicast:
        return True
    if ip.is_reserved:
        return True
    if ip.is_unspecified:
        return True
    # M-1 (security review round 1): RFC 6598 CGNAT range. Some K8s CNIs
    # (Calico default) and ISP NAT use 100.64.0.0/10 for internal services;
    # `is_private` does not cover it.
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_V4:
        return True
    if str(ip) in _METADATA_IPS:
        return True
    return False


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def _validate_and_resolve(
    url: str,
    *,
    field_name: str,
    error_cls: type[UrlValidationError],
    allowed_schemes: frozenset[str],
    strip_scp_form: bool,
) -> tuple[str, ipaddress._BaseAddress]:
    """Shared core of every ``validate_*`` function in this module.

    Returns ``(normalized_url, first_safe_ip)``. Raises ``error_cls`` on any
    rejection, with messages naming ``field_name`` so a git-URL failure and a
    ticket-URL failure read distinctly even though they share this body.

    Splitting the implementation out lets an IP-pin variant return the
    address without re-doing DNS, which is the whole point of that layer
    (PR #9 / I-1, git-only today). A second resolve here would re-open the
    TOCTOU window that closes.
    """
    if not isinstance(url, str) or not url.strip():
        raise error_cls(f"{field_name} must be a non-empty string")

    candidate = url.strip()
    if len(candidate) > _MAX_URL_LENGTH:
        raise error_cls(f"{field_name} exceeds {_MAX_URL_LENGTH} characters")
    if _CONTROL_CHARACTERS.search(candidate):
        raise error_cls(f"{field_name} must not contain a tab, a line break or a control character")

    # Translate the SCP-style form (git@host:path) into ssh:// before parsing.
    # urlsplit treats scp form as path-only, which would let internal hosts
    # slip past the scheme/host checks otherwise. Only git URLs are ever
    # written in this shorthand.
    if strip_scp_form and _scp_split_differs(candidate):
        raise error_cls(
            f"{field_name} in SCP form must be user@host:path with a plain user "
            "part (letters, digits, '.', '_', '~', '+' or '-') and a plain host "
            "name (letters, digits, '.' or '-', no trailing dot); use an ssh:// "
            "URL otherwise"
        )
    parsed_input = (_strip_scp_form(candidate) if strip_scp_form else None) or candidate

    try:
        # urlsplit raises ValueError on a malformed bracketed host such as
        # ``ssh://[git@host/x``; callers expect this module's error class.
        parts = urlsplit(parsed_input)
        hostname = parts.hostname
    except ValueError as exc:
        raise error_cls(f"{field_name} is not a valid URL: {exc}") from exc
    scheme = (parts.scheme or "").lower()
    if scheme not in allowed_schemes:
        raise error_cls(
            f"{field_name} scheme {scheme!r} is not allowed; "
            f"use one of {sorted(allowed_schemes)}"
        )

    host = (hostname or "").lower()
    if not host:
        raise error_cls(f"{field_name} is missing a host component")

    # Hostname-level metadata block (covers DNS records that point at metadata
    # routers without ever resolving to a public IP).
    if host in _METADATA_HOSTNAMES:
        raise error_cls(f"{field_name} host {host!r} targets a cloud metadata endpoint")

    # Resolve and screen every IP the host maps to. We screen ALL addresses
    # so a multi-record DNS response with one bad entry is rejected.
    addresses = _resolve_host_addresses(host, field_name=field_name, error_cls=error_cls)
    for ip in addresses:
        if _is_dangerous_address(ip):
            raise error_cls(
                f"{field_name} host {host!r} resolves to a non-routable or metadata"
                f" address ({ip})"
            )

    # Pin the FIRST returned address. _resolve_host_addresses iterates
    # getaddrinfo in OS order, which already prefers IPv6 if the platform
    # is dual-stacked; we honour that. Round-robin DNS is intentionally
    # collapsed to a single answer — see module docstring trade-off note.
    return candidate, addresses[0]


def validate_git_url(url: str) -> str:
    """Validate a Git URL is safe to fetch from a worker.

    Returns the normalized URL on success, or raises
    :class:`GitUrlValidationError` with a human-readable reason.

    The check is intentionally synchronous and blocking on DNS — a few
    milliseconds at project-creation time is acceptable, and avoiding async
    here keeps the helper usable from sync Celery code as well.

    This is the schema-layer entry point. The worker-side fetch path uses
    :func:`validate_git_url_with_ip` so it can pin the resolved address
    into the ``git`` invocation and close the DNS-rebinding TOCTOU window.

    White space is refused here only, so an address stored before still scans.
    """
    normalized, _ip = _validate_and_resolve(
        url,
        field_name="git_url",
        error_cls=GitUrlValidationError,
        allowed_schemes=_GIT_ALLOWED_SCHEMES,
        strip_scp_form=True,
    )
    if _WHITE_SPACE.search(normalized):
        raise GitUrlValidationError("git_url must not contain a space")
    return normalized


def validate_http_url(url: str) -> str:
    """Validate an http(s) URL is safe to fetch on demand (#385).

    Returns the normalized URL on success, or raises
    :class:`TicketUrlValidationError` with a human-readable reason. Shares
    every IP-safety check :func:`validate_git_url` uses; the only
    difference is the narrower ``http``/``https``-only scheme allow-list
    and no SCP-form parsing.

    Not IP-pinned (see the module docstring's #385 note); the caller
    re-validates at connect time via this same function rather than reusing
    a resolved address from an earlier call.
    """
    normalized, _ip = _validate_and_resolve(
        url,
        field_name="ticket_url",
        error_cls=TicketUrlValidationError,
        allowed_schemes=_HTTP_ALLOWED_SCHEMES,
        strip_scp_form=False,
    )
    return normalized


def validate_git_url_with_ip(url: str) -> tuple[str, str]:
    """Validate a Git URL and return ``(normalized_url, resolved_ip_string)``.

    Worker-side defence-in-depth (PR #9 / I-1 closure):

    The schema layer already ran :func:`validate_git_url` before the row
    was persisted, but the worker may run minutes (or, on retry, hours)
    after that — a hostname could have rotated to a private address in
    that window. We re-validate here AND surface the resolved IP so the
    fetch step can pass ``git -c http.curloptResolve=host:port:ip`` and
    guarantee the connection lands on the address we screened.

    The ``resolved_ip`` is a string suitable for direct use in
    ``http.curloptResolve`` (IPv4 dotted form or IPv6 bracketed-form
    consumers handle separately). Callers that want to skip IP-pinning
    can ignore the second element.
    """
    normalized, ip = _validate_and_resolve(
        url,
        field_name="git_url",
        error_cls=GitUrlValidationError,
        allowed_schemes=_GIT_ALLOWED_SCHEMES,
        strip_scp_form=True,
    )
    return normalized, str(ip)


def _is_never_a_code_host(ip: ipaddress._BaseAddress) -> bool:
    """Addresses a code host connection may never reach.

    Narrower than :func:`_is_dangerous_address` on purpose: RFC 1918 and CGNAT
    addresses stay reachable, because a self-hosted GitLab on the company
    network is the ordinary case for a token connection, and only a
    super_admin can enter the address. Loopback, link-local (which covers the
    cloud metadata address), multicast, reserved, unspecified and the listed
    metadata addresses are refused, since no code host lives there and they
    are where an SSRF would aim. An IPv6 address that carries an IPv4 one is
    refused when that one is.
    """
    return any(
        address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        or str(address) in _METADATA_IPS
        for address in _with_carried_ipv4(ip)
    )


def screen_code_host_name(host: str, *, what: str = "code host") -> str:
    """The checks on a code host that need no DNS, returning the clean name.

    Used on its own when an environment proxy carries the request
    (``integrations.vcs.pinning.environment_proxy_for``): the proxy resolves
    the name and owns egress policy, and the backend may not be able to
    resolve it at all. Metadata names and ``localhost`` are still refused,
    and an IP literal is screened like a resolved address. ``what`` names the
    kind of host in the messages, for callers whose host is not a code host.
    """
    name = (host or "").strip().lower()
    if not name:
        raise CodeHostValidationError(f"{what} is missing")
    if name in _METADATA_HOSTNAMES or name == "localhost" or name.endswith(".localhost"):
        raise CodeHostValidationError(f"{what} {name!r} is not allowed")
    try:
        literal = ipaddress.ip_address(name.strip("[]"))
    except ValueError:
        return name
    if _is_never_a_code_host(literal):
        raise CodeHostValidationError(
            f"{what} {name!r} resolves to a loopback, link-local or metadata address"
        )
    return name


def screen_code_host(host: str, *, what: str = "code host") -> str:
    """Resolve a code host, refuse it if any address is never a code host,
    and return the address to dial.

    Called when a connection is stored and again each time one is resolved
    for an outbound call, so a host whose DNS later points somewhere refused
    stops being used. The caller dials the returned address for the rest of
    that use (``integrations.vcs.pinning``) and does not resolve the name
    again, which closes the window a DNS rebinding would use. A literal IP is
    screened without DNS and returned as is. Messages name the host, which is
    not secret (the API returns it), and never a URL.
    """
    name = screen_code_host_name(host, what=what)
    addresses = _resolve_host_addresses(
        name, field_name=what, error_cls=CodeHostValidationError
    )
    for ip in addresses:
        if _is_never_a_code_host(ip):
            raise CodeHostValidationError(
                f"{what} {name!r} resolves to a loopback, link-local or metadata address"
            )
    return str(addresses[0])


__all__ = [
    "CodeHostValidationError",
    "GitUrlValidationError",
    "TicketUrlValidationError",
    "UrlValidationError",
    "validate_git_url",
    "git_url_server",
    "is_ssh_git_url",
    "validate_git_url_with_ip",
    "screen_code_host",
    "screen_code_host_name",
    "validate_http_url",
]
