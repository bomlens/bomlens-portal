# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Package registry addresses the engine's stage 1 takes from the worker's environment.

Stage 1 resolves the scanned project's dependencies. On a network that only
reaches a package mirror it needs the mirror's address, which the operator puts
in the engine worker's environment under the name the tool itself reads
(``PIP_INDEX_URL``, ``NPM_CONFIG_REGISTRY`` and so on).

Three rules hold here:

* the names are listed in :data:`ENGINE_REGISTRY_ENV`, not asked of the runner
  package, so a runner upgrade that takes a new name does not start passing it
  before somebody looked at it;
* a value in the wrong form fails the scan before any container starts. Left
  out quietly, the build would resolve from the public registry and the scan
  would succeed with a wrong SBOM;
* no value is written anywhere: errors, warnings and the scan's metadata carry
  names only, and :func:`output_mask` hides the addresses in what the build
  prints. Everything handed to stage 1 is readable by the scanned project's
  code, so an address must not hold a secret in the first place.
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Callable, Mapping
from typing import Final
from urllib.parse import urlsplit

import structlog

from integrations.bomlens.engine_util import BomLensEngineError, is_loopback_proxy

log = structlog.get_logger("integrations.bomlens.registry_env")

VALUE_MAX_CHARS: Final = 1024

#: The forms a value can have; each has a checker in :data:`_CHECKS`.
ADDRESS: Final = "address"
CARGO_INDEX: Final = "cargo-index"
CARGO_PROTOCOL: Final = "cargo-protocol"
CARGO_NAME: Final = "cargo-name"
GO_PATTERNS: Final = "go-patterns"
GO_CHECKSUM_PATTERNS: Final = "go-checksum-patterns"

#: The names handed to stage 1 when the worker has them set, with the form of
#: each value. ``CARGO_REGISTRIES_<NAME>_INDEX`` and ``_PROTOCOL`` are added by
#: :func:`_form_of`.
#:
#: ``GITHUB_API_URL`` is one the runner takes and this list leaves out: it is
#: BomLens Portal's own setting for the GitHub App and PR comments, compose
#: always fills it in, and a GitHub Enterprise Server address in it is not
#: where the licences of public packages are.
ENGINE_REGISTRY_ENV: Final[Mapping[str, str]] = {
    "MVNW_REPOURL": ADDRESS,
    "NPM_CONFIG_REGISTRY": ADDRESS,
    "npm_config_registry": ADDRESS,
    "YARN_NPM_REGISTRY_SERVER": ADDRESS,
    "PIP_INDEX_URL": ADDRESS,
    "UV_INDEX_URL": ADDRESS,
    "UV_DEFAULT_INDEX": ADDRESS,
    "CARGO_REGISTRY_DEFAULT": CARGO_NAME,
    "BUNDLE_MIRROR__RUBYGEMS__ORG": ADDRESS,
    "GOPRIVATE": GO_CHECKSUM_PATTERNS,
    "GONOSUMDB": GO_CHECKSUM_PATTERNS,
    "GONOPROXY": GO_PATTERNS,
    # Where cdxgen looks up licences.
    "NPM_URL": ADDRESS,
    "PYPI_URL": ADDRESS,
    "MAVEN_CENTRAL_URL": ADDRESS,
    "RUST_CRATES_URL": ADDRESS,
    "RUBYGEMS_V1_URL": ADDRESS,
    "NUGET_URL": ADDRESS,
    "GO_PKG_URL": ADDRESS,
    "PUB_DEV_URL": ADDRESS,
}

_CARGO_PREFIX: Final = "CARGO_REGISTRIES_"
_CARGO_REGISTRY_RE: Final = re.compile(r"CARGO_REGISTRIES_[A-Z0-9_]{1,48}_(INDEX|PROTOCOL)")

#: Names an operator may expect to work and that are not handed on. The scan
#: goes on with a warning, not a failure: the in-process pipeline reads some of
#: them, and an environment shared by all workers brings them here too.
NOT_PASSED: Final = (
    # A second index lets a public package take an internal one's name.
    "PIP_EXTRA_INDEX_URL",
    # These switch TLS or checksum verification off.
    "PIP_TRUSTED_HOST",
    "GOINSECURE",
    # They name files on worker-scan, which the engine does not have.
    "MVN_ARGS",
    "NPM_CONFIG_USERCONFIG",
    "PIP_CONFIG_FILE",
)

#: Registry settings the adapter already passed before this module.
_GO_ADDRESS_NAMES: Final = ("GOPROXY", "GOSUMDB")

_LOGIN: Final = "it must not hold a user name or password (no @ or %40)"


def _form_of(name: str) -> str | None:
    match = _CARGO_REGISTRY_RE.fullmatch(name)
    if match is not None:
        return CARGO_INDEX if match.group(1) == "INDEX" else CARGO_PROTOCOL
    return ENGINE_REGISTRY_ENV.get(name)


def _holds_login(value: str) -> bool:
    return "@" in value or "%40" in value


# Each checker returns the rule the value breaks, or None. The rule goes into
# the scan's error message, so it never quotes the value.


def _check_address(value: str, schemes: tuple[str, ...] = ("https://", "http://")) -> str | None:
    """One http(s) address, read more strictly than the runner reads it.

    Node's URL parser takes ``https:/u:p@h``, ``https:\\\\u:p@h`` and
    ``https:u:p@h`` for ``https://u:p@h``, so the exact start is required and
    a backslash is refused, on top of the ban on ``@`` everywhere.
    """
    if any(c in value for c in " ,|"):
        return "it must be one address, not a list"
    if "\\" in value:
        return "it must not hold a backslash"
    if not value.startswith(schemes):
        return f"it must start with {' or '.join(schemes)}"
    if "?" in value or "#" in value:
        return "it must not have a query or a fragment"
    bad_host = "it must name a valid host and port"
    address = value.removeprefix("sparse+")
    try:
        parts = urlsplit(address)
        host, port = parts.hostname or "", parts.port
    except ValueError:
        return bad_host
    if port == 0 or parts.netloc.endswith(":") or not _valid_host(host, parts.netloc):
        return bad_host
    if is_loopback_proxy(address):
        return "it must not name the machine itself (localhost or a loopback address)"
    return None


def _valid_host(host: str, netloc: str) -> bool:
    if "[" in netloc:
        if not re.fullmatch(r"\[[^\]%]*\](?::[0-9]+)?", netloc):
            return False
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return False
        return True
    labels = host.removesuffix(".").split(".")
    return len(host) <= 253 and all(
        re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", label) for label in labels
    )


def _check_cargo_index(value: str) -> str | None:
    return _check_address(value, ("https://", "http://", "sparse+https://"))


def _check_cargo_protocol(value: str) -> str | None:
    return None if value in ("git", "sparse") else "it must be git or sparse"


def _check_cargo_name(value: str) -> str | None:
    if re.fullmatch(r"[a-z0-9_-]+", value):
        return None
    return "it must be a registry name of lower-case letters, digits, - and _"


#: One element of Go's ``path.Match`` syntax: a wildcard (``*``, ``?``, a
#: character class) or a literal character, which a backslash may escape.
_CLASS_CHAR: Final = r"(?:\\.|[^\\\]-])"
_GLOB_TOKEN: Final = re.compile(
    rf"(?P<wild>\*|\?|\[(?:\^|(?!\^))(?:{_CLASS_CHAR}(?:-{_CLASS_CHAR})?)+\])|\\(?P<escaped>.)|(?P<plain>[^\\\[])"
)


def _has_fixed_host_label(item: str) -> bool | None:
    """Whether the host part of a Go pattern has a label with no wildcard in it.

    ``None`` when ``item`` is not a valid pattern: Go ignores such an item
    without a word, so the module it was meant for would go to the public proxy.
    """
    labels = [""]
    fixed = [True]
    in_host = True
    position = 0
    while position < len(item):
        match = _GLOB_TOKEN.match(item, position)
        if match is None:
            return None
        position = match.end()
        char = match.group("escaped") or match.group("plain")
        if char == "/":
            in_host = False
        if not in_host:
            continue
        if char is None:
            fixed[-1] = False
        elif char == ".":
            labels.append("")
            fixed.append(True)
        else:
            labels[-1] += char
    return any(label and whole for label, whole in zip(labels, fixed, strict=True))


def _check_go_patterns(value: str, *, checksum: bool = False) -> str | None:
    bad = "it must be a comma-separated list of Go module path patterns, with no spaces or scheme"
    items = [item for item in value.split(",") if item]
    if not items or " " in value or "|" in value or "://" in value:
        return bad
    for item in items:
        fixed = _has_fixed_host_label(item)
        if fixed is None:
            return bad
        if checksum and not fixed:
            return (
                "each pattern must spell out a part of the host name; one of wildcards only "
                "would switch checksum verification off for every module"
            )
    return None


def _check_go_checksum_patterns(value: str) -> str | None:
    return _check_go_patterns(value, checksum=True)


_CHECKS: Final[Mapping[str, Callable[[str], str | None]]] = {
    ADDRESS: _check_address,
    CARGO_INDEX: _check_cargo_index,
    CARGO_PROTOCOL: _check_cargo_protocol,
    CARGO_NAME: _check_cargo_name,
    GO_PATTERNS: _check_go_patterns,
    GO_CHECKSUM_PATTERNS: _check_go_checksum_patterns,
}


def problem_with(form: str, value: str) -> str | None:
    """The rule ``value`` breaks for its form, or ``None`` when it can be handed on."""
    if len(value) > VALUE_MAX_CHARS:
        return f"it must not be longer than {VALUE_MAX_CHARS} characters"
    # Line breaks, tabs and NUL (Node drops a tab inside an address), and
    # look-alikes of the characters the rules below look for.
    if not all(" " <= c <= "~" for c in value):
        return "it must hold printable ASCII characters only"
    if _holds_login(value):
        return _LOGIN
    return _CHECKS[form](value)


def _refused(name: str, rule: str) -> BomLensEngineError:
    return BomLensEngineError(f"{name} in the engine worker's environment is not usable: {rule}")


def registry_env(stage1_env: Mapping[str, object]) -> dict[str, str]:
    """The registry settings the worker's environment holds, checked, for stage 1.

    ``stage1_env`` is what stage 1 gets already, ``GOPROXY`` and ``GOSUMDB`` included.

    Raises :class:`BomLensEngineError` for a value in the wrong form. Read per
    call. For source scans only: an image scan resolves no dependencies. Its
    policy still carries ``GOPROXY``, so the runner's own refusal of a login
    there (``https://user:password@...``) fails an image scan as well.
    """
    env: dict[str, str] = {}
    for name, value in sorted(os.environ.items()):
        if not value:
            continue
        form = _form_of(name)
        if form is None:
            # A Cargo registry setting of any other shape (a token, a name in
            # lower case) would otherwise be dropped without a word.
            if name in NOT_PASSED or name.startswith(_CARGO_PREFIX):
                log.warning("bomlens_registry_env_not_passed", name=name)
            continue
        rule = problem_with(form, value)
        if rule is not None:
            raise _refused(name, rule)
        if value.startswith("http://"):
            log.warning("bomlens_registry_env_plain_http", name=name)
        env[name] = value
    # The runner looks for a login in GOPROXY only behind ``://``, and not at
    # all in GOSUMDB, whose optional address follows the database's name.
    for name in _GO_ADDRESS_NAMES:
        if _holds_login(str(stage1_env.get(name, ""))):
            raise _refused(name, _LOGIN)
    return env


def passed_names(stage1_env: Mapping[str, object]) -> list[str]:
    """The registry settings among what stage 1 got, for the scan's metadata."""
    return sorted(n for n in stage1_env if _form_of(n) is not None or n in _GO_ADDRESS_NAMES)


#: ``scheme://host[:port][/path]``, read loosely: Go takes a ``GOPROXY`` entry
#: with no scheme, and one written wrong is still printed by the tool.
_ADDRESS_PARTS: Final = re.compile(
    r"(?P<head>(?:[a-z][a-z0-9+.-]*:[/\\]*)?)(?P<host>[^/\\]*)(?P<path>.*)", re.I | re.S
)
_DEFAULT_PORTS: Final[Mapping[str, str]] = {"https:": ":443", "http:": ":80"}

#: A path shorter than this is not hidden on its own: ``/simple`` is in too
#: many other lines, and too short for a token.
_PATH_MIN_CHARS: Final = 8


def _addresses_in(name: str, value: str) -> list[str]:
    tokens = [t for t in re.split(r"[\s,|]+", value) if t]
    if name == "GOSUMDB":
        # The first field is the database's name and key, not an address.
        return [t for i, t in enumerate(tokens) if i or "://" in t]
    if name == "GOPROXY":
        return [t for t in tokens if t not in ("direct", "off")]
    return tokens if _form_of(name) in (ADDRESS, CARGO_INDEX) else []


def _address_pattern(address: str) -> tuple[int, str, str]:
    """The length without the scheme's own port, the pattern, and the path."""
    match = _ADDRESS_PARTS.fullmatch(address)
    assert match is not None  # noqa: S101 - every part may be empty
    head, host, path = match.group("head", "host", "path")
    port = _DEFAULT_PORTS.get(head.rstrip("/\\").lower())
    start = head + (host.removesuffix(port) if port else host)
    whole = re.escape(start)
    if port and (host.endswith(port) or ":" not in host.rpartition("]")[2]):
        whole += f"(?:{port})?"
    length = len(start) + len(path)
    if not path:
        # Up to the end of the host: http://nexus is not http://nexus-other.
        # A full stop that ends a sentence is not part of a host.
        return length, whole + r"(?![a-z0-9_-]|\.[a-z0-9_]|:[0-9])", path
    # No such end after a path, where a token may be: a tool that appends a
    # package name without a ``/`` would then print the token.
    return length, whole + re.escape(path), path


def output_mask(stage1_env: Mapping[str, object]) -> Callable[[str], str]:
    """A function that hides the handed-on addresses in a line of output.

    Some registries put a token in the path of the address, which no pattern
    can tell from a folder name, so the whole address goes. It is matched
    without its final ``/`` and Cargo's ``sparse+``, which tools add and drop,
    with and without the scheme's own port, and in either case, since tools
    lower the host. The path goes on its own too: urllib3 prints host, port
    and path apart. Another spelling (percent-encoded, say) is not found.
    """
    addresses = {
        token.removeprefix("sparse+").rstrip("/")
        for name in passed_names(stage1_env)
        if isinstance(value := stage1_env[name], str)
        for token in _addresses_in(name, value)
    } - {""}
    if not addresses:
        return lambda line: line
    # Longest first, so an address that starts with another one goes whole; the
    # paths in an order of their own, since a long host can carry a short path.
    found = sorted((_address_pattern(a) for a in addresses), key=lambda f: (-f[0], f[1]))
    paths = {path for _, _, path in found if len(path) >= _PATH_MIN_CHARS}
    alternatives = [whole for _, whole, _ in found]
    alternatives += [re.escape(p) for p in sorted(paths, key=lambda p: (-len(p), p))]
    pattern = re.compile("|".join(alternatives), re.IGNORECASE)
    return lambda line: pattern.sub("***", line)


__all__ = [
    "ENGINE_REGISTRY_ENV",
    "NOT_PASSED",
    "output_mask",
    "passed_names",
    "problem_with",
    "registry_env",
]
