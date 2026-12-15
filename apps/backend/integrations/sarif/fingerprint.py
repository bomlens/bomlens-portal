# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Fingerprint rule version 1 (spec 6.1, 6.2, 6.4, 6.7), package rule 2.

Package findings (SCA and container) normalize their purl with package rule
2 since unit 2b-03 (:func:`normalize_purl`); their stored
``fingerprint_version`` is :data:`PACKAGE_FINGERPRINT_VERSION`.

Every function takes the values as they are stored in the database columns,
so a later rule change can recompute fingerprints from stored rows. Identity
values longer than their column must already have been through
:func:`integrations.sarif.text.bound_identity`.
"""

from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import unquote

from .text import (
    MAX_IDENTITY_INPUT_CHARS,
    bound_identity,
    clean_identity,
    scrub_path_urls,
    scrub_urls,
)

FINGERPRINT_VERSION = 1
#: The rule a package finding's ``fingerprint_version`` column names (unit
#: 2b-03): :func:`normalize_purl` keeps the epoch and encodes the separators.
#: The digest input keeps :data:`FINGERPRINT_VERSION`, so a package value the
#: new rule writes as rule 1 did keeps its fingerprint. A stored package row
#: still at 1 has not been recomputed yet.
PACKAGE_FINGERPRINT_VERSION = 2

BASIS_RESOURCE = "resource"
BASIS_LINE = "line"
BASIS_PACKAGE = "package"

PACKAGE_KIND_PURL = "purl"
PACKAGE_KIND_REF = "ref"

PACKAGE_VALUE_MAX = 1024
VULNERABILITY_REF_MAX = 128

#: A snippet longer than this yields no resource value. Hashing a prefix could
#: merge two findings, and the contract prefers the line number when in doubt.
MAX_SNIPPET_CHARS = 65536
_MAX_HEADER_CHARS = 1024

_TERRAFORM_HEADERS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r'resource\s+"([^"]+)"\s+"([^"]+)"'), "{0}.{1}"),
    (re.compile(r'data\s+"([^"]+)"\s+"([^"]+)"'), "data.{0}.{1}"),
    (re.compile(r'module\s+"([^"]+)"'), "module.{0}"),
)
# A line that is nothing but a block opener. Only such lines are kept as the raw
# header input: a Dockerfile or YAML first line can be a secret assignment.
_BLOCK_OPENER = re.compile(r'[a-z_]+(?:\s+"[^"]*")*\s*\{?')


_EPOCH = re.compile(r"[0-9]{1,9}")
# A version that already carries its epoch (``1:2.41-5``).
_VERSION_EPOCH = re.compile(r"[0-9]+:")


def _digest(parts: list[object]) -> str:
    encoded = json.dumps(parts, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def tool_fingerprint(
    check_type: str,
    tool_family: str,
    rule_id: str,
    location_uri: str | None,
    basis: str,
    value: str,
) -> str:
    """The formula for everything except non-secret package findings."""
    return _digest(
        [FINGERPRINT_VERSION, check_type, tool_family, rule_id, location_uri or "", basis, value]
    )


def package_fingerprint(
    check_type: str, package_kind: str, package_value: str, vulnerability_ref: str
) -> str:
    """The SCA and container formula: no tool, rule or location."""
    return _digest(
        [
            FINGERPRINT_VERSION,
            check_type,
            BASIS_PACKAGE,
            package_kind,
            package_value,
            vulnerability_ref,
        ]
    )


def line_value(start_line: int | None) -> str:
    return "" if start_line is None else str(start_line)


def secret_line_value(commit: str, start_line: int | None) -> str:
    """``commit:start_line``; the commit is empty for file scans."""
    return f"{commit}:{line_value(start_line)}"


def snippet_sha256(text: object) -> str | None:
    """Spec 6.4: hash of the snippet with whitespace normalized."""
    if not isinstance(text, str) or len(text) > MAX_SNIPPET_CHARS:
        return None
    lines = (" ".join(line.split()) for line in text.split("\n"))
    joined = "\n".join(line for line in lines if line)
    if not joined:
        return None
    return hashlib.sha256(joined.encode("utf-8", errors="surrogatepass")).hexdigest()


def snippet_first_line(text: object) -> str:
    if not isinstance(text, str):
        return ""
    head = text[: _MAX_HEADER_CHARS + 1].partition("\n")[0]
    return "" if len(head) > _MAX_HEADER_CHARS else head


def _header_body(first_line: str) -> str:
    return first_line.strip().removesuffix("{").strip()


def checkov_block_header(first_line: str) -> str | None:
    """Terraform resource address from a block header line, or ``None``."""
    body = _header_body(clean_identity(first_line))
    for pattern, template in _TERRAFORM_HEADERS:
        match = pattern.fullmatch(body)
        if match:
            return template.format(*match.groups())
    return None


def is_block_opener(first_line: str) -> bool:
    return _BLOCK_OPENER.fullmatch(first_line.strip()) is not None


def purl_epoch(purl: str) -> str | None:
    """The ``epoch`` qualifier of ``purl`` without leading zeros, or ``None``.

    ``None`` also for epoch 0, which orders like no epoch at all, and for a
    value that is not a decimal number.
    """
    query = purl.partition("#")[0].partition("?")[2]
    for qualifier in query.split("&"):
        key, separator, raw = qualifier.partition("=")
        if not separator or unquote(key).strip().lower() != "epoch":
            continue
        value = unquote(raw).strip()
        if _EPOCH.fullmatch(value) is None:
            return None
        value = value.lstrip("0")
        return value or None
    return None


def _encode(part: str, characters: str) -> str:
    """``part`` with ``%`` and each of ``characters`` percent-encoded."""
    encoded = part.replace("%", "%25")
    for character in characters:
        encoded = encoded.replace(character, f"%{ord(character):02X}")
    return encoded


#: How many times a purl whose decoded path held a credential is read again.
_MAX_SCRUB_PASSES = 4


def _normalize(purl: str, *, rule: int, passes: int = 0) -> tuple[str, str, str, str] | None:
    # An over-long purl cannot be parsed safely: the digest that keeps it
    # distinct would land in a part that normalization drops.
    if len(purl) > MAX_IDENTITY_INPUT_CHARS:
        return None
    value = clean_identity(purl).strip()
    if value[:4].lower() != "pkg:":
        return None
    epoch = purl_epoch(value) if rule >= PACKAGE_FINGERPRINT_VERSION else None
    head, mark, rest = value[4:].partition("#")[0].partition("?")
    if rule >= PACKAGE_FINGERPRINT_VERSION:
        # A ``scheme://`` URL with userinfo, any scheme, found before the
        # path is split: splitting drops the empty segment and with it the
        # ``//`` that shows it is a URL (security re-review of 2b-03). The
        # same scrub ``scrub_purl_input`` gives the raw purl it keeps.
        decoded_head = unquote(head)
        scrubbed_head = scrub_urls(decoded_head)
        if scrubbed_head != decoded_head:
            if passes >= _MAX_SCRUB_PASSES:
                return None
            again = f"pkg:{scrubbed_head}" + (f"?{rest}" if mark else "")
            return _normalize(again, rule=rule, passes=passes + 1)
    path = head.strip("/")
    segments = [segment for segment in path.split("/") if segment]
    if len(segments) < 2:
        return None
    if rule >= PACKAGE_FINGERPRINT_VERSION:
        # A URL with userinfo can span segments and hold the "@" the name and
        # version are split at, so it is looked for in the whole decoded path
        # before anything is split (security review of 2b-03). When one is
        # found, the path without it is read again as written, decoded: the
        # same value ``scrub_purl_input`` keeps as the raw purl.
        # The type too: ``pkg:https://u:t@h/x@1`` puts the scheme there.
        decoded = "/".join(unquote(segment) for segment in segments)
        scrubbed = scrub_path_urls(decoded)
        if scrubbed != decoded:
            if passes >= _MAX_SCRUB_PASSES:
                return None
            again = f"pkg:{scrubbed}" + (f"?{rest}" if mark else "")
            return _normalize(again, rule=rule, passes=passes + 1)
    package_type = unquote(segments[0]).lower()
    # In an encoded purl the only literal "@" in the last segment separates the
    # version. A name may start with "@" when the producer did not encode it.
    last = segments[-1]
    at = last.rfind("@")
    name_part, version_part = (last[:at], last[at + 1 :]) if at > 0 else (last, "")
    namespace_parts = [unquote(segment) for segment in segments[1:-1]]
    namespace = "/".join(namespace_parts)
    name = unquote(name_part)
    version = unquote(version_part)
    if epoch is not None and version and _VERSION_EPOCH.match(version) is None:
        version = f"{epoch}:{version}"
    if rule >= PACKAGE_FINGERPRINT_VERSION:
        canonical = _encoded_canonical(package_type, namespace_parts, name, version)
    else:
        prefix = f"pkg:{package_type}/{namespace}/" if namespace else f"pkg:{package_type}/"
        canonical = prefix + name + (f"@{version}" if version else "")
    canonical = scrub_urls(clean_identity(canonical))
    return canonical, clean_identity(namespace), clean_identity(name), clean_identity(version)


def _part(value: str, characters: str) -> str:
    """One decoded part as the canonical form writes it: cleaned, without URL
    userinfo (looked for before encoding hides the URL), then encoded."""
    return _encode(scrub_urls(clean_identity(value)), characters)


def _encoded_canonical(
    package_type: str, namespace_parts: list[str], name: str, version: str
) -> str:
    # A "/" inside a decoded part would read as a segment boundary, and an "@"
    # in the name or version as the version separator: (namespace "a", name
    # "b") and (name "a/b") would meet. "%" is encoded too, so the encoding
    # cannot be produced by a literal value. The namespace keeps its "@"
    # ("@scope"): only the last segment holds the version separator.
    head = [_part(package_type, "/")]
    head.extend(_part(segment, "/") for segment in namespace_parts)
    # A leading "@" stays (``pkg:npm/@scope@1`` from a producer that did not
    # encode it): the version separator is then the first "@" after it.
    lead = "@" if name.startswith("@") else ""
    last = lead + _part(name[len(lead) :], "/@")
    if version:
        last += f"@{_part(version, '/@')}"
    return "pkg:" + "/".join([*head, last])


def normalize_purl(purl: str) -> tuple[str, str, str, str] | None:
    """Spec 6.7 under package rule 2: ``(canonical, namespace, name, version)``.

    Each path segment is percent-decoded on its own, qualifiers and the
    subpath are dropped and the type is lower-cased. The returned namespace,
    name and version are decoded.

    Package rule 2 (stage 2b, D2b-1, unit 2b-03) writes the canonical form so
    that two different packages never share it:

    * a non-zero ``epoch`` qualifier is kept as ``epoch:version`` (epoch 0
      orders like none and is dropped): two rpm builds that differ only in
      the epoch are different versions;
    * ``%`` and ``/`` are encoded in every part and ``@`` in the name (but
      for a leading one) and the version, so ``pkg:npm/a%2Fb@1`` (name
      ``a/b``) and ``pkg:npm/a/b@1`` (namespace ``a``, name ``b``) stay
      apart.

    For a purl with no epoch, no ``%`` in its path and no ``@`` in its name
    the form is the one rule 1 wrote (:func:`normalize_purl_v1`), so most
    stored fingerprints did not change; unit 2b-03 recomputes the others.
    A SARIF upload and BomLens Portal's own scans both use this rule.
    """
    return _normalize(purl, rule=PACKAGE_FINGERPRINT_VERSION)


def normalize_purl_v1(purl: str) -> tuple[str, str, str, str] | None:
    """Package rule 1, as uploads used it before unit 2b-03: no epoch, every
    part written back decoded. Only the fingerprint recompute reads it, to
    tell which stored value a row came from."""
    return _normalize(purl, rule=1)


def scrub_purl_input(purl: str) -> str:
    """A raw purl without URL userinfo, including in encoded qualifiers."""
    head, separator, query = purl.partition("?")
    decoded_head = unquote(head)
    # The one-slash form too: the normalization finds it there (2b-03).
    scrubbed_head = scrub_path_urls(decoded_head)
    if scrubbed_head != decoded_head:
        head = clean_identity(scrubbed_head)
    if not separator:
        return head
    qualifiers = []
    for qualifier in query.split("&"):
        decoded = unquote(qualifier)
        scrubbed = scrub_urls(decoded)
        # Left exactly as received unless a credential had to be removed.
        qualifiers.append(qualifier if scrubbed == decoded else clean_identity(scrubbed))
    return f"{head}?{'&'.join(qualifiers)}"


def trivy_package_ref(location_message: str) -> str | None:
    """``name@version`` from ``<target>: <name>@<version>``."""
    _, separator, package = location_message.partition(": ")
    package = package.strip()
    if not separator or package.rfind("@") <= 0:
        return None
    return package


def normalize_vulnerability_ref(vulnerability_id: str) -> str:
    return clean_identity(vulnerability_id).strip().upper()


def grype_vulnerability_id(rule_id: str, namespace: str, name: str) -> str:
    """``ruleId`` minus ``-<package name>``; the whole id when it does not end so.

    grype writes the full package name into ``ruleId``, which for scoped npm and
    Go modules includes what a purl calls the namespace, so those longer forms
    are tried first.
    """
    candidates = [name]
    if namespace:
        candidates = [f"{namespace}/{name}", f"{namespace}:{name}", name]
    lowered = rule_id.lower()
    for candidate in candidates:
        suffix = f"-{candidate}".lower()
        if candidate and len(lowered) > len(suffix) and lowered.endswith(suffix):
            return rule_id[: -len(suffix)]
    return rule_id


def portal_package_purl(purl_with_version: str) -> str | None:
    """The stored ``package_purl`` of a BomLens Portal identity, or ``None``."""
    parsed = normalize_purl(purl_with_version)
    if parsed is None:
        return None
    return bound_identity(parsed[0], PACKAGE_VALUE_MAX)


def portal_vulnerability_ref(vulnerability_id: str) -> str:
    return bound_identity(normalize_vulnerability_ref(vulnerability_id), VULNERABILITY_REF_MAX)


def portal_package_fingerprint(
    check_type: str, purl_with_version: str, vulnerability_id: str
) -> str | None:
    """Fingerprint of a BomLens Portal matching result, comparable with a grype upload.

    Both use package rule 2 (:func:`normalize_purl`), epoch included.
    """
    package = portal_package_purl(purl_with_version)
    if package is None:
        return None
    return package_fingerprint(
        check_type, PACKAGE_KIND_PURL, package, portal_vulnerability_ref(vulnerability_id)
    )


def portal_package_ref(package_type: str, namespace: str | None, name: str, version: str) -> str:
    """The fallback package value when the stored purl cannot be read (D2b-1).

    ``type/namespace/name@version``: the ecosystem and the namespace keep two
    packages of one name apart, as the purl would have. Each part is written
    as package rule 2 writes a purl part (``%``, ``/`` and ``@`` encoded), so
    (namespace ``a``, name ``b``) and (name ``a/b``) stay apart. URL userinfo
    is dropped from each part before it is encoded (a
    ``git+https://user:token@host`` version is a credential), and the stored
    value is the fingerprint input, so neither keeps it.
    """
    parts = [_part(clean_identity(package_type).strip().lower(), "/@")]
    if namespace:
        parts.append(_part(namespace, "/@"))
    parts.append(_part(name, "/@"))
    joined = "/".join(parts) + "@" + _part(version, "/@")
    return bound_identity(scrub_urls(joined), PACKAGE_VALUE_MAX)


def portal_package_ref_fingerprint(check_type: str, package_ref: str, vulnerability_id: str) -> str:
    """Fingerprint of a portal result whose purl could not be read."""
    return package_fingerprint(
        check_type, PACKAGE_KIND_REF, package_ref, portal_vulnerability_ref(vulnerability_id)
    )


__all__ = [
    "BASIS_LINE",
    "BASIS_PACKAGE",
    "BASIS_RESOURCE",
    "FINGERPRINT_VERSION",
    "MAX_SNIPPET_CHARS",
    "PACKAGE_KIND_PURL",
    "PACKAGE_FINGERPRINT_VERSION",
    "PACKAGE_KIND_REF",
    "PACKAGE_VALUE_MAX",
    "VULNERABILITY_REF_MAX",
    "checkov_block_header",
    "grype_vulnerability_id",
    "is_block_opener",
    "line_value",
    "normalize_purl",
    "normalize_purl_v1",
    "normalize_vulnerability_ref",
    "package_fingerprint",
    "scrub_purl_input",
    "secret_line_value",
    "snippet_first_line",
    "snippet_sha256",
    "tool_fingerprint",
    "trivy_package_ref",
    "portal_package_fingerprint",
    "portal_package_purl",
    "portal_package_ref",
    "portal_package_ref_fingerprint",
    "portal_vulnerability_ref",
    "purl_epoch",
]
