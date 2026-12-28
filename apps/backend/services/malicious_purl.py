# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The package identity the malicious-package list is compared on.

The list, the scanners and a pasted exception spell a scoped npm name in
different ways: ``%40scope/name`` (a CycloneDX ``purl``), ``@scope/name`` (a
CycloneDX ``bom-ref``) and ``%40scope%2Fname`` (some OSV records). They name one
package, so every side goes through :func:`split_purl`.

Only the scope's two delimiters are rewritten. Nothing else is decoded or
folded, so two different packages never end up as one.

Standard library only, and outside the ``services.malicious`` package:
``scripts/refresh_malicious_snapshot.py`` imports it under a bare ``python3``.
"""

from __future__ import annotations

import re

_SCOPED_NPM = re.compile(
    r"pkg:npm/(?:@|%40)(?P<scope>[^/@%]+)(?:/|%2[Ff])(?P<name>[^/@%]+)(?:@(?P<version>.*))?"
)


def split_purl(purl: str) -> tuple[str, str | None]:
    """The base purl (no version, qualifiers or subpath) and the version."""
    head = purl.split("?", 1)[0].split("#", 1)[0]
    scoped = _SCOPED_NPM.fullmatch(head)
    if scoped:
        base = f"pkg:npm/%40{scoped['scope']}/{scoped['name']}"
        return base, scoped["version"] or None
    # Only an '@' after the last '/' separates a version.
    slash = head.rfind("/")
    at = head.find("@", slash + 1)
    if at <= 0:
        return head, None
    return head[:at], head[at + 1 :] or None
