# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The target of a portal verdict unit (stage 2b-09a, D2b-6). Pure functions.

``security_check_units.scan_target`` holds ``<scan kind>:<target>``:

* a source scan: ``source:`` (the project);
* an SBOM upload: ``sbom:`` and the document's subject key, recorded at ingest
  by :func:`sbom_subject_key` (``purl:<purl without version>`` or
  ``name:<name>``);
* a container scan: ``container:`` and the image repository without tag or
  digest (spec 6.3 rules).

A value too long for the column becomes the SHA-256 of the whole original
value, never of a clipped copy, so two long targets never share a unit. A
scan whose target cannot be read (no subject, an image reference carrying a
credential or one spec 6.3 refuses) has no unit and only observes: putting
all of them under one catch-all key would let unrelated documents or images
resolve each other's findings.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from typing import Any

from integrations.sarif.errors import SarifError
from integrations.sarif.targets import SCAN_TARGET_MAX, normalize_scan_target
from services.purl_build import purl_without_qualifiers

#: ``sbom:`` plus the subject key stays within ``scan_target``.
SUBJECT_KEY_MAX = SCAN_TARGET_MAX - len("sbom:")
#: ``scheme://user:password@`` anywhere in a value.
_USERINFO = re.compile(r"(?<=//)[^/@\s]*@")


def _digest(value: str) -> str:
    return f"sha256:{hashlib.sha256(value.encode('utf-8')).hexdigest()}"


def _bounded(prefix: str, value: str, limit: int) -> str:
    key = f"{prefix}{value}"
    return key if len(key) <= limit else f"{prefix}{_digest(value)}"


def versionless_purl(purl: str) -> str | None:
    """A purl without qualifiers, subpath, version and URL userinfo; None when
    the value is not a purl."""
    value = purl_without_qualifiers(purl.strip()).partition("#")[0].strip()
    value = _USERINFO.sub("", value)
    if not value.lower().startswith("pkg:"):
        return None
    head, slash, last = value.rpartition("/")
    at = last.rfind("@")
    name = last[:at] if at > 0 else last
    if not name:
        return None
    return f"{head}{slash}{name}"


def sbom_subject_key(purl: Any, name: Any) -> str | None:
    """The subject key of an uploaded SBOM, from the document's own values
    (``metadata.component.purl`` and ``.name``, or an SPDX document's name).
    Computed before any clipping."""
    if isinstance(purl, str) and (versionless := versionless_purl(purl)) is not None:
        return _bounded("purl:", versionless, SUBJECT_KEY_MAX)
    if isinstance(name, str) and name.strip():
        return _bounded("name:", name.strip(), SUBJECT_KEY_MAX)
    return None


def _repository_part(image_ref: str) -> str:
    """The reference without its digest and tag (the tag is after the last
    ``:`` of the last path segment; an earlier ``:`` is a registry port)."""
    value = image_ref.strip().partition("@")[0]
    head, slash, last = value.rpartition("/")
    return f"{head}{slash}{last.partition(':')[0]}"


def container_target(image_ref: Any) -> str | None:
    """``container:<repository>``, or None for a reference with no unit."""
    if not isinstance(image_ref, str) or not image_ref.strip():
        return None
    try:
        repository = normalize_scan_target(image_ref, check_type="container")
    except SarifError as exc:
        if exc.code == "scan_target_too_long":
            # The repository part only, so every tag and digest of one long
            # repository shares its unit, as a short one does.
            return f"container:{_digest(_repository_part(image_ref))}"
        return None
    if not repository:
        return None
    return _bounded("container:", repository, SCAN_TARGET_MAX)


def unit_scan_target(
    kind: str,
    *,
    scan_metadata: Mapping[str, Any] | None,
    input_document: Mapping[str, Any] | None,
) -> str | None:
    """The ``scan_target`` of a scan's portal verdict unit; None when the scan
    has none and only observes (module docstring)."""
    if kind == "container":
        return container_target((scan_metadata or {}).get("image_ref"))
    if kind == "sbom":
        key = (input_document or {}).get("subject_key")
        if isinstance(key, str) and key and len(key) <= SUBJECT_KEY_MAX:
            return f"sbom:{key}"
        return None
    if kind == "source":
        return "source:"
    return None


__all__ = [
    "SUBJECT_KEY_MAX",
    "container_target",
    "sbom_subject_key",
    "unit_scan_target",
    "versionless_purl",
]
