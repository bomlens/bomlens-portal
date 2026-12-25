# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The SPDX side of Trivy's copy: names Trivy knows, and nothing it fails on.

Measured on Trivy 0.72.0 (``pkg/sbom/spdx/unmarshal.go`` and
``pkg/sbom/io/decode.go``), for JSON and Tag-Value alike:

* The operating system is a package whose SPDXID begins
  ``SPDXRef-OperatingSystem``: its name is the family and its ``versionInfo``
  the release. ``primaryPackagePurpose`` alone does not make one.
* As with CycloneDX, a ``redhat`` or ``centos`` release outside 6 to 9 with an
  rpm, and Amazon Linux with no version, fail the whole run.
* An rpm that names its Red Hat content sets or NVR does not fail such a
  release. Trivy's own SPDX JSON carries them as package annotations, and they
  are read from ``attributionTexts`` when there are none.

The rules are the CycloneDX ones (:mod:`services.os_names`,
:mod:`services.trivy_component_tree`); this module only reads and writes SPDX.
A Tag-Value document is read into the few JSON fields the rules look at, and
what they changed is written back line by line, so everything else reaches
Trivy as it was written.

Only the copy is changed (``tasks/_trivy_input.py``).
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Any, Final

from services import os_names, trivy_component_tree

_OS_ID_PREFIX: Final = "SPDXRef-OperatingSystem"
#: The properties that give a package build info (``pkg/sbom/io/decode.go``).
_BUILD_INFO: Final = ("ContentSet: ", "NVR: ")


def rename_distro_names(doc: dict[str, Any]) -> int:
    """Rename operating systems and PURL namespaces in place; return how many."""
    renamed = 0
    for package in _os_packages(doc):
        name = str(package.get("name") or "")
        new = os_names.family_name(name)
        if new != name:
            package["name"] = new
            renamed += 1
    azure = os_names.azure_families(str(p.get("name") or "") for p in _os_packages(doc))
    for package in _packages(doc):
        for ref in _purl_refs(package):
            new = os_names.family_purl(ref["referenceLocator"], azure)
            if new != ref["referenceLocator"]:
                ref["referenceLocator"] = new
                renamed += 1
    return renamed


def hide_unreadable_os(doc: dict[str, Any]) -> int:
    """Take out an operating system Trivy crashes on; return how many."""
    gone = [
        p
        for p in _os_packages(doc)
        if trivy_component_tree.crashes_trivy(
            str(p.get("name") or ""), str(p.get("versionInfo") or "")
        )
    ]
    _remove(doc, gone)
    return len(gone)


def drop_unmatchable_os_packages(doc: dict[str, Any]) -> Counter[str]:
    """Leave out distro packages Trivy would not match; return them by kind."""
    systems = _os_packages(doc)
    unmatched = trivy_component_tree.unmatched_kind(
        [(str(p.get("name") or ""), str(p.get("versionInfo") or "")) for p in systems]
    )
    left_out: Counter[str] = Counter()
    gone = []
    for package in _packages(doc):
        if _is_os(package):
            continue
        # Trivy takes the first PURL of a package.
        ref = next(iter(_purl_refs(package)), None)
        kind = (
            unmatched(ref["referenceLocator"], build_info=_has_build_info(package))
            if ref
            else None
        )
        if kind:
            left_out[kind] += 1
            gone.append(package)
    _remove(doc, gone)
    return left_out


def _packages(doc: dict[str, Any]) -> list[dict[str, Any]]:
    packages = doc.get("packages")
    return [p for p in packages if isinstance(p, dict)] if isinstance(packages, list) else []


def _is_os(package: dict[str, Any]) -> bool:
    return str(package.get("SPDXID") or "").startswith(_OS_ID_PREFIX)


def _os_packages(doc: dict[str, Any]) -> list[dict[str, Any]]:
    return [p for p in _packages(doc) if _is_os(p)]


def _purl_refs(package: dict[str, Any]) -> list[dict[str, Any]]:
    refs = package.get("externalRefs")
    if not isinstance(refs, list):
        return []
    return [
        ref
        for ref in refs
        if isinstance(ref, dict)
        and str(ref.get("referenceType") or "").lower() == "purl"
        and isinstance(ref.get("referenceLocator"), str)
    ]


def _has_build_info(package: dict[str, Any]) -> bool:
    annotations = package.get("annotations")
    if isinstance(annotations, list) and annotations:
        properties = [a.get("comment") for a in annotations if isinstance(a, dict)]
    else:
        texts = package.get("attributionTexts")
        properties = texts if isinstance(texts, list) else []
    return any(str(p).startswith(_BUILD_INFO) for p in properties)


def _remove(doc: dict[str, Any], gone: list[dict[str, Any]]) -> None:
    """Take packages out, with the relationships and descriptions naming them."""
    if not gone:
        return
    objects = {id(p) for p in gone}
    ids = {p["SPDXID"] for p in gone if isinstance(p.get("SPDXID"), str)}
    doc["packages"] = [p for p in doc["packages"] if id(p) not in objects]
    relationships = doc.get("relationships")
    if isinstance(relationships, list):
        doc["relationships"] = [
            r
            for r in relationships
            if not isinstance(r, dict)
            or not {str(r.get("spdxElementId")), str(r.get("relatedSpdxElement"))} & ids
        ]
    described = doc.get("documentDescribes")
    if isinstance(described, list):
        doc["documentDescribes"] = [d for d in described if str(d) not in ids]


# ---------------------------------------------------------------------------
# Tag-Value
# ---------------------------------------------------------------------------

_TAG: Final = re.compile(r"\s*([A-Za-z][A-Za-z0-9]*)\s*:[ \t]*(.*)", re.DOTALL)
_PURL_REF: Final = re.compile(r"(PACKAGE[-_]MANAGER\s+purl\s+)(\S+)")
#: Tags that end a package's section.
_AFTER_PACKAGE: Final = frozenset(
    {
        "PackageName",
        "FileName",
        "SnippetSPDXID",
        "LicenseID",
        "Relationship",
        "Annotator",
        "Reviewer",
    }
)


@dataclass
class _Entry:
    """One tag with its value, or one line that is no tag; the text as written."""

    tag: str
    value: str
    text: str


def _entries(text: str) -> list[_Entry]:
    """Split a Tag-Value document; a ``<text>`` value stays in one entry."""
    entries: list[_Entry] = []
    lines = iter(text.split("\n"))
    for line in lines:
        match = _TAG.fullmatch(line.rstrip("\r"))
        if match is None:
            entries.append(_Entry("", "", line))
            continue
        tag, value = match.group(1), match.group(2)
        if value.startswith("<text>") and "</text>" not in value:
            block = [line]
            for more in lines:
                block.append(more)
                if "</text>" in more:
                    break
            line = "\n".join(block)
        entries.append(_Entry(tag, value.strip(), line))
    return entries


def prepare_tag_value(raw: bytes) -> tuple[bytes, int, Counter[str]] | None:
    """The changed document, the names renamed and the packages left out.

    None when there is nothing to change. No operating system is added: an
    OS-less Tag-Value document keeps that gap, and its distro packages are
    counted as left out.
    """
    # Bytes that are not UTF-8 go back as they came.
    entries = _entries(raw.decode("utf-8", errors="surrogateescape"))
    packages: list[dict[str, Any]] = []
    spans: list[list[int]] = []  # [first, past last] entry of each package
    fields: list[tuple[dict[str, Any], str, int]] = []
    current: dict[str, Any] | None = None
    for index, entry in enumerate(entries):
        if entry.tag in _AFTER_PACKAGE:
            if current is not None:
                spans[-1][1] = index
            current = None
        if entry.tag == "PackageName":
            current = {"name": entry.value, "externalRefs": []}
            packages.append(current)
            spans.append([index, len(entries)])
            fields.append((current, "name", index))
        elif current is None:
            continue
        elif entry.tag == "SPDXID":
            current["SPDXID"] = entry.value
        elif entry.tag == "PackageAttributionText":
            value = entry.value.removeprefix("<text>").removesuffix("</text>")
            current.setdefault("attributionTexts", []).append(value)
        elif entry.tag == "PackageVersion":
            current["versionInfo"] = entry.value
        elif entry.tag == "ExternalRef":
            found = _PURL_REF.match(entry.value)
            if found:
                ref = {"referenceType": "purl", "referenceLocator": found.group(2)}
                current["externalRefs"].append(ref)
                fields.append((ref, "referenceLocator", index))

    doc: dict[str, Any] = {"packages": packages}
    before = [holder[key] for holder, key, _ in fields]
    names = rename_distro_names(doc)
    hidden = hide_unreadable_os(doc)
    left_out = drop_unmatchable_os_packages(doc)
    if not (names or hidden or left_out):
        return None

    for (holder, key, index), old in zip(fields, before, strict=True):
        if holder[key] != old:
            entry = entries[index]
            head, found_old, tail = entry.text.rpartition(old)
            entry.text = f"{head}{holder[key]}{tail}" if found_old else entry.text

    kept = {id(p) for p in doc["packages"]}
    dropped: set[int] = set()
    ids: set[str] = set()
    for package, (first, past) in zip(packages, spans, strict=True):
        if id(package) not in kept:
            dropped.update(range(first, past))
            ids.add(str(package.get("SPDXID")))
    removing_relationship = False
    for index, entry in enumerate(entries):
        if entry.tag == "Relationship":
            parts = entry.value.split()
            removing_relationship = len(parts) == 3 and bool({parts[0], parts[2]} & ids)
        elif entry.tag != "RelationshipComment":
            removing_relationship = False
        if removing_relationship:
            dropped.add(index)

    text = "\n".join(e.text for i, e in enumerate(entries) if i not in dropped)
    return text.encode("utf-8", errors="surrogateescape"), names, left_out


__all__ = [
    "drop_unmatchable_os_packages",
    "hide_unreadable_os",
    "prepare_tag_value",
    "rename_distro_names",
]
