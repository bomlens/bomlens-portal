# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The component list of Trivy's copy of a CycloneDX document.

Measured on Trivy 0.72.0:

* A component inside another component's ``components`` is not matched at all,
  so the portal listed it and showed no vulnerability for it.
* Two components with one ``bom-ref`` are read as one. When the other one is
  the operating system, the distro it named is lost.
* Only one operating system is matched. A distro package whose PURL namespace
  names another distribution is dropped with a warning
  (``pkg/fanal/applier/docker.go``, ``filterMismatchedOSPkgs``). One of the
  same distribution and another release, or with no namespace, is matched
  against that system's advisories.
* The system's name is read exactly as written, apart from a few aliases:
  ``Debian`` is not a system it knows.
* Distro packages of more than one kind (rpm, deb, apk) can fail the whole
  run, with or without an operating system.

Each is answered by editing the copy only (``tasks/_trivy_input.py``). The
uploaded or generated document, its persisted components and its signature
are never touched, and a finding is still attached to a component by PURL.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from typing import Any, Final
from urllib.parse import unquote

from services import os_context, sbom_component_walk

_OS_TYPE: Final = "operating-system"
#: Other names Trivy 0.72.0 accepts for an operating system
#: (``pkg/fanal/types/const.go``, ``OSTypeAliases``).
_OS_ALIASES: Final[dict[str, str]] = {
    "amazon linux": "amazon",
    "debian gnu/linux": "debian",
    "opensuse.leap": "opensuse-leap",
    "opensuse.tumbleweed": "opensuse-tumbleweed",
    "suse linux enterprise micro": "slem",
    "suse linux enterprise server": "sles",
}
#: Distributions whose advisories differ by service pack or minor release, as
#: Trivy looks them up by the whole version (``pkg/detector/ospkg/suse``).
_WHOLE_VERSION: Final = frozenset({"opensuse-leap", "slem", "sles"})
#: The families Trivy 0.72.0 has a detector for (``drivers`` in
#: ``pkg/detector/ospkg/detect.go``). Under any other it matches no distro
#: package, whatever its namespace.
_DETECTED: Final = frozenset(
    {
        "alma",
        "alpine",
        "amazon",
        "azurelinux",
        "bottlerocket",
        "cbl-mariner",
        "centos",
        "chainguard",
        "coreos",
        "debian",
        "echo",
        "minimos",
        "opensuse-leap",
        "opensuse-tumbleweed",
        "oracle",
        "photon",
        "redhat",
        "rocky",
        "slem",
        "sles",
        "ubuntu",
        "wolfi",
    }
)
#: ``OSType.PurlNamespace`` of Trivy 0.72.0 (``pkg/fanal/types/const.go``):
#: the families whose PURL namespace is not their own name.
_PURL_NAMESPACES: Final[dict[str, str]] = {
    "opensuse-leap": "opensuse",
    "opensuse-tumbleweed": "opensuse",
    "slem": "suse",
    "sles": "suse",
}
_OS_PACKAGE_PREFIXES: Final = ("pkg:rpm/", "pkg:deb/", "pkg:apk/")
#: The kind of distro package each operating system Trivy knows ships.
_KIND_BY_OS: Final[dict[str, str]] = {
    **dict.fromkeys(("alpine", "wolfi", "chainguard", "minimos"), "pkg:apk/"),
    **dict.fromkeys(("debian", "ubuntu", "echo"), "pkg:deb/"),
    **dict.fromkeys(
        (
            "alma",
            "amazon",
            "azurelinux",
            "cbl-mariner",
            "centos",
            "fedora",
            "centos-stream",
            "opensuse",
            "opensuse-leap",
            "opensuse-tumbleweed",
            "oracle",
            "photon",
            "redhat",
            "rocky",
            "sles",
            "slem",
        ),
        "pkg:rpm/",
    ),
}


def flatten_components(
    doc: dict[str, Any], *, can_add_os: bool = True
) -> tuple[int, Counter[str]]:
    """List nested components at the top level.

    Returns how many moved up, and by kind how many distro packages were left
    out. The walk, and so the depth limit, is the one persistence uses: Trivy
    reads exactly the components the inventory holds. ``dependencies`` points
    at ``bom-ref`` values, which do not change here.

    A nested operating system must not be left to chance among others. One on
    the SBOM's subject or at the top level wins over every nested one.
    Otherwise one nested entry stays (:func:`_chosen_os`). The distro packages
    of a component whose operating system is another distribution are left
    out, because Trivy would match them against the advisories of the one that
    stays.
    """
    left_out: Counter[str] = Counter()
    components = doc.get("components")
    if not isinstance(components, list):
        return 0, left_out
    top = {id(c) for c in components if isinstance(c, dict)}
    flat = sbom_component_walk.iter_components(components)
    moved = len(flat) - len(top)
    if not moved:
        return 0, left_out
    nested_os = [c for c in flat if c.get("type") == _OS_TYPE and id(c) not in top]
    if nested_os:
        systems = _scopes(components)
        keep = None
        root = _root_os(doc)
        fixed = [root] if root else [c for c in flat if c.get("type") == _OS_TYPE and id(c) in top]
        if fixed:
            effective = _distro(fixed[0])
        else:
            keep, effective = _chosen_os(nested_os, flat, systems, can_add_os=can_add_os)
        nested = {id(c) for c in nested_os}
        gone = {id(c) for c in nested_os if c is not keep}
        kept: list[dict[str, Any]] = []
        for component in flat:
            if id(component) in gone:
                continue
            system = systems.get(id(component))
            kind = _package_kind(component)
            elsewhere = system is not None and id(system) in nested and _distro(system) != effective
            if kind and elsewhere:
                left_out[_kind_name(kind)] += 1
                continue
            kept.append(component)
        flat = kept
    for component in flat:
        component.pop("components", None)
    doc["components"] = flat
    return moved, left_out


def _scopes(components: list[Any]) -> dict[int, dict[str, Any]]:
    """For each component's id, the operating system it sits under.

    That is the one listed beside it, or beside its nearest ancestor that lists
    one; a component an operating system contains sits under that one.
    """
    found: dict[int, dict[str, Any]] = {}
    pending: list[tuple[Any, dict[str, Any] | None, int]] = [(components, None, 0)]
    while pending:
        items, inherited, depth = pending.pop()
        if not isinstance(items, list) or depth > sbom_component_walk.MAX_NESTING_DEPTH:
            continue
        entries = [c for c in items if isinstance(c, dict)]
        beside = next((c for c in entries if c.get("type") == _OS_TYPE), None)
        system = beside or inherited
        for entry in entries:
            if system is not None:
                found[id(entry)] = system
            inner = entry if entry.get("type") == _OS_TYPE else system
            pending.append((entry.get("components"), inner, depth + 1))
    return found


def _chosen_os(
    candidates: list[dict[str, Any]],
    flat: list[dict[str, Any]],
    systems: dict[int, dict[str, Any]],
    *,
    can_add_os: bool,
) -> tuple[dict[str, Any] | None, tuple[str, str]]:
    """The nested entry to keep, and the distribution packages are matched under.

    The distribution with the most packages: those under a nested entry of it,
    plus those under none that name it. On a tie the one the latter name wins,
    then the first in document order. ``None`` as the entry means none matches
    and :mod:`services.os_context` adds the named one.
    """
    under: Counter[tuple[str, str]] = Counter(
        _distro(systems[id(c)]) for c in flat if id(c) in systems and _package_kind(c)
    )
    named: Counter[tuple[str, str]] = Counter()
    for component in flat:
        if id(component) in systems or component.get("purl") is None:
            continue
        found = os_context.classify_purl(str(component["purl"]))
        if found is not None:
            named[_distro_key(*found)] += 1
    # Of two entries for one distribution, one Trivy can match under.
    entries: dict[tuple[str, str], dict[str, Any]] = {}
    for candidate in candidates:
        key = _distro(candidate)
        if key not in entries or not _detected(entries[key]):
            entries[key] = candidate
    order = list(entries)
    if can_add_os:
        order += [key for key in named if key not in entries]
    # ``max`` keeps the first of equals, so document order is the last rule.
    best = max(order, key=lambda key: (under[key] + named[key], named[key]))
    return entries.get(best), best


def _detected(system: dict[str, Any]) -> bool:
    name = str(system.get("name") or "")
    return _OS_ALIASES.get(name, name) in _DETECTED


def _canonical(name: Any) -> str:
    lowered = str(name or "").lower()
    return _OS_ALIASES.get(lowered, lowered)


def _distro(system: dict[str, Any]) -> tuple[str, str]:
    return _distro_key(str(system.get("name") or ""), str(system.get("version") or ""))


def _distro_key(name: str, version: str) -> tuple[str, str]:
    """What tells two distributions' advisories apart."""
    name = _canonical(name)
    if name in _WHOLE_VERSION:
        return name, version
    parts = version.split(".")
    if name == "ubuntu" or _KIND_BY_OS.get(name) == "pkg:apk/":
        return name, ".".join(parts[:2])
    return name, parts[0]


def _root_os(doc: dict[str, Any]) -> dict[str, Any] | None:
    """The SBOM's subject when it is an operating system; Trivy reads it as one."""
    metadata = doc.get("metadata")
    root = metadata.get("component") if isinstance(metadata, dict) else None
    return root if isinstance(root, dict) and root.get("type") == _OS_TYPE else None


def rename_duplicate_refs(doc: dict[str, Any]) -> int:
    """Give every component its own ``bom-ref``; return how many changed.

    An operating system keeps a shared ref before any other component does,
    and otherwise the first holder keeps it, with the dependency edges.
    """
    components = doc.get("components")
    if not isinstance(components, list):
        return 0
    metadata = doc.get("metadata")
    root = metadata.get("component") if isinstance(metadata, dict) else None
    entries = [c for c in components if isinstance(c, dict)]
    entries.sort(key=lambda c: c.get("type") != _OS_TYPE)  # stable
    taken = {
        c["bom-ref"]
        for c in [*entries, root]
        if isinstance(c, dict) and isinstance(c.get("bom-ref"), str)
    }
    root_ref = root.get("bom-ref") if isinstance(root, dict) else None
    held = {root_ref} if isinstance(root_ref, str) else set()
    next_number: dict[str, int] = {}
    renamed = 0
    for component in entries:
        ref = component.get("bom-ref")
        if not isinstance(ref, str) or not ref:
            continue
        if ref not in held:
            held.add(ref)
            continue
        number = next_number.get(ref, 2)
        while f"{ref}#{number}" in taken:
            number += 1
        next_number[ref] = number + 1
        component["bom-ref"] = f"{ref}#{number}"
        taken.add(component["bom-ref"])
        renamed += 1
    return renamed


def crashes_trivy(name: str, version: str) -> bool:
    """True for an operating system Trivy stops on before it reads a package."""
    family = _OS_ALIASES.get(name, name)
    return family == "amazon" and not os_context.answers_release(family, version)


def hide_unreadable_os(doc: dict[str, Any]) -> int:
    """Take out an operating system Trivy crashes on; return how many.

    Amazon Linux with no version, which stops it before it looks at a package.
    One on the SBOM's subject stays there as an application.
    """
    components = doc.get("components")
    if not isinstance(components, list):
        return 0

    def crashes(component: Any) -> bool:
        if not isinstance(component, dict) or component.get("type") != _OS_TYPE:
            return False
        return crashes_trivy(
            str(component.get("name") or ""), str(component.get("version") or "")
        )

    kept = [c for c in components if not crashes(c)]
    hidden = len(components) - len(kept)
    doc["components"] = kept
    root = _root_os(doc)
    if root is not None and crashes(root):
        root["type"] = "application"
        hidden += 1
    return hidden


def drop_unmatchable_os_packages(doc: dict[str, Any]) -> Counter[str]:
    """Leave out distro packages Trivy would not match; return them by kind.

    Which those are is :func:`unmatched_kind`, under the operating systems the
    document lists.
    """
    left_out: Counter[str] = Counter()
    components = doc.get("components")
    if not isinstance(components, list):
        return left_out
    unmatched = unmatched_kind(
        [
            (str(c.get("name") or ""), str(c.get("version") or ""))
            for c in [*components, _root_os(doc)]
            if isinstance(c, dict) and c.get("type") == _OS_TYPE
        ]
    )
    kept = []
    for component in components:
        purl = component.get("purl") if isinstance(component, dict) else None
        kind = unmatched(str(purl)) if purl is not None else None
        if kind is None:
            kept.append(component)
        else:
            left_out[kind] += 1
    doc["components"] = kept
    return left_out


def unmatched_kind(stated: list[tuple[str, str]]) -> Callable[..., str | None]:
    """The rule for a document stating these ``(name, version)`` systems.

    The returned function gives the kind of a distro package PURL Trivy would
    not match, and None for any other PURL. ``build_info`` says the package
    names its own Red Hat content sets, which Trivy then looks up instead of
    the release's.

    Those of another kind than the operating system, which can fail the run,
    and those whose PURL namespace is not the one of that system, which Trivy
    drops itself. With no operating system, or one Trivy has no detector for
    (``Debian``, ``almalinux``, ``fedora``), every distro package. Operating
    systems that disagree
    are left alone: which one Trivy takes is not known.

    Every rpm too when a ``redhat`` or ``centos`` system names a release Trivy
    fails the scan on (``services.os_context.answers_release``).
    """
    # Exactly as Trivy reads the name: aliases, and no change of case.
    systems = [(_OS_ALIASES.get(name, name), version) for name, version in stated]
    families = {family for family, _ in systems}
    fails_on_rpm = any(not os_context.answers_release(*system) for system in systems)
    kinds = {_KIND_BY_OS.get(_canonical(f)) for f in families}
    disagree = len(kinds) > 1
    matched = None if disagree else next(iter(kinds), None)
    only = next(iter(families)) if len(families) == 1 else None
    undetected = only is not None and only not in _DETECTED
    namespaces = {_PURL_NAMESPACES.get(f, f) for f in families}
    namespace = next(iter(namespaces)) if len(namespaces) == 1 else None

    def unmatched(purl: str, *, build_info: bool = False) -> str | None:
        kind = next((p for p in _OS_PACKAGE_PREFIXES if purl.startswith(p)), None)
        if kind is None:
            return None
        # Trivy may take the one it fails on, so this holds even when they disagree.
        if fails_on_rpm and kind == "pkg:rpm/" and not build_info:
            return _kind_name(kind)
        if disagree:
            return None
        named = _purl_namespace(purl, kind)
        if (
            not families
            or undetected
            or (matched is not None and kind != matched)
            or (namespace is not None and named and named != namespace)
        ):
            return _kind_name(kind)
        return None

    return unmatched


def _purl_namespace(purl: str, prefix: str) -> str:
    """The namespace as Trivy compares it: lower case for rpm, deb and apk."""
    path = purl.removeprefix(prefix).split("#")[0].split("?")[0].split("@")[0]
    return unquote(path.rpartition("/")[0]).lower()


def _package_kind(component: Any) -> str | None:
    purl = str(component.get("purl")) if isinstance(component, dict) else ""
    return next((p for p in _OS_PACKAGE_PREFIXES if purl.startswith(p)), None)


def _kind_name(prefix: str) -> str:
    return prefix.removeprefix("pkg:").rstrip("/")
