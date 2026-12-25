# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Distribution names Trivy does not know, in Trivy's copy of an SBOM.

:mod:`services.trivy_spdx` applies the same tables to SPDX.

A generator that writes the os-release ``ID`` of a distribution as the
operating system name or the PURL namespace gets no vulnerability for any of its
packages: Trivy 0.72.0 knows ``alma``, ``amazon``, ``redhat``, ``oracle`` and
``cbl-mariner``, and reads ``almalinux``, ``amzn``, ``rhel``, ``ol`` and
``mariner`` as other systems. Each pair here is one distribution, so the
advisories are the same. Distributions with their own advisories (CentOS
Stream, Fedora, Raspbian, Kali) are not renamed.

Sources: the ``ID`` to family table of Trivy 0.72.0
(``pkg/fanal/analyzer/os/release/release.go``); Syft, which writes the ``ID`` as
name and namespace except ``redhat`` and ``opensuse``
(``syft/pkg/cataloger/redhat/package.go``); cdxgen's namespace table
(``OS_NAMESPACE_ALIAS`` in ``lib/inventory/osinfo.js``).

Only the copy is changed. The stored components keep their own PURL, so a
finding, which carries the renamed one, is matched back with
:func:`report_purls`.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any, Final

from services import sbom_component_walk

_OS_TYPE: Final = "operating-system"
_RPM: Final = "pkg:rpm/"

#: Operating system name -> the family Trivy reads.
_OS_NAMES: Final[dict[str, str]] = {
    "almalinux": "alma",
    "amzn": "amazon",
    "rhel": "redhat",
    "ol": "oracle",
    "mariner": "cbl-mariner",
    "opensuse": "opensuse-leap",
    "sle-micro": "slem",
    "sl-micro": "slem",
    "sle-micro-rancher": "slem",
}
#: rpm PURL namespace -> the namespace of that family.
_NAMESPACES: Final[dict[str, str]] = {
    "almalinux": "alma",
    "amzn": "amazon",
    "rhel": "redhat",
    "ol": "oracle",
    "mariner": "cbl-mariner",
    "sles": "suse",
    "sle-micro": "suse",
    "sl-micro": "suse",
    "sle-micro-rancher": "suse",
    "opensuse-leap": "opensuse",
    "opensuse-tumbleweed": "opensuse",
}
#: cdxgen writes this one namespace for CBL-Mariner and for Azure Linux, so the
#: document's operating system says which it is.
_AZURE_NAMESPACE: Final = "azure-linux"
_AZURE_FAMILIES: Final = ("azurelinux", "cbl-mariner")


def rename_distro_names(doc: dict[str, Any]) -> int:
    """Rename operating systems and PURL namespaces in place; return how many."""
    components = doc.get("components")
    if not isinstance(components, list):
        return 0
    everything = sbom_component_walk.iter_components(components)
    metadata = doc.get("metadata")
    if isinstance(metadata, dict) and isinstance(metadata.get("component"), dict):
        everything = [*everything, metadata["component"]]

    renamed = 0
    azure: set[str] = set()
    for component in everything:
        if component.get("type") != _OS_TYPE:
            continue
        name = str(component.get("name") or "")
        if name in _OS_NAMES:
            component["name"] = name = family_name(name)
            renamed += 1
        if name in _AZURE_FAMILIES:
            azure.add(name)

    for component in everything:
        purl = component.get("purl")
        if not isinstance(purl, str):
            continue
        new = family_purl(purl, azure)
        if new != purl:
            component["purl"] = new
            renamed += 1
    return renamed


def family_name(name: str) -> str:
    """An operating system's name as Trivy reads it."""
    return _OS_NAMES.get(name, name)


def family_purl(purl: str, azure: set[str]) -> str:
    """An rpm PURL under its family's namespace; any other PURL unchanged.

    ``azure`` is the Azure families among the document's operating systems, as
    named by :func:`family_name`.
    """
    if not purl.startswith(_RPM):
        return purl
    namespace, slash, rest = purl.removeprefix(_RPM).partition("/")
    target = _NAMESPACES.get(namespace.lower())
    if namespace.lower() == _AZURE_NAMESPACE and len(azure) == 1:
        target = next(iter(azure))
    return f"{_RPM}{target}/{rest}" if slash and target else purl


def azure_families(names: Iterable[str]) -> set[str]:
    return {name for name in names if name in _AZURE_FAMILIES}


def report_purls(purl: str) -> list[str]:
    """What a stored PURL is called in a report on the renamed copy, if anything."""
    if not purl.startswith(_RPM):
        return []
    namespace, slash, rest = purl.removeprefix(_RPM).partition("/")
    if not slash:
        return []
    if namespace.lower() == _AZURE_NAMESPACE:
        targets: tuple[str, ...] = _AZURE_FAMILIES
    else:
        target = _NAMESPACES.get(namespace.lower())
        targets = (target,) if target else ()
    return [f"{_RPM}{target}/{rest}" for target in targets]


__all__ = [
    "azure_families",
    "family_name",
    "family_purl",
    "rename_distro_names",
    "report_purls",
]
