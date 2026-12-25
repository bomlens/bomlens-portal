# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Distribution names are renamed in Trivy's copy, and matched back."""

from __future__ import annotations

from typing import Any

import pytest

from services import os_names
from services.os_context import infer_os_context


def _document(system: str | None, *purls: str) -> dict[str, Any]:
    components: list[dict[str, Any]] = [{"type": "library", "purl": p} for p in purls]
    if system:
        components.insert(0, {"type": "operating-system", "name": system, "version": "9"})
    return {"components": components}


@pytest.mark.parametrize(
    ("name", "family"),
    [
        ("almalinux", "alma"),
        ("amzn", "amazon"),
        ("rhel", "redhat"),
        ("ol", "oracle"),
        ("mariner", "cbl-mariner"),
        ("opensuse", "opensuse-leap"),
        ("sle-micro", "slem"),
        ("sl-micro", "slem"),
        ("sle-micro-rancher", "slem"),
    ],
)
def test_an_operating_system_name_becomes_the_family_trivy_reads(
    name: str, family: str
) -> None:
    document = _document(name)

    assert os_names.rename_distro_names(document) == 1
    assert document["components"][0]["name"] == family


def test_the_subject_of_the_sbom_is_renamed_too() -> None:
    subject = {"type": "operating-system", "name": "rhel", "version": "9.4"}
    document = {"components": [], "metadata": {"component": subject}}

    os_names.rename_distro_names(document)

    assert subject["name"] == "redhat"


@pytest.mark.parametrize(
    ("namespace", "target"),
    [
        ("almalinux", "alma"),
        ("AlmaLinux", "alma"),
        ("amzn", "amazon"),
        ("rhel", "redhat"),
        ("ol", "oracle"),
        ("mariner", "cbl-mariner"),
        ("sles", "suse"),
        ("sle-micro", "suse"),
        ("sl-micro", "suse"),
        ("sle-micro-rancher", "suse"),
        ("opensuse-leap", "opensuse"),
        ("opensuse-tumbleweed", "opensuse"),
    ],
)
def test_a_purl_namespace_is_renamed_and_found_again(namespace: str, target: str) -> None:
    purl = f"pkg:rpm/{namespace}/openssl@3.0.7-1"
    document = _document(None, f"{purl}?arch=x86_64")

    os_names.rename_distro_names(document)

    assert document["components"][0]["purl"] == f"pkg:rpm/{target}/openssl@3.0.7-1?arch=x86_64"
    assert os_names.report_purls(purl) == [f"pkg:rpm/{target}/openssl@3.0.7-1"]


@pytest.mark.parametrize("system", ["azurelinux", "cbl-mariner", "mariner"])
def test_the_shared_azure_namespace_follows_the_operating_system(system: str) -> None:
    document = _document(system, "pkg:rpm/azure-linux/curl@8.0")

    os_names.rename_distro_names(document)

    family = "cbl-mariner" if system == "mariner" else system
    assert document["components"][1]["purl"] == f"pkg:rpm/{family}/curl@8.0"
    assert f"pkg:rpm/{family}/curl@8.0" in os_names.report_purls("pkg:rpm/azure-linux/curl@8.0")


@pytest.mark.parametrize(
    "name", ["centos-stream", "fedora", "raspbian", "kali", "Debian", "AlmaLinux"]
)
def test_other_distributions_and_other_spellings_keep_their_name(name: str) -> None:
    document = _document(name, f"pkg:rpm/{name.lower()}-x/openssl@1")

    assert os_names.rename_distro_names(document) == 0


def test_only_rpm_namespaces_are_renamed() -> None:
    document = _document(None, "pkg:deb/ol/openssl@1", "pkg:npm/rhel/x@1")

    assert os_names.rename_distro_names(document) == 0
    assert os_names.report_purls("pkg:deb/ol/openssl@1") == []


@pytest.mark.parametrize(
    ("purl", "expected"),
    [
        ("pkg:rpm/ol/openssl@1.1.1k-7.el8?distro=ol-8.9", ("oracle", "8")),
        ("pkg:rpm/oracle/openssl@1.1.1c-2.el8", ("oracle", "8")),
        ("pkg:rpm/alma/openssl@3.0.7?distro=almalinux-9.4", ("alma", "9")),
        ("pkg:rpm/cbl-mariner/curl@8.0?distro=mariner-2.0", ("cbl-mariner", "2.0")),
        ("pkg:rpm/azurelinux/curl@8.0?distro=azurelinux-3.0", ("azurelinux", "3.0")),
        ("pkg:rpm/suse/curl@8.0?distro=sles-15.5", ("sles", "15.5")),
        ("pkg:rpm/suse/curl@8.0?distro=sle-micro-5.5", ("slem", "5.5")),
        ("pkg:rpm/suse/curl@8.0?distro=sl-micro-6.0", ("slem", "6.0")),
        ("pkg:rpm/suse/curl@8.0?distro=sle-micro-rancher-5.4", ("slem", "5.4")),
        ("pkg:rpm/opensuse/curl@8.0?distro=opensuse-leap-15.6", ("opensuse-leap", "15.6")),
        # A hyphenated name that is not known leaves the release suffix to say.
        ("pkg:rpm/centos/openssl@1.1.1k-7.el9?distro=centos-stream-9", ("centos", "9")),
    ],
)
def test_the_operating_system_is_inferred_from_the_distro_qualifier(
    purl: str, expected: tuple[str, str]
) -> None:
    context = infer_os_context([purl])

    assert context is not None
    assert (context.name, context.version) == expected


def test_the_azure_namespace_is_left_when_the_document_names_both() -> None:
    document = _document("azurelinux", "pkg:rpm/azure-linux/curl@8.0")
    document["components"].append(
        {"type": "operating-system", "name": "cbl-mariner", "version": "2.0"}
    )

    os_names.rename_distro_names(document)

    assert document["components"][1]["purl"] == "pkg:rpm/azure-linux/curl@8.0"
