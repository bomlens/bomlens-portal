# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The CVEs of the libraries that decisions change.

Decisions can give a scan a package URL it did not have: a library that is put in, or
one with another version. Nothing is known about it then. So Trivy is asked about
every library that is in one list and not in another, all of them in one run: what
the lists are compared by comes from one vulnerability database.

The answer is kept with the libraries (``cves``), where
:mod:`services.source_match_effect` reads it, and what it says about a library the
scan gets is stored with the scan's own findings (:meth:`Answer.report_of`)."""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from integrations.trivy import TrivyError, run_trivy_sbom
from services.source_match_preview import VULNERABILITIES_FAILED
from services.vulnerability_matching import _normalize_severity
from tasks._trivy_input import prepare_trivy_sbom
from tasks.source_match_compute import ComputeFailed
from tasks.source_match_rebuild import MATCHED_PROPERTY

Entries = Sequence[dict[str, Any]]
_LISTS = ("Packages", "Vulnerabilities")


@dataclass(frozen=True)
class Answer:
    """What Trivy said about the package URLs it was ``asked`` about."""

    asked: frozenset[str] = frozenset()
    #: The ``Results`` of its report, each entry under the package URL as asked.
    results: Sequence[dict[str, Any]] = ()

    def cves(self) -> dict[str, list[list[str]]]:
        """The id and severity of each, by package URL. Without any, an empty list."""
        found: dict[str, dict[str, str]] = {purl: {} for purl in self.asked}
        for block in self.results:
            for entry in block.get("Vulnerabilities", ()):
                number = entry.get("VulnerabilityID")
                if isinstance(number, str) and number:
                    severity = _normalize_severity(entry.get("Severity"))
                    found[entry["PkgIdentifier"]["PURL"]].setdefault(number, severity)
        return {purl: [list(x) for x in sorted(of.items())] for purl, of in found.items()}

    def noted(self, entries: Entries) -> list[dict[str, Any]]:
        """``entries`` with what was found about each."""
        found = self.cves()
        return [
            {**entry, "cves": found[entry["purl"]]}
            if _asks(entry) and entry["purl"] in found
            else entry
            for entry in entries
        ]

    def report_of(self, purls: Collection[str]) -> list[dict[str, Any]]:
        """The ``Results`` about ``purls`` alone."""
        blocks = []
        for block in self.results:
            kept = {
                key: [e for e in block[key] if _identifier(e, key)["PURL"] in purls]
                for key in _LISTS
                if key in block
            }
            if any(kept.values()):
                blocks.append({**block, **kept})
        return blocks


def _identifier(entry: Mapping[str, Any], key: str) -> dict[str, Any]:
    found = entry.get("Identifier" if key == "Packages" else "PkgIdentifier")
    return found if isinstance(found, dict) else {}


def _asks(entry: Mapping[str, Any]) -> bool:
    """Whether the library is a component of the scan by the match alone."""
    return "carried" not in entry and entry["absent"] is None and not entry["declared"]


def new_purls(before: Entries, lists: Sequence[Entries]) -> set[str]:
    """The package URLs of ``lists`` that the scan has not without decisions."""
    known = {x["purl"] for x in before if "carried" not in x and x["absent"] is None}
    return {x["purl"] for entries in lists for x in entries if _asks(x)} - known


def _results(report: dict[str, Any], refs: Mapping[str, str]) -> list[dict[str, Any]]:
    """The entries about the components ``refs``, each with its package URL as asked:
    Trivy writes some of them in another form."""
    results = report.get("Results") or []
    if not isinstance(results, list):
        raise ComputeFailed(VULNERABILITIES_FAILED)
    found = []
    for block in results:
        if not isinstance(block, dict):
            raise ComputeFailed(VULNERABILITIES_FAILED)
        kept = dict(block)
        for key in _LISTS:
            entries = block.get(key)
            if entries is None:
                kept.pop(key, None)
                continue
            if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
                raise ComputeFailed(VULNERABILITIES_FAILED)
            own = "Identifier" if key == "Packages" else "PkgIdentifier"
            kept[key] = []
            for entry in entries:
                purl = refs.get(_identifier(entry, key).get("BOMRef", ""))
                if purl is None:
                    # A CVE of nobody knows what is not a library without one.
                    raise ComputeFailed(VULNERABILITIES_FAILED)
                kept[key].append({**entry, own: {**_identifier(entry, key), "PURL": purl}})
        found.append(kept)
    return found


def ask(folder: Path, before: Entries, lists: Sequence[Entries]) -> Answer:
    """What Trivy knows of the libraries that are not in every list. Nothing is asked
    when ``lists`` have no package URL that the scan does not have without decisions."""
    if not new_purls(before, lists):
        return Answer()
    parts = [{x["purl"]: x for x in entries if _asks(x)} for entries in (before, *lists)]
    everywhere = set.intersection(*(set(part) for part in parts))
    asked = {
        purl: entry for part in parts for purl, entry in part.items() if purl not in everywhere
    }
    refs = {f"library-{place}": purl for place, purl in enumerate(sorted(asked))}
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "library",
                "bom-ref": ref,
                "name": asked[purl]["name"],
                "version": asked[purl]["version"] or "",
                "purl": purl,
                "properties": [MATCHED_PROPERTY],
            }
            for ref, purl in refs.items()
        ],
    }
    place = folder / "vulnerabilities"
    place.mkdir()
    sbom = place / "libraries.cdx.json"
    sbom.write_text(json.dumps(document), encoding="utf-8")
    try:
        report = run_trivy_sbom(prepare_trivy_sbom(sbom, workspace=place), place).report
    except TrivyError as exc:
        raise ComputeFailed(VULNERABILITIES_FAILED) from exc
    return Answer(frozenset(asked), _results(report, refs))


__all__ = ["Answer", "ask", "new_purls"]
