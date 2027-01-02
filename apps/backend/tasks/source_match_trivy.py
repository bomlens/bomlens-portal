# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The CVEs of the libraries that decisions change.

Decisions can give a scan a package URL it did not have: a library that is put in, or
one with another version. Nothing is known about it then. So Trivy is asked about
every library that is in one list and not in another, all of them in one run: what
the lists are compared by comes from one vulnerability database.

An answer counts only when it is about every library that was asked. Trivy lists the
packages it has read, and it reads no packages of some ecosystems (``pkg:github`` is
the usual one of a match). Of those nobody knows the CVEs: they are ``unchecked``,
which is not the same as without any.

The answer is kept with the libraries (``cves``), where
:mod:`services.source_match_effect` reads it, and what it says about a library the
scan gets is stored with the scan's own findings (:meth:`Answer.report_of`)."""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from integrations.trivy import (
    TrivyError,
    TrivyReportTooLarge,
    TrivyTimeout,
    run_trivy_sbom,
    trivy_cache_dir,
    trivy_report_problem,
)
from services.source_match_preview import VULNERABILITIES_FAILED
from services.vulnerability_matching import _normalize_severity
from tasks._trivy_input import prepare_trivy_sbom
from tasks.source_match_compute import ComputeFailed
from tasks.source_match_rebuild import MATCHED_PROPERTY

Entries = Sequence[dict[str, Any]]
_LISTS = ("Packages", "Vulnerabilities")

#: The package URL types Trivy reads from a CycloneDX SBOM as libraries and has
#: advisories for. It lists each of them, whatever the version looks like.
_READ: Final = frozenset(
    (
        "bitnami",
        "cargo",
        "cocoapods",
        "composer",
        "conan",
        "gem",
        "golang",
        "hex",
        "maven",
        "npm",
        "nuget",
        "pub",
        "pypi",
        "swift",
    )
)
#: Packages of an operating system: the release is not known here, without which there
#: are no advisories, and Trivy fails the run over packages of two systems.
_NOT_ASKED: Final = frozenset(("alpm", "apk", "deb", "rpm"))

#: A few hundred small components take seconds; the database is there.
MAX_SECONDS: Final = 120.0
_MAX_REPORT_BYTES: Final = 32 * 1024 * 1024

#: Why there is no answer, as the log has it (``cause``).
NO_DATABASE: Final = "no_database"
NO_TIME: Final = "no_time"
TOO_LARGE: Final = "report_too_large"
BAD_REPORT: Final = "unusable_report"
TRIVY_FAILED: Final = "trivy_failed"


def _failed(cause: str) -> ComputeFailed:
    return ComputeFailed(VULNERABILITIES_FAILED, cause=cause)


@dataclass(frozen=True)
class Answer:
    """What Trivy said about the package URLs it was ``asked`` about."""

    asked: frozenset[str] = frozenset()
    #: Those of them it cannot say anything about.
    unchecked: frozenset[str] = frozenset()
    #: The ``Results`` of its report, each entry under the package URL as asked.
    results: Sequence[dict[str, Any]] = ()

    def cves(self) -> dict[str, list[list[str]]]:
        """The id and severity of each, by package URL. Without any, an empty list."""
        found: dict[str, dict[str, str]] = {purl: {} for purl in self.asked}
        for block in self.results:
            for entry in block.get("Vulnerabilities", ()):
                severity = _normalize_severity(entry.get("Severity"))
                found[entry["PkgIdentifier"]["PURL"]].setdefault(
                    entry["VulnerabilityID"], severity
                )
        return {purl: [list(x) for x in sorted(of.items())] for purl, of in found.items()}

    def noted(self, entries: Entries) -> list[dict[str, Any]]:
        """``entries`` with what was found about each."""
        found = self.cves()
        return [
            {
                **entry,
                "cves": found[entry["purl"]],
                **({"unchecked": True} if entry["purl"] in self.unchecked else {}),
            }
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


def _type(purl: str) -> str:
    return purl.removeprefix("pkg:").partition("/")[0].lower()


def _results(report: Any, refs: Mapping[str, str]) -> list[dict[str, Any]]:
    """The entries about the components ``refs``, each with its package URL as asked:
    Trivy writes some of them in another form."""
    if not isinstance(report, dict):
        raise _failed(BAD_REPORT)
    # Trivy writes no ``Results`` at all when it has read no package. Whether it should
    # have read one is asked of each library (``_unchecked``).
    report = {"Results": [], **report}
    if trivy_report_problem(report, sbom_has_components=True) is not None:
        raise _failed(BAD_REPORT)
    found = []
    for block in report["Results"]:
        kept = dict(block)
        for key in _LISTS:
            entries = block.get(key)
            if entries is None:
                kept.pop(key, None)
                continue
            if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
                raise _failed(BAD_REPORT)
            own = "Identifier" if key == "Packages" else "PkgIdentifier"
            kept[key] = []
            for entry in entries:
                purl = refs.get(str(_identifier(entry, key).get("BOMRef")))
                number = entry.get("VulnerabilityID")
                if purl is None or (
                    key == "Vulnerabilities" and not (isinstance(number, str) and number)
                ):
                    # A CVE of nobody knows what is not a library without one.
                    raise _failed(BAD_REPORT)
                kept[key].append({**entry, own: {**_identifier(entry, key), "PURL": purl}})
        found.append(kept)
    return found


def _unchecked(
    asked: Mapping[str, Mapping[str, Any]], results: Sequence[Mapping[str, Any]]
) -> frozenset[str]:
    """Those Trivy has not read, or has read without a version to compare. One that it
    reads otherwise has to be there."""
    listed = {
        entry["Identifier"]["PURL"] for block in results for entry in block.get("Packages", ())
    }
    if any(_type(purl) in _READ for purl in asked.keys() - listed):
        raise _failed(BAD_REPORT)
    return frozenset(
        purl
        for purl, entry in asked.items()
        # It lists some of other types too, as those of conda, and has no advisories.
        if purl not in listed or not entry["version"] or _type(purl) not in _READ
    )


def ask(
    folder: Path, before: Entries, lists: Sequence[Entries], *, seconds: float = MAX_SECONDS
) -> Answer:
    """What Trivy knows of the libraries that are not in every list. Nothing is asked
    when ``lists`` have no package URL that the scan does not have without decisions.
    It gets ``seconds``, and never more than :data:`MAX_SECONDS`."""
    if not new_purls(before, lists):
        return Answer()
    parts = [{x["purl"]: x for x in entries if _asks(x)} for entries in (before, *lists)]
    everywhere = set.intersection(*(set(part) for part in parts))
    asked = {
        purl: entry for part in parts for purl, entry in part.items() if purl not in everywhere
    }
    refs = {
        f"library-{place}": purl
        for place, purl in enumerate(sorted(asked))
        if _type(purl) not in _NOT_ASKED
    }
    results = _run(folder, asked, refs, min(seconds, MAX_SECONDS)) if refs else []
    return Answer(frozenset(asked), _unchecked(asked, results), results)


def _run(
    folder: Path,
    asked: Mapping[str, Mapping[str, Any]],
    refs: Mapping[str, str],
    seconds: float,
) -> list[dict[str, Any]]:
    if seconds < 1:
        raise _failed(NO_TIME)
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
        report = run_trivy_sbom(
            prepare_trivy_sbom(sbom, workspace=place),
            place,
            timeout_seconds=int(seconds),
            max_report_bytes=_MAX_REPORT_BYTES,
        ).report
    except TrivyTimeout as exc:
        raise _failed(NO_TIME) from exc
    except TrivyReportTooLarge as exc:
        raise _failed(TOO_LARGE) from exc
    except TrivyError as exc:
        # It fails for other reasons too, and says which in words alone.
        there = (trivy_cache_dir() / "db" / "trivy.db").is_file()
        raise _failed(TRIVY_FAILED if there else NO_DATABASE) from exc
    # A report that is missing, is no JSON or has another form.
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise _failed(BAD_REPORT) from exc
    return _results(report, refs)


__all__ = ["MAX_SECONDS", "Answer", "ask", "new_purls"]
