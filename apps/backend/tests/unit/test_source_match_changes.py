# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The libraries of a match with decisions that put one in or correct one, and what
Trivy is asked about them. The files are those of the published engine
(``fixtures/bomlens-match``)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from integrations.trivy import TrivyError, TrivyFailed
from services.source_match_premises import Changes
from services.trivy_component_types import name_matched_libraries
from tasks import source_match_trivy
from tasks.source_match_before import Before
from tasks.source_match_compute import ComputeFailed
from tasks.source_match_rebuild import (
    MATCHED_PROPERTY,
    MatchFiles,
    chosen_sbom,
    entries_of,
    libraries_with,
    put_in,
    read_files,
)
from tests._source_match_trivy import Trivy

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "bomlens-match"
NOTHING = Changes()


def _files(case: str) -> MatchFiles:
    return read_files(FIXTURES / case, Before({}, (), (), (), ()))


def _entries(files: MatchFiles, changes: Changes) -> dict[str, dict[str, Any]]:
    before = libraries_with(files, NOTHING)
    found = entries_of(files, libraries_with(files, changes), (), changes, before)
    return {x["name"]: x for x in found}


# ---------------------------------------------------------------------------
# What the scan would have
# ---------------------------------------------------------------------------


def test_a_library_of_one_file_is_put_in() -> None:
    files = _files("matched")
    before = _entries(files, NOTHING)
    changes = Changes(accepted=frozenset({"single"}))
    after = _entries(files, changes)
    assert set(after) - set(before) == {"single"} == put_in(files, changes)
    library = after["single"]
    assert (library["version"], library["licenses"], library["absent"], library["reviewed"]) == (
        "3.0.0",
        ["GPL-3.0-only"],
        None,
        True,
    )
    assert library["purl"] == "pkg:github/example/single@3.0.0"
    assert {k: v for k, v in after.items() if k != "single"} == before


def test_the_chosen_library_of_a_file_is_put_in() -> None:
    files = _files("contest")
    changes = Changes(accepted=frozenset({"beta"}))
    after = _entries(files, changes)
    assert "beta" not in _entries(files, NOTHING) and put_in(files, changes) == {"beta"}
    assert (after["beta"]["licenses"], after["beta"]["purl"]) == (
        ["MIT"],
        "pkg:github/example/beta@1.0.0",
    )


@pytest.mark.parametrize("name", ["openssl", "lodash.js"])
def test_a_library_that_is_there_is_only_marked(name: str) -> None:
    files = _files("matched")
    changes = Changes(accepted=frozenset({name}))
    before, after = _entries(files, NOTHING), _entries(files, changes)
    assert put_in(files, changes) == frozenset()
    marked = [x for x in after.values() if x.pop("reviewed", False)]
    assert after == before and len(marked) == 1


def test_a_version_gives_another_address_and_says_which_it_was() -> None:
    files = _files("matched")
    before = _entries(files, NOTHING)["openssl"]
    after = _entries(files, Changes(versions={"openssl": "3.0.9"}))["openssl"]
    assert after["version"] == "3.0.9" != before["version"]
    assert after["purl"] == before["purl"].replace(before["version"], "3.0.9")
    assert (after["replaces"], after["reviewed"]) == ([before["purl"]], True)
    assert after["licenses"] == before["licenses"]
    # The version it has already is no other library.
    same = _entries(files, Changes(versions={"openssl": before["version"]}))["openssl"]
    assert same == {**before, "reviewed": True}


def test_a_version_of_the_one_that_only_the_list_of_the_match_has() -> None:
    """Two libraries of one package URL, of which the SBOM keeps one."""
    files = _files("same-purl")
    found = _entries(files, Changes(versions={"othername": "7.7"}))
    assert found["othername"]["version"] == "7.7"
    assert found["onename"]["purl"] != found["othername"]["purl"]
    assert "reviewed" not in found["onename"] and "replaces" not in found["onename"]
    names = [x["name"] for x in _chosen(files, Changes(versions={"othername": "7.7"}))]
    assert {"onename", "othername"} <= set(names)


def _chosen(files: MatchFiles, changes: Changes) -> list[dict[str, Any]]:
    """From the SBOM as the engine gives it back, with the versions that were given."""
    engine = [
        {**x, "version": changes.versions.get(x["name"], x.get("version"))}
        for x in files.sbom["components"]
    ]
    found: list[dict[str, Any]] = chosen_sbom(
        files, {**files.sbom, "components": engine}, changes
    )["components"]
    return found


def test_the_sbom_names_the_version_where_trivy_reads_it() -> None:
    files = _files("matched")
    plain = {x["name"]: x.get("purl") for x in files.sbom["components"] if x["name"] != "lodash"}
    found = {
        x["name"]: x.get("purl")
        for x in _chosen(files, Changes(accepted=frozenset({"openssl"}), versions={"named": "5"}))
        if x["name"] != "lodash"
    }
    assert (plain.pop("named"), found.pop("named")) == (
        "pkg:github/example/named",
        "pkg:github/example/named@5",
    )
    # Only said to be there: a scan without the decision has it as it is.
    assert found == plain
    assert chosen_sbom(files, files.sbom, NOTHING) is files.sbom


# ---------------------------------------------------------------------------
# What Trivy is asked
# ---------------------------------------------------------------------------


def _library(purl: str, **more: Any) -> dict[str, Any]:
    version = purl.rpartition("@")[2]
    return {
        "purl": purl,
        "name": "Some name",
        "version": version,
        "licenses": [],
        "also": [],
        "absent": None,
        "declared": False,
        "counts": True,
        "excluded_scope": False,
        **more,
    }


OLD, NEW, STAYS = "pkg:npm/%40s/a@1", "pkg:npm/%40s/a@2", "pkg:npm/c@1"


@pytest.fixture
def trivy(monkeypatch: pytest.MonkeyPatch) -> Trivy:
    fake = Trivy({OLD: [("CVE-2", "CRITICAL"), ("CVE-1", "HIGH")], NEW: [("CVE-1", "HIGH")]})
    monkeypatch.setattr(source_match_trivy, "run_trivy_sbom", fake)
    return fake


def test_all_lists_are_compared_in_one_run(tmp_path: Path, trivy: Trivy) -> None:
    before = [_library(OLD), _library(STAYS)]
    after = [_library(NEW), _library(STAYS)]
    answer = source_match_trivy.ask(tmp_path, before, [before, after])
    [components] = trivy.asked
    assert [(c["group"], c["name"], c["purl"]) for c in components] == [
        ("@s", "a", OLD),
        ("@s", "a", NEW),
    ]
    assert answer.noted(before)[0]["cves"] == [["CVE-1", "high"], ["CVE-2", "critical"]]
    assert answer.noted(after)[0]["cves"] == [["CVE-1", "high"]]
    # What is in every list is the same in each.
    assert answer.noted(after)[1] == after[1]
    [block] = answer.report_of([NEW])
    assert [
        (x["VulnerabilityID"], x["PkgIdentifier"]["PURL"]) for x in block["Vulnerabilities"]
    ] == [("CVE-1", NEW)]
    assert answer.report_of(["pkg:npm/none@1"]) == []


def test_a_real_answer_is_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The report is the one of ``trivy sbom`` on these libraries."""
    report = json.loads(
        (FIXTURES.parent / "trivy" / "matched-libraries-sbom-report.json").read_text()
    )
    monkeypatch.setattr(
        source_match_trivy, "run_trivy_sbom", lambda *_: SimpleNamespace(report=report)
    )
    openssl, lodash = "pkg:github/openssl/openssl@", "pkg:npm/lodash@"
    angular = "pkg:npm/%40angular/core@10.0.0"
    before = [_library(openssl + "1.1.1w"), _library(lodash + "4.17.20")]
    after = [_library(openssl + "3.0.9"), _library(lodash + "4.17.21"), _library(angular)]
    answer = source_match_trivy.ask(tmp_path, before, [after])
    counts = {x["purl"]: len(x["cves"]) for x in (*answer.noted(before), *answer.noted(after))}
    assert counts == {
        openssl + "1.1.1w": 0,
        openssl + "3.0.9": 0,
        lodash + "4.17.20": 4,
        lodash + "4.17.21": 2,
        angular: 8,
    }
    [block] = answer.report_of([angular])
    # A scan stores an entry with these, under the address it has.
    for entry in block["Vulnerabilities"]:
        assert entry["PkgIdentifier"]["PURL"] == angular
        assert (entry["PkgName"], entry["InstalledVersion"]) == ("@angular/core", "10.0.0")


def test_a_library_without_a_cve_is_known_to_have_none(tmp_path: Path, trivy: Trivy) -> None:
    clean = _library("pkg:npm/clean@1")
    answer = source_match_trivy.ask(tmp_path, [], [[clean]])
    assert answer.noted([clean]) == [{**clean, "cves": []}]


@pytest.mark.parametrize(
    "after",
    [
        [],
        [_library(OLD)],
        # None of these is a component of the scan by the match.
        [_library(OLD), _library(NEW, declared=True)],
        [_library(OLD), _library(NEW, absent="name_declared")],
        [_library(OLD), {"purl": NEW, "name": "a", "carried": "name_declared"}],
    ],
)
def test_nothing_is_asked_without_a_new_address(
    tmp_path: Path, trivy: Trivy, after: list[dict[str, Any]]
) -> None:
    before = [_library(OLD)]
    answer = source_match_trivy.ask(tmp_path, before, [after])
    assert trivy.asked == [] and answer.noted(before) == before
    assert list(tmp_path.iterdir()) == []


def _no_ref(report: dict[str, Any]) -> None:
    report["Results"][0]["Vulnerabilities"][0]["PkgIdentifier"].pop("BOMRef")


@pytest.mark.parametrize(
    "change",
    [
        # A CVE of nobody knows which library.
        _no_ref,
        lambda report: report.update(Results=[None]),
        lambda report: report.update(Results={"a": 1}),
        lambda report: report["Results"][0].update(Vulnerabilities=["CVE-1"]),
    ],
)
def test_an_answer_that_cannot_be_read_is_none(
    tmp_path: Path, trivy: Trivy, change: Callable[[dict[str, Any]], None]
) -> None:
    trivy.change = change
    with pytest.raises(ComputeFailed, match="vulnerabilities_failed"):
        source_match_trivy.ask(tmp_path, [_library(OLD)], [[_library(NEW)]])


def test_a_run_that_fails_is_no_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fails(*_: Any) -> None:
        raise TrivyFailed("no database")

    monkeypatch.setattr(source_match_trivy, "run_trivy_sbom", fails)
    assert issubclass(TrivyFailed, TrivyError)
    with pytest.raises(ComputeFailed, match="vulnerabilities_failed"):
        source_match_trivy.ask(tmp_path, [], [[_library(NEW)]])


@pytest.mark.parametrize(
    ("purl", "named"),
    [
        ("pkg:npm/lodash@4.17.20", (None, "lodash")),
        ("pkg:npm/%40babel/core@7.0.0", ("@babel", "core")),
        ("pkg:maven/org.x/lib@1?type=jar", ("org.x", "lib")),
        ("pkg:golang/github.com/a/b@v1#sub", ("github.com/a", "b")),
        # Without a version there is nothing to look up.
        ("pkg:npm/lodash", ("Was", "Some name")),
        ("pkg:npm/@babel/core", ("Was", "Some name")),
    ],
)
def test_a_library_is_looked_up_by_its_package_url(
    purl: str, named: tuple[str | None, str]
) -> None:
    library: dict[str, Any] = {"group": "Was", "name": "Some name", "purl": purl}
    other: dict[str, Any] = {**library, "properties": []}
    found: dict[str, Any] = {**library, "properties": [MATCHED_PROPERTY]}
    document: dict[str, Any] = {"components": [found, other]}
    assert name_matched_libraries(document) == (named[1] != "Some name")
    [matched, kept] = document["components"]
    assert (matched.get("group"), matched["name"]) == named
    # A generator names its own packages.
    assert kept == {**library, "properties": []}
