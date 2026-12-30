# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a source match says, read from real engine output
(``fixtures/bomlens-match``, see its PROVENANCE.md)."""

from __future__ import annotations

import hashlib
import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from integrations.bomlens.contract import BomLensContractError, load_manifest, read_output
from services.source_match import SourceMatchOutcome
from tasks.bomlens_result import _keep_verified, sbom_for_persistence
from tasks.scan_source import _classify_license_category
from tasks.source_match_result import judge_source_match, split_matched

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
MATCH = FIXTURES / "bomlens-match"
Change = Callable[[Path, dict[str, Any]], None]
RAW = "demo_1.0.0_vendored_raw.json"
DOWN = "service_unavailable"


def judge(folder: Path) -> SourceMatchOutcome:
    result = load_manifest(folder)
    output = result.output("sbom.cyclonedx")
    assert output is not None
    _, libraries = split_matched(read_output(folder, output).document)
    return judge_source_match(
        result, folder, libraries, generation=3, host="match.example.com"
    )


def changed(tmp_path: Path, case: str, change: Change) -> Path:
    folder = tmp_path / case
    shutil.copytree(MATCH / case, folder)
    path = folder / "bomlens-result.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    change(folder, manifest)
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return folder


def without(role: str) -> Change:
    def change(_folder: Path, manifest: dict[str, Any]) -> None:
        manifest["outputs"] = [o for o in manifest["outputs"] if o["role"] != role]

    return change


def rewritten(role: str, edit: Callable[[dict[str, Any]], None]) -> Change:
    def change(folder: Path, manifest: dict[str, Any]) -> None:
        (output,) = (o for o in manifest["outputs"] if o["role"] == role)
        document = json.loads((folder / output["path"]).read_text(encoding="utf-8"))
        edit(document)
        data = json.dumps(document).encode()
        (folder / output["path"]).write_bytes(data)
        output.update(sha256=hashlib.sha256(data).hexdigest(), bytes=len(data))

    return change


def step_status(step_id: str, status: str) -> Change:
    def change(_folder: Path, manifest: dict[str, Any]) -> None:
        (step,) = (s for s in manifest["steps"] if s["id"] == step_id)
        step["status"] = status

    return change


def with_status(*values: Any) -> Change:
    properties = [{"name": "bomlens:scanoss:status", "value": value} for value in values]
    return rewritten(
        "vendored.cyclonedx", lambda d: d["metadata"].update(properties=properties)
    )


@pytest.mark.parametrize(
    ("case", "status", "reason", "components", "review_count"),
    [
        ("matched", "verified", None, 7, 6),
        ("no-match", "verified", None, 0, 1),
        ("refused", "unverified", "service_unavailable", 0, None),
        ("gone", "unverified", "service_unavailable", 0, None),
        ("unreadable", "unverified", "service_unavailable", 0, None),
        ("not-json", "unverified", "service_unavailable", 0, None),
        ("error-object", "unverified", "service_unavailable", 0, None),
        ("status-object", "unverified", "service_unavailable", 0, None),
        ("error-list", "unverified", "service_unavailable", 0, None),
        ("empty-object", "unverified", "no_result", 0, None),
        ("null", "unverified", "no_result", 0, None),
        ("empty-list", "unverified", "no_result", 0, None),
        ("merge-failed", "unverified", "merge_failed", 0, None),
        ("no-source", "unverified", "no_result", 0, None),
    ],
)
def test_what_each_run_says(
    case: str, status: str, reason: str | None, components: int, review_count: int | None
) -> None:
    outcome = judge(MATCH / case)

    assert (outcome.status, outcome.reason) == (status, reason)
    assert (len(outcome.components), outcome.review_count) == (components, review_count)
    assert (outcome.generation, outcome.host) == (3, "match.example.com")


def test_every_capture_is_judged() -> None:
    cases = {p.name for p in MATCH.iterdir() if p.is_dir()} - {"capture"}
    (mark,) = (m for m in test_what_each_run_says.pytestmark if m.name == "parametrize")  # type: ignore[attr-defined]
    assert cases == {row[0] for row in mark.args[1]}


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (without("vendored.cyclonedx"), "no_result"),
        (with_status(), "no_result"),
        (with_status("partly"), "no_result"),
        (with_status("matched", "unavailable"), "no_result"),
        (with_status(["matched"]), "no_result"),
        (step_status("vendored", "degraded"), "no_result"),
        (lambda folder, _: (folder / "demo_1.0.0_vendored.cdx.json").unlink(), "no_result"),
        (
            lambda folder, _: (folder / "demo_1.0.0_vendored.cdx.json").write_text("{}"),
            "no_result",
        ),
        # The answers themselves: some were dropped, are missing, or are not lists.
        (lambda folder, _: (folder / "bad_json-1.txt").write_text("<html>"), DOWN),
        (without("vendored.raw"), DOWN),
        (lambda folder, _: (folder / RAW).unlink(), DOWN),
        (rewritten("vendored.raw", lambda d: d.update({"src/x.c": "busy"})), DOWN),
        (rewritten("vendored.raw", lambda d: d.update({"src/x.c": {"id": "none"}})), DOWN),
        # One request answered with an error, the others as they should be.
        (rewritten("vendored.raw", lambda d: d.update(errors=[{"code": 429}])), DOWN),
        (rewritten("vendored.raw", lambda d: d.update(errors=[{"id": "E429"}])), DOWN),
        (rewritten("vendored.raw", lambda d: d.update(errors=["busy"])), DOWN),
        (rewritten("vendored.raw", lambda d: d.update(errors=[])), DOWN),
        (rewritten("vendored.raw", lambda d: d["src/single/only.c"].append({"code": 1})), DOWN),
        (rewritten("vendored.raw", dict.clear), "no_result"),
        # The status of a match whose merge failed does not matter.
        (step_status("vendored", "failed"), "merge_failed"),
    ],
)
def test_a_result_that_does_not_say_is_not_confirmed(
    tmp_path: Path, change: Change, reason: str
) -> None:
    assert judge(MATCH / "matched").status == "verified"
    outcome = judge(changed(tmp_path, "matched", change))
    assert (outcome.status, outcome.reason) == ("unverified", reason)


def test_another_step_of_the_same_stage_does_not_decide(tmp_path: Path) -> None:
    def change(_folder: Path, manifest: dict[str, Any]) -> None:
        (step,) = (s for s in manifest["steps"] if s["id"] == "vendored")
        manifest["steps"].insert(0, {**step, "id": "vendored-subprojects", "status": "failed"})

    assert judge(changed(tmp_path, "matched", change)).status == "verified"


@pytest.mark.parametrize(
    "change",
    [
        without("match-review.queue"),
        lambda folder, _: (folder / "demo_1.0.0_vendored_review.json").write_text("{}"),
        rewritten("match-review.queue", lambda d: d.update(items=None)),
    ],
    ids=["no queue", "other bytes", "no list"],
)
def test_without_a_queue_the_match_counts_and_there_is_nothing_to_review(
    tmp_path: Path, change: Change
) -> None:
    outcome = judge(changed(tmp_path, "matched", change))
    assert (outcome.status, len(outcome.components), outcome.review_count) == ("verified", 7, None)


def test_the_components_a_match_added() -> None:
    components = {c.name: c for c in judge(MATCH / "matched").components}

    assert {name: (c.purl, c.version) for name, c in components.items()} == {
        "openssl": ("pkg:github/openssl/openssl@1.1.1w", "1.1.1w"),
        "onegpl": ("pkg:github/example/onegpl@1.0.0", "1.0.0"),
        "mitgpl": ("pkg:github/example/mitgpl@1.0.0", "1.0.0"),
        "twogpl": ("pkg:github/example/twogpl@1.0.0", "1.0.0"),
        "sixlic": ("pkg:github/example/sixlic@1.0.0", "1.0.0"),
        # No version is made up for it.
        "named": ("pkg:github/example/named", None),
        # The service named no package URL.
        "nopurl": ("pkg:generic/nopurl@2.0.0", "2.0.0"),
    }
    # "lodash.js" is the lodash of the lock file, so the match added nothing.
    assert components["mitgpl"].licenses == ("GPL-2.0-only", "MIT")
    assert components["named"].licenses == ("Apache-2.0", "Example Source Licence")
    assert len(components["sixlic"].licenses) == 6


def _sbom(*matched: dict[str, Any], declared: tuple[dict[str, Any], ...] = ()) -> dict[str, Any]:
    mark = [{"name": "bomlens:identifiedBy", "value": "scanoss"}]
    return {"components": [*declared, *({"properties": mark, **c} for c in matched)]}


def test_a_licence_too_long_for_the_catalog_keeps_a_name_no_policy_can_misread() -> None:
    long = "MIT OR " + " OR ".join(f"GPL-2.0-only WITH exception-{n}" for n in range(9))
    _, (library,) = split_matched(
        _sbom({"name": "a", "licenses": [{"license": {"name": long}}, {"expression": "ISC"}]})
    )
    first, second = library.licenses
    assert second == "ISC"
    assert first.startswith("LicenseRef-MIT-OR-GPL-2.0-only-") and len(first) <= 64
    assert " " not in first


FILLER = "BSD-3-Clause-No-Nuclear-License-2014"


@pytest.mark.parametrize(
    ("expression", "stored"),
    [
        # Licences that all apply, each on its own.
        (
            f"AGPL-3.0-only AND ({FILLER} AND (MIT OR Apache-2.0)) AND Zlib",
            ("AGPL-3.0-only", FILLER, "MIT OR Apache-2.0", "Zlib"),
        ),
        # What cannot be taken apart, but is forbidden whichever way it is read.
        (
            "GPL-2.0-only OR GPL-3.0-only OR (AGPL-3.0-only AND MIT AND Apache-2.0 AND Zlib)",
            ("GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only"),
        ),
        # An operand that is itself too long.
        (
            "MIT AND (GPL-2.0-only OR GPL-3.0-only OR (AGPL-3.0-only AND ISC AND Zlib AND 0BSD))",
            ("MIT", "GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only"),
        ),
        # Conditional as a whole: a choice that need not be the forbidden one.
        (
            "LGPL-2.1-only OR MPL-2.0 OR GPL-3.0-only OR (EPL-2.0 AND ISC AND Zlib AND 0BSD)",
            ("LGPL-2.1-only", "MPL-2.0", "EPL-2.0"),
        ),
    ],
)
@pytest.mark.parametrize("as_name", [False, True])
def test_a_long_expression_keeps_the_weight_it_has(
    expression: str, stored: tuple[str, ...], as_name: bool
) -> None:
    assert len(expression) > 64
    held: dict[str, Any] = {"expression": expression}
    if as_name:
        held = {"license": {"name": expression}}
    _, (library,) = split_matched(_sbom({"name": "a", "licenses": [held]}))
    assert library.licenses == stored


def test_a_choice_inside_a_long_part_keeps_its_brackets() -> None:
    """Without them "(A OR B) AND C" would read as "A OR (B AND C)", another licence."""
    short = "((MIT OR GPL-2.0-only) AND ISC) OR Zlib"
    _, (library,) = split_matched(
        _sbom({"name": "a", "licenses": [{"expression": f"{FILLER} AND ({short})"}]})
    )
    assert library.licenses == (FILLER, short)


def test_scoped_npm_packages_are_told_apart() -> None:
    """The service may write the scope with a bare "@", which marks a version."""
    declared = ({"name": "core", "version": "1.0.0", "purl": "pkg:npm/%40babel/core@1.0.0"},)
    _, libraries = split_matched(
        _sbom(
            {"name": "babel", "version": "v1.0.0", "purl": "pkg:npm/@babel/core"},
            {"name": "node", "version": "1.0.0", "purl": "pkg:npm/@types/node"},
            declared=declared,
        )
    )
    assert [(x.purl_with_version, x.declared_purl) for x in libraries] == [
        ("pkg:npm/%40babel/core@v1.0.0", "pkg:npm/%40babel/core@1.0.0"),
        ("pkg:npm/%40types/node@1.0.0", None),
    ]


def test_a_library_declared_in_another_version_is_a_second_component() -> None:
    declared = ({"name": "zlib", "version": "1.3", "purl": "pkg:github/madler/zlib@1.3"},)
    _, (library,) = split_matched(
        _sbom(
            {"name": "zlib", "version": "1.2.11", "purl": "pkg:github/madler/zlib"},
            declared=declared,
        )
    )
    assert library.declared_purl is None


def test_one_entry_per_package_url_with_the_licences_of_all() -> None:
    entry = {"version": "1", "purl": "pkg:github/a/b"}
    _, (library,) = split_matched(
        _sbom(
            {**entry, "name": "b", "licenses": [{"license": {"id": "MIT"}}]},
            {**entry, "name": "b2", "licenses": [{"license": {"name": "GPL-2.0-only"}}]},
        )
    )
    assert library.licenses == ("MIT", "GPL-2.0-only")


def test_hostile_values_are_cleaned_and_cut() -> None:
    _, (library,) = split_matched(
        _sbom(
            {
                "name": "a\x00" * 600,
                "version": "1@2?#" + "9" * 300,
                "purl": "pkg:github/x/y\u200b\n",
                "licenses": ["MIT", {"license": "MIT"}, {"license": {"name": 5}}, {}],
            }
        )
    )
    assert len(library.name) <= 512 and "\x00" not in library.name
    assert library.version is not None and len(library.version) == 255
    assert library.purl == "pkg:github/x/y"
    assert library.purl_with_version.startswith("pkg:github/x/y@1%402%3F%23")
    assert library.licenses == ()


@pytest.mark.parametrize(
    "case", sorted(p.name for p in (FIXTURES / "bomlens").iterdir() if p.is_dir())
)
def test_a_result_without_a_match_is_passed_on_as_it_is(case: str) -> None:
    folder = FIXTURES / "bomlens" / case
    result = load_manifest(folder)
    output = result.output("sbom.cyclonedx")
    if output is None:
        pytest.skip("the run wrote no SBOM")
    persisted, _ = sbom_for_persistence(read_output(folder, output).document)
    rest, libraries = split_matched(persisted)
    assert rest is persisted and libraries == ()


def test_a_sensitive_output_never_becomes_an_artifact(tmp_path: Path) -> None:
    folder = MATCH / "matched"
    result = load_manifest(folder)
    assert {o.role for o in result.outputs if o.sensitive} == {
        "vendored.raw",
        "match-review.queue",
        "match-review.page",
        "match-review.texts",
    }
    queue = result.output("match-review.queue")
    assert queue is not None
    with pytest.raises(BomLensContractError, match="marked sensitive"):
        _keep_verified(tmp_path, read_output(folder, queue))
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("name", "stored"),
    [
        ("GPL-2.0-only, Apache-2.0", ("GPL-2.0-only", "Apache-2.0")),
        ("Apache License, Version 2.0", ("Apache-2.0",)),
        ("Apache-2.0, Acme EULA", ("Apache-2.0, Acme EULA",)),
        ("GPL-2.0-only, Acme EULA", ("GPL-2.0-only", "GPL-2.0-only, Acme EULA")),
    ],
)
def test_a_name_that_lists_licenses_gives_each(name: str, stored: tuple[str, ...]) -> None:
    held = {"name": "a", "licenses": [{"license": {"name": name}}]}
    _, (library,) = split_matched(_sbom(held))
    assert library.licenses == stored
    kept = [k for k in stored if k == name]
    assert [_classify_license_category(k) for k in kept] == ["unknown"] * len(kept)
