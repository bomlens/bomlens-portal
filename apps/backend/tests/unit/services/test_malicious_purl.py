# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""One spelling for npm scopes, on both sides of the malicious-package lookup.

The spellings come from recorded output.
"""

from __future__ import annotations

import io
import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

from scripts import refresh_malicious_snapshot as builder
from services.malicious import malicious_catalog
from services.malicious_purl import split_purl

BACKEND = Path(__file__).resolve().parents[3]
FIXTURES = BACKEND / "tests" / "fixtures"

#: Entries of the 2026-12-27 OSV archive as it spells them.
UPSTREAM_ENCODED_SLASH = "pkg:npm/%40aiscene%2Faiserver"
UPSTREAM_PLAIN_SLASH = "pkg:npm/%40ctrl/tinycolor"


@pytest.fixture
def snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Load a list written with the given keys instead of the vendored one."""

    def load(**parts: Any) -> malicious_catalog._Evaluator:
        path = tmp_path / "malicious_snapshot.json"
        path.write_text(json.dumps({"_snapshot": "2026-08-03", **parts}), encoding="utf-8")
        monkeypatch.setattr(malicious_catalog, "SNAPSHOT_PATH", path)
        malicious_catalog.load_index.cache_clear()
        evaluator = malicious_catalog.build_evaluator()
        assert evaluator is not None
        return evaluator

    yield load
    monkeypatch.undo()
    malicious_catalog.load_index.cache_clear()


def _recorded_scoped_purls() -> list[tuple[str, str]]:
    """(bom-ref, purl) of the scoped npm components a real scan wrote."""
    recorded = FIXTURES / "sbom_ingest/real_cyclonedx_large_js_2544.cdx.json"
    bom = json.loads(recorded.read_text(encoding="utf-8"))
    return [
        (c["bom-ref"], c["purl"])
        for c in bom["components"]
        if c.get("purl", "").startswith("pkg:npm/%40")
    ]


def test_a_recorded_sbom_spells_one_component_two_ways() -> None:
    pairs = _recorded_scoped_purls()
    assert pairs
    # The premise: the reference and the purl really differ in the recording.
    assert all(ref.startswith("pkg:npm/@") for ref, _ in pairs)
    for ref, purl in pairs:
        assert split_purl(ref) == split_purl(purl)
        assert split_purl(purl)[0] == purl.rsplit("@", 1)[0]


def test_a_recorded_trivy_report_needs_no_change() -> None:
    text = (FIXTURES / "trivy/node-22-bookworm-slim-list-all-pkgs-report.json").read_text(
        encoding="utf-8"
    )
    purls = re.findall(r'"PURL": "(pkg:npm/%40[^"]+)"', text)
    assert purls
    assert all(split_purl(p)[0] == p.rsplit("@", 1)[0] for p in purls)


@pytest.mark.parametrize("key", [UPSTREAM_ENCODED_SLASH, "pkg:npm/%40aiscene%2faiserver"])
def test_a_list_with_the_other_spelling_still_flags(snapshot: Any, key: str) -> None:
    evaluator = snapshot(packages={key: "MAL-1"}, versions={key: ["1.0.1"]}, fixed_before={})
    for spelled in ("%40aiscene/aiserver", "@aiscene/aiserver", "%40aiscene%2Faiserver"):
        purl = f"pkg:npm/{spelled}@1.0.1"
        verdict = evaluator.verdict_for(purl, malicious_catalog.version_from_purl(purl))
        assert (verdict.state, verdict.advisory_id) == ("flagged", "MAL-1"), purl
    # The version limit moved with the key.
    assert evaluator.verdict_for("pkg:npm/%40aiscene/aiserver@1.0.0", "1.0.0").state == "clear"


def test_the_fix_boundary_moves_with_the_key(snapshot: Any) -> None:
    key = UPSTREAM_ENCODED_SLASH
    evaluator = snapshot(packages={key: "MAL-1"}, versions={}, fixed_before={key: "2.0.0"})
    assert evaluator.verdict_for("pkg:npm/%40aiscene/aiserver@1.9.0", "1.9.0").state == "flagged"
    assert evaluator.verdict_for("pkg:npm/%40aiscene/aiserver@2.0.0", "2.0.0").state == "clear"


@pytest.mark.parametrize(
    ("versions", "flagged", "clear"),
    [
        # Both spellings name versions: every named one is malicious.
        ({"%40a/b": ["1.0.0"], "%40a%2Fb": ["2.0.0"]}, ["1.0.0", "2.0.0"], ["3.0.0"]),
        # One spelling names none, so every version is.
        ({"%40a/b": ["1.0.0"]}, ["1.0.0", "3.0.0"], []),
        ({"%40a%2Fb": ["1.0.0"]}, ["1.0.0", "3.0.0"], []),
    ],
)
def test_two_spellings_of_one_package_never_lose_a_flag(
    snapshot: Any, versions: dict[str, list[str]], flagged: list[str], clear: list[str]
) -> None:
    evaluator = snapshot(
        packages={"pkg:npm/%40a/b": "MAL-1", "pkg:npm/%40a%2Fb": "MAL-2"},
        versions={f"pkg:npm/{k}": v for k, v in versions.items()},
        fixed_before={},
    )
    for version in flagged:
        assert evaluator.verdict_for(f"pkg:npm/%40a/b@{version}", version).state == "flagged"
    for version in clear:
        assert evaluator.verdict_for(f"pkg:npm/%40a/b@{version}", version).state == "clear"


def test_a_fix_boundary_of_one_spelling_does_not_limit_the_other(snapshot: Any) -> None:
    evaluator = snapshot(
        packages={"pkg:npm/%40a/b": "MAL-1", "pkg:npm/%40a%2Fb": "MAL-2"},
        versions={},
        fixed_before={"pkg:npm/%40a/b": "2.0.0"},
    )
    for version in ("1.0.0", "2.0.0", "3.0.0"):
        assert evaluator.verdict_for(f"pkg:npm/%40a/b@{version}", version).state == "flagged"


@pytest.mark.parametrize(
    ("purl", "expected"),
    [
        ("pkg:npm/%40a/b@1.0.0", ("pkg:npm/%40a/b", "1.0.0")),
        ("pkg:npm/%40a/b", ("pkg:npm/%40a/b", None)),
        # The '/' and '@' of a qualifier belong to neither the name nor the version.
        (
            "pkg:npm/%40a%2Fb@1.0.0?repository_url=https://h/p@x",
            ("pkg:npm/%40a/b", "1.0.0"),
        ),
        ("pkg:npm/%40a/b?repository_url=https://h/p@x", ("pkg:npm/%40a/b", None)),
        ("pkg:npm/c@1.0.0?repository_url=https://h/p@x", ("pkg:npm/c", "1.0.0")),
    ],
)
def test_the_name_and_the_version_are_told_apart(
    purl: str, expected: tuple[str, str | None]
) -> None:
    assert split_purl(purl) == expected


def test_different_packages_stay_different() -> None:
    different = [
        "pkg:npm/%40a/b",
        "pkg:npm/%40a/b-c",
        "pkg:npm/%40a-b/c",
        "pkg:npm/%40A/b",
        "pkg:npm/a/b",
        "pkg:npm/a%2Fb",
        "pkg:npm/a",
        "pkg:npm/b",
        "pkg:golang/%40a%2Fb",
        "pkg:golang/%40a/b",
        "pkg:nuget/2C%D0%B0ptcha.API",
        "pkg:nuget/2Captcha.API",
    ]
    assert len({split_purl(p)[0] for p in different}) == len(different)


def test_the_vendored_list_uses_one_spelling() -> None:
    raw = json.loads(malicious_catalog.SNAPSHOT_PATH.read_text(encoding="utf-8"))
    for part in ("packages", "versions", "fixed_before"):
        assert [k for k in raw[part] if split_purl(k)[0] != k] == []
    # The entry is still there, under the spelling a scan writes.
    assert "pkg:npm/%40aiscene/aiserver" in raw["packages"]


def test_the_builder_writes_the_spelling_the_lookup_uses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def advisory(mal_id: str, purl: str, **extra: Any) -> str:
        return json.dumps({"id": mal_id, "affected": [{"package": {"purl": purl}, **extra}]})

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("MAL-1.json", advisory("MAL-1", UPSTREAM_ENCODED_SLASH, versions=["1.0.1"]))
        zf.writestr("MAL-2.json", advisory("MAL-2", UPSTREAM_PLAIN_SLASH))
        zf.writestr(
            "MAL-3.json",
            advisory(
                "MAL-3",
                "pkg:npm/%40x%2Fy",
                ranges=[{"events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}],
            ),
        )
    archive.seek(0)
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: archive)

    ids, versions, fixed = builder.fetch_ecosystem("npm")

    assert ids == {
        "pkg:npm/%40aiscene/aiserver": "MAL-1",
        UPSTREAM_PLAIN_SLASH: "MAL-2",
        "pkg:npm/%40x/y": "MAL-3",
    }
    assert versions == {"pkg:npm/%40aiscene/aiserver": ["1.0.1"]}
    assert fixed == {"pkg:npm/%40x/y": "2.0.0"}


def test_the_builder_loads_without_installed_packages() -> None:
    """The release guide runs it with a bare ``python3``."""
    script = BACKEND / "scripts" / "refresh_malicious_snapshot.py"
    result = subprocess.run(  # noqa: S603 - fixed argv
        [
            sys.executable, "-I", "-S", "-c",
            f"import runpy; runpy.run_path({str(script)!r}, run_name='loaded')",
        ],
        capture_output=True,
        text=True,
        check=False,
    )  # fmt: skip
    assert result.returncode == 0, result.stderr
