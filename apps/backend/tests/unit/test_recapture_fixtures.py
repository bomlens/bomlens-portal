# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The pure parts of ``scripts/bomlens/recapture-fixtures.py``.

The captures themselves need Docker and the input bundle and are not run here.
What is tested is what decides whether a capture "differs": a normalisation
that hides too much would report no difference for a changed engine.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[4]
_SPEC = importlib.util.spec_from_file_location(
    "recapture_fixtures", REPO / "scripts/bomlens/recapture-fixtures.py"
)
assert _SPEC is not None and _SPEC.loader is not None
recapture = importlib.util.module_from_spec(_SPEC)
sys.modules["recapture_fixtures"] = recapture
_SPEC.loader.exec_module(recapture)

FIXTURES = REPO / "apps/backend/tests/fixtures"


def _load(path: str) -> Any:
    return json.loads((FIXTURES / path).read_text(encoding="utf-8"))


def _diff(old: Any, new: Any) -> list[str]:
    lines: list[str] = recapture.differences(recapture.normalise(old), recapture.normalise(new))
    return lines


def test_a_new_run_of_the_same_scan_does_not_differ() -> None:
    old = _load("bomlens/source-trivy-db/bomlens-result.json")
    new = json.loads(json.dumps(old))
    new["run"]["started_at"] = new["run"]["ended_at"] = "2030-01-01T00:00:00Z"
    for step in new["steps"]:
        step["started_at"] = step["ended_at"] = "2030-01-01T00:00:00Z"
    for output in new["outputs"]:
        output["sha256"], output["bytes"] = "0" * 64, output["bytes"] + 1
    new["data_sources"]["trivy_db"]["updated_at"] = "2030-01-01T00:00:00Z"
    assert _diff(old, new) == []


def test_serial_numbers_dates_and_temporary_names_do_not_differ() -> None:
    old = _load("bomlens/source-trivy-db/node_1.0.0_bom.json")
    new = json.loads(json.dumps(old))
    new["serialNumber"] = "urn:uuid:00000000-0000-0000-0000-000000000000"
    new["metadata"]["timestamp"] = "2030-01-01T00:00:00Z"
    new["annotations"][0]["timestamp"] = "2030-01-01T00:00:00Z"
    new["annotations"][0]["text"] = re.sub(
        r"\w+day, \w+ \d{1,2}, \d{4}", "Tuesday, January 1, 2030", old["annotations"][0]["text"]
    )
    assert new["annotations"][0]["text"] != old["annotations"][0]["text"]
    assert _diff(old, new) == []
    assert (
        _diff(
            {"o": "--json /tmp/bomlens-scancode.AbC123"},
            {"o": "--json /tmp/bomlens-scancode.zzzzz9"},
        )
        == []
    )


@pytest.mark.parametrize(
    "change",
    [
        lambda m: m["steps"][0].update(status="degraded"),
        lambda m: m["steps"].pop(),
        lambda m: m["tools"].update(trivy="9.9.9"),
        lambda m: m["engine"].update(image_digest="sha256:" + "0" * 64),
        lambda m: m["outputs"][0].update(path="other.json"),
        lambda m: m.update(new_key=1),
    ],
)
def test_a_change_outside_the_volatile_fields_is_reported(change: Any) -> None:
    old = _load("bomlens/source-trivy-db/bomlens-result.json")
    new = json.loads(json.dumps(old))
    change(new)
    assert _diff(old, new)


def test_an_image_scan_temporary_folder_and_its_fingerprints_do_not_differ() -> None:
    # 1.15.16 image scans: Trivy names the mktemp folder and fingerprints from it.
    def report(folder: str, fingerprint: str) -> dict[str, Any]:
        return {
            "ArtifactName": folder,
            "Results": [
                {
                    "Target": f"{folder} (alpine 3.19.0)",
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-2024-1", "Fingerprint": fingerprint}
                    ],
                }
            ],
        }

    old = report("/tmp/tmp.ipoD48ysVj", "sha256:" + "a" * 64)
    assert _diff(old, report("/tmp/tmp.3SVs1ouS7F", "sha256:" + "b" * 64)) == []
    changed = report("/tmp/tmp.3SVs1ouS7F", "sha256:" + "b" * 64)
    changed["Results"][0]["Vulnerabilities"][0]["VulnerabilityID"] = "CVE-2024-2"
    assert _diff(old, changed)


def test_a_work_folder_is_replaced_wherever_it_appears() -> None:
    value = recapture.normalise({"a": ["/w/1/src/x"]}, ("/w/1",))
    assert value == {"a": ["<work>/src/x"]}


def test_a_degraded_step_the_fixture_has_is_not_a_problem_but_a_new_one_is() -> None:
    old = _load("bomlens/source-trivy-db-stale/bomlens-result.json")
    assert recapture.engine_problems(old, old) == []
    fresh = _load("bomlens/source-trivy-db/bomlens-result.json")
    problems = recapture.engine_problems(fresh, old)
    assert any("scan-security is degraded" in line for line in problems)
    assert any("run status is succeeded_degraded" in line for line in problems)


@pytest.mark.parametrize("age_days, moved", [(0.3, 0), (1.0, 1), (40.5, 40)])
def test_an_old_database_moves_forward_and_the_stale_copy_is_twelve_days_back(
    age_days: float, moved: int
) -> None:
    now = datetime(2027, 1, 30, 12, tzinfo=UTC)
    updated = now - timedelta(days=age_days)
    stamp = updated.strftime("%Y-%m-%dT%H:%M:%S.%f") + "123Z"
    fresh, days = recapture.capture_dates({"Version": 2, "UpdatedAt": stamp}, now)
    assert days == moved
    age = now - datetime.fromisoformat(fresh["UpdatedAt"])
    assert timedelta(0) <= age < timedelta(days=1)
    stale = recapture.shift_dates(fresh, -recapture.STALE_DAYS)
    assert (now - datetime.fromisoformat(stale["UpdatedAt"])).days == 12


TEXT = """intro
<!-- recapture:begin replaces -->
They replace captures from `1.0.0`.
<!-- recapture:end replaces -->
outro
"""


def test_a_block_is_replaced_and_its_old_paragraph_kept_below() -> None:
    result = recapture.replace_with_history(TEXT, "replaces", "They replace captures from `2.0.0`.")
    assert recapture.read_block(result, "replaces") == "They replace captures from `2.0.0`.\n"
    assert "Before that they replaced captures from `1.0.0`." in result
    assert result.startswith("intro\n") and result.endswith("outro\n")


@pytest.mark.parametrize("text", ["nothing", TEXT + TEXT])
def test_a_missing_or_doubled_block_is_refused(text: str) -> None:
    with pytest.raises(ValueError, match="replaces"):
        recapture.replace_block(text, "replaces", "new")


@pytest.mark.parametrize(
    "path, names",
    [
        ("bomlens/PROVENANCE.md", ("images", "captured", "replaces")),
        ("bomlens-plan/PROVENANCE.md", ("images", "captured", "replaces", "command")),
    ],
)
def test_the_committed_provenance_files_have_the_blocks(path: str, names: tuple[str, ...]) -> None:
    text = (FIXTURES / path).read_text(encoding="utf-8")
    for name in names:
        assert recapture.read_block(text, name).strip()


def test_the_change_summary_names_the_cases_that_differ() -> None:
    results = {"a": ["x", "y"], "b": []}
    assert "`a` (2 places)" in recapture.change_summary(results, ("a", "b"))
    assert "`b`" not in recapture.change_summary(results, ("a", "b"))
    assert recapture.change_summary({"a": []}, ("a",)).endswith("nothing differs.")


def test_a_bundle_that_differs_from_the_lock_is_refused(tmp_path: Path) -> None:
    database = tmp_path / "trivy-db" / "db"
    database.mkdir(parents=True)
    (database / "trivy.db").write_bytes(b"db")
    (database / "metadata.json").write_text("{}", encoding="utf-8")
    (tmp_path / "go-proxy").mkdir()
    lock = recapture.bundle_hashes(tmp_path)
    recapture.check_bundle(tmp_path, lock)
    (database / "trivy.db").write_bytes(b"other")
    with pytest.raises(recapture.InputError, match="trivy_db"):
        recapture.check_bundle(tmp_path, lock)


def test_a_missing_input_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(recapture.InputError, match="missing input"):
        recapture.bundle_hashes(tmp_path)


def test_a_single_case_needs_check() -> None:
    base = ["--runner-version", "1.15.7", "--bundle", "."]
    assert recapture.parse_args([*base, "--check", "--case", "node-ok"]).case == ["node-ok"]
    with pytest.raises(SystemExit):
        recapture.parse_args([*base, "--case", "node-ok"])
