# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which scans get the package registry login (``services.engine_login``).

The rule itself, on scan rows as they can be stored. That each way of starting
a scan stores such a row is ``tests/integration/test_engine_login_refs.py``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, get_args

import pytest

from integrations.vcs import change_request_number, confirmed_change_request
from models import Scan
from models.scan import MERGED_RESULT_KEY
from schemas.scan import LoginWithheld
from services import engine_login, scan_outcome
from services.engine_login import CHANGE_REQUEST_KEY, FETCHED_REF_KEY

ROOT = Path(__file__).resolve().parents[5]
WEBHOOKS = Path(__file__).resolve().parents[2] / "fixtures" / "webhooks"
ORIGINS: dict[str, Any] = json.loads(
    (WEBHOOKS / "change_request_origins.json").read_text(encoding="utf-8")
)
GITHUB_12 = {CHANGE_REQUEST_KEY: {"provider": "github", "number": 12}}
GITLAB_7 = {CHANGE_REQUEST_KEY: {"provider": "gitlab", "number": 7}}


def _scan(
    metadata: dict[str, Any] | None, *, system: bool = False, source: str = "ref_head"
) -> Scan:
    return Scan(kind="source", scan_metadata=metadata, started_by_system=system, sha_source=source)


@pytest.mark.parametrize("system", [True, False], ids=["server", "caller"])
@pytest.mark.parametrize(
    ("metadata", "expected"),
    [
        ({FETCHED_REF_KEY: "HEAD"}, None),
        ({FETCHED_REF_KEY: "HEAD", "ref": None}, None),
        ({FETCHED_REF_KEY: "HEAD", "ref": " "}, None),
        ({FETCHED_REF_KEY: "HEAD", "ref": "HEAD"}, None),
        ({FETCHED_REF_KEY: "refs/heads/main", "ref": "main"}, None),
        ({FETCHED_REF_KEY: "refs/tags/v1", "ref": "v1"}, None),
        # A branch whose name looks like a pull request's ref.
        ({FETCHED_REF_KEY: "refs/heads/pull/9/head", "ref": "pull/9/head"}, None),
        # The worker refused the named ref and cloned the default branch.
        ({FETCHED_REF_KEY: "HEAD", "ref": "a b"}, "ref_unknown"),
        ({FETCHED_REF_KEY: "HEAD", "ref": 12345}, "ref_unknown"),
        # No record of a checkout, or one that says nothing.
        (None, "ref_unknown"),
        ({}, "ref_unknown"),
        ({"ref": "refs/heads/main"}, "ref_unknown"),
        ({FETCHED_REF_KEY: None, "ref": "main"}, "ref_unknown"),
        ({FETCHED_REF_KEY: ["refs/heads/main"]}, "ref_unknown"),
        ({FETCHED_REF_KEY: ""}, "ref_unknown"),
        # Neither a branch nor a tag: a commit asked for by id, other names.
        ({FETCHED_REF_KEY: "a" * 40}, "ref_unknown"),
        ({FETCHED_REF_KEY: "refs/keep-around/" + "a" * 40}, "ref_unknown"),
        ({FETCHED_REF_KEY: "refs/environments/prod/deployments/1"}, "ref_unknown"),
        ({FETCHED_REF_KEY: "refs/merge-requests/7/train"}, "ref_unknown"),
        ({FETCHED_REF_KEY: "refs/pull-requests/12/from"}, "ref_unknown"),
        # Change requests nothing confirms.
        ({FETCHED_REF_KEY: "refs/pull/12/merge"}, "change_request"),
        ({FETCHED_REF_KEY: "refs/pull/12/head"}, "change_request"),
        ({FETCHED_REF_KEY: "refs/merge-requests/7/head"}, "change_request"),
        ({FETCHED_REF_KEY: "refs/merge-requests/7/merge"}, "change_request"),
        # The confirmation is for another request, or not a confirmation.
        ({FETCHED_REF_KEY: "refs/pull/13/merge", **GITHUB_12}, "change_request"),
        ({FETCHED_REF_KEY: "refs/pull/7/merge", **GITLAB_7}, "change_request"),
        ({FETCHED_REF_KEY: "refs/pull/12/merge", CHANGE_REQUEST_KEY: True}, "change_request"),
        ({FETCHED_REF_KEY: "refs/pull/12/merge", CHANGE_REQUEST_KEY: {}}, "change_request"),
        # A merge request's merged result, scanned under its source branch.
        ({FETCHED_REF_KEY: "refs/heads/main", MERGED_RESULT_KEY: "7"}, "change_request"),
        # Uploads, whatever else the row says.
        ({"source_type": "upload"}, "uploaded_source"),
        ({"source_type": " Upload ", FETCHED_REF_KEY: "refs/heads/main"}, "uploaded_source"),
        ({"source_type": "other", FETCHED_REF_KEY: "refs/heads/main"}, "uploaded_source"),
    ],
)  # fmt: skip
def test_the_rule_whoever_started_the_scan(
    metadata: dict[str, Any] | None, expected: str | None, system: bool
) -> None:
    assert engine_login.withheld_reason(_scan(metadata, system=system)) == expected


@pytest.mark.parametrize(
    "metadata",
    [
        {FETCHED_REF_KEY: "refs/pull/12/merge", **GITHUB_12},
        {FETCHED_REF_KEY: "refs/pull/12/head", **GITHUB_12},
        {FETCHED_REF_KEY: "refs/merge-requests/7/head", **GITLAB_7},
    ],
)
def test_a_confirmed_request_counts_only_on_a_scan_the_server_started(
    metadata: dict[str, Any],
) -> None:
    assert engine_login.withheld_reason(_scan(metadata, system=True)) is None
    assert engine_login.withheld_reason(_scan(metadata, system=False)) == "change_request"


@pytest.mark.parametrize("fetched", [None, "refs/heads/main", "HEAD"])
def test_the_default_branch_scanned_for_a_missing_ref_gets_no_login(fetched: str | None) -> None:
    scan = _scan({"ref": "refs/pull/12/merge", FETCHED_REF_KEY: fetched}, source="ref_fallback")
    assert engine_login.withheld_reason(scan) == "ref_not_found"


# ---------------------------------------------------------------------------
# Where a delivery says a change request comes from
# ---------------------------------------------------------------------------


def _github(origin: dict[str, Any]) -> dict[str, Any]:
    return {"action": "opened", "pull_request": origin}


def _gitlab(origin: dict[str, Any]) -> dict[str, Any]:
    return {"object_kind": "merge_request", "object_attributes": origin}


@pytest.mark.parametrize(
    ("case", "expected"), [("same_repository", 2622), ("fork", None), ("fork_deleted", None)]
)
def test_github_origin(case: str, expected: int | None) -> None:
    assert confirmed_change_request("github", _github(ORIGINS["github"][case])) == expected


@pytest.mark.parametrize(("case", "expected"), [("same_repository", 286599), ("fork", None)])
def test_gitlab_origin(case: str, expected: int | None) -> None:
    assert confirmed_change_request("gitlab", _gitlab(ORIGINS["gitlab"][case])) == expected


def test_a_pull_request_inside_a_repository_that_is_itself_a_fork_is_its_own() -> None:
    origin = json.loads(json.dumps(ORIGINS["github"]["same_repository"]))
    for side in ("head", "base"):
        origin[side]["repo"]["fork"] = True
    assert confirmed_change_request("github", _github(origin)) == 2622


_UNSAID: list[Any] = [None, "278964", True, 0, -1, {}, []]


@pytest.mark.parametrize("value", _UNSAID)
def test_ids_that_are_not_ids_confirm_nothing_even_when_equal(value: Any) -> None:
    github = json.loads(json.dumps(ORIGINS["github"]["same_repository"]))
    for side in ("head", "base"):
        github[side]["repo"]["id"] = value
    gitlab = {
        **ORIGINS["gitlab"]["same_repository"],
        "source_project_id": value,
        "target_project_id": value,
    }
    assert confirmed_change_request("github", _github(github)) is None
    assert confirmed_change_request("gitlab", _gitlab(gitlab)) is None


@pytest.mark.parametrize("value", _UNSAID)
def test_a_request_without_a_number_confirms_nothing(value: Any) -> None:
    github = {**ORIGINS["github"]["same_repository"], "number": value}
    gitlab = {**ORIGINS["gitlab"]["same_repository"], "iid": value}
    assert confirmed_change_request("github", _github(github)) is None
    assert confirmed_change_request("gitlab", _gitlab(gitlab)) is None


@pytest.mark.parametrize("missing", ["head", "base"])
def test_a_side_that_is_missing_confirms_nothing(missing: str) -> None:
    origin = {k: v for k, v in ORIGINS["github"]["same_repository"].items() if k != missing}
    assert confirmed_change_request("github", _github(origin)) is None


@pytest.mark.parametrize("missing", ["source_project_id", "target_project_id"])
def test_a_project_that_is_missing_confirms_nothing(missing: str) -> None:
    origin = {k: v for k, v in ORIGINS["gitlab"]["same_repository"].items() if k != missing}
    assert confirmed_change_request("gitlab", _gitlab(origin)) is None


def test_a_delivery_about_something_else_confirms_nothing() -> None:
    assert confirmed_change_request("github", {"ref": "refs/heads/main"}) is None
    assert confirmed_change_request("github", {"pull_request": "x"}) is None
    # A comment on a merge request carries object_attributes of its own.
    note = {**_gitlab(ORIGINS["gitlab"]["same_repository"]), "object_kind": "note"}
    assert confirmed_change_request("gitlab", note) is None
    assert confirmed_change_request("gitlab", {"object_kind": "merge_request"}) is None
    assert confirmed_change_request("bitbucket", _github(ORIGINS["github"]["fork"])) is None


@pytest.mark.parametrize(
    ("kind", "ref", "expected"),
    [
        ("github", "refs/pull/12/merge", 12),
        ("github", "refs/pull/12/head", 12),
        ("gitlab", "refs/merge-requests/7/head", 7),
        ("gitlab", "refs/pull/12/merge", None),
        ("github", "refs/merge-requests/7/head", None),
        ("github", "refs/pull/12/merge\n", None),
        ("github", "refs/pull/012/merge", None),
        ("github", "refs/heads/refs/pull/12/merge", None),
        ("other", "refs/pull/12/merge", None),
    ],
)
def test_change_request_refs_by_host(kind: str, ref: str, expected: int | None) -> None:
    assert change_request_number(kind, ref) == expected


# ---------------------------------------------------------------------------
# When the missing login is worth a warning
# ---------------------------------------------------------------------------


def _tree(root: Path, *files: str) -> Path:
    for name in files:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text("")
    return root


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("pom.xml", True),
        ("build.gradle", True),
        ("build.gradle.kts", True),
        ("settings.gradle", True),
        ("settings.gradle.kts", True),
        ("gradle.lockfile", True),
        ("services/api/pom.xml", True),
        # Folders the manifest inventory leaves out and the engine does not.
        *((f"{name}/app/pom.xml", True) for name in ("build", "vendor", "dist", "out", "target")),
        (".hidden/build.gradle", True),
        ("d/" * 40 + "pom.xml", True),
        ("go.mod", False),
        ("docs/not-pom.xml", False),
        (".git/pom.xml", False),
        ("web/node_modules/lib/pom.xml", False),
    ],
)
def test_the_missing_login_matters_to_maven_and_gradle(
    tmp_path: Path, path: str, expected: bool
) -> None:
    assert engine_login.may_need_login(_tree(tmp_path, "README", path)) is expected


def test_a_folder_that_cannot_be_read_may_hold_a_build_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _tree(tmp_path, "locked/README")
    real = os.scandir

    def scandir(path: str) -> Any:
        if path.endswith("locked"):
            raise PermissionError(path)
        return real(path)

    assert engine_login.may_need_login(tmp_path) is False
    monkeypatch.setattr(os, "scandir", scandir)
    assert engine_login.may_need_login(tmp_path) is True
    assert engine_login.may_need_login(tmp_path / "missing") is True


def test_a_search_that_takes_too_long_may_have_missed_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _tree(tmp_path, "a/README", "b/README")
    assert engine_login.may_need_login(tmp_path) is False
    monkeypatch.setattr(engine_login, "SEARCH_TIMEOUT_SECONDS", -1.0)
    assert engine_login.may_need_login(tmp_path) is True


def test_links_are_not_followed(tmp_path: Path) -> None:
    outside = _tree(tmp_path / "outside", "pom.xml")
    source = _tree(tmp_path / "source", "src/README")
    (source / "linked").symlink_to(outside)
    (source / "src" / "loop").symlink_to(source)
    assert engine_login.may_need_login(source) is False


# ---------------------------------------------------------------------------
# The same words in the API, the scan log and the screen
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("language", ["en", "ko"])
def test_every_reason_has_its_words_everywhere(language: str) -> None:
    from tasks.scan_source_bomlens import WITHHELD_LOG_LINES

    reasons = set(engine_login.WITHHELD_REASONS)
    assert set(get_args(LoginWithheld)) == reasons
    assert set(WITHHELD_LOG_LINES) == reasons
    locales = ROOT / "apps" / "frontend" / "src" / "locales" / language / "scans.json"
    texts = json.loads(locales.read_text(encoding="utf-8"))["detail"]["login_withheld"]
    assert {k[len("reason_") :] for k in texts if k.startswith("reason_")} == reasons


@pytest.mark.parametrize(
    ("language", "docs"),
    [
        ("en", "docs-site/docs"),
        ("ko", "docs-site/i18n/ko/docusaurus-plugin-content-docs/current"),
    ],
)
def test_the_guides_name_what_the_scan_really_shows(language: str, docs: str) -> None:
    from schemas.scan import ScanPublic

    texts = json.loads(
        (ROOT / f"apps/frontend/src/locales/{language}/project_detail.json").read_text("utf-8")
    )
    cause = texts["overview"]["scan_gaps"][f"reason_{scan_outcome.LOGIN_WITHHELD_REASON}"]
    guide = (ROOT / docs / "admin-guide/scan-engine.md").read_text("utf-8")
    section = guide.split("{#engine-registry-files-refs}")[1].split("\n### ")[0]
    assert f'"{cause}"' in section
    assert "`registry_login_withheld`" in section
    assert "registry_login_withheld" in ScanPublic.model_fields
    assert "`GATE_INCOMPLETE_SCAN_ENABLED=true`" in section
    # One row a kind of scan, in both languages.
    assert sum(line.startswith("| ") for line in section.splitlines()) == 8
    assert f'"{cause}"' in (ROOT / docs / "user-guide/scans.md").read_text("utf-8")


def test_the_cause_is_read_back_only_from_a_login_entry() -> None:
    stored = scan_outcome.add_stage_outcome(
        {}, stage="prep", reason=scan_outcome.LOGIN_WITHHELD_REASON, cause="change_request"
    )
    assert scan_outcome.login_withheld_cause(stored) == "change_request"
    other = scan_outcome.add_stage_outcome({}, stage="prep", reason="failed", cause="x")
    assert scan_outcome.login_withheld_cause(other) is None
    shapes: list[Any] = [None, {}, {"stage_outcomes": []}, {"stage_outcomes": {"prep": "x"}}]
    for broken in shapes:
        assert scan_outcome.login_withheld_cause(broken) is None


_LINE = "a" * 40 + "\t\tbranch 'main' of git.example.com:team/app\n"


@pytest.mark.parametrize(
    ("content", "fetched"),
    [
        (_LINE, "refs/heads/main"),
        # Which of the two was checked out is a guess.
        (_LINE + _LINE.replace("main", "other"), None),
        ("", None),
        ("not a fetch\n", None),
        (None, None),
    ],
)
def test_only_a_fetch_of_one_ref_names_it(
    tmp_path: Path, content: str | None, fetched: str | None
) -> None:
    from tasks.scan_source import read_fetched_ref

    (tmp_path / ".git").mkdir()
    if content is not None:
        (tmp_path / ".git" / "FETCH_HEAD").write_text(content)
    assert read_fetched_ref(tmp_path) == fetched
