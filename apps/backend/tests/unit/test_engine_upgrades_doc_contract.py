# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Doc oracle for the contributor guide's engine upgrade page (hardening rule 4).

The page tells a maintainer which branch and label to use, which files the bump
may change, which commands to run and how to read the golden comment. Each of
those is read from the workflow or script that owns it, so renaming one without
the page fails here. The prose about who judges what is not machine-checkable.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType

import pytest
import yaml

REPO = Path(__file__).resolve().parents[4]
PAGE = "contributor-guide/engine-upgrades.md"
EN = REPO / "docs-site/docs" / PAGE
KO = REPO / "docs-site/i18n/ko/docusaurus-plugin-content-docs/current" / PAGE
BUMP_WORKFLOW = REPO / ".github/workflows/engine-bump.yml"


def _load(name: str, path: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, REPO / path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


bump = _load("guide_bump_engine", "scripts/bomlens/bump-engine.py")
check = _load("guide_check_bump", "scripts/bomlens/check-bump.py")
recapture = _load("guide_recapture", "scripts/bomlens/recapture-fixtures.py")
summary = _load("guide_golden_summary", "apps/backend/tests/e2e/golden/golden_summary.py")


def _workflow() -> dict:
    data: dict = yaml.safe_load(BUMP_WORKFLOW.read_text(encoding="utf-8"))
    return data


@pytest.fixture(params=[EN, KO], ids=["en", "ko"])
def page(request: pytest.FixtureRequest) -> str:
    text: str = request.param.read_text(encoding="utf-8")
    return text


def test_en_and_ko_share_anchors_and_commands() -> None:
    def anchors(path: Path) -> list[str]:
        return re.findall(r"^#{2,} .*\{#([a-z0-9-]+)\}$", path.read_text(), re.MULTILINE)

    def blocks(path: Path) -> list[str]:
        return re.findall(r"^```\w+\n(.*?)^```", path.read_text(), re.MULTILINE | re.DOTALL)

    assert anchors(EN) and anchors(EN) == anchors(KO)
    assert blocks(EN) and blocks(EN) == blocks(KO)


def test_the_workflow_names_and_schedule(page: str) -> None:
    wf = _workflow()
    assert f"`{wf['env']['BUMP_BRANCH']}`" in page
    assert f"`{wf['env']['HOLD_LABEL']}`" in page
    # The page says the check runs daily.
    (cron,) = [entry["cron"] for entry in wf.get("on", wf.get(True))["schedule"]]
    assert cron.split()[2:] == ["*", "*", "*"]


def test_the_files_a_bump_may_change(page: str) -> None:
    for path in (*check.PIN_FILES, *check.FIXTURE_FOLDERS):
        short = path.rstrip("/").rsplit("/", 1)[-1]
        assert short in page, path
    for repository in (bump.ENGINE_REPOSITORY, bump.DEEP_LICENSE_REPOSITORY):
        assert f"`{repository}`" in page


def test_the_manual_comparison_command_is_the_one_the_workflow_dispatches(page: str) -> None:
    branch = _workflow()["env"]["BUMP_BRANCH"]
    dispatch = "".join(s.get("run", "") for s in _workflow()["jobs"]["golden"]["steps"])
    assert 'golden-nightly.yml --repo "$REPO" --ref "$BUMP_BRANCH" -f engine=bomlens' in dispatch
    assert f"gh workflow run golden-nightly.yml --ref {branch} -f engine=bomlens" in page


def test_every_golden_outcome_is_explained(page: str) -> None:
    for outcome in summary.OUTCOMES:
        assert f"| {summary.LABELS[outcome].split(' (')[0]} |" in page


def test_the_local_commands_use_options_the_scripts_have(
    page: str, capsys: pytest.CaptureFixture[str]
) -> None:
    for module, script in ((bump, "bump-engine.py"), (recapture, "recapture-fixtures.py")):
        with pytest.raises(SystemExit):
            module.main(["--help"])
        known = set(re.findall(r"--[a-z][a-z-]*", capsys.readouterr().out))
        blocks = re.findall(r"^```bash\n(.*?)^```", page, re.MULTILINE | re.DOTALL)
        (command,) = [block for block in blocks if script in block]
        used = set(re.findall(r"--[a-z][a-z-]*", command))
        assert used and used <= known, used - known


def test_the_input_bundle_lock_file_exists(page: str) -> None:
    lock = recapture.LOCK_FILE.relative_to(REPO).as_posix()
    assert f"`{lock}`" in page
    assert recapture.LOCK_FILE.is_file()
