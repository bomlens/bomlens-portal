# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The exit code table of the commit status mode guide is what the templates
do (4-12). The same check runs as the guide's docs-uat step."""

from __future__ import annotations

import importlib.util
import shutil
import sys
from pathlib import Path
from types import ModuleType

import pytest

from tests._ci_runs import repo_root

EN = Path("docs-site/docs/ci-integration/gate-mode.md")
KO = Path("docs-site/i18n/ko/docusaurus-plugin-content-docs/current/ci-integration/gate-mode.md")


def _checker() -> ModuleType:
    try:
        path = repo_root() / "tools" / "ci-exit-codes" / "check.py"
    except FileNotFoundError:
        pytest.skip("repository root not reachable: backend-only checkout")
    spec = importlib.util.spec_from_file_location("ci_exit_codes_check", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["ci_exit_codes_check"] = module
    spec.loader.exec_module(module)
    return module


def test_the_table_matches_the_templates() -> None:
    for tool in ("jq", "curl", "dash", "bash"):
        if not shutil.which(tool):
            pytest.skip(f"{tool} is required")
    checker = _checker()

    assert checker.check(repo_root() / EN) == []


def test_the_korean_table_has_the_same_rows() -> None:
    checker = _checker()
    english = checker.table(repo_root() / EN)
    text = (repo_root() / KO).read_text(encoding="utf-8")
    korean = checker.table_rows(text, "## 종료 코드")

    assert [(m, c) for m, _, c in korean] == [
        (m if m != "either" else "둘 다", c) for m, _, c in english
    ]


def test_an_unknown_or_missing_row_is_a_problem(tmp_path: Path) -> None:
    checker = _checker()
    doc = tmp_path / "doc.md"
    doc.write_text(
        "## Exit codes\n\n| Mode | Situation | Exit code |\n|---|---|---|\n"
        "| `exit_code` | Something else happens | 0 |\n"
    )

    problems = checker.check(doc)

    assert "unknown situation in the table: 'Something else happens'" in problems
    assert any(p.startswith("missing from the table:") for p in problems)


@pytest.mark.parametrize("codes", [(1, 1), (0, 1), (1, 0)])
def test_a_wrong_code_is_a_problem(
    codes: tuple[int, int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checker = _checker()
    doc = tmp_path / "doc.md"
    doc.write_text(
        "## Exit codes\n\n| Mode | Situation | Exit code |\n|---|---|---|\n"
        "| `exit_code` | The gate fails | 0 |\n"
    )
    monkeypatch.setattr(checker, "run_case", lambda runs, case: codes)

    problems = checker.check(doc)

    expected = f"the table says 0, GitLab exits {codes[0]}, the action {codes[1]}"
    assert f"'The gate fails': {expected}" in problems


def test_a_wrong_mode_is_a_problem(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    checker = _checker()
    doc = tmp_path / "doc.md"
    doc.write_text(
        "## Exit codes\n\n| Mode | Situation | Exit code |\n|---|---|---|\n"
        "| `status` | The gate fails | 1 |\n"
    )
    monkeypatch.setattr(checker, "run_case", lambda runs, case: (1, 1))

    problems = checker.check(doc)

    assert "'The gate fails': mode is `status`, expected `exit_code`" in problems
