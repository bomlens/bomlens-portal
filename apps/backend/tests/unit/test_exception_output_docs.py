# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit Q1-13a: the guides quote the comment line and the SARIF properties
the code writes, in both languages. What the guides say about them is held by
``tests/integration/test_exceptions_in_comment_and_sarif.py``."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from services.gate_sarif import SarifVerdict, build_sarif
from services.host_text import TEXT

ROOT = Path(__file__).resolve().parents[4]
GUIDES = {
    "en": ROOT / "docs-site/docs/ci-integration",
    "ko": ROOT / "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/ci-integration",
}


def _section(path: Path, anchor: str) -> str:
    """The text under the heading with ``anchor``, up to the next heading."""
    text = path.read_text(encoding="utf-8")
    (start,) = [m.end() for m in re.finditer(rf"^#+ .*\{{#{anchor}\}}$", text, re.M)]
    return re.split(r"^#+ ", text[start:], maxsplit=1, flags=re.M)[0]


@pytest.mark.parametrize("language", ["en", "ko"])
def test_the_guide_quotes_the_comment_line(language: str) -> None:
    section = _section(GUIDES[language] / "gate-mode.md", "exceptions")
    line = f"- {TEXT[language]['released_left_out'].format(count=1)}"
    assert line in section.splitlines()


@pytest.mark.parametrize("language", ["en", "ko"])
def test_the_guides_quote_the_still_blocked_reason(language: str) -> None:
    """The texts ``test_exceptions_in_comment_and_sarif`` reads off the gate."""
    one = "`1 critical CVE has an exception but EPSS or KEV still blocks it`"
    more = "`N critical CVEs have an exception but EPSS or KEV still blocks them`"
    assert one in _section(GUIDES[language] / "gate-mode.md", "exceptions")
    reference = GUIDES[language].parent / "reference" / "gate-result-checks.md"
    section = _section(reference, "exceptions-in-gate")
    assert one in section and more in section


@pytest.mark.parametrize("language", ["en", "ko"])
def test_the_guide_quotes_the_run_properties(language: str) -> None:
    section = _section(GUIDES[language] / "github-actions.md", "sarif-exceptions")
    (quoted,) = re.findall(r"```json\n(.*?)\n```", section, re.S)
    run = build_sarif(
        findings=[], project_name="p", tool_version="1", verdict=SarifVerdict("pass", 1)
    )["runs"][0]
    assert json.loads(f"{{{quoted}}}") == {"properties": run["properties"]}
