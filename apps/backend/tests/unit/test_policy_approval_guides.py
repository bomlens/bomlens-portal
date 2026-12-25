# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The guides name the approval default the code has, in both languages.

``env-variables.md`` is checked with the switches themselves
(``test_change_requests_config.py``, ``test_check_policies_config.py``). Here:
the sentences an administrator reads before an upgrade or a first loosening.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from core.config import change_requests_enabled, check_policies_write_enabled
from models import Organization
from services.policy_loosening_preview import PROJECT_ID_LIMIT
from services.policy_strictness import ORGANIZATION_SETTING_FIELDS

REPO = Path(__file__).resolve().parents[4]
EN = REPO / "docs-site" / "docs"
KO = REPO / "docs-site" / "i18n" / "ko" / "docusaurus-plugin-content-docs" / "current"

#: What each page says; ``{mode}`` is the model's default, ``{switch}`` the
#: switches'. Whitespace matches across lines.
SENTENCES = [
    (EN, "installation/upgrade.md", "starts with `policy_change_approval` at `{mode}`"),
    (KO, "installation/upgrade.md", "새로 만드는 조직은 `policy_change_approval`이 `{mode}`입니다"),
    (EN, "reference/check-policies-api.md", "| `{mode}` (default of an organization created on"),
    (KO, "reference/check-policies-api.md", "| `{mode}`(0.32.0부터 만든 조직의 기본값) |"),
    (EN, "user-guide/merge-gates.md", "created on 0.32.0 or later starts at `{mode}`"),
    (KO, "user-guide/merge-gates.md", "0.32.0부터 만든 조직은 `{mode}`로 시작합니다"),
    (EN, "installation/helm.md", "| `env.changeRequests` | `{switch}` |"),
    (KO, "installation/helm.md", "| `env.changeRequests` | `{switch}` |"),
    (EN, "installation/helm.md", "| `env.checkPoliciesWrite` | `{switch}` |"),
    (KO, "installation/helm.md", "| `env.checkPoliciesWrite` | `{switch}` |"),
]


@pytest.mark.parametrize(("root", "page", "sentence"), SENTENCES)
def test_the_guide_names_the_default(
    monkeypatch: pytest.MonkeyPatch, root: Path, page: str, sentence: str
) -> None:
    monkeypatch.delenv("CHANGE_REQUESTS_ENABLED", raising=False)
    monkeypatch.delenv("CHECK_POLICIES_WRITE_ENABLED", raising=False)
    switches = {change_requests_enabled(), check_policies_write_enabled()}
    assert len(switches) == 1
    expected = sentence.format(
        mode=Organization.__table__.c.policy_change_approval.default.arg,
        switch=str(switches.pop()).lower(),
    )
    text = re.sub(r"\s+", " ", (root / page).read_text(encoding="utf-8"))
    assert expected in text


@pytest.mark.parametrize("root", [EN, KO], ids=["en", "ko"])
def test_what_waits_names_every_organization_setting_and_the_audit_limit(root: Path) -> None:
    text = (root / "reference" / "change-requests-api.md").read_text(encoding="utf-8")
    section = text.split("{#what-waits}")[1].split("\n## ")[0]
    missing = {name for name in ORGANIZATION_SETTING_FIELDS if f"`{name}`" not in section}
    assert not missing
    assert str(PROJECT_ID_LIMIT) in re.findall(r"\d+", section)
