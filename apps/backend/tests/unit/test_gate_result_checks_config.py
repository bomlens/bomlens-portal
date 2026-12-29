# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``GATE_CHECKS_ENABLED`` and the ``overall`` rule of unit 4-09.

The switch is on by default in the code, in both compose files, in the Helm
chart, in the template and in both references, an empty value turns it off,
and it is read on every call (rule #11). With it off the OpenAPI document has
neither the parameter nor the fields; with it on it has both. ``overall_verdict`` is held over every
combination of enforcement mode and verdict for two gates.
"""

from __future__ import annotations

import itertools
import re
from pathlib import Path

import pytest
import yaml

from core.config import gate_checks_enabled
from services.gate_checks import CheckResult, overall_verdict
from services.security_check_policy import ResolvedCheckPolicy

REPO = Path(__file__).resolve().parents[4]
KO = REPO / "docs-site" / "i18n" / "ko" / "docusaurus-plugin-content-docs" / "current"
GATE_RESULT = "/v1/projects/{project_id}/gate-result"
NEW_FIELDS = ("checks", "overall", "excepted_count", "view", "current")
NEW_COMPONENTS = ("GateCheck", "GateCheckCounts", "GateCheckPolicy", "GateCheckPolicySource")


@pytest.mark.parametrize(
    ("raw", "on"),
    [
        (None, True),
        ("", False),
        ("false", False),
        ("ture", False),
        ("true", True),
        ("1", True),
        ("YES", True),
        (" on ", True),
    ],
)
def test_only_an_explicit_yes_turns_it_on(
    monkeypatch: pytest.MonkeyPatch, raw: str | None, on: bool
) -> None:
    if raw is None:
        monkeypatch.delenv("GATE_CHECKS_ENABLED", raising=False)
    else:
        monkeypatch.setenv("GATE_CHECKS_ENABLED", raw)
    assert gate_checks_enabled() is on


def test_it_is_read_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "true")
    assert gate_checks_enabled()
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "false")
    assert not gate_checks_enabled()


@pytest.mark.parametrize("compose", ["docker-compose.yml", "docker-compose.dev.yml"])
def test_both_compose_files_pass_it_on_by_default(compose: str) -> None:
    loaded = yaml.safe_load((REPO / compose).read_text())
    assert loaded["x-backend-env"]["GATE_CHECKS_ENABLED"] == "${GATE_CHECKS_ENABLED-true}"


def test_the_helm_chart_passes_it_on_by_default() -> None:
    chart = REPO / "charts" / "trustedoss"
    values = yaml.safe_load((chart / "values.yaml").read_text())
    assert values["env"]["gateChecks"] is True
    configmap = (chart / "templates" / "configmap-env.yaml").read_text()
    line = next(row for row in configmap.splitlines() if "GATE_CHECKS_ENABLED:" in row)
    assert 'include "trustedoss.onUnlessSet"' in line and '"gateChecks"' in line
    assert "| `env.gateChecks` | `true` |" in (chart / "README.md").read_text()


def test_the_template_and_every_reference_document_it_on() -> None:
    template = (REPO / ".env.example").read_text()
    assert re.search(r"^# GATE_CHECKS_ENABLED=true$", template, re.M)
    for reference in (
        REPO / "docs-site" / "docs" / "reference" / "env-variables.md",
        KO / "reference" / "env-variables.md",
    ):
        assert re.search(
            r"^\| `GATE_CHECKS_ENABLED` \| `true` \|", reference.read_text(), re.M
        ), reference
    for helm in (
        REPO / "docs-site" / "docs" / "installation" / "helm.md",
        KO / "installation" / "helm.md",
    ):
        assert "| `env.gateChecks` | `true` |" in helm.read_text(), helm
    for page in (
        REPO / "docs-site" / "docs" / "reference" / "gate-result-checks.md",
        KO / "reference" / "gate-result-checks.md",
    ):
        text = page.read_text()
        assert "GATE_CHECKS_ENABLED=false" in text, page
        assert "gate-scan-not-selectable" in text and "invalid-commit-sha" in text, page
    for page in (
        REPO / "docs-site" / "docs" / "installation" / "upgrade.md",
        KO / "installation" / "upgrade.md",
    ):
        section = page.read_text().split("{#gate-checks-default}")[1].split("\n## ")[0]
        assert "GATE_CHECKS_ENABLED=false" in section and "422" in section, page
        assert "#disagree" in section and "#pinning" in section, page


def _document(monkeypatch: pytest.MonkeyPatch, on: bool) -> dict:
    from main import app

    monkeypatch.setenv("GATE_CHECKS_ENABLED", "true" if on else "false")
    return app.openapi()


def test_the_document_has_neither_parameter_nor_fields_while_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    doc = _document(monkeypatch, on=False)
    parameters = {p["name"] for p in doc["paths"][GATE_RESULT]["get"]["parameters"]}
    assert parameters == {"project_id", "scan_id", "release", "ref"}
    components = doc["components"]["schemas"]
    assert not set(NEW_FIELDS) & set(components["GateResultResponse"]["properties"])
    assert not set(NEW_COMPONENTS) & set(components)


def test_the_document_has_both_while_on(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = _document(monkeypatch, on=True)
    parameters = {p["name"] for p in doc["paths"][GATE_RESULT]["get"]["parameters"]}
    assert {"commit_sha", "view"} <= parameters
    components = doc["components"]["schemas"]
    assert set(NEW_FIELDS) <= set(components["GateResultResponse"]["properties"])
    assert set(NEW_COMPONENTS) <= set(components)
    # The cache is keyed on the switch: turning it off again drops them.
    assert not {"commit_sha", "view"} & {
        p["name"]
        for p in _document(monkeypatch, on=False)["paths"][GATE_RESULT]["get"]["parameters"]
    }


@pytest.mark.parametrize("on", [False, True])
def test_the_document_has_the_released_number_only_while_the_gate_reflects_it(
    monkeypatch: pytest.MonkeyPatch, on: bool
) -> None:
    from main import app

    monkeypatch.setenv("GATE_FIELD_REFLECTS_EXCEPTIONS", "true" if on else "false")
    schemas = app.openapi()["components"]["schemas"]
    for model, field in (
        ("GateResultResponse", "released_by_exception"),
        ("GovernanceGate", "released_by_exception"),
        ("ReleaseSnapshot", "gate_released_by_exception"),
        ("DiffGateDelta", "base_released_by_exception"),
        ("DiffGateDelta", "target_released_by_exception"),
    ):
        assert (field in schemas[model]["properties"]) is on, (model, field)


# ---------------------------------------------------------------------------
# overall
# ---------------------------------------------------------------------------

_MODES = ("block", "warn", "observe")
_VERDICTS = ("pass", "fail", "pending")


def _check(check_type: str, mode: str, verdict: str) -> CheckResult:
    policy = ResolvedCheckPolicy(
        check_type=check_type,
        block_severity="critical",
        enforcement_mode=mode,
        missing_run_mode="failed",
        commit_status_enforcement_mode=mode,
        commit_status_observe_reason=None,
    )
    state = {"pass": "pass", "fail": "violation", "pending": "processing"}[verdict]
    return CheckResult(check_type=check_type, state=state, verdict=verdict, policy=policy)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("mode_a", "verdict_a", "mode_b", "verdict_b"),
    list(itertools.product(_MODES, _VERDICTS, _MODES, _VERDICTS)),
)
def test_only_blocking_gates_decide_overall(
    mode_a: str, verdict_a: str, mode_b: str, verdict_b: str
) -> None:
    checks = [_check("sca", mode_a, verdict_a), _check("sast", mode_b, verdict_b)]
    deciding = {v for m, v in ((mode_a, verdict_a), (mode_b, verdict_b)) if m == "block"}
    expected = "fail" if "fail" in deciding else "pending" if "pending" in deciding else "pass"
    assert overall_verdict(checks) == expected


def test_no_gate_at_all_is_pass() -> None:
    assert overall_verdict([]) == "pass"


def test_the_commit_status_cap_does_not_change_overall() -> None:
    capped = ResolvedCheckPolicy(
        check_type="sast",
        block_severity="critical",
        enforcement_mode="block",
        missing_run_mode="failed",
        commit_status_enforcement_mode="observe",
        commit_status_observe_reason="no_protected_verdict_key",
    )
    check = CheckResult(check_type="sast", state="violation", verdict="fail", policy=capped)
    assert check.observe_only_for_commit_status
    assert overall_verdict([check]) == "fail"
