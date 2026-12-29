# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``BLOCK_PRIORITY_ENABLED`` and the priority threshold of unit 4-23.

The switch is off by default in the code, in both compose files, in the Helm
chart, in the template and in every reference, and read on every call (rule
#11). With it off the write schema refuses ``block_priority`` (even as null),
the answers leave it out, and the OpenAPI document has none of the fields;
with it on it has all of them. The pure rules (order, fold, counting,
truncation) are held here; the database half is
``tests/integration/test_block_priority.py``.
"""

from __future__ import annotations

import json
import re
import uuid
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from core.config import block_priority_enabled
from models.security_check_vocab import CHECK_POLICY_BLOCK_PRIORITY_VALUES
from models.security_finding_vocab import PRIORITY_TIER_VALUES
from schemas.check_policy import CheckPolicyRowOut, CheckPolicyWriteIn, EffectiveCheckPolicyOut
from schemas.policy_gate import GateCheck, GateCheckCounts, GateCheckPolicy, GateCheckPolicySource
from services import gate_checks as gc
from services.policy_strictness import (
    SECURITY_CHECK_POLICY_FIELDS,
    STRICTNESS,
    RankedOrder,
    loosens,
    stricter,
)
from services.security_check_policy import BUILT_IN_DEFAULTS, fold_check_policy

REPO = Path(__file__).resolve().parents[4]
KO = REPO / "docs-site" / "i18n" / "ko" / "docusaurus-plugin-content-docs" / "current"
SWITCH = "BLOCK_PRIORITY_ENABLED"


@pytest.fixture
def switch(monkeypatch: pytest.MonkeyPatch) -> Any:
    def set_(on: bool) -> None:
        monkeypatch.setenv(SWITCH, "true" if on else "false")

    return set_


# ---------------------------------------------------------------------------
# The switch
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "on"),
    [(None, False), ("", False), ("false", False), ("ture", False)]
    + [("true", True), ("1", True), ("YES", True), (" on ", True)],
)
def test_only_an_explicit_yes_turns_it_on(
    monkeypatch: pytest.MonkeyPatch, raw: str | None, on: bool
) -> None:
    if raw is None:
        monkeypatch.delenv(SWITCH, raising=False)
    else:
        monkeypatch.setenv(SWITCH, raw)
    assert block_priority_enabled() is on


def test_it_is_read_at_call_time(switch: Any) -> None:
    switch(True)
    assert block_priority_enabled()
    switch(False)
    assert not block_priority_enabled()


@pytest.mark.parametrize("compose", ["docker-compose.yml", "docker-compose.dev.yml"])
def test_both_compose_files_pass_it_off_by_default(compose: str) -> None:
    loaded = yaml.safe_load((REPO / compose).read_text())
    assert loaded["x-backend-env"][SWITCH] == "${BLOCK_PRIORITY_ENABLED:-false}"


def test_the_helm_chart_passes_it_off_by_default() -> None:
    chart = REPO / "charts" / "trustedoss"
    values = yaml.safe_load((chart / "values.yaml").read_text())
    assert values["env"]["blockPriority"] is False
    configmap = (chart / "templates" / "configmap-env.yaml").read_text()
    assert "BLOCK_PRIORITY_ENABLED: {{ .Values.env.blockPriority | quote }}" in configmap
    assert "| `env.blockPriority` | `false` |" in (chart / "README.md").read_text()


def test_the_template_and_every_reference_document_it_off() -> None:
    template = (REPO / ".env.example").read_text()
    assert re.search(r"^# BLOCK_PRIORITY_ENABLED=false$", template, re.M)
    for reference in (
        REPO / "docs-site" / "docs" / "reference" / "env-variables.md",
        KO / "reference" / "env-variables.md",
    ):
        assert re.search(r"^\| `BLOCK_PRIORITY_ENABLED` \| `false` \|", reference.read_text(), re.M)
    for helm in (
        REPO / "docs-site" / "docs" / "installation" / "helm.md",
        KO / "installation" / "helm.md",
    ):
        assert "| `env.blockPriority` | `false` |" in helm.read_text(), helm
    for page in (
        REPO / "docs-site" / "docs" / "reference" / "check-policies-api.md",
        KO / "reference" / "check-policies-api.md",
    ):
        text = page.read_text()
        assert "{#block-priority}" in text and "BLOCK_PRIORITY_ENABLED=true" in text, page
        for tier in CHECK_POLICY_BLOCK_PRIORITY_VALUES:
            assert f"`{tier}`" in text, (page, tier)


# ---------------------------------------------------------------------------
# Vocabulary and order
# ---------------------------------------------------------------------------


def test_the_thresholds_are_the_priority_tiers() -> None:
    """Hardening rule 2: the threshold values are the stored tiers, in their
    order (most urgent first, which is loosest first for a threshold)."""
    assert CHECK_POLICY_BLOCK_PRIORITY_VALUES == PRIORITY_TIER_VALUES


def test_the_order_is_nullable_and_loosest_first() -> None:
    order = STRICTNESS["block_priority"]
    assert isinstance(order, RankedOrder) and order.nullable
    assert order.loosest_first == CHECK_POLICY_BLOCK_PRIORITY_VALUES
    assert "block_priority" in SECURITY_CHECK_POLICY_FIELDS
    # Only the new field takes None; the others still refuse an unresolved row.
    assert [n for n, o in STRICTNESS.items() if isinstance(o, RankedOrder) and o.nullable] == [
        "block_priority"
    ]


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        (None, None, None),
        (None, "urgent", "urgent"),
        ("urgent", None, "urgent"),
        ("urgent", "high", "high"),
        ("low", "urgent", "low"),
        ("medium", "medium", "medium"),
    ],
)
def test_stricter_keeps_the_lower_tier_and_none_is_loosest(
    a: str | None, b: str | None, expected: str | None
) -> None:
    assert stricter("block_priority", a, b) == expected


@pytest.mark.parametrize(
    ("before", "after", "loosening"),
    [
        ("high", None, True),
        ("high", "urgent", True),
        ("low", "medium", True),
        (None, "urgent", False),
        ("urgent", "high", False),
        ("high", "high", False),
        (None, None, False),
    ],
)
def test_clearing_or_raising_the_tier_loosens(
    before: str | None, after: str | None, loosening: bool
) -> None:
    assert loosens("block_priority", before, after) is loosening


def test_other_fields_still_refuse_none() -> None:
    from services.policy_strictness import UnknownPolicyValue

    with pytest.raises(UnknownPolicyValue):
        stricter("block_severity", None, "high")
    with pytest.raises(UnknownPolicyValue):
        loosens("enforcement_mode", "block", None)


# ---------------------------------------------------------------------------
# Fold
# ---------------------------------------------------------------------------

G1, G2 = uuid.uuid4(), uuid.uuid4()


class _Row:
    def __init__(self, **values: str | None) -> None:
        self.block_severity = values.get("block_severity")
        self.enforcement_mode = values.get("enforcement_mode")
        self.missing_run_mode = values.get("missing_run_mode")
        self.block_priority = values.get("block_priority")


def test_no_row_means_no_priority_threshold() -> None:
    for check_type in BUILT_IN_DEFAULTS:
        assert BUILT_IN_DEFAULTS[check_type].block_priority is None
        resolved = fold_check_policy(check_type, (G1,), {}, None)
        assert resolved.block_priority is None
        assert resolved.sources["block_priority"].origin == "default"


def test_the_nearest_group_decides_and_the_organization_floors() -> None:
    groups = {G1: _Row(), G2: _Row(block_priority="medium")}
    resolved = fold_check_policy("sast", (G1, G2), groups, None)
    assert resolved.block_priority == "medium"
    assert resolved.sources["block_priority"].group_id == G2
    # A looser group value under a stricter organization floor gives way.
    resolved = fold_check_policy(
        "sast", (G1,), {G1: _Row(block_priority="urgent")}, _Row(block_priority="high")
    )
    assert resolved.block_priority == "high"
    assert resolved.sources["block_priority"].origin == "organization"
    assert resolved.sources["block_priority"].floored_group_id == G1
    # A stricter group value is kept over the floor.
    resolved = fold_check_policy(
        "sast", (G1,), {G1: _Row(block_priority="low")}, _Row(block_priority="high")
    )
    assert resolved.block_priority == "low"
    assert resolved.sources["block_priority"].origin == "group"


def test_the_organization_alone_sets_it() -> None:
    resolved = fold_check_policy("sca", (G1,), {}, _Row(block_priority="urgent"))
    assert resolved.block_priority == "urgent"
    assert resolved.sources["block_priority"].origin == "organization"


def test_the_other_fields_fold_as_before() -> None:
    """Golden: adding the field changes nothing of the other three."""
    for check_type in BUILT_IN_DEFAULTS:
        resolved = fold_check_policy(check_type, (G1,), {G1: _Row(block_priority="low")}, None)
        defaults = BUILT_IN_DEFAULTS[check_type]
        assert (resolved.block_severity, resolved.enforcement_mode, resolved.missing_run_mode) == (
            defaults.block_severity,
            defaults.enforcement_mode,
            defaults.missing_run_mode,
        )


# ---------------------------------------------------------------------------
# Counting
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tier", "threshold", "counts"),
    [
        ("urgent", "urgent", True),
        ("urgent", "high", True),
        ("high", "high", True),
        ("medium", "high", False),
        ("low", "medium", False),
        ("low", "low", True),
        (None, "low", False),
        ("urgent", None, False),
        (None, None, False),
        ("not-a-tier", "low", False),
    ],
)
def test_priority_counts_at_or_above_the_threshold(
    tier: str | None, threshold: str | None, counts: bool
) -> None:
    assert gc.priority_counts_against(tier, threshold) is counts


def test_the_threshold_applies_only_with_the_switch(switch: Any) -> None:
    policy = fold_check_policy("sca", (G1,), {G1: _Row(block_priority="high")}, None)
    switch(False)
    assert gc.priority_threshold(policy) is None
    switch(True)
    assert gc.priority_threshold(policy) == "high"


def test_priority_only_adds_findings_below_the_severity_threshold() -> None:
    """Either threshold blocks; a finding blocked by both is counted once."""
    rows: list[gc._CountRow] = [
        ("critical", False, "urgent", 2),  # severity blocks already
        ("medium", False, "urgent", 3),  # priority adds these
        ("medium", False, "medium", 5),  # neither
        ("low", True, "urgent", 7),  # released by an exception
        ("low", False, None, 11),  # no stored priority: severity only
    ]
    assert gc._priority_only(rows, "high", "high") == 3
    assert gc._priority_only(rows, "high", None) == 0
    assert gc._priority_only(rows, "high", "low") == 8
    assert gc._priority_only(rows, "info", "low") == 0


def test_count_rows_read_with_and_without_the_priority() -> None:
    assert gc._count_row(("high", 1, 4)) == ("high", True, None, 4)
    assert gc._count_row(("high", 0, "urgent", 4)) == ("high", False, "urgent", 4)


def test_a_truncated_run_with_a_priority_threshold_misses_any_result() -> None:
    counted = gc.SeverityCounts(low=3)
    stored = gc.SeverityCounts(low=2)
    assert not gc._truncation_hides_blocking(counted, stored, "high", None)
    assert gc._truncation_hides_blocking(counted, stored, "high", "urgent")
    assert not gc._truncation_hides_blocking(stored, stored, "high", "urgent")
    assert gc._truncation_hides_blocking(
        gc.SeverityCounts(high=2), gc.SeverityCounts(high=1), "high", None
    )


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------


def test_the_write_refuses_the_field_while_off(switch: Any) -> None:
    switch(False)
    for value in ("high", None):
        with pytest.raises(ValidationError) as caught:
            CheckPolicyWriteIn.model_validate({"block_priority": value})
        assert caught.value.errors()[0]["type"] == "extra_forbidden"
    assert CheckPolicyWriteIn.model_validate({}).block_priority is None


def test_the_write_takes_the_field_while_on(switch: Any) -> None:
    switch(True)
    assert CheckPolicyWriteIn.model_validate({"block_priority": "high"}).block_priority == "high"
    assert CheckPolicyWriteIn.model_validate({"block_priority": None}).block_priority is None
    with pytest.raises(ValidationError):
        CheckPolicyWriteIn.model_validate({"block_priority": "critical"})


def _effective() -> EffectiveCheckPolicyOut:
    return EffectiveCheckPolicyOut.model_validate(
        {
            "check_type": "sca",
            "block_severity": "critical",
            "enforcement_mode": "block",
            "missing_run_mode": "failed",
            "block_priority": "high",
            "commit_status_enforcement_mode": "block",
            "commit_status_observe_reason": None,
            "sources": {
                name: {"origin": "default"}
                for name in ("block_severity", "enforcement_mode", "missing_run_mode")
                + ("block_priority",)
            },
        }
    )


def _row() -> CheckPolicyRowOut:
    return CheckPolicyRowOut.model_validate(
        {
            "id": uuid.uuid4(),
            "organization_id": uuid.uuid4(),
            "group_id": None,
            "check_type": "sca",
            "block_severity": None,
            "enforcement_mode": None,
            "missing_run_mode": None,
            "block_priority": "high",
            "created_by_user_id": None,
            "created_at": "2026-12-20T00:00:00Z",
            "updated_at": "2026-12-20T00:00:00Z",
        }
    )


def _gate_check() -> GateCheck:
    zero = GateCheckCounts(critical=0, high=0, medium=0, low=0, info=0, unknown=0)
    return GateCheck(
        check_type="sca",
        state="violation",
        verdict="fail",
        decides_overall=True,
        counts=zero,
        excepted_counts=zero,
        excepted_count=0,
        blocking_count=1,
        priority_blocking_count=1,
        policy=GateCheckPolicy(
            block_severity="critical",
            block_priority="high",
            enforcement_mode="block",
            missing_run_mode="failed",
            commit_status_enforcement_mode="block",
            sources={
                "block_priority": GateCheckPolicySource(origin="group"),
                "block_severity": GateCheckPolicySource(origin="default"),
            },
        ),
        run_ids=[],
        reason_codes=[],
    )


def test_the_answers_leave_the_fields_out_while_off(switch: Any) -> None:
    switch(False)
    effective = _effective().model_dump(mode="json")
    assert "block_priority" not in effective and "block_priority" not in effective["sources"]
    assert "block_priority" not in _row().model_dump(mode="json")
    check = _gate_check().model_dump(mode="json")
    assert "priority_blocking_count" not in check
    assert "block_priority" not in check["policy"]
    assert "block_priority" not in check["policy"]["sources"]


def test_the_answers_carry_the_fields_while_on(switch: Any) -> None:
    switch(True)
    effective = _effective().model_dump(mode="json")
    assert effective["block_priority"] == "high" and "block_priority" in effective["sources"]
    assert _row().model_dump(mode="json")["block_priority"] == "high"
    check = _gate_check().model_dump(mode="json")
    assert check["priority_blocking_count"] == 1
    assert check["policy"]["block_priority"] == "high"


# ---------------------------------------------------------------------------
# OpenAPI
# ---------------------------------------------------------------------------

#: Component -> the switched field.
SWITCHED = {
    "CheckPolicyWriteIn": ("block_priority",),
    "CheckPolicyRowOut": ("block_priority",),
    "EffectiveCheckPolicyOut": ("block_priority",),
    "GateCheckPolicy": ("block_priority",),
    "GateCheck": ("priority_blocking_count", "priority_unjudged_count"),
}
#: The fields a stored verdict keeps answering after the switch is off again,
#: so the document has them either way.
STORED = {
    "StoredGateCheckPolicy": ("block_priority",),
    "StoredGateCheck": ("priority_blocking_count", "priority_unjudged_count"),
}
#: The components of :data:`SWITCHED` in the document of the branch before
#: this unit. A later change of one of them changes this file with it.
BEFORE = Path(__file__).parents[1] / "fixtures" / "openapi" / "before_block_priority.json"


def _document(monkeypatch: pytest.MonkeyPatch, on: bool) -> dict[str, Any]:
    from main import app

    # The routes and the gate checks components are behind their own switches.
    monkeypatch.setenv("CHECK_POLICIES_WRITE_ENABLED", "true")
    monkeypatch.setenv("GATE_CHECKS_ENABLED", "true")
    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    monkeypatch.setenv(SWITCH, "true" if on else "false")
    return app.openapi()


def test_the_document_has_none_of_the_fields_while_off(monkeypatch: pytest.MonkeyPatch) -> None:
    components = _document(monkeypatch, on=False)["components"]["schemas"]
    for model, names in SWITCHED.items():
        assert not set(names) & set(components[model]["properties"]), model


def test_while_off_the_document_is_the_one_from_before(monkeypatch: pytest.MonkeyPatch) -> None:
    """The whole document: what the switch changes is exactly the components
    of :data:`SWITCHED`, those are as they were before the unit, and nothing
    else but the stored verdicts names the threshold."""
    # Copies: the app keeps the document it built.
    off, on = (deepcopy(_document(monkeypatch, on=value)) for value in (False, True))
    off_parts, on_parts = (d["components"].pop("schemas") for d in (off, on))
    assert off == on, "paths, parameters and the rest do not depend on the switch"
    assert set(off_parts) == set(on_parts)
    assert {n for n in off_parts if off_parts[n] != on_parts[n]} == set(SWITCHED)
    before = json.loads(BEFORE.read_text(encoding="utf-8"))
    assert {n: off_parts[n] for n in SWITCHED} == before
    named = re.compile(r"block_priority|BLOCK_PRIORITY|priority_(blocking|unjudged|pending)")
    assert not named.search(json.dumps(off))
    assert {n for n, part in off_parts.items() if named.search(json.dumps(part))} == {
        *STORED,
        # Lists the switch by name, among all the others.
        "DiagnosticsSwitchSetting",
    }


def test_the_document_has_every_field_while_on(monkeypatch: pytest.MonkeyPatch) -> None:
    components = _document(monkeypatch, on=True)["components"]["schemas"]
    for model, names in SWITCHED.items():
        assert set(names) <= set(components[model]["properties"]), model
    assert (
        "priority_blocking_count"
        in components["GateCheck"]["properties"]["blocking_count"]["description"]
    )
    assert (
        "priority_pending" in components["GateCheck"]["properties"]["reason_codes"]["description"]
    )
    # The cache is keyed on the switch: turning it off again drops them.
    again = _document(monkeypatch, on=False)["components"]["schemas"]
    assert "block_priority" not in again["CheckPolicyWriteIn"]["properties"]


# ---------------------------------------------------------------------------
# What is stored: the verdict record and a change request's payload
# ---------------------------------------------------------------------------


def _check_result(switch_on_policy: str | None) -> gc.CheckResult:
    policy = fold_check_policy("sca", (G1,), {G1: _Row(block_priority=switch_on_policy)}, None)
    return gc.CheckResult(
        check_type="sca",
        state="violation",
        verdict="fail",
        policy=policy,
        blocking_count=2,
        priority_blocking_count=1,
    )


def test_the_verdict_record_is_unchanged_while_off(switch: Any) -> None:
    from services.gate_verdict_service import check_record

    switch(False)
    record = check_record(_check_result("high"))
    assert not {"priority_blocking_count", "priority_unjudged_count"} & set(record)
    assert "block_priority" not in record["policy"]
    switch(True)
    record = check_record(_check_result("high"))
    assert record["priority_blocking_count"] == 1
    assert record["policy"]["block_priority"] == "high"


def test_a_request_payload_names_the_threshold_only_when_set() -> None:
    from services.check_policy_service import RowValues, validate_values

    without = RowValues(block_severity="high")
    assert without.payload() == {
        "block_severity": "high",
        "enforcement_mode": None,
        "missing_run_mode": None,
    }
    assert validate_values(without.payload()) == without
    with_threshold = RowValues(block_priority="urgent")
    assert with_threshold.payload()["block_priority"] == "urgent"
    assert validate_values(with_threshold.payload()) == with_threshold
    # The row written keeps every column, the threshold included.
    assert without.as_dict()["block_priority"] is None


# ---------------------------------------------------------------------------
# What a reader is told: the commit status, the job log, the verdict page
# ---------------------------------------------------------------------------


def _gate_with_priority(blocking: int, by_priority: int, **values: Any) -> gc.CheckResult:
    return replace(
        _check_result("high"),
        blocking_count=blocking,
        priority_blocking_count=by_priority,
        **values,
    )


@pytest.mark.parametrize(
    ("blocking", "by_priority", "english", "korean"),
    [
        (3, 0, "sca 3 at or above critical", "sca critical 이상 3건"),
        (
            3,
            1,
            "sca 2 at or above critical, 1 at priority high or above",
            "sca critical 이상 2건, 우선순위 high 이상 1건",
        ),
        (2, 2, "sca 2 at priority high or above", "sca 우선순위 high 이상 2건"),
    ],
)
def test_the_status_names_what_the_priority_blocks(
    blocking: int, by_priority: int, english: str, korean: str
) -> None:
    from services.gate_verdict_posting import plan_status

    checks = [_gate_with_priority(blocking, by_priority)]
    assert plan_status(checks).description == f"Blocked: {english}"
    assert plan_status(checks, language="ko").description == f"차단: {korean}"


def test_the_priority_comes_before_the_other_blockers() -> None:
    from services.gate_verdict_posting import plan_status

    check = _gate_with_priority(
        1,
        1,
        blocked_by=("forbidden_license",),
        excepted_counts=gc.SeverityCounts(high=2),
    )
    assert plan_status([check]).description == (
        "Blocked: sca 1 at priority high or above, forbidden license, 2 released by exception"
    )


def test_a_listed_finding_says_when_its_priority_counts() -> None:
    from services.host_text import violation_lines

    found = [gc.Violation("sca", "critical", "A"), gc.Violation("sca", "low", "B", "urgent")]
    assert violation_lines(found, 0, "en")[1:] == [
        "  [critical] sca: A",
        "  [low, priority urgent] sca: B",
    ]
    korean = violation_lines(found, 0, "ko", code_spans=True)
    assert korean[2] == "- [low, 우선순위 urgent] sca: `B`"


def test_the_exception_link_lists_every_severity_once_priority_counts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from services.host_text import verdict_links

    monkeypatch.setenv("PORTAL_PUBLIC_URL", "https://portal.example.com")
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    worst = [gc.Violation("sca", "low", "B", "urgent")]

    def severities(check: gc.CheckResult) -> str:
        link = verdict_links(uuid.uuid4(), uuid.uuid4(), [check], worst).exception
        assert link is not None
        return link.rsplit("gate_severity=", 1)[1]

    assert severities(_gate_with_priority(1, 0)) == "critical"
    assert severities(_gate_with_priority(1, 1)) == ",".join(gc.WORST_FIRST)


def test_a_stored_verdict_answers_the_fields_it_was_stored_with(switch: Any) -> None:
    from schemas.gate_verdict import StoredGateCheck
    from services.gate_verdict_service import check_record

    def answer(on: bool, tier: str | None = "high") -> dict[str, Any]:
        switch(on)
        record = check_record(_check_result(tier))
        return StoredGateCheck.model_validate(record).model_dump(mode="json")

    off = answer(False)
    assert "priority_blocking_count" not in off
    assert "block_priority" not in off["policy"]
    on = answer(True)
    assert (on["priority_blocking_count"], on["policy"]["block_priority"]) == (1, "high")
    assert "block_priority" not in answer(True, None)["policy"]


@pytest.mark.parametrize("tier", ["high", None])
def test_a_verdict_stored_while_on_answers_the_same_after_off_and_on_again(
    switch: Any, monkeypatch: pytest.MonkeyPatch, tier: str | None
) -> None:
    """On, store, off, on again: a stored verdict keeps the reason it had, and
    the document lists every field it answers whatever the switch is."""
    from schemas.gate_verdict import StoredGateCheck
    from services.gate_verdict_service import check_record

    switch(True)
    record = check_record(_check_result(tier))
    answers = []
    for on in (True, False, True):
        components = _document(monkeypatch, on=on)["components"]["schemas"]
        answer = StoredGateCheck.model_validate(record).model_dump(mode="json")
        assert set(answer) <= set(components["StoredGateCheck"]["properties"])
        assert set(answer["policy"]) <= set(components["StoredGateCheckPolicy"]["properties"])
        for model, names in STORED.items():
            assert set(names) <= set(components[model]["properties"]), (model, on)
        answers.append(answer)
    assert answers[0] == answers[1] == answers[2]
    assert answers[0]["priority_blocking_count"] == 1
    assert answers[0]["policy"].get("block_priority") == tier


# ---------------------------------------------------------------------------
# A threshold that cannot be judged
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rows", "storage", "expected"),
    [
        ([("high", False, None, 2)], True, 2),
        ([("high", False, "low", 2)], True, 0),
        ([("high", False, "urgent", 2)], True, 0),
        ([("high", True, None, 2)], True, 0),  # released by an exception
        ([("critical", False, None, 2)], True, 0),  # decided by severity
        ([("high", False, None, 1), ("low", False, None, 1)], True, 2),
        # Stored priorities off: a tier below the threshold is as old as the
        # switch and proves nothing; one at or above it counts.
        ([("high", False, None, 2)], False, 2),
        ([("high", False, "low", 2)], False, 2),
        ([("high", False, "urgent", 2)], False, 0),
        ([("critical", False, "low", 2)], False, 0),
    ],
)
def test_what_the_threshold_cannot_judge(
    monkeypatch: pytest.MonkeyPatch, rows: list[Any], storage: bool, expected: int
) -> None:
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true" if storage else "false")
    assert gc._unjudged(rows, "critical", "high") == expected
    assert gc._unjudged(rows, "critical", None) == 0


@pytest.mark.parametrize("storage", [True, False])
def test_the_state_of_an_unjudged_upload_gate(
    monkeypatch: pytest.MonkeyPatch, storage: bool
) -> None:
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true" if storage else "false")
    run = gc._RunRow(uuid.uuid4(), "sast", "", "completed", False, False, datetime.now(tz=UTC))

    def state(blocking: int = 0, truncated: bool = False, **found: bool) -> Any:
        evidence = gc._Evidence((run,), found.get("in_flight", False), found.get("failed", False))
        return gc._upload_state(
            blocking=blocking,
            found=evidence,
            commit_known=True,
            truncated_blocks=truncated,
            unjudged=1,
        )

    waits = ("processing", "priority_pending")
    missing = ("no_run", "priority_unavailable")
    assert state() == (waits if storage else missing)
    assert state(blocking=1) == ("violation", None)
    assert state(failed=True) == ("no_run", "runs_failed")
    assert state(truncated=True) == ("no_run", "evidence_truncated")
    assert state(in_flight=True) == (("processing", None) if storage else missing)


@pytest.mark.parametrize(
    ("reason", "state", "english", "korean"),
    [
        (
            "priority_pending",
            "processing",
            "2 finding(s) waiting for a priority",
            "우선순위 계산 대기 2건",
        ),
        (
            "priority_unavailable",
            "no_run",
            "2 finding(s) without a priority to judge",
            "우선순위가 없어 판정하지 못한 결과 2건",
        ),
    ],
)
def test_the_status_says_the_priority_is_what_is_missing(
    reason: str, state: Any, english: str, korean: str
) -> None:
    from services.gate_verdict_posting import plan_status

    check = replace(
        _check_result("high"),
        state=state,
        verdict="pending",
        reason=reason,
        blocking_count=0,
        priority_blocking_count=0,
        priority_unjudged_count=2,
    )
    assert plan_status([check]).description == f"Waiting: sca {english}"
    assert plan_status([check], language="ko").description == f"대기: sca {korean}"
    assert check.reason_codes == [reason]


# ---------------------------------------------------------------------------
# What a re-evaluation posts when priorities moved
# ---------------------------------------------------------------------------


def _record(**values: Any) -> dict[str, Any]:
    policy = {"block_severity": "critical", "block_priority": values.pop("threshold", "high")}
    record: dict[str, Any] = {
        "check_type": "sca",
        "state": "violation",
        "verdict": "fail",
        "blocking_count": 1,
        "priority_blocking_count": 0,
        "priority_unjudged_count": 0,
        "counts": {"critical": 1},
        "scan_id": "a",
        "reason_codes": [],
        "policy": policy,
    }
    return {**record, **values}


@pytest.mark.parametrize(
    ("before", "after", "expected"),
    [
        ({}, {"blocking_count": 3, "priority_blocking_count": 2}, True),
        ({}, {"excluded_component_count": 1, "reason_codes": ["scope_excluded"]}, True),
        (
            {"blocking_count": 0, "state": "processing", "verdict": "pending"}
            | {"priority_unjudged_count": 1, "reason_codes": ["priority_pending"]},
            {"blocking_count": 0, "state": "pass", "verdict": "pass"},
            True,
        ),
        (
            {"state": "no_run", "blocking_count": 0, "reason_codes": ["runs_failed"]},
            {"blocking_count": 1, "priority_blocking_count": 1},
            True,
        ),
        # Something else moved, with or without the priorities.
        ({}, {"blocking_count": 2, "counts": {"critical": 2}}, False),
        ({}, {"blocking_count": 2, "priority_blocking_count": 1, "scan_id": "b"}, False),
        (
            {},
            {"blocking_count": 2, "priority_blocking_count": 1, "reason_codes": ["kev"]},
            False,
        ),
        ({}, {"state": "pass", "verdict": "pass"}, False),
        ({"threshold": "urgent"}, {}, False),
        ({"threshold": None}, {}, False),
        # No threshold: the comparison of before the unit stands.
        ({"threshold": None}, {"threshold": None}, False),
    ],
)
def test_moved_by_priority_only(before: Any, after: Any, expected: bool) -> None:
    from services.gate_verdict_posting import moved_by_priority_only

    assert moved_by_priority_only([_record(**before)], [_record(**after)]) is expected
    assert moved_by_priority_only([_record(**before)], []) is False


@pytest.mark.parametrize(
    ("before", "after", "expected"),
    [
        # Only the counts.
        ({"blocking_count": 1}, {"blocking_count": 1, "excluded_component_count": 2}, True),
        (
            {"blocking_count": 2, "priority_blocking_count": 1},
            {"blocking_count": 4, "priority_blocking_count": 3},
            True,
        ),
        (
            {"state": "processing", "blocking_count": 0, "priority_unjudged_count": 1}
            | {"reason_codes": ["priority_pending"]},
            {"state": "processing", "blocking_count": 0, "priority_unjudged_count": 5}
            | {"reason_codes": ["priority_pending", "scope_excluded"]},
            True,
        ),
        # A kind of reason came, went or took another's place.
        ({"blocking_count": 1}, {"blocking_count": 2, "priority_blocking_count": 1}, False),
        (
            {"blocking_count": 1, "priority_blocking_count": 1},
            {"state": "processing", "blocking_count": 0, "reason_codes": ["priority_pending"]},
            False,
        ),
        (
            {"state": "no_run", "blocking_count": 0, "reason_codes": ["priority_unavailable"]},
            {"state": "no_run", "blocking_count": 0, "reason_codes": ["runs_failed"]},
            False,
        ),
        ({"blocking_count": 1, "priority_blocking_count": 1}, {"blocking_count": 1}, False),
    ],
)
def test_same_reason_kinds(before: Any, after: Any, expected: bool) -> None:
    """What a quiet update may leave on the host: old counts, not an old kind
    of reason."""
    from services.gate_verdict_posting import same_reason_kinds

    assert same_reason_kinds([_record(**before)], [_record(**after)]) is expected
    assert same_reason_kinds([_record(**after)], [_record(**before)]) is expected


@pytest.mark.parametrize(
    "moved",
    [
        {"priority_unjudged_count": 1},
        {"priority_blocking_count": 1},
        {"threshold": "urgent"},
    ],
)
def test_the_stored_priority_fields_are_details_of_a_verdict(moved: dict[str, Any]) -> None:
    """A re-evaluation where only one of them differs stores a new verdict,
    so the page does not keep an old number."""
    from services.gate_verdict_posting import _details_of

    assert _details_of([_record()]) == _details_of([_record()])
    assert _details_of([_record(**moved)]) != _details_of([_record()])
