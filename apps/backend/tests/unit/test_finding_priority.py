# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Finding priority model p1 (stage 3, unit 3-02).

Three kinds of test:

* one guard per rule, each built so the rule is the only thing that moves the
  tier (a neutral bundle: the SAST gate, an internal non-production service),
  so flipping or dropping the rule fails exactly that guard;
* properties over a grid of every input combination: the same inputs give
  the same result, and an unknown input never gives a less urgent tier than a
  known value that does not itself raise;
* the rule table against its two other copies: the conditions in
  :mod:`services.finding_priority` and the tables of the user guide, EN and KO
  (hardening rule 2).
"""

from __future__ import annotations

import ast
import itertools
import pathlib
import random
import re
from typing import Any

import pytest

from models.scan import VULN_SEVERITY_VALUES
from models.security_check_vocab import CHECK_TYPE_VALUES
from models.security_finding_vocab import (
    PRIORITY_BASE_TIER_BY_SEVERITY,
    PRIORITY_EFFECT_VALUES,
    PRIORITY_ENVIRONMENT_VALUES,
    PRIORITY_EPSS_PERCENTILE_THRESHOLD,
    PRIORITY_EXPOSURE_VALUES,
    PRIORITY_MODEL_VERSION,
    PRIORITY_RAISE_GROUPS,
    PRIORITY_REASON_CODE_MODEL,
    PRIORITY_REASON_CODES,
    PRIORITY_RULES,
    PRIORITY_RULES_BY_MODEL,
    PRIORITY_RULES_P2,
    PRIORITY_SEVERITY_ORDER,
    PRIORITY_TIER_VALUES,
)
from services import finding_priority
from services.finding_priority import PriorityInputs, PriorityResult, compute_priority

BACKEND = pathlib.Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND.parents[1]
GUIDES = (
    REPO_ROOT / "docs-site" / "docs" / "user-guide" / "devsecops-findings.md",
    REPO_ROOT
    / "docs-site"
    / "i18n"
    / "ko"
    / "docusaurus-plugin-content-docs"
    / "current"
    / "user-guide"
    / "devsecops-findings.md",
)

THRESHOLD = PRIORITY_EPSS_PERCENTILE_THRESHOLD


def neutral(**overrides: Any) -> PriorityInputs:
    """A bundle no rule raises or lowers: the base tier is the tier."""
    fields: dict[str, Any] = {
        "check_type": "sast",
        "severity": "medium",
        "exposure": "internal",
        "environment": "non_production",
    }
    fields.update(overrides)
    return PriorityInputs(**fields)


def tier(inputs: PriorityInputs) -> str:
    return compute_priority(inputs).tier


def rank(tier_value: str) -> int:
    """0 is the most urgent."""
    return PRIORITY_TIER_VALUES.index(tier_value)


# ---------------------------------------------------------------------------
# The rule table and its copies
# ---------------------------------------------------------------------------


def test_every_reason_code_has_exactly_one_condition() -> None:
    assert len(PRIORITY_REASON_CODES) == len(set(PRIORITY_REASON_CODES))
    assert set(finding_priority._CONDITIONS) == set(PRIORITY_REASON_CODES)


def test_rule_arguments_match_their_effect() -> None:
    for code, effect, argument in PRIORITY_RULES_P2:
        assert effect in PRIORITY_EFFECT_VALUES, code
        if effect == "floor":
            assert argument in PRIORITY_TIER_VALUES, code
        elif effect == "raise":
            assert argument in PRIORITY_RAISE_GROUPS, code
        else:
            assert argument is None, code
    assert {arg for _c, effect, arg in PRIORITY_RULES_P2 if effect == "raise"} == set(
        PRIORITY_RAISE_GROUPS
    )


def test_model_p2_is_p1_plus_one_rule_after_the_environment_rules() -> None:
    assert PRIORITY_RULES_BY_MODEL == {"p1": PRIORITY_RULES, "p2": PRIORITY_RULES_P2}
    at = [code for code, _e, _a in PRIORITY_RULES].index("environment_unknown") + 1
    assert PRIORITY_RULES_P2 == (
        *PRIORITY_RULES[:at],
        ("deployed_production", "raise", "deployment"),
        *PRIORITY_RULES[at:],
    )
    assert PRIORITY_REASON_CODES == tuple(code for code, _e, _a in PRIORITY_RULES_P2)
    assert PRIORITY_REASON_CODE_MODEL == {"deployed_production": "p2"}


def test_the_severity_tables_cover_the_stored_severity_vocabulary() -> None:
    assert len(PRIORITY_SEVERITY_ORDER) == len(set(PRIORITY_SEVERITY_ORDER))
    assert set(PRIORITY_SEVERITY_ORDER) == set(VULN_SEVERITY_VALUES)
    assert set(PRIORITY_BASE_TIER_BY_SEVERITY) == set(VULN_SEVERITY_VALUES)
    assert set(PRIORITY_BASE_TIER_BY_SEVERITY.values()) <= set(PRIORITY_TIER_VALUES)


def test_unknown_is_a_declared_value_of_both_service_attributes() -> None:
    assert "unknown" in PRIORITY_EXPOSURE_VALUES
    assert "unknown" in PRIORITY_ENVIRONMENT_VALUES


_CELL_TOKEN = re.compile(r"`([^`]+)`")


def _section(path: pathlib.Path) -> str:
    text = path.read_text(encoding="utf-8")
    start = text.find("{#priority}")
    assert start != -1, f"{path} lost the priority section"
    end = text.find("\n## ", start)
    return text[start : end if end != -1 else len(text)]


def _subsection(section: str, anchor: str) -> str:
    start = section.find(anchor)
    assert start != -1, anchor
    end = section.find("\n### ", start)
    return section[start : end if end != -1 else len(section)]


def _rows(text: str) -> list[list[str]]:
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("|") or set(line) <= {"|", "-", " "}:
            continue
        rows.append([cell.strip() for cell in line.strip("|").split("|")])
    return rows[1:]  # the header row


def _documented_rule(row: list[str]) -> tuple[str, str, str | None]:
    """Read one rule off a table row: the code in the first cell, the effect
    from the backticked tokens of the last cell (``+1`` and a group, ``-1``,
    a tier, or none)."""
    [code] = _CELL_TOKEN.findall(row[0])
    tokens = _CELL_TOKEN.findall(row[-1])
    if "+1" in tokens:
        [group] = [t for t in tokens if t != "+1"]
        return (code, "raise", group)
    if "-1" in tokens:
        return (code, "lower", None)
    if tokens:
        [floor] = tokens
        return (code, "floor", floor)
    return (code, "none", None)


@pytest.mark.parametrize("guide", GUIDES, ids=["en", "ko"])
def test_the_guide_rule_table_is_the_code_rule_table(guide: pathlib.Path) -> None:
    section = _section(guide)
    rows = _rows(_subsection(section, "{#priority-rules}"))
    # The guide documents model p2's table; its one extra row says "p2 only".
    assert [_documented_rule(r) for r in rows] == list(PRIORITY_RULES_P2)


@pytest.mark.parametrize("guide", GUIDES, ids=["en", "ko"])
def test_the_guide_base_table_is_the_code_base_table_in_sort_order(guide: pathlib.Path) -> None:
    rows = _rows(_subsection(_section(guide), "{#priority-base}"))
    documented = [tuple(_CELL_TOKEN.findall(" ".join(r))) for r in rows]
    # Row order is the in-tier severity order the guide refers to.
    assert documented == [(s, PRIORITY_BASE_TIER_BY_SEVERITY[s]) for s in PRIORITY_SEVERITY_ORDER]


@pytest.mark.parametrize("guide", GUIDES, ids=["en", "ko"])
def test_the_guide_names_the_threshold_tiers_and_model(guide: pathlib.Path) -> None:
    section = _section(guide)
    tokens = set(_CELL_TOKEN.findall(section))
    assert f"{THRESHOLD}" in tokens
    assert PRIORITY_MODEL_VERSION in tokens
    assert set(PRIORITY_TIER_VALUES) <= tokens


def test_the_module_is_pure() -> None:
    """No database, clock, environment or network: only the vocabularies."""
    tree = ast.parse((BACKEND / "services" / "finding_priority.py").read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
    assert imported == {
        "__future__",
        "collections.abc",
        "dataclasses",
        "models.security_check_vocab",
        "models.security_finding_vocab",
    }


# ---------------------------------------------------------------------------
# One guard per rule
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("severity", PRIORITY_SEVERITY_ORDER)
def test_base_tier_by_severity(severity: str) -> None:
    result = compute_priority(neutral(severity=severity))
    assert result.tier == PRIORITY_BASE_TIER_BY_SEVERITY[severity]
    assert result.reasons == (("severity_unknown",) if severity == "unknown" else ())


def test_base_tiers_as_decided() -> None:
    assert [PRIORITY_BASE_TIER_BY_SEVERITY[s] for s in PRIORITY_SEVERITY_ORDER] == [
        "high",
        "medium",
        "medium",
        "low",
        "low",
        "low",
    ]


def test_kev_floors_at_urgent() -> None:
    assert tier(neutral(severity="low", kev=True)) == "urgent"
    assert tier(neutral(severity="low", kev=False)) == "low"
    assert "kev" in compute_priority(neutral(kev=True)).reasons


def test_kev_floor_wins_over_unreachable() -> None:
    result = compute_priority(neutral(severity="low", kev=True, reachable=False))
    assert result.tier == "urgent"
    assert result.reasons == ("kev", "unreachable")


def test_secret_check_floors_at_high() -> None:
    assert tier(neutral(check_type="secret_detection", severity="low")) == "high"
    assert tier(neutral(check_type="sast", severity="low")) == "low"


def test_secret_flag_floors_at_high_on_any_gate() -> None:
    assert tier(neutral(check_type="container", severity="info", secret=True)) == "high"
    assert "secret" in compute_priority(neutral(secret=True)).reasons


def test_a_floor_does_not_cap_a_secret_that_raises_further() -> None:
    secret = neutral(check_type="secret_detection", severity="critical", exposure="internet")
    assert tier(secret) == "urgent"


@pytest.mark.parametrize(
    ("percentile", "expected"),
    [(THRESHOLD, "medium"), (1.0, "medium"), (THRESHOLD - 0.0001, "low"), (0.0, "low")],
)
def test_epss_percentile_at_or_above_the_threshold_raises(percentile: float, expected: str) -> None:
    result = compute_priority(neutral(epss_score=0.1, epss_percentile=percentile))
    assert result.tier == expected
    assert ("epss_high" in result.reasons) is (expected == "medium")


def test_threshold_as_decided() -> None:
    assert THRESHOLD == 0.95


def test_reachable_raises() -> None:
    assert tier(neutral(reachable=True)) == "medium"
    assert tier(neutral(reachable=None)) == "low"


def test_internet_exposure_raises() -> None:
    assert tier(neutral(exposure="internet")) == "medium"
    assert tier(neutral(exposure="internal")) == "low"


def test_unknown_exposure_raises_like_internet() -> None:
    result = compute_priority(neutral(exposure="unknown"))
    assert result.tier == "medium"
    assert "exposure_unknown" in result.reasons
    assert "internet_exposed" not in result.reasons


def test_production_raises() -> None:
    assert tier(neutral(environment="production")) == "medium"
    assert tier(neutral(environment="non_production")) == "low"


def test_unknown_environment_raises_like_production() -> None:
    result = compute_priority(neutral(environment="unknown"))
    assert result.tier == "medium"
    assert "environment_unknown" in result.reasons


@pytest.mark.parametrize(
    "overrides",
    [
        {"epss_score": 0.5, "epss_percentile": 0.99, "reachable": True},
        {"exposure": "internet", "environment": "production"},
        {"exposure": "unknown", "environment": "unknown"},
    ],
    ids=["exploitability", "context-declared", "context-unknown"],
)
def test_a_raise_group_counts_once(overrides: dict[str, Any]) -> None:
    assert tier(neutral(severity="low", **overrides)) == "medium"


def test_the_two_raise_groups_add_up() -> None:
    both = neutral(severity="low", reachable=True, exposure="internet")
    assert tier(both) == "high"


def test_unreachable_lowers_one_tier() -> None:
    assert tier(neutral(severity="critical", reachable=False)) == "medium"
    assert tier(neutral(severity="high", reachable=False)) == "low"


def test_unreachable_after_raises() -> None:
    raised = neutral(severity="high", exposure="internet", reachable=False)
    assert tier(raised) == "medium"


def test_tiers_stop_at_both_ends() -> None:
    everything = neutral(
        severity="critical",
        kev=True,
        epss_score=0.9,
        epss_percentile=0.99,
        reachable=True,
        exposure="internet",
        environment="production",
    )
    assert tier(everything) == "urgent"
    assert tier(neutral(severity="info", reachable=False)) == "low"


@pytest.mark.parametrize("fix", [True, False, None])
def test_fix_availability_never_moves_the_tier(fix: bool | None) -> None:
    result = compute_priority(neutral(check_type="sca", severity="high", fix_available=fix))
    assert result.tier == "medium"
    assert ("fix_available" in result.reasons) is (fix is True)
    assert ("fix_unknown" in result.reasons) is (fix is None)


# ---------------------------------------------------------------------------
# Unknown inputs
# ---------------------------------------------------------------------------

VULNERABILITY_UNKNOWN_CODES = ("kev_unknown", "epss_unknown", "reachability_unknown", "fix_unknown")


def test_an_empty_bundle_reports_every_unknown_and_takes_the_context_raise() -> None:
    result = compute_priority(PriorityInputs(check_type="sca", severity="unknown"))
    assert result.reasons == (
        "exposure_unknown",
        "environment_unknown",
        "severity_unknown",
        *VULNERABILITY_UNKNOWN_CODES,
    )
    assert result.tier == "high"
    assert result.model == "p1"


@pytest.mark.parametrize("check_type", ["sast", "iac", "dast", "secret_detection"])
def test_inputs_that_do_not_apply_add_no_unknown_code(check_type: str) -> None:
    reasons = compute_priority(PriorityInputs(check_type=check_type, severity="high")).reasons
    assert not set(reasons) & set(VULNERABILITY_UNKNOWN_CODES)


@pytest.mark.parametrize("check_type", ["sca", "container"])
def test_vulnerability_gates_report_their_unknown_inputs(check_type: str) -> None:
    reasons = compute_priority(PriorityInputs(check_type=check_type, severity="high")).reasons
    assert set(VULNERABILITY_UNKNOWN_CODES) <= set(reasons)


_EPSS_OPTIONS: list[tuple[float | None, float | None]] = [
    (None, None),
    (0.01, 0.10),
    (0.80, 0.99),
]


def _grid() -> list[PriorityInputs]:
    return [
        PriorityInputs(
            check_type=check_type,
            severity=severity,
            epss_score=epss[0],
            epss_percentile=epss[1],
            kev=kev,
            secret=secret,
            reachable=reachable,
            fix_available=fix,
            exposure=exposure,
            environment=environment,
        )
        for check_type, severity, epss, kev, secret, reachable, fix, exposure, environment in (
            itertools.product(
                ("sca", "sast", "secret_detection"),
                PRIORITY_SEVERITY_ORDER,
                _EPSS_OPTIONS,
                (True, False, None),
                (False, True),
                (True, False, None),
                (True, None),
                PRIORITY_EXPOSURE_VALUES,
                PRIORITY_ENVIRONMENT_VALUES,
            )
        )
    ]


GRID = _grid()


def test_same_inputs_give_the_same_result() -> None:
    for inputs in GRID:
        first = compute_priority(inputs)
        again = compute_priority(PriorityInputs(**inputs.__dict__))
        assert first == again
        assert first.model == PRIORITY_MODEL_VERSION
        assert set(first.reasons) <= set(PRIORITY_REASON_CODES)
        assert list(first.reasons) == sorted(first.reasons, key=PRIORITY_REASON_CODES.index)


#: For each input: its unknown value, and the known values that do not raise
#: by themselves. The unknown value must be at least as urgent as each.
_UNKNOWN_VERSUS_KNOWN: dict[str, tuple[Any, tuple[Any, ...]]] = {
    "kev": (None, (False,)),
    "reachable": (None, (False,)),
    "fix_available": (None, (True, False)),
    "exposure": ("unknown", ("internet", "internal")),
    "environment": ("unknown", ("production", "non_production")),
    "severity": ("unknown", ("medium", "low", "info")),
}


@pytest.mark.parametrize("field", sorted(_UNKNOWN_VERSUS_KNOWN))
def test_an_unknown_input_never_lowers_the_tier(field: str) -> None:
    unknown, knowns = _UNKNOWN_VERSUS_KNOWN[field]
    checked = 0
    for inputs in GRID:
        if getattr(inputs, field) != unknown:
            continue
        unknown_rank = rank(tier(inputs))
        for known in knowns:
            other = PriorityInputs(**{**inputs.__dict__, field: known})
            assert unknown_rank <= rank(tier(other)), (field, inputs, known)
            checked += 1
    assert checked > 0


def test_a_missing_epss_never_lowers_the_tier() -> None:
    checked = 0
    for inputs in GRID:
        if inputs.epss_percentile is not None:
            continue
        below = PriorityInputs(**{**inputs.__dict__, "epss_score": 0.01, "epss_percentile": 0.10})
        assert rank(tier(inputs)) <= rank(tier(below))
        checked += 1
    assert checked > 0


def test_the_row_tier_is_an_upper_bound_of_every_service_tier() -> None:
    """A finding row stores the tier without a service (revision 1); no
    declared exposure or environment makes a service's tier more urgent."""
    for inputs in GRID:
        if inputs.exposure != "unknown" or inputs.environment != "unknown":
            continue
        row_rank = rank(tier(inputs))
        for exposure, environment in itertools.product(
            PRIORITY_EXPOSURE_VALUES, PRIORITY_ENVIRONMENT_VALUES
        ):
            declared = PriorityInputs(
                **{**inputs.__dict__, "exposure": exposure, "environment": environment}
            )
            assert row_rank <= rank(tier(declared))


# ---------------------------------------------------------------------------
# Order inside a tier
# ---------------------------------------------------------------------------


def _key(**overrides: Any) -> tuple[int, int, int, int]:
    return compute_priority(neutral(check_type="sca", **overrides)).sort_key


def test_in_tier_order_is_kev_then_severity_then_epss_group_then_score() -> None:
    expected = [
        _key(kev=True, severity="low"),
        _key(severity="critical", epss_score=0.01, epss_percentile=0.10),
        _key(severity="high", epss_score=0.90, epss_percentile=0.99),
        _key(severity="high", epss_score=0.60, epss_percentile=0.97),
        _key(severity="high"),
        _key(severity="high", epss_score=0.20, epss_percentile=0.90),
        _key(severity="high", epss_score=0.01, epss_percentile=0.10),
        _key(severity="unknown"),
        _key(severity="medium"),
        _key(severity="low"),
        _key(severity="info"),
    ]
    shuffled = list(expected)
    random.Random(302).shuffle(shuffled)
    assert sorted(shuffled) == expected
    assert len(set(expected)) == len(expected)


def test_a_missing_epss_sits_between_the_threshold_groups() -> None:
    above = _key(epss_score=0.5, epss_percentile=THRESHOLD)
    missing = _key()
    below = _key(epss_score=0.9, epss_percentile=THRESHOLD - 0.01)
    assert above < missing < below
    assert missing[2] == finding_priority.EPSS_GROUP_MISSING


def test_order_key_puts_the_tier_first() -> None:
    urgent_low_severity = compute_priority(neutral(severity="low", kev=True))
    high_critical = compute_priority(neutral(severity="critical"))
    assert urgent_low_severity.order_key < high_critical.order_key
    assert urgent_low_severity.order_key[1:] == urgent_low_severity.sort_key


def test_sort_key_is_integers() -> None:
    key = _key(epss_score=0.123456789, epss_percentile=0.5)
    assert all(isinstance(part, int) for part in key)
    assert key[3] == -123457


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"check_type": "license"},
        {"severity": "severe"},
        {"exposure": "public"},
        {"environment": "staging"},
        {"epss_score": 0.5},
        {"epss_percentile": 0.5},
        {"epss_score": 1.5, "epss_percentile": 0.5},
        {"epss_score": 0.5, "epss_percentile": -0.1},
    ],
)
def test_inputs_outside_the_vocabularies_are_refused(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        neutral(**overrides)


def test_every_gate_is_accepted() -> None:
    for check_type in CHECK_TYPE_VALUES:
        assert isinstance(compute_priority(neutral(check_type=check_type)), PriorityResult)
