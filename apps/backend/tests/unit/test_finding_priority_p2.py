# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Priority model p2 (stage 3, unit 3-14, D3-11) as a pure function, and
which model is in force.

* Model p1 stays exactly what it was: the default model, and it never reads
  ``deployed_production``, so every caller that does not name a model
  computes the same result whatever the deployment records say.
* Model p2 is p1 plus one rule: without a deployment it gives p1's tier,
  key and reasons; with one it adds ``deployed_production`` and raises one
  tier in its own group (capped at ``urgent``), and never lowers.
* The model in force is p2 exactly while ``DEPLOYMENT_RECORDS_ENABLED`` is
  on; the findings filter refuses ``deployed_production`` while it is off.
* A stored p2 priority is rebuilt from its key and reasons.
"""

from __future__ import annotations

import itertools
import uuid
from types import SimpleNamespace
from typing import Any

import pytest

from models.security_check_vocab import CHECK_TYPE_VALUES
from models.security_finding_vocab import (
    PRIORITY_REASON_CODES,
    PRIORITY_SEVERITY_ORDER,
    PRIORITY_TIER_VALUES,
)
from services.finding_priority import PriorityInputs, compute_priority
from services.finding_priority_read import for_service, stored_inputs
from services.finding_priority_store import current_priority_model, encode_priority_key

SWITCH = "DEPLOYMENT_RECORDS_ENABLED"


@pytest.fixture(autouse=True)
def _services_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """Model p2 needs services on as well; the tests below flip SWITCH."""
    monkeypatch.setenv("SERVICES_ENABLED", "true")


def _bundles() -> list[dict[str, Any]]:
    """A spread of inputs: every gate and severity, with and without the
    inputs that raise, lower or floor."""
    out: list[dict[str, Any]] = []
    for check_type, severity in itertools.product(CHECK_TYPE_VALUES, PRIORITY_SEVERITY_ORDER):
        for kev, reachable, epss, exposure, environment in itertools.product(
            (None, True, False),
            (None, True, False),
            (None, 0.5, 0.99),
            ("internet", "internal", "unknown"),
            ("production", "non_production", "unknown"),
        ):
            out.append(
                {
                    "check_type": check_type,
                    "severity": severity,
                    "kev": kev,
                    "reachable": reachable,
                    "epss_score": epss,
                    "epss_percentile": epss,
                    "exposure": exposure,
                    "environment": environment,
                }
            )
    return out


BUNDLES = _bundles()


def test_p1_is_the_default_and_never_reads_the_deployment() -> None:
    for bundle in BUNDLES:
        plain = compute_priority(PriorityInputs(**bundle))
        deployed = compute_priority(PriorityInputs(**bundle, deployed_production=True))
        assert plain == deployed, bundle
        assert plain.model == "p1"
        assert "deployed_production" not in plain.reasons


def test_p2_without_a_deployment_is_p1_under_another_name() -> None:
    for bundle in BUNDLES:
        p1 = compute_priority(PriorityInputs(**bundle))
        p2 = compute_priority(PriorityInputs(**bundle), model="p2")
        assert (p2.tier, p2.sort_key, p2.reasons) == (p1.tier, p1.sort_key, p1.reasons), bundle
        assert p2.model == "p2"


def test_p2_with_a_deployment_adds_the_code_and_raises_one_tier_never_lowers() -> None:
    raised = 0
    for bundle in BUNDLES:
        p1 = compute_priority(PriorityInputs(**bundle))
        p2 = compute_priority(PriorityInputs(**bundle, deployed_production=True), model="p2")
        assert p2.sort_key == p1.sort_key, bundle
        assert set(p2.reasons) == {*p1.reasons, "deployed_production"}, bundle
        assert list(p2.reasons) == sorted(p2.reasons, key=PRIORITY_REASON_CODES.index)
        before = PRIORITY_TIER_VALUES.index(p1.tier)
        after = PRIORITY_TIER_VALUES.index(p2.tier)
        assert after <= before, bundle
        assert after >= before - 1, bundle
        floored = {"kev", "secret"} & set(p1.reasons)
        # The clamp at ``low`` runs before the floors: a finding already at
        # the bottom that ``unreachable`` would push lower uses the raise up.
        clamped = "unreachable" in p1.reasons and p1.tier == "low"
        if before > 0 and not floored and not clamped:
            # The deployment group is its own: it raises even when every
            # other group already raised.
            assert after == before - 1, bundle
            raised += 1
    assert raised > 0


def test_the_deployment_raise_counts_once_and_a_floor_still_wins() -> None:
    low = compute_priority(
        PriorityInputs(
            check_type="sast",
            severity="low",
            exposure="internal",
            environment="non_production",
            deployed_production=True,
        ),
        model="p2",
    )
    assert low.tier == "medium"
    unreachable = compute_priority(
        PriorityInputs(
            check_type="sca",
            severity="high",
            kev=True,
            reachable=False,
            deployed_production=True,
        ),
        model="p2",
    )
    assert unreachable.tier == "urgent"


def test_an_unknown_model_is_refused() -> None:
    with pytest.raises(ValueError, match="unknown priority model"):
        compute_priority(PriorityInputs(check_type="sast", severity="high"), model="p9")


@pytest.mark.parametrize(
    ("value", "model"),
    [(None, "p1"), ("false", "p1"), ("TRUE", "p2"), ("on", "p2"), ("1", "p2"), ("tru", "p1")],
)
def test_the_model_in_force_follows_the_switch(
    monkeypatch: pytest.MonkeyPatch, value: str | None, model: str
) -> None:
    if value is None:
        monkeypatch.delenv(SWITCH, raising=False)
    else:
        monkeypatch.setenv(SWITCH, value)
    assert current_priority_model() == model


@pytest.mark.parametrize(
    ("deployments", "services", "model"),
    [("true", "true", "p2"), ("true", None, "p1"), ("true", "false", "p1"), (None, "true", "p1")],
)
def test_model_p2_needs_both_switches(
    monkeypatch: pytest.MonkeyPatch,
    deployments: str | None,
    services: str | None,
    model: str,
) -> None:
    from api.v1 import security_findings as api

    for name, value in ((SWITCH, deployments), ("SERVICES_ENABLED", services)):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    assert current_priority_model() == model
    assert ("deployed_production" in api._reason_codes_in_force()) is (model == "p2")


def test_a_stored_p2_priority_is_rebuilt_from_its_key_and_reasons() -> None:
    for bundle in BUNDLES[::7]:
        for deployed in (False, True):
            inputs = PriorityInputs(
                **{**bundle, "exposure": "unknown", "environment": "unknown"},
                deployed_production=deployed,
            )
            result = compute_priority(inputs, model="p2")
            rebuilt = stored_inputs(
                inputs.check_type, encode_priority_key(result), list(result.reasons)
            )
            assert rebuilt.deployed_production is deployed
            again = compute_priority(rebuilt, model="p2")
            assert (again.tier, again.reasons) == (result.tier, result.reasons), bundle


def _row(model: str, deployed: bool) -> SimpleNamespace:
    result = compute_priority(
        PriorityInputs(check_type="sca", severity="medium", deployed_production=deployed),
        model=model,
    )
    return SimpleNamespace(
        id=uuid.uuid4(),
        check_type="sca",
        priority_key=encode_priority_key(result),
        priority_reasons=list(result.reasons),
        priority_model=result.model,
        priority_tier=result.tier,
    )


def test_a_service_tier_is_computed_only_from_a_value_of_the_model_in_force(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(SWITCH, "true")
    p2_row = _row("p2", True)
    result = for_service(p2_row, exposure="internal", environment="non_production")  # type: ignore[arg-type]
    assert result is not None and result.model == "p2"
    assert "deployed_production" in result.reasons
    # medium is low; the deployment raises it one step.
    assert result.tier == "medium"
    assert for_service(_row("p1", False), exposure="internal", environment="production") is None  # type: ignore[arg-type]

    monkeypatch.setenv(SWITCH, "false")
    assert for_service(p2_row, exposure="internal", environment="production") is None  # type: ignore[arg-type]


def test_the_findings_filter_takes_the_code_only_while_the_switch_is_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from api.v1 import security_findings as api

    monkeypatch.setenv(SWITCH, "false")
    assert "deployed_production" not in api._reason_codes_in_force()
    assert set(api._reason_codes_in_force()) == set(PRIORITY_REASON_CODES) - {"deployed_production"}
    monkeypatch.setenv(SWITCH, "true")
    assert api._reason_codes_in_force() == PRIORITY_REASON_CODES

    check = api._closed_value(api._reason_codes_in_force)
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    assert check("deployed_production") == "deployed_production"
    monkeypatch.setenv(SWITCH, "false")
    with pytest.raises(Exception, match="Input should be"):
        check("deployed_production")
    assert check("kev") == "kev"


@pytest.mark.parametrize(("value", "count"), [(None, 15), ("true", 16)])
def test_the_document_lists_and_caps_the_codes_in_force(
    monkeypatch: pytest.MonkeyPatch, value: str | None, count: int
) -> None:
    from main import app

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    if value is None:
        monkeypatch.delenv(SWITCH, raising=False)
    else:
        monkeypatch.setenv(SWITCH, value)
    operation = app.openapi()["paths"]["/v1/projects/{project_id}/findings"]["get"]
    [parameter] = [p for p in operation["parameters"] if p["name"] == "priority_reason"]
    schema = parameter["schema"]
    assert len(schema["items"]["enum"]) == count
    assert ("deployed_production" in schema["items"]["enum"]) is (value is not None)
    assert schema["maxItems"] == count
