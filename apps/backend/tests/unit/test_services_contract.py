# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 3-05 contracts that need no database.

- ``SERVICES_ENABLED``: off unless an explicit true token, read at call time,
  passed through compose and Helm with the same default.
- The wire vocabularies of the schema equal the stored ones (rule 2).
- "Lowering" an exposure or environment is read off the priority model, and
  the table the guide states is what the model gives.
- The audit hook adds the flags to a service's update diff without touching
  the column keys.
- The guide lists exactly the routes the router serves (rule 4).
"""

from __future__ import annotations

import re
import typing
from pathlib import Path

import pytest
import yaml

from core.config import services_enabled
from models.security_finding_vocab import (
    SERVICE_DATA_CLASSIFICATION_VALUES,
    SERVICE_ENVIRONMENT_VALUES,
    SERVICE_EXPOSURE_VALUES,
)
from schemas.service import DataClassification, Environment, Exposure
from services.finding_priority import service_change_lowers_priority

REPO = Path(__file__).resolve().parents[4]
GUIDES = (
    REPO / "docs-site" / "docs" / "reference" / "services-api.md",
    REPO
    / "docs-site"
    / "i18n"
    / "ko"
    / "docusaurus-plugin-content-docs"
    / "current"
    / "reference"
    / "services-api.md",
)


# ---------------------------------------------------------------------------
# The flag and its wiring
# ---------------------------------------------------------------------------


def test_off_when_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SERVICES_ENABLED", raising=False)
    assert services_enabled() is False


@pytest.mark.parametrize("raw", ["true", "TRUE", "1", "yes", "on", " true "])
def test_on_for_true_tokens(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", raw)
    assert services_enabled() is True


@pytest.mark.parametrize("raw", ["", "false", "0", "no", "off", "ture", "enabled"])
def test_off_for_anything_else(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", raw)
    assert services_enabled() is False


def test_read_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SERVICES_ENABLED", "true")
    assert services_enabled() is True
    monkeypatch.setenv("SERVICES_ENABLED", "false")
    assert services_enabled() is False


def test_compose_passes_it_to_every_backend_service_with_the_default() -> None:
    compose = yaml.safe_load((REPO / "docker-compose.yml").read_text(encoding="utf-8"))
    assert compose["x-backend-env"]["SERVICES_ENABLED"] == "${SERVICES_ENABLED:-false}"


def test_helm_passes_it_with_the_default() -> None:
    values = yaml.safe_load(
        (REPO / "charts" / "trustedoss" / "values.yaml").read_text(encoding="utf-8")
    )
    assert values["env"]["services"] is False
    configmap = (REPO / "charts" / "trustedoss" / "templates" / "configmap-env.yaml").read_text(
        encoding="utf-8"
    )
    assert "  SERVICES_ENABLED: {{ .Values.env.services | quote }}\n" in configmap


def test_env_example_offers_it_off() -> None:
    lines = (REPO / ".env.example").read_text(encoding="utf-8").splitlines()
    assert "# SERVICES_ENABLED=false" in lines


# ---------------------------------------------------------------------------
# Vocabularies
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("literal", "stored"),
    [
        (Exposure, SERVICE_EXPOSURE_VALUES),
        (Environment, SERVICE_ENVIRONMENT_VALUES),
        (DataClassification, SERVICE_DATA_CLASSIFICATION_VALUES),
    ],
)
def test_wire_vocabularies_are_the_stored_ones(literal: object, stored: tuple[str, ...]) -> None:
    assert set(typing.get_args(literal)) == set(stored)


# ---------------------------------------------------------------------------
# Lowering
# ---------------------------------------------------------------------------

#: The table the guide states (services-api.md, history). Every ordered pair.
_LOWERING = {
    ("exposure", "internet", "internal"): True,
    ("exposure", "unknown", "internal"): True,
    ("exposure", "internet", "unknown"): False,
    ("exposure", "internal", "unknown"): False,
    ("exposure", "unknown", "internet"): False,
    ("exposure", "internal", "internet"): False,
    ("environment", "production", "non_production"): True,
    ("environment", "unknown", "non_production"): True,
    ("environment", "production", "unknown"): False,
    ("environment", "non_production", "unknown"): False,
    ("environment", "unknown", "production"): False,
    ("environment", "non_production", "production"): False,
}


@pytest.mark.parametrize(("change", "lowered"), sorted(_LOWERING.items()))
def test_lowering_follows_the_priority_model(change: tuple[str, str, str], lowered: bool) -> None:
    assert service_change_lowers_priority(*change) is lowered


def test_the_table_covers_every_change() -> None:
    pairs = {
        (attribute, old, new)
        for attribute, values in (
            ("exposure", SERVICE_EXPOSURE_VALUES),
            ("environment", SERVICE_ENVIRONMENT_VALUES),
        )
        for old in values
        for new in values
        if old != new
    }
    assert pairs == set(_LOWERING)


def test_no_change_is_not_lowering_and_unknown_values_are_refused() -> None:
    assert service_change_lowers_priority("exposure", "internet", "internet") is False
    with pytest.raises(ValueError):
        service_change_lowers_priority("exposure", "internet", "public")
    with pytest.raises(KeyError):
        service_change_lowers_priority("data_classification", "public", "internal")


# ---------------------------------------------------------------------------
# The audit hook
# ---------------------------------------------------------------------------


def test_the_service_audit_hook_flags_each_attribute() -> None:
    from models.service import Service

    service = Service(exposure="internal", environment="production", name="n")
    extras = service.audit_update_extras({"exposure": "internet", "name": "old"})
    assert extras == {
        "previous_exposure": "internet",
        "exposure_lowered": True,
        "lowered": True,
    }
    extras = service.audit_update_extras({"exposure": "internal", "environment": "non_production"})
    assert extras["environment_lowered"] is False
    assert extras["lowered"] is False
    # A prior value nobody loaded counts as lowering.
    assert service.audit_update_extras({"exposure": None})["exposure_lowered"] is True
    assert service.audit_update_extras({"name": "old"}) == {}


def test_the_audit_listener_keeps_column_keys_over_hook_keys() -> None:
    from core.audit import _augment_declared_changes

    class Fake:
        def audit_update_extras(self, previous: dict[str, object]) -> dict[str, object]:
            return {"exposure": "forged", "lowered": True}

    # Not mapped, so no prior values are read; the hook still runs.
    from unittest.mock import patch

    with patch("core.audit.inspect") as inspect:
        inspect.return_value.mapper.column_attrs = {}
        out = _augment_declared_changes(Fake(), {"exposure": "internal"})
    assert out == {"exposure": "internal", "lowered": True}


# ---------------------------------------------------------------------------
# The guide lists what the router serves
# ---------------------------------------------------------------------------


def _routes() -> set[tuple[str, str]]:
    from api.v1.services import router

    found = set()
    for route in router.routes:
        for method in route.methods:  # type: ignore[attr-defined]
            found.add((method, route.path))  # type: ignore[attr-defined]
    return found


@pytest.mark.parametrize("guide", GUIDES, ids=["en", "ko"])
def test_the_guide_lists_every_route(guide: Path) -> None:
    text = guide.read_text(encoding="utf-8")
    listed = set(re.findall(r"^(GET|POST|PATCH|DELETE)\s+(/v1/services\S*)$", text, re.M))
    assert listed == _routes()
