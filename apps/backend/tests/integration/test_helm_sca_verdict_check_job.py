# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Guard: the SCA verdict contract check Job (job-sca-verdict-check.yaml, stage
2b-17) runs where it is meant to.

Ways it could quietly stop protecting an upgrade: (1) it runs at or after
job-migrate.yaml's weight, so migration 0117 meets an unfinished database
before the readable refusal; (2) it becomes a pre-install hook too, which
would put a database check in front of every fresh install; (3) it stops
running the check module, or runs it from the worker image; (4) its
ServiceAccount is not one serviceaccounts.yaml renders; (5) it loses the
owner DSN the migration Job reads with; (6) it disappears when the migration
Job is on.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.integration.test_helm_check_config_job import (
    HELM,
    _helm_show_only,
    _helm_show_only_all,
)

TEMPLATE = "templates/job-sca-verdict-check.yaml"

pytestmark = pytest.mark.skipif(HELM is None, reason="helm binary not available")


def _annotations(doc: dict[str, Any]) -> dict[str, str]:
    return dict(doc["metadata"]["annotations"])


def test_the_check_runs_before_migrate_and_on_upgrade_only() -> None:
    check = _helm_show_only(TEMPLATE)
    migrate = _helm_show_only("templates/job-migrate.yaml")
    check_config = _helm_show_only("templates/job-check-config.yaml")

    weight = int(_annotations(check)["helm.sh/hook-weight"])
    assert weight < int(_annotations(migrate)["helm.sh/hook-weight"])
    assert weight < int(_annotations(check_config)["helm.sh/hook-weight"])
    assert _annotations(check)["helm.sh/hook"] == "pre-upgrade"
    # A failed run stays for its log; a passed one is removed.
    assert _annotations(check)["helm.sh/hook-delete-policy"] == (
        "before-hook-creation,hook-succeeded"
    )
    # The answer does not change on a retry.
    assert check["spec"]["backoffLimit"] == 0


def test_the_check_runs_the_contract_check_from_the_backend_image() -> None:
    check = _helm_show_only(TEMPLATE)
    container = check["spec"]["template"]["spec"]["containers"][0]
    assert container["command"] == ["python", "-m", "scripts.sca_verdict_cutover", "--check"]
    assert "bomlens-portal-backend" in container["image"]
    assert "bomlens-portal-backend-worker" not in container["image"]
    names = {entry["name"] for entry in container.get("env", [])}
    assert {"DATABASE_URL", "DATABASE_URL_OWNER"} <= names
    owner = next(e for e in container["env"] if e["name"] == "DATABASE_URL")
    assert owner["valueFrom"]["secretKeyRef"]["key"] == "DATABASE_URL_OWNER"


def test_the_check_uses_a_rendered_service_account_that_exists_before_it() -> None:
    check = _helm_show_only(TEMPLATE)
    accounts = _helm_show_only_all("templates/serviceaccounts.yaml")
    referenced = check["spec"]["template"]["spec"]["serviceAccountName"]
    by_name = {doc["metadata"]["name"]: doc for doc in accounts}
    assert referenced in by_name
    account_weight = int(by_name[referenced]["metadata"]["annotations"]["helm.sh/hook-weight"])
    assert account_weight < int(_annotations(check)["helm.sh/hook-weight"])


def test_the_check_waits_for_the_bundled_postgres() -> None:
    check = _helm_show_only(TEMPLATE)
    init = check["spec"]["template"]["spec"]["initContainers"]
    assert [c["name"] for c in init] == ["wait-for-postgres"]
