"""The outcome vocabulary is in three places; hold them equal.

``services.webhook_service`` writes it, the admin API filters by it, and the
screen has sentences for it (``tests/contracts/webhook-outcomes.json``).
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import get_args

from schemas.webhook_delivery_admin import WebhookOutcomeFilter
from services.admin_webhook_service import delivery_kind
from services.commit_status_hooks import gitlab_delivery_id
from services.webhook_service import WEBHOOK_OUTCOMES, redelivery_reprocesses

CONTRACT = json.loads(
    (Path(__file__).resolve().parents[4] / "tests/contracts/webhook-outcomes.json").read_text()
)


def test_the_contract_lists_every_outcome_the_backend_writes() -> None:
    assert set(CONTRACT["outcomes"]) == set(WEBHOOK_OUTCOMES)


def test_the_api_filter_takes_every_outcome_and_no_record() -> None:
    assert set(get_args(WebhookOutcomeFilter)) == set(WEBHOOK_OUTCOMES) | {CONTRACT["no_record"]}


def test_the_contract_lists_what_a_redelivery_reruns() -> None:
    reruns = {o for o in WEBHOOK_OUTCOMES if redelivery_reprocesses(o)}
    assert reruns == set(CONTRACT["redeliverable"])
    assert not redelivery_reprocesses(None)


def test_both_forms_of_a_pipeline_hook_id_read_as_commit_status() -> None:
    project = uuid.uuid4()
    payload = {"object_attributes": {"id": 1, "status": "running"}}
    with_key = gitlab_delivery_id(project, payload, "k", None)
    without_key = gitlab_delivery_id(project, payload, None, None)
    assert with_key and without_key
    assert delivery_kind("gitlab", with_key) == "commit_status"
    assert delivery_kind("gitlab", without_key) == "commit_status"


def test_a_scan_receivers_ids_read_as_scan() -> None:
    for delivery_id in ("key:12:abc", "obj:5:abc", "sha:abc", str(uuid.uuid4())):
        assert delivery_kind("gitlab", delivery_id) == "scan"
    assert delivery_kind("github", str(uuid.uuid4())) == "scan"
    assert delivery_kind("github", "app:x") == "commit_status"
