# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Every security check alert has its text in the SPA catalogs.

The server stores a ``message_key`` and ``params``; the inbox renders the
English or Korean text from ``notifications:message.<key>`` and falls back to
the stored English otherwise. The keys live in
``services.security_check_alerts.MESSAGE_KEYS`` and in two JSON catalogs, so
the three are held together here (hardening rule 2), along with the
placeholders each text uses.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from services import security_check_baseline_source as baseline_source
from services.security_check_alerts import FINDINGS_HELD, MESSAGE_KEYS

LOCALES = Path(__file__).resolve().parents[3] / "frontend" / "src" / "locales"
PLACEHOLDER = re.compile(r"{{(\w+)}}")


def _catalog(lang: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(
        (LOCALES / lang / "notifications.json").read_text(encoding="utf-8")
    )
    return data["message"]  # type: ignore[no-any-return]


def test_every_alert_key_has_english_and_korean_text_with_the_same_placeholders() -> None:
    en, ko = _catalog("en"), _catalog("ko")
    for key in (*MESSAGE_KEYS, *baseline_source.MESSAGE_KEYS):
        for part in ("title", "body"):
            assert set(PLACEHOLDER.findall(en[key][part])) == set(
                PLACEHOLDER.findall(ko[key][part])
            ), f"{key}.{part}"


def test_the_hold_alert_text_needs_only_what_the_alert_carries() -> None:
    # ``check`` is what the SPA makes of ``check_type`` (notificationText.ts).
    carried = {"project_name", "check", "hold_count", "finding_count"}
    en = _catalog("en")[FINDINGS_HELD]
    used = set(PLACEHOLDER.findall(en["title"])) | set(PLACEHOLDER.findall(en["body"]))
    assert used <= carried
    # Both counts are in the text, or the aggregate says less than it carries.
    assert {"hold_count", "finding_count"} <= set(PLACEHOLDER.findall(en["body"]))


@pytest.mark.parametrize("source", ["sarif_upload", "self_scan"])
def test_the_baseline_source_text_matches_its_english_fallback(source: str) -> None:
    """The stored English is the catalog's English with the params filled
    in, and the catalog needs only what the notification carries."""
    key, title, body = baseline_source._notification_text("Billing", "sca", source)
    assert key in baseline_source.MESSAGE_KEYS
    assert key.endswith("upload" if source == "sarif_upload" else "self_scan")
    en = _catalog("en")[key]
    used = set(PLACEHOLDER.findall(en["title"])) | set(PLACEHOLDER.findall(en["body"]))
    assert used <= {"project_name", "check"}
    values = {"project_name": "Billing", "check": "sca"}
    assert PLACEHOLDER.sub(lambda m: values[m.group(1)], en["title"]) == title
    assert PLACEHOLDER.sub(lambda m: values[m.group(1)], en["body"]) == body


def test_the_recorded_source_text_matches_its_english_fallback() -> None:
    title, body = baseline_source._recorded_text("Billing", "sca")
    en = _catalog("en")[baseline_source.MESSAGE_KEY_RECORDED_SELF_SCAN]
    used = set(PLACEHOLDER.findall(en["title"])) | set(PLACEHOLDER.findall(en["body"]))
    assert used == {"project_name", "check"}
    values = {"project_name": "Billing", "check": "sca"}
    assert PLACEHOLDER.sub(lambda m: values[m.group(1)], en["title"]) == title
    assert PLACEHOLDER.sub(lambda m: values[m.group(1)], en["body"]) == body


def test_the_exception_expiry_text_needs_only_what_the_sweep_carries() -> None:
    """The sweep (tasks/security_finding_exception_expiry.py) sends ``name``,
    ``expires_on`` and ``finding_count``; a placeholder outside them would
    render raw in the inbox."""
    from services.security_check_alerts import EXCEPTION_EXPIRED

    carried = {"name", "expires_on", "finding_count"}
    for lang in ("en", "ko"):
        text = _catalog(lang)[EXCEPTION_EXPIRED]
        used = set(PLACEHOLDER.findall(text["title"])) | set(PLACEHOLDER.findall(text["body"]))
        assert used <= carried, lang
        assert {"expires_on", "finding_count"} <= used, lang
