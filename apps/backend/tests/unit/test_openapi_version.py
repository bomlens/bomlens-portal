# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``info.version`` of the API document is the version the image was built as."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
import yaml

from main import app

_REPO = Path(__file__).resolve().parents[4]


def test_the_document_names_the_running_version(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTEDOSS_VERSION", "9.8.7")
    assert app.openapi()["info"]["version"] == "9.8.7"
    # Read again, not kept from the first build.
    monkeypatch.setenv("TRUSTEDOSS_VERSION", "9.8.8")
    assert app.openapi()["info"]["version"] == "9.8.8"
    monkeypatch.delenv("TRUSTEDOSS_VERSION")
    assert app.openapi()["info"]["version"] == "unknown"


def test_the_published_document_names_the_release() -> None:
    """The dump takes the release from the chart, whatever the shell has set."""
    chart = yaml.safe_load((_REPO / "charts/trustedoss/Chart.yaml").read_text("utf-8"))
    spec = importlib.util.spec_from_file_location(
        "dump_openapi", _REPO / "scripts" / "dump_openapi.py"
    )
    assert spec is not None and spec.loader is not None
    dump = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(dump)
    assert dump.release_version() == chart["appVersion"]

    published = json.loads((_REPO / "docs-site/static/openapi.json").read_text("utf-8"))
    assert published["info"]["version"] == chart["appVersion"]
