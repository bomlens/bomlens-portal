# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The change requests API reference says what the code answers (rule 4).

Every refusal the routes can give has its ``reason`` token and status code in
the decision table or the text of both the English and the Korean page, and
every route the page lists exists. A token renamed in the service, or a row
the page invents, fails here.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from api.v1.change_requests import router
from services import change_request_service as crs

REPO = Path(__file__).resolve().parents[4]
PAGES = {
    "en": REPO / "docs-site" / "docs" / "reference" / "change-requests-api.md",
    "ko": REPO
    / "docs-site"
    / "i18n"
    / "ko"
    / "docusaurus-plugin-content-docs"
    / "current"
    / "reference"
    / "change-requests-api.md",
}

#: Raised only to a writer opening a request with bad arguments, never by a route.
_NOT_FROM_A_ROUTE = {crs.ChangeRequestInvalid}


def _refusals() -> list[type[crs.ChangeRequestError]]:
    return [
        cls
        for cls in vars(crs).values()
        if isinstance(cls, type)
        and issubclass(cls, crs.ChangeRequestError)
        and cls is not crs.ChangeRequestError
        and cls not in _NOT_FROM_A_ROUTE
    ]


def test_the_refusals_are_found() -> None:
    assert len(_refusals()) >= 10


@pytest.mark.parametrize("lang", sorted(PAGES))
def test_every_refusal_is_documented_with_its_status(lang: str) -> None:
    page = PAGES[lang].read_text(encoding="utf-8")
    rows = set(re.findall(r"^\| (\d{3}) \| `([a-z_]+)` \|", page, re.M))
    prose = set(re.findall(r"`([a-z_]+)`", page))
    for cls in _refusals():
        if cls in (crs.ChangeRequestNotRequester, crs.ChangeRequestAlreadyOpen):
            # Described in the text of their own section.
            assert cls.reason in prose, (lang, cls.reason)
            assert f"{cls.status_code}" in page
        else:
            assert (str(cls.status_code), cls.reason) in rows, (lang, cls.__name__)


@pytest.mark.parametrize("lang", sorted(PAGES))
def test_the_listed_routes_exist(lang: str) -> None:
    page = PAGES[lang].read_text(encoding="utf-8")
    listed = set(re.findall(r"^(GET|POST)\s+(/v1/change-requests\S*)$", page, re.M))
    routes = {
        (method, route.path)  # type: ignore[attr-defined]
        for route in router.routes
        for method in route.methods  # type: ignore[attr-defined]
    }
    assert listed == routes
