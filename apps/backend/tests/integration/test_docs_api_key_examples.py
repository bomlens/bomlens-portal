# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The guides against the routes: where the docs send an API key, a key must work.

Most endpoints are access-token only and answer a key with 401, so an example
that sends one there reads fine and fails in a pipeline. The accepted set is
measured by calling every operation with a real key, then compared with the
table in the API overview and with every example that uses a key
(``tests/_doc_key_examples.py`` reads them).
"""

from __future__ import annotations

import re
import uuid
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from tests._db_required import migrate_to_head
from tests._doc_key_examples import read_examples
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)
from tests._security_check_upload import issue_key

pytestmark = pytest.mark.integration

_REPO = Path(__file__).resolve().parents[4]
_DOC_ROOTS = (
    _REPO / "docs-site" / "docs",
    _REPO / "docs-site" / "i18n" / "ko" / "docusaurus-plugin-content-docs" / "current",
)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _matches(template: str, path: str) -> bool:
    expected, actual = template.split("/"), path.rstrip("/").split("/")
    return len(expected) == len(actual) and all(
        e.startswith("{") or e == a for e, a in zip(expected, actual, strict=True)
    )


def _shape(path: str) -> str:
    return re.sub(r"\{[^}]*\}", "{}", path)


@pytest.fixture
async def surface(monkeypatch: pytest.MonkeyPatch):
    """``(every operation, those that take an API key)`` with all features on."""
    config = (_REPO / "apps" / "backend" / "core" / "config.py").read_text()
    for flag in set(re.findall(r"[A-Z_]+_ENABLED", config)) - {"SCAN_LOAD_TEST_DELAY_ENABLED"}:
        monkeypatch.setenv(flag, "true")

    from core.db import _ensure_state
    from main import app

    factory = _ensure_state(app)
    async with factory() as session:
        team = await make_team(session, organization=await make_organization(session))
        user = await make_user(session)
        await make_membership(session, user=user, team=team, role="group_admin")
        project = await make_project(session, team=team)
    _, key = await issue_key(factory, issuer=user, scope="team", team_id=team.id)

    operations = [
        (method.upper(), path)
        for path, item in app.openapi()["paths"].items()
        for method in item
        if method in ("get", "post", "put", "patch", "delete")
    ]
    accepted: set[tuple[str, str]] = set()
    async with AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://testserver",
    ) as client:
        for method, path in operations:
            # Random ids: authentication answers before anything is looked up.
            url = path.replace("{project_id}", str(project.id))
            url = re.sub(r"\{[^}]*\}", lambda _: str(uuid.uuid4()), url)
            anonymous = await client.request(method, url)
            if anonymous.status_code != 401:
                continue
            keyed = await client.request(method, url, headers={"authorization": f"Bearer {key}"})
            if keyed.status_code != 401:
                accepted.add((method, path))
    yield operations, accepted


async def test_documented_key_endpoints_are_the_ones_that_take_a_key(surface) -> None:
    _, accepted = surface
    measured = {(method, _shape(path)) for method, path in accepted}

    for root in _DOC_ROOTS:
        overview = (root / "reference" / "api-overview.md").read_text()
        section = overview.split("{#api-key-endpoints}\n", 1)[1].split("\n## ", 1)[0]
        section = section.split("\n### ", 1)[0]
        listed = {
            (method, _shape(path))
            for method, path in re.findall(r"^\| `([A-Z]+)` \| `([^`?]+)` \|", section, re.M)
        }
        assert listed == measured, (str(root), listed ^ measured)


async def test_every_keyed_example_calls_an_endpoint_that_takes_a_key(surface) -> None:
    operations, accepted = surface
    checked: dict[Path, int] = dict.fromkeys(_DOC_ROOTS, 0)
    wrong: list[str] = []

    for root in _DOC_ROOTS:
        for page in sorted(root.rglob("*.md*")):
            calls, unread = read_examples(page.read_text())
            name = page.relative_to(_REPO)
            wrong += [f"{name}: {problem}" for problem in unread]
            for call in calls:
                method, path = call.method, call.path
                where = f"{name}: {call.text}"
                # The literal route wins over a parameterised one.
                matching = sorted(
                    (t for m, t in operations if m == method and _matches(t, path)),
                    key=lambda template: template.count("{"),
                )
                checked[root] += 1
                if not matching or (method, matching[0]) not in accepted:
                    wrong.append(f"{method} {path} takes no API key: {where}")

    assert wrong == [], "\n".join(wrong)
    # Without this the loop could pass by finding nothing.
    assert all(count >= 20 for count in checked.values()), checked
