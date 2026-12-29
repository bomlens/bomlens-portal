"""``tests/_key_routes.py`` finds a key lookup however a route reaches it."""

from __future__ import annotations

import types
from pathlib import Path
from typing import Any

import pytest

from tests._key_routes import admits_a_key, functions_that_admit_a_key

_SOURCES = {
    "services/keys.py": """
async def authenticate_api_key(session, token):
    ...

async def owner_of(session, token):
    return await authenticate_api_key(session, token)

class Gate:
    def __init__(self, role):
        self.role = role

    async def __call__(self, request):
        return await owner_of(None, request)

    async def check(self, request):
        return await authenticate_api_key(None, request)

    def label(self):
        return self.role

class Plain:
    def __init__(self):
        self.role = None

    async def __call__(self, request):
        return request
""",
    "api/v1/things.py": """
async def asks_the_service(request, session):
    return await authenticate_api_key(session, request)

async def asks_a_service_helper(request, session):
    return await keys.owner_of(session, request)

async def asks_a_method(request):
    return await gate.check(request)

def factory(role):
    async def _inner(request):
        return await owner_of(None, request)
    return _inner

async def asks_nobody(request):
    return Plain()

class Handlers:
    async def read(self, request):
        return await owner_of(None, request)

    async def ping(self):
        return "ok"
""",
}


@pytest.fixture
def built(tmp_path: Path) -> tuple[dict[str, types.ModuleType], set[tuple[str, str]]]:
    """The sources above as modules, and what the search finds in them."""
    modules: dict[str, types.ModuleType] = {}
    for name, source in _SOURCES.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
        dotted = name.removesuffix(".py").replace("/", ".")
        module = types.ModuleType(dotted)
        exec(source, module.__dict__)  # noqa: S102 - the text above
        modules[dotted] = module
    return modules, functions_that_admit_a_key(tmp_path)


@pytest.mark.parametrize(
    ("expression", "admitted"),
    [
        ("things.asks_the_service", True),
        ("things.asks_a_service_helper", True),
        ("things.asks_a_method", True),
        ("things.factory('viewer')", True),
        ("things.Handlers().read", True),
        ("keys.Gate('viewer')", True),
        ("keys.Gate('viewer').check", True),
        ("keys.Gate", True),
        ("things.asks_nobody", False),
        ("things.Handlers().ping", False),
        ("keys.Gate('viewer').label", False),
        ("keys.Plain()", False),
    ],
)
def test_a_key_lookup_is_found_however_it_is_reached(
    built: tuple[dict[str, types.ModuleType], set[tuple[str, str]]],
    expression: str,
    admitted: bool,
) -> None:
    modules, found = built
    names: dict[str, Any] = {
        "keys": modules["services.keys"],
        "things": modules["api.v1.things"],
    }
    call = eval(expression, names)  # noqa: S307 - the expressions above
    assert admits_a_key(call, found) is admitted
