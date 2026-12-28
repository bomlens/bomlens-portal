"""Which routes an API key gets through, read from the source.

A route is found by following names: from the functions that turn a bearer key
into a key row, to every function in ``core`` and ``api`` that mentions one of
those, and so on up to the route handlers. A new dependency that resolves a key
is therefore found without anybody adding it to a list.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

_BACKEND = Path(__file__).resolve().parents[1]
#: Every request path that accepts a key starts here.
_ROOT = "get_current_api_key"
#: Mentions a key without letting one in: the rate-limit bucket reads the
#: prefix only.
_NOT_A_GATE = frozenset({"authenticate_api_key"})


def _mentions(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for inner in ast.walk(node):
        if isinstance(inner, ast.Name):
            names.add(inner.id)
        elif isinstance(inner, ast.Attribute):
            names.add(inner.attr)
    return names


def _functions() -> dict[tuple[str, str], set[str]]:
    """(module, top-level function) -> the names it mentions, decorators and
    parameter defaults included."""
    found: dict[tuple[str, str], set[str]] = {}
    for folder in ("core", "api"):
        for source in (_BACKEND / folder).rglob("*.py"):
            module = ".".join(source.relative_to(_BACKEND).with_suffix("").parts)
            for node in ast.parse(source.read_text(encoding="utf-8")).body:
                if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                    found[(module, node.name)] = _mentions(node) - _NOT_A_GATE
    return found


def functions_that_admit_a_key() -> set[tuple[str, str]]:
    functions = _functions()
    admitted: set[tuple[str, str]] = set()
    names = {_ROOT}
    while True:
        new = {
            key for key, mentioned in functions.items() if key not in admitted and mentioned & names
        }
        if not new:
            return admitted
        admitted |= new
        names |= {name for _, name in new}


def key_routes() -> dict[tuple[str, str], str]:
    """(method, path) -> handler name, for every route a key is looked up on."""
    from fastapi.routing import APIRoute

    from main import app

    admitted = functions_that_admit_a_key()

    def looks_up_a_key(dependant: Any) -> bool:
        return any(
            (sub.call.__module__, sub.call.__qualname__.split(".")[0]) in admitted
            or looks_up_a_key(sub)
            for sub in dependant.dependencies
            if hasattr(sub.call, "__qualname__")
        )

    routes: dict[tuple[str, str], str] = {}
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        handler = route.endpoint
        if (handler.__module__, handler.__name__) in admitted or looks_up_a_key(route.dependant):
            for method in route.methods - {"HEAD", "OPTIONS"}:
                routes[(method, route.path)] = handler.__name__
    return routes
