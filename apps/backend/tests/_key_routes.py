"""Which routes an API key gets through, read from the source.

A route is found by following names: from the functions that check a key's
secret, to every function, method and class in ``core``, ``services`` and
``api`` that mentions one of those, and so on up to the route handlers. A new
dependency that resolves a key, or a handler that asks the service itself, is
therefore found without anybody adding it to a list.
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

_BACKEND = Path(__file__).resolve().parents[1]
#: Whatever accepts a key goes through one of these.
_ROOTS = frozenset({"authenticate_api_key", "verify_api_key_plaintext"})


def _mentions(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for inner in ast.walk(node):
        if isinstance(inner, ast.Name):
            names.add(inner.id)
        elif isinstance(inner, ast.Attribute):
            names.add(inner.attr)
    return names


def _definitions(tree: ast.Module) -> Iterator[tuple[str, ast.AST]]:
    """Top-level functions and classes, and the methods as ``Class.method``."""
    for node in tree.body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            yield node.name, node
        elif isinstance(node, ast.ClassDef):
            yield node.name, node
            for method in node.body:
                if isinstance(method, ast.FunctionDef | ast.AsyncFunctionDef):
                    yield f"{node.name}.{method.name}", method


def _functions(backend: Path) -> dict[tuple[str, str], set[str]]:
    """(module, function, class or method) -> the names it mentions, decorators
    and parameter defaults included."""
    return {
        (".".join(source.relative_to(backend).with_suffix("").parts), name): _mentions(node)
        for folder in ("core", "services", "api")
        for source in (backend / folder).rglob("*.py")
        for name, node in _definitions(ast.parse(source.read_text(encoding="utf-8")))
    }


def functions_that_admit_a_key(backend: Path = _BACKEND) -> set[tuple[str, str]]:
    functions = _functions(backend)
    admitted: set[tuple[str, str]] = set()
    names = set(_ROOTS)
    while True:
        new = {
            key for key, mentioned in functions.items() if key not in admitted and mentioned & names
        }
        if not new:
            return admitted
        admitted |= new
        # A method is called by its last name; ``__init__`` and the like are
        # everybody's, and their class is in the set already.
        names |= {
            last for _, name in new if not (last := name.rsplit(".", 1)[-1]).startswith("__")
        }


def admits_a_key(call: Callable[..., Any], admitted: set[tuple[str, str]]) -> bool:
    """Whether a handler or dependency is one of ``admitted``: a function, one
    made inside a function, a method, a class, or an instance that is called."""
    named = call if hasattr(call, "__qualname__") else type(call)
    parts = named.__qualname__.split(".")
    # ``Class.method``, or what stands before ``<locals>``.
    own = parts[: parts.index("<locals>")] if "<locals>" in parts else parts
    return (named.__module__, ".".join(own)) in admitted


def key_routes() -> dict[tuple[str, str], str]:
    """(method, path) -> handler name, for every route a key is looked up on."""
    from fastapi.routing import APIRoute

    from main import app

    admitted = functions_that_admit_a_key()

    def looks_up_a_key(dependant: Any) -> bool:
        return any(
            admits_a_key(sub.call, admitted) or looks_up_a_key(sub)
            for sub in dependant.dependencies
        )

    routes: dict[tuple[str, str], str] = {}
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        if admits_a_key(route.endpoint, admitted) or looks_up_a_key(route.dependant):
            for method in route.methods - {"HEAD", "OPTIONS"}:
                routes[(method, route.path)] = getattr(
                    route.endpoint, "__name__", type(route.endpoint).__name__
                )
    return routes
