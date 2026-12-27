# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``core.openapi.PUBLIC_PATHS`` matches the routes that need no token.

The list only describes access. What a request needs is decided by the
dependencies of its route, so the two are compared here.
"""

from __future__ import annotations

from collections.abc import Iterator

from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute

from core.openapi import CREDENTIAL_PATHS, PUBLIC_PATHS, _is_public
from main import app


def _dependency_names(dependant: Dependant) -> Iterator[str]:
    for dependency in dependant.dependencies:
        yield getattr(dependency.call, "__qualname__", "")
        yield from _dependency_names(dependency)


def _needs_token(route: APIRoute) -> bool:
    """``get_optional_current_user`` alone lets an anonymous caller through."""
    return any(
        name.startswith("require_")
        or name in {"get_current_user", "_principal_from_jwt_or_api_key"}
        for name in _dependency_names(route.dependant)
    )


def _api_routes() -> list[APIRoute]:
    return [route for route in app.routes if isinstance(route, APIRoute)]


def test_public_paths_are_the_routes_without_a_token_dependency() -> None:
    open_routes = {r.path for r in _api_routes() if not _needs_token(r)}
    closed_routes = {r.path for r in _api_routes() if _needs_token(r)}
    assert open_routes and closed_routes

    assert {path for path in open_routes if not _is_public(path)} == set()
    assert {path for path in closed_routes if _is_public(path)} == set()


def test_every_listed_path_exists() -> None:
    paths = {route.path for route in _api_routes()}
    assert PUBLIC_PATHS - paths == set()
    assert CREDENTIAL_PATHS - PUBLIC_PATHS == set()
