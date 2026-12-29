# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Prove that a JSON schema leaves no room for free text, and check a document
against it without the models that wrote it.

``open_places`` names every place where something other than a listed word, a
bounded number, a time, a yes/no or a form with a reason could stand.
``disagreements`` reads a finished document by the same schema. Both know only
the keywords they handle and report any other, so a new kind of field fails
instead of passing unseen.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from datetime import datetime
from typing import Any

_NOTES = {"title", "description", "default", "$defs"}


def _resolve(node: Mapping[str, Any], root: Mapping[str, Any]) -> Mapping[str, Any]:
    while "$ref" in node:
        extra = set(node) - {"$ref"} - _NOTES
        if extra:
            raise AssertionError(f"keywords next to a $ref: {extra}")
        node = root["$defs"][node["$ref"].removeprefix("#/$defs/")]
    return node


def open_places(
    schema: Mapping[str, Any], patterns: Mapping[str, str], *, root: Any = None, at: str = "$"
) -> Iterator[str]:
    """``patterns`` are the string forms allowed, each with its reason."""
    root = root or schema
    node = _resolve(schema, root)
    keys = set(node) - _NOTES
    if "anyOf" in node:
        if keys != {"anyOf"}:
            yield f"{at}: {sorted(keys)}"
        for option in node["anyOf"]:
            yield from open_places(option, patterns, root=root, at=at)
        return
    if "const" in node or "enum" in node:
        if keys - {"const", "enum", "type"}:
            yield f"{at}: {sorted(keys)}"
        return
    kind = node.get("type")
    if kind == "object":
        if keys - {"type", "properties", "required", "additionalProperties"}:
            yield f"{at}: {sorted(keys)}"
        if node.get("additionalProperties") is not False or "properties" not in node:
            yield f"{at}: takes other keys"
        for name, child in node.get("properties", {}).items():
            yield from open_places(child, patterns, root=root, at=f"{at}.{name}")
    elif kind == "array":
        if keys - {"type", "items", "maxItems"}:
            yield f"{at}: {sorted(keys)}"
        yield from open_places(node.get("items", {}), patterns, root=root, at=f"{at}[]")
    elif kind == "string":
        if node.get("format") == "date-time" and keys == {"type", "format"}:
            return
        if keys == {"type", "pattern"} and node["pattern"] in patterns:
            return
        yield f"{at}: free text"
    elif kind in ("integer", "number"):
        if keys != {"type", "minimum", "maximum"}:
            yield f"{at}: a number without bounds"
    elif kind not in ("boolean", "null"):
        yield f"{at}: anything"


def disagreements(
    value: Any, schema: Mapping[str, Any], *, root: Any = None, at: str = "$"
) -> Iterator[str]:
    root = root or schema
    node = _resolve(schema, root)
    if "anyOf" in node:
        if all(list(disagreements(value, option, root=root)) for option in node["anyOf"]):
            yield f"{at}: none of the options"
        return
    if "const" in node or "enum" in node:
        if value not in node.get("enum", [node.get("const")]):
            yield f"{at}: not listed"
        return
    kind = node.get("type")
    number = isinstance(value, int | float) and not isinstance(value, bool)
    if kind == "object":
        if not isinstance(value, dict) or set(value) != set(node["properties"]):
            yield f"{at}: other keys"
            return
        for name, child in value.items():
            yield from disagreements(child, node["properties"][name], root=root, at=f"{at}.{name}")
    elif kind == "array":
        if not isinstance(value, list):
            yield f"{at}: not a list"
            return
        for index, child in enumerate(value):
            yield from disagreements(child, node["items"], root=root, at=f"{at}[{index}]")
    elif kind == "string":
        if not isinstance(value, str):
            yield f"{at}: not text"
        elif "pattern" in node:
            if not re.search(node["pattern"], value) or "\n" in value:
                yield f"{at}: another form"
        else:
            try:
                in_utc = datetime.fromisoformat(value).tzinfo is not None
            except ValueError:
                in_utc = False
            if not in_utc:
                yield f"{at}: not a time"
    elif kind in ("integer", "number"):
        if not number or not node["minimum"] <= value <= node["maximum"]:
            yield f"{at}: out of bounds"
    elif kind == "boolean":
        if not isinstance(value, bool):
            yield f"{at}: not a yes or no"
    elif kind == "null":
        if value is not None:
            yield f"{at}: not empty"
    else:
        yield f"{at}: unknown kind {kind}"


__all__ = ["disagreements", "open_places"]
