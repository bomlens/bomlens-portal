# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""How much a JSON file from a scanned project would take in memory."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any


def marks(parts: Iterable[bytes]) -> int:
    """The separators in a JSON text. The memory it takes once parsed follows
    the number of its values more than its size, and every value but the first
    comes after one of these marks. The ones inside a text count as well."""
    return sum(part.count(mark) for part in parts for mark in (b"{", b"[", b",", b":"))


def deeper_than(value: Any, limit: int) -> bool:
    """Whether lists and objects are nested more than ``limit`` deep. Level by
    level, so the nesting costs no stack."""
    level = [value] if isinstance(value, dict | list) else []
    for _ in range(limit):
        if not level:
            return False
        level = [
            child
            for holder in level
            for child in (holder.values() if isinstance(holder, dict) else holder)
            if isinstance(child, dict | list)
        ]
    return bool(level)
