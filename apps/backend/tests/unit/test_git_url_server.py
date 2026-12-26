# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which addresses name the same server."""

from __future__ import annotations

import pytest

from core.url_guard import git_url_server


@pytest.mark.parametrize(
    ("one", "other"),
    [
        ("https://git.example.com/a/b", "https://GIT.example.com:443/c"),
        ("https://user:tok@git.example.com/a", "https://***@git.example.com/a"),
        ("http://git.example.com/a", "http://git.example.com:80/a"),
        ("git@git.example.com:a/b", "ssh://git@git.example.com/a/b"),
        ("git+ssh://git@git.example.com/a", "ssh://other@git.example.com:22/a"),
        ("git://git.example.com/a", "git://git.example.com:9418/a"),
        ("https://[2001:db8::1]/a", "https://[2001:DB8::1]:443/a"),
        (None, "  "),
    ],
)
def test_the_same_server(one: str | None, other: str | None) -> None:
    assert git_url_server(one) == git_url_server(other)


@pytest.mark.parametrize(
    ("one", "other"),
    [
        ("https://git.example.com/a", "http://git.example.com/a"),
        ("https://git.example.com/a", "https://git.example.com:8443/a"),
        ("https://git.example.com/a", "https://git.example.com:0/a"),
        ("https://git.example.com/a", "https://git.example.com.evil.test/a"),
        ("https://git.example.com/a", "https://git.example.com@evil.test/a"),
        ("https://git.example.com/a", "https://evil.test#@git.example.com/a"),
        ("https://git.example.com/a", "https://evil.test?@git.example.com/a"),
        ("https://git.example.com/a", "ssh://git@git.example.com/a"),
        ("https://git.example.com/a", None),
        # What cannot be read is no server two addresses share.
        ("https://git.example.com:x/a", "https://git.example.com:y/a"),
        ("not an address", "another"),
    ],
)
def test_another_server(one: str | None, other: str | None) -> None:
    assert git_url_server(one) != git_url_server(other)
