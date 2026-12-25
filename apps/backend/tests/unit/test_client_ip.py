# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""How the caller's address is read, and what the shipped proxy setup relies on."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from core.client_ip import resolve_client_ip
from core.middleware import _extract_client_ip

PEER = "198.51.100.4"


@pytest.mark.parametrize(
    ("forwarded", "expected"),
    [
        ("203.0.113.7", "203.0.113.7"),
        ("203.0.113.7:51234", "203.0.113.7"),
        ("203.0.113.7:51234, 10.0.0.1", "203.0.113.7"),
        ("2001:db8::7", "2001:db8::7"),
        ("[2001:db8::7]", "2001:db8::7"),
        ("[2001:db8::7]:443", "2001:db8::7"),
        ("[fe80::1%eth0]:80", "fe80::1"),
        ("::ffff:203.0.113.7", "203.0.113.7"),
        # Not an address: the peer.
        ("", PEER),
        ("unknown", PEER),
        (" , 203.0.113.7", PEER),
        ("203.0.113.7:port", PEER),
        ("203.0.113.7:", PEER),
        ("999.1.1.1", PEER),
        ("2001:db8::/64", PEER),
        ("[2001:db8::7", PEER),
        ("[2001:db8::7]443", PEER),
        ("[2001:db8::7]:abc", PEER),
        ("[203.0.113.7]", PEER),
    ],
)
def test_the_forwarded_address(forwarded: str, expected: str) -> None:
    assert resolve_client_ip(forwarded, PEER) == expected
    # The audit context reads the same one.
    scope = {"headers": [(b"x-forwarded-for", forwarded.encode())], "client": (PEER, 1)}
    assert _extract_client_ip(scope) == expected


def test_without_a_header_the_peer_is_used() -> None:
    assert resolve_client_ip(None, PEER) == PEER
    assert resolve_client_ip(None, None) is None
    assert resolve_client_ip(None, "testclient") is None


def test_the_shipped_proxy_replaces_the_header_and_is_the_only_way_in() -> None:
    """The backend reads the header from whoever connects to it.

    Traefik drops an incoming X-Forwarded-For unless told to trust the sender,
    so the shipped compose file must not tell it to, and must not publish the
    backend port.
    """
    root = Path(__file__).resolve().parents[4]
    services = yaml.safe_load((root / "docker-compose.yml").read_text())["services"]
    flags = [str(flag).lower() for flag in services["traefik"]["command"]]
    assert any(flag.startswith("--entrypoints.websecure.address=") for flag in flags)
    assert not [flag for flag in flags if "forwardedheaders" in flag or "proxyprotocol" in flag]
    assert "ports" not in services["backend"]
    assert "network_mode" not in services["backend"]
