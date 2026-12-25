# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The address a request came from, resolved the same way everywhere.

The audit log, the rate limiter and the download history all read it here, so
one request never has two addresses.
"""

from __future__ import annotations

import ipaddress


def parse_ip(value: str) -> str | None:
    """The address in *value*, in a form an ``INET`` column accepts, or None.

    Takes a bare address, ``IPv4:port``, ``[IPv6]`` or ``[IPv6]:port``. An IPv6
    zone (``%eth0``) is dropped because ``INET`` has no place for it. An IPv4
    address written as IPv6 (``::ffff:203.0.113.7``) comes back as IPv4, so it
    is one caller and not two.
    """
    host, port = value.strip(), ""
    if host.startswith("["):
        host, closed, rest = host[1:].partition("]")
        if not closed or (rest and not rest.startswith(":")):
            return None
        port = rest[1:]
        if rest and not port.isdigit():
            return None
        if ":" not in host:
            return None
    elif host.count(":") == 1:
        host, _, port = host.partition(":")
        if not port.isdigit():
            return None
    try:
        address = ipaddress.ip_address(host.partition("%")[0])
    except ValueError:
        return None
    return str(getattr(address, "ipv4_mapped", None) or address)


def resolve_client_ip(forwarded_for: str | None, peer: str | None) -> str | None:
    """The first ``X-Forwarded-For`` entry, else the connecting *peer*.

    An entry that is not an address counts as absent. The port is dropped.
    """
    if forwarded_for:
        first = parse_ip(forwarded_for.split(",", 1)[0])
        if first:
            return first
    return parse_ip(peer) if peer else None
