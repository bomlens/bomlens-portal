# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A connection dials the address it screened, once (PR #861 review, item 2).

Nothing here opens a socket. The resolver (``socket.getaddrinfo``) is
replaced by a script, and the network backend under the pinned transport by a
recorder that answers one HTTP response and keeps what it was asked to dial,
the TLS server name it was given and the bytes of the request.
"""

from __future__ import annotations

import socket
from typing import Any

import httpcore
import httpx
import pytest

from integrations.vcs import VcsBadGateway, VcsCredential, VcsHostNotAllowed, adapter_for
from integrations.vcs.pinning import (
    PinnedNetworkBackend,
    PinnedTransport,
    environment_proxy_for,
    pinned_client,
)

PROXY_VARS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
NO_PROXY_VARS = ("NO_PROXY", "no_proxy")

TOKEN = "glpat-pinning-test-token"  # noqa: S105
PUBLIC = "203.0.113.10"
USER = b'{"id": 4021, "username": "probe-owner"}'


class RecordingStream(httpcore.AsyncMockStream):
    def __init__(self, owner: RecordingBackend) -> None:
        super().__init__(
            [
                # Connection: close, so every request dials again.
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n",
                b"Content-Length: %d\r\n\r\n" % len(USER),
                USER,
            ]
        )
        self._owner = owner

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        del timeout
        self._owner.written += buffer

    async def start_tls(
        self, ssl_context: Any, server_hostname: str | None = None, timeout: float | None = None
    ) -> RecordingStream:  # noqa: E501
        del ssl_context, timeout
        self._owner.server_names.append(server_hostname)
        return self


class RecordingBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, *, fail: bool = False) -> None:
        self.dialled: list[tuple[str, int]] = []
        self.server_names: list[str | None] = []
        self.written = b""
        self.fail = fail

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        del timeout, local_address, socket_options
        self.dialled.append((host, port))
        if self.fail:
            raise httpcore.ConnectError("no network in tests")
        return RecordingStream(self)

    async def sleep(self, seconds: float) -> None:
        del seconds


@pytest.fixture(autouse=True)
def _no_environment_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every test starts without proxy variables; the proxy tests set their own."""
    for name in PROXY_VARS + NO_PROXY_VARS:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def network(monkeypatch: pytest.MonkeyPatch) -> RecordingBackend:
    backend = RecordingBackend()
    monkeypatch.setattr(httpcore, "AnyIOBackend", lambda: backend)
    return backend


def _resolver(monkeypatch: pytest.MonkeyPatch, answers: list[str]) -> list[str]:
    """getaddrinfo that answers the next address on each call, and counts."""
    asked: list[str] = []

    def getaddrinfo(host: str, *_: Any, **__: Any) -> list[Any]:
        asked.append(host)
        address = answers[min(len(asked), len(answers)) - 1]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    return asked


def _credential(**over: Any) -> VcsCredential:
    fields: dict[str, Any] = {
        "host_kind": "gitlab",
        "api_base_url": "https://gitlab.example.com/api/v4",
        "token": TOKEN,
    }
    fields.update(over)
    return VcsCredential(**fields)


async def test_a_second_resolution_to_loopback_does_not_get_the_request(
    monkeypatch: pytest.MonkeyPatch, network: RecordingBackend
) -> None:
    """DNS rebinding: public for the screen, loopback a moment later."""
    asked = _resolver(monkeypatch, [PUBLIC, "127.0.0.1"])
    async with adapter_for(_credential()) as adapter:
        first = await adapter.get_token_user()
        second = await adapter.get_token_user()
    assert first.id == second.id == "4021"
    assert asked == ["gitlab.example.com"]
    # Two dials, both to the screened address; the name was resolved once.
    assert network.dialled == [(PUBLIC, 443), (PUBLIC, 443)]
    # The name, not the address, is what TLS and HTTP see.
    assert network.server_names == ["gitlab.example.com", "gitlab.example.com"]
    assert b"Host: gitlab.example.com\r\n" in network.written
    assert TOKEN.encode() in network.written  # header only, sent to the pinned address


async def test_a_name_that_already_resolves_to_loopback_is_refused(
    monkeypatch: pytest.MonkeyPatch, network: RecordingBackend
) -> None:
    _resolver(monkeypatch, ["127.0.0.1"])
    adapter = adapter_for(_credential())
    with pytest.raises(VcsHostNotAllowed) as caught:
        await adapter.get_token_user()
    assert "127.0.0.1" not in str(caught.value)
    assert network.dialled == []


async def test_a_screened_address_from_the_caller_is_used_without_dns(
    monkeypatch: pytest.MonkeyPatch, network: RecordingBackend
) -> None:
    asked = _resolver(monkeypatch, ["127.0.0.1"])
    async with adapter_for(_credential(pinned_address=PUBLIC)) as adapter:
        await adapter.get_token_user()
    assert asked == []
    assert network.dialled == [(PUBLIC, 443)]


async def test_a_caller_address_is_screened_too(
    monkeypatch: pytest.MonkeyPatch, network: RecordingBackend
) -> None:
    _resolver(monkeypatch, [PUBLIC])
    with pytest.raises(VcsHostNotAllowed):
        await adapter_for(_credential(pinned_address="169.254.169.254")).get_token_user()
    assert network.dialled == []


async def test_private_addresses_stay_allowed(
    monkeypatch: pytest.MonkeyPatch, network: RecordingBackend
) -> None:
    _resolver(monkeypatch, ["10.20.30.40"])
    async with adapter_for(_credential()) as adapter:
        await adapter.get_token_user()
    assert network.dialled == [("10.20.30.40", 443)]


async def test_the_deployment_default_keeps_the_plain_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked = _resolver(monkeypatch, ["127.0.0.1"])
    opened: list[dict[str, Any]] = []
    real = httpx.AsyncClient

    def factory(**kwargs: Any) -> httpx.AsyncClient:
        opened.append(kwargs)
        return real(
            transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"id": 1})),
            **kwargs,
        )

    monkeypatch.setattr("integrations.vcs.base.httpx.AsyncClient", factory)
    async with adapter_for(_credential(source="deployment_default")) as adapter:
        await adapter.get_token_user()
    assert opened == [{"timeout": 10.0}]
    assert asked == []


def test_the_pinned_client_ignores_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.com:3128")
    client = pinned_client(host="gitlab.example.com", address=PUBLIC, timeout=4.0)
    assert client.trust_env is False
    assert isinstance(client._transport, PinnedTransport)  # noqa: SLF001
    assert client._mounts == {}  # noqa: SLF001 - no proxy transport mounted
    assert client.timeout.connect == 4.0


async def test_the_backend_refuses_another_host() -> None:
    backend = PinnedNetworkBackend(
        host="gitlab.example.com", address=PUBLIC, inner=RecordingBackend()
    )
    with pytest.raises(httpcore.ConnectError):
        await backend.connect_tcp("evil.example", 443)
    with pytest.raises(httpcore.ConnectError):
        await backend.connect_unix_socket("/var/run/docker.sock")
    assert backend.address == PUBLIC
    await backend.sleep(0)


async def test_a_dial_failure_names_only_the_class(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = RecordingBackend(fail=True)
    monkeypatch.setattr(httpcore, "AnyIOBackend", lambda: backend)
    _resolver(monkeypatch, [PUBLIC])
    with pytest.raises(VcsBadGateway) as caught:
        await adapter_for(_credential()).get_token_user()
    assert str(caught.value).endswith("ConnectError")
    assert backend.dialled == [(PUBLIC, 443)]


# -- the environment proxy (PR #861 review decision) --------------------------

PROXY = "http://proxy.corp.example:3128"


def _proxied(client: httpx.AsyncClient) -> list[str]:
    """The proxy URLs a client's mounted transports send through."""
    urls = []
    for transport in client._mounts.values():  # noqa: SLF001
        pool = getattr(transport, "_pool", None)
        proxy_url = getattr(pool, "_proxy_url", None)
        if proxy_url is not None:
            urls.append(f"{proxy_url.scheme.decode()}://{proxy_url.host.decode()}:{proxy_url.port}")
    return urls


@pytest.mark.parametrize("variable", ["HTTPS_PROXY", "https_proxy", "ALL_PROXY"])
async def test_a_proxy_that_applies_carries_the_request_unpinned(
    monkeypatch: pytest.MonkeyPatch, network: RecordingBackend, variable: str
) -> None:
    """Air-gapped installs reach the host only through the proxy."""
    monkeypatch.setenv(variable, PROXY)
    monkeypatch.setenv("NO_PROXY", "localhost,.internal.example")
    asked = _resolver(monkeypatch, ["127.0.0.1"])
    adapter = adapter_for(_credential(pinned_address=PUBLIC))
    client = await adapter._open_client()  # noqa: SLF001
    try:
        assert not isinstance(client._transport, PinnedTransport)  # noqa: SLF001
        assert _proxied(client) == [PROXY]
        assert client.trust_env is False
    finally:
        await client.aclose()
    # The proxy resolves the name; the backend does not, and dials nothing.
    assert asked == []
    assert network.dialled == []


@pytest.mark.parametrize(
    "no_proxy", ["gitlab.example.com", ".example.com", "example.com", "*", "gitlab.example.com:443"]
)
async def test_a_host_in_no_proxy_is_pinned(
    monkeypatch: pytest.MonkeyPatch, network: RecordingBackend, no_proxy: str
) -> None:
    monkeypatch.setenv("HTTPS_PROXY", PROXY)
    monkeypatch.setenv("NO_PROXY", no_proxy)
    asked = _resolver(monkeypatch, [PUBLIC, "127.0.0.1"])
    async with adapter_for(_credential()) as adapter:
        await adapter.get_token_user()
    assert asked == ["gitlab.example.com"]
    assert network.dialled == [(PUBLIC, 443)]


async def test_through_a_proxy_the_name_checks_still_run(
    monkeypatch: pytest.MonkeyPatch, network: RecordingBackend
) -> None:
    monkeypatch.setenv("HTTPS_PROXY", PROXY)
    for base in ("https://169.254.169.254/api/v4", "https://metadata.google.internal/api/v4"):
        with pytest.raises(VcsHostNotAllowed):
            await adapter_for(_credential(api_base_url=base)).get_token_user()
    assert network.dialled == []


def test_which_environment_proxy_applies(monkeypatch: pytest.MonkeyPatch) -> None:
    assert environment_proxy_for("https://gitlab.example.com/api/v4") is None
    monkeypatch.setenv("HTTP_PROXY", "http://plain.example:80")
    # An http proxy does not carry an https request.
    assert environment_proxy_for("https://gitlab.example.com/api/v4") is None
    assert environment_proxy_for("http://gitlab.example.com/api/v4") == "http://plain.example:80"
    monkeypatch.setenv("ALL_PROXY", "http://all.example:1080")
    assert environment_proxy_for("https://gitlab.example.com/api/v4") == "http://all.example:1080"
    monkeypatch.setenv("HTTPS_PROXY", PROXY)
    assert environment_proxy_for("https://gitlab.example.com/api/v4") == PROXY
    monkeypatch.setenv("NO_PROXY", "corp.example")
    assert environment_proxy_for("https://gitlab.corp.example:8443/api/v4") is None
    assert environment_proxy_for("https://gitlab.example.com/api/v4") == PROXY
    assert environment_proxy_for("no-host") is None


async def test_the_service_screen_follows_the_same_decision(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from services.vcs_connection_service import VcsConnectionError, _screen

    asked = _resolver(monkeypatch, [PUBLIC])
    monkeypatch.setenv("HTTPS_PROXY", PROXY)
    assert await _screen("https://gitlab.example.com/api/v4") is None
    assert asked == []
    with pytest.raises(VcsConnectionError):
        await _screen("https://localhost/api/v4")
    monkeypatch.setenv("NO_PROXY", "gitlab.example.com")
    assert await _screen("https://gitlab.example.com/api/v4") == PUBLIC
    assert asked == ["gitlab.example.com"]
