# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The connection test: what it sends, where, and what it makes of the answer.

The service is a server of this test on the loopback address, which the real
screening refuses; the test of that is the last one."""

from __future__ import annotations

import gzip
import json
import ssl
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import select
from structlog.testing import capture_logs

from core.db import sync_session_scope
from models.auth import AuditLog
from models.source_match_registration import SourceMatchRegistration
from services import source_match_probe as probe
from services.source_match_access import SourceMatchConflict, SourceMatchForbidden
from services.source_match_registration import SourceMatchAdminNotFound, live_registration
from tests._db_required import migrate_to_head
from tests._source_match_settings import (
    People,
    one_registration,  # noqa: F401 - a fixture
    register,
)

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("one_registration")]

KEY = "top-secret-key-0123456789"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


class Service:
    def __init__(self) -> None:
        self.asked: list[tuple[str, dict[str, str], str]] = []
        self.status, self.body = 200, json.dumps({probe.FILE_NAME: [{"id": "none"}]}).encode()
        self.headers: dict[str, str] = {}
        self.wait = 0.0
        service = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                given = {name.lower(): value for name, value in self.headers.items()}
                service.asked.append((self.path, given, body))
                time.sleep(service.wait)
                self.send_response(service.status)
                for name, value in service.headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(service.body)))
                self.end_headers()
                self.wfile.write(service.body)

            do_GET = do_POST

            def log_message(self, *_: Any) -> None: ...

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://match.example.com:{self.port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch) -> Iterator[Service]:
    monkeypatch.setenv("APP_ENV", "dev")
    for name in ("HTTP_PROXY", "http_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(probe, "screen_code_host", lambda *_, **__: "127.0.0.1")
    service = Service()
    yield service
    service.close()


async def test_it_sends_one_made_up_file_and_the_key(service: Service) -> None:
    assert await probe.ask_service(service.url, KEY) == probe.ProbeResult("ok", 200)
    ((path, headers, body),) = service.asked
    assert path == "/scan/direct"
    assert (headers["x-session"], headers["x-api-key"]) == (KEY, KEY)
    assert headers["host"] == f"match.example.com:{service.port}"
    assert 'name="file"' in body and 'name="format"' in body
    assert body.count("file=") == 1
    assert probe.FINGERPRINT.strip() in body


async def test_a_service_without_a_key_gets_no_key_header(service: Service) -> None:
    assert (await probe.ask_service(service.url, None)).outcome == "ok"
    assert not {"x-session", "x-api-key"} & set(service.asked[0][1])


@pytest.mark.parametrize(
    ("status", "body", "outcome"),
    [
        (401, b"no", "key_refused"),
        (403, b"no", "key_refused"),
        (410, b"the service has ended", "unexpected_answer"),
        (500, b"", "unexpected_answer"),
        (200, b"<html>a proxy's page</html>", "unexpected_answer"),
        (200, b'{"error": "quota used up"}', "unexpected_answer"),
        (200, b"[]", "unexpected_answer"),
        (200, b"[" * 100_000, "unexpected_answer"),
        (200, b" " * (probe.MAX_ANSWER_BYTES + 1), "unexpected_answer"),
    ],
)
async def test_what_an_answer_means(
    service: Service, status: int, body: bytes, outcome: Any
) -> None:
    service.status, service.body = status, body
    assert await probe.ask_service(service.url, KEY) == probe.ProbeResult(outcome, status)


@pytest.mark.parametrize("coding", ["gzip", "br", "GZIP, identity"])
async def test_a_compressed_answer_is_not_unpacked(
    service: Service, monkeypatch: pytest.MonkeyPatch, coding: str
) -> None:
    service.body = gzip.compress(service.body)
    service.headers = {"Content-Encoding": coding}
    monkeypatch.setattr(
        httpx.Response, "aiter_raw", lambda *_, **__: pytest.fail("the answer was read")
    )
    assert await probe.ask_service(service.url, KEY) == probe.ProbeResult("unexpected_answer", 200)
    assert service.asked[0][1]["accept-encoding"] == "identity"
    service.status = 401
    assert (await probe.ask_service(service.url, KEY)).outcome == "key_refused"


async def test_an_answer_that_says_it_is_not_compressed_is_read(service: Service) -> None:
    service.headers = {"Content-Encoding": "Identity"}
    assert (await probe.ask_service(service.url, KEY)).outcome == "ok"


async def test_a_larger_answer_is_not_read_to_the_end(service: Service) -> None:
    service.body += b" " * probe.MAX_ANSWER_BYTES
    assert await probe.ask_service(service.url, KEY) == probe.ProbeResult("unexpected_answer", 200)


async def test_a_proxy_is_not_asked_for_an_address_that_is_refused(
    service: Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    proxy = f"http://127.0.0.1:{service.port}"
    monkeypatch.setattr(probe, "match_proxy", lambda _: proxy)
    for host in ("metadata.google.internal", "localhost", "169.254.169.254"):
        assert await probe.ask_service(f"http://{host}", KEY) == probe.ProbeResult(
            "address_refused"
        )
    assert service.asked == []
    # The proxy looks the name up; this process does not have to know it.
    assert (await probe.ask_service("http://only.the-proxy.example", KEY)).outcome == "ok"
    assert service.asked[0][0] == "http://only.the-proxy.example/scan/direct"


async def test_a_redirect_is_not_followed(service: Service) -> None:
    other = Service()
    try:
        service.status = 307
        service.headers = {"Location": f"http://match.example.com:{other.port}/scan/direct"}
        assert await probe.ask_service(service.url, KEY) == probe.ProbeResult("redirected", 307)
        assert (len(service.asked), other.asked) == (1, [])
    finally:
        other.close()


async def test_a_service_that_does_not_answer(
    service: Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(probe, "PROBE_SECONDS", 0.3)
    service.wait = 1.0
    assert await probe.ask_service(service.url, KEY) == probe.ProbeResult("timed_out")
    # Nobody listens at the discard port.
    gone = await probe.ask_service("http://match.example.com:9", KEY)
    assert gone == probe.ProbeResult("unreachable")


async def test_a_certificate_that_is_not_trusted(service: Service, tmp_path: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "match.example.com")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("match.example.com")]), False)
        .sign(key, hashes.SHA256())
    )
    pem = tmp_path / "server.pem"
    pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + certificate.public_bytes(serialization.Encoding.PEM)
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    service.server.socket = context.wrap_socket(service.server.socket, server_side=True)
    url = service.url.replace("http:", "https:")
    assert await probe.ask_service(url, KEY) == probe.ProbeResult("certificate_error")
    assert service.asked == []


async def test_it_asks_the_registered_address_with_its_key(
    db_factory: Any, service: Service
) -> None:
    async with db_factory() as session:
        admin = await (await People.make(session)).actor("super_admin")
        with pytest.raises(SourceMatchConflict) as refused:
            await probe.try_registration(session, admin)
        assert refused.value.reason == "not_registered"
        row_id = (await register(session, admin, service.url, api_key=KEY, enabled=False)).id
        with capture_logs() as logs:
            assert (await probe.try_registration(session, admin)).outcome == "ok"
        assert service.asked[0][1]["x-api-key"] == KEY
        assert [entry["outcome"] for entry in logs if "outcome" in entry] == ["ok"]
        assert KEY not in str(logs) and "match.example.com" not in str(logs)
        service.status = 401
        await probe.try_registration(session, admin)
        # Read by somebody else: it was committed.
        assert _tests_of(row_id) == [
            (admin.id, {"generation": 1, "outcome": "ok"}),
            (admin.id, {"generation": 1, "outcome": "key_refused"}),
        ]
        # A stored key that this deployment cannot read any more.
        with sync_session_scope() as other:
            row = other.query(SourceMatchRegistration).one()
            row.api_key_encrypted = "not-a-token"
            other.commit()
        with pytest.raises(SourceMatchConflict) as refused:
            await probe.try_registration(session, admin)
        assert refused.value.reason == "key_unreadable"
        assert len(service.asked) == 2
        assert len(_tests_of(row_id)) == 2, "nothing was asked"


def _tests_of(row_id: uuid.UUID) -> list[tuple[uuid.UUID | None, Any]]:
    with sync_session_scope() as session:
        rows = session.execute(
            select(AuditLog.actor_user_id, AuditLog.diff)
            .where(
                AuditLog.action == "source_match.connection_tested",
                AuditLog.target_table == "source_match_registrations",
                AuditLog.target_id == str(row_id),
            )
            .order_by(AuditLog.created_at)
        )
        return [(actor, diff) for actor, diff in rows]


async def test_no_transaction_is_open_while_the_service_takes_its_time(
    db_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    open_then = []

    async def ask(*_: Any) -> probe.ProbeResult:
        open_then.append(session.in_transaction())
        return probe.ProbeResult("ok", 200)

    monkeypatch.setattr(probe, "ask_service", ask)
    async with db_factory() as session:
        admin = await (await People.make(session)).actor("super_admin")
        await register(session, admin, "https://match.example.com")
        await probe.try_registration(session, admin)
    assert open_then == [False]


async def test_nobody_else_and_no_demo_asks(
    db_factory: Any, service: Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with db_factory() as session:
        people = await People.make(session)
        admin, other = await people.actor("super_admin"), await people.actor("group_admin")
        await register(session, admin, service.url)
        with pytest.raises(SourceMatchAdminNotFound):
            await probe.try_registration(session, other)
        monkeypatch.setenv("DEMO_READ_ONLY", "true")
        with pytest.raises(SourceMatchForbidden):
            await probe.try_registration(session, admin)
    assert service.asked == []


async def test_a_key_in_a_kubernetes_secret_cannot_be_tried(
    db_factory: Any, service: Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SCAN_ENGINE_BACKEND", "kubernetes")
    async with db_factory() as session:
        admin = await (await People.make(session)).actor("super_admin")
        await register(session, admin, service.url, secret_name="match", secret_has_key=True)
        assert (await live_registration(session)) is not None
        with pytest.raises(SourceMatchConflict) as refused:
            await probe.try_registration(session, admin)
        assert refused.value.reason == "kubernetes_secret"


@pytest.mark.parametrize(
    ("url", "outcome"),
    [
        ("https://bad.example.com", "address_refused"),
        ("https://user:pass@match.example.com", "address_refused"),
        ("https://unknown.example.com", "name_not_found"),
    ],
)
async def test_the_address_is_screened_each_time(url: str, outcome: Any) -> None:
    assert await probe.ask_service(url, KEY) == probe.ProbeResult(outcome)
