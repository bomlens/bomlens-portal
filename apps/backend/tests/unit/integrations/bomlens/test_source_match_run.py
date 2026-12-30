# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The source match of a run (``integrations/bomlens/source_match.py``).

The package's orchestrator runs for real; only the containers are played.
"""

from __future__ import annotations

import http.server
import json
import logging
import re
import socket
import threading
import time
import uuid
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from bomlens_runner import SecretRef
from celery.exceptions import SoftTimeLimitExceeded

from core.logging import configure_logging
from core.url_guard import CodeHostValidationError, screen_code_host
from integrations.bomlens import engine, source_match
from integrations.bomlens.source_match import (
    KEY_ENV,
    NO_UPDATE_CHECKS,
    SWITCHES,
    URL_ENV,
    MatchAddressRefused,
    MatchNotSetUp,
    MatchServiceUnreachable,
    MatchTarget,
    SourceMatchRun,
    check_service,
    match_origin,
    match_proxy,
)
from tasks.stage1_license_names import restore_listed_names
from tests._bomlens_engine import (
    Behaviour,
    FakeBackend,
    captured_images,
    install_backend,
    plan_as_published,
    write_result,
)

URL = "https://match.internal.example:8443"
KEY = "k3y-of-the-match-service"
PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
PROXIES = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY")


@pytest.fixture(autouse=True)
def _engine_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in PROXIES:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.setenv("APP_ENV", "production")
    root = tmp_path / "ws"
    root.mkdir()
    (tmp_path / "trivy" / "db").mkdir(parents=True)
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(root))
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(tmp_path / "trivy"))
    monkeypatch.setenv("SCAN_DOCKER_VOLUME_STRATEGY", "bind")
    monkeypatch.setenv("SCAN_BOMLENS_IMAGE", captured_images())
    monkeypatch.setenv("SCAN_BOMLENS_NETWORK", "bomlens-egress")


def _match(**changes: Any) -> SourceMatchRun:
    target = MatchTarget(**{"generation": 7, "url": URL, "read_key": lambda: KEY, **changes})
    return SourceMatchRun(
        target=target, refusal=lambda _proxies: None, seconds_left=lambda: 100_000.0
    )


def _backend(*stage2: Behaviour) -> FakeBackend:
    return (
        FakeBackend()
        .behave("plan", Behaviour(effect=plan_as_published()))
        .behave("stage2", *(stage2 or (Behaviour(effect=write_result("source-ok")),)))
    )


def _scan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    backend: FakeBackend,
    match: SourceMatchRun | None,
    scan_uuid: uuid.UUID | None = None,
    **options: Any,
) -> dict[str, Any]:
    install_backend(monkeypatch, backend)
    records: list[Any] = []
    folder = tmp_path / "ws" / uuid.uuid4().hex
    source = folder / "source"
    source.mkdir(parents=True)
    (source / "package.json").write_text("{}")
    engine.run_source(
        scan_uuid=scan_uuid or uuid.uuid4(),
        scan_dir=folder,
        source=source,
        project="demo",
        version="1.0.0",
        fetch_license=False,
        deep_license=False,
        include_non_shipped=False,
        withhold_login=lambda: None,
        on_finish=records.append,
        match=match,
        **options,
    )
    (record,) = records
    return dict(record.metadata)


# -- the address ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("given", "origin"),
    [
        (URL, URL),
        ("https://Match.Example./", "https://match.example"),
        ("https://match.example:443/scan/direct", "https://match.example"),
        (" https://match.example/scan/direct/ ", "https://match.example"),
        ("https://[2001:DB8::1]:8443", "https://[2001:db8::1]:8443"),
        ("https://b\u00fccher.example", "https://xn--bcher-kva.example"),
    ],
)
def test_an_address_is_a_scheme_a_host_and_a_port(given: str, origin: str) -> None:
    assert match_origin(given) == origin


@pytest.mark.parametrize(
    "given",
    [
        "",
        "match.example",
        "http://match.example",
        "ftp://match.example",
        "https://user:s3cret@match.example",
        "https://@match.example",
        "https://match.example/other/path",
        "https://match.example/?key=s3cret",
        "https://match.example?",
        "https://match.example#x",
        "https://match.example\n.evil.example",
        "https://match.example\\@evil.example",
        "https://match.example:99999",
        "https://",
        "https://[::1",
        "https://" + "a" * 1100,
    ],
)
def test_any_other_address_is_refused_without_quoting_it(given: str) -> None:
    with pytest.raises(MatchAddressRefused) as caught:
        match_origin(given)
    assert "s3cret" not in str(caught.value) and "match.example" not in str(caught.value)
    assert caught.value.__cause__ is None


def test_plain_http_is_for_development(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "dev")
    assert match_origin("http://match.example:8080") == "http://match.example:8080"
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(MatchAddressRefused):
        match_origin("http://match.example:8080")


# -- the check before the match --------------------------------------------------


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch) -> Iterator[SimpleNamespace]:
    """A service on this machine, which the screen would refuse."""
    seen: list[tuple[str, str, dict[str, str]]] = []
    answer = SimpleNamespace(status=405, wait=0.0)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            seen.append((self.command, self.path, dict(self.headers)))
            time.sleep(answer.wait)
            self.send_response(answer.status)
            if 300 <= answer.status < 400:
                self.send_header("Location", "/moved")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_args: Any) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("APP_ENV", "dev")
    monkeypatch.setattr(source_match, "screen_code_host", lambda host, *, what: "127.0.0.1")
    url = f"http://match.example:{server.server_port}"
    yield SimpleNamespace(url=url, seen=seen, answer=answer)
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("status", [200, 400, 401, 404, 405, 410, 500])
def test_any_answer_of_the_service_itself_passes(service: SimpleNamespace, status: int) -> None:
    service.answer.status = status
    check_service(service.url, {})
    ((command, path, headers),) = service.seen
    assert (command, path) == ("GET", "/scan/direct")
    assert headers["Host"].startswith("match.example:")
    assert not {name.lower() for name in headers} & {"x-session", "x-api-key", "authorization"}


@pytest.mark.parametrize("status", [301, 302, 307, 308, 502, 503, 504])
def test_a_redirect_or_a_gateway_error_does_not_pass(
    service: SimpleNamespace, status: int
) -> None:
    service.answer.status = status
    with pytest.raises(MatchServiceUnreachable) as caught:
        check_service(service.url, {})
    assert "match.example" not in str(caught.value)
    assert [path for _, path, _ in service.seen] == ["/scan/direct"]


def test_a_service_that_does_not_answer_is_given_up_in_time(
    service: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(source_match, "CHECK_SECONDS", 0.3)
    service.answer.wait = 2.0
    started = time.monotonic()
    with pytest.raises(MatchServiceUnreachable):
        check_service(service.url, {})
    assert time.monotonic() - started < 1.5


def test_a_name_lookup_that_hangs_is_given_up_in_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(source_match, "CHECK_SECONDS", 0.2)
    monkeypatch.setattr(source_match, "screen_code_host", lambda host, *, what: time.sleep(2))
    started = time.monotonic()
    with pytest.raises(MatchServiceUnreachable, match="in time"):
        check_service(URL, {})
    assert time.monotonic() - started < 1.5


def test_a_closed_port_is_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(source_match, "screen_code_host", lambda host, *, what: "127.0.0.1")
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        with pytest.raises(MatchServiceUnreachable) as caught:
            check_service(f"https://match.example:{taken.getsockname()[1]}", {})
    assert "match.example" not in str(caught.value) and caught.value.__cause__ is None


@pytest.mark.parametrize("host", ["127.0.0.1", "169.254.169.254", "[::1]"])
def test_an_address_that_is_not_allowed_is_never_asked(host: str) -> None:
    with pytest.raises(MatchAddressRefused) as caught:
        check_service(f"https://{host}", {})
    assert host.strip("[]") not in str(caught.value)


LOGIN_PROXY = "http://someone:hunter2@proxy.example:3128"


@pytest.mark.parametrize(
    ("worker", "way"),
    [
        ({"HTTPS_PROXY": "http://proxy.example:3128"}, "by name"),
        ({"HTTPS_PROXY": LOGIN_PROXY}, "by name"),
        ({"https_proxy": "http://proxy.example:3128"}, "by name"),
        ({"HTTPS_PROXY": "http://proxy.example:3128", "NO_PROXY": ".example"}, "by address"),
        ({"HTTP_PROXY": "http://proxy.example:3128"}, "by address"),
        # The engine's containers get neither of these.
        ({"HTTPS_PROXY": "http://127.0.0.1:3128"}, "by address"),
        ({"ALL_PROXY": "http://proxy.example:3128"}, "by address"),
        # One that is not passed does not hide the one that is.
        ({"https_proxy": "http://127.0.0.1:1", "HTTPS_PROXY": LOGIN_PROXY}, "by name"),
        ({"HTTPS_PROXY": "http://127.0.0.1:1", "ALL_PROXY": LOGIN_PROXY}, "by address"),
    ],
)
def test_the_check_goes_the_way_the_engine_will(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, worker: dict[str, str], way: str
) -> None:
    """The one before a match, and the one when the address is entered."""
    used: list[str] = []

    def screen(name: str) -> Any:
        def stop(host: str, *, what: str) -> str:
            used.append(name)
            raise CodeHostValidationError("stop here")

        return stop

    monkeypatch.setattr(source_match, "screen_code_host_name", screen("by name"))
    monkeypatch.setattr(source_match, "screen_code_host", screen("by address"))
    for name, value in worker.items():
        monkeypatch.setenv(name, value)
    match = _match(url="https://match.example")
    refused: list[str] = []

    def refusal(proxies: Any) -> str:
        with pytest.raises(MatchAddressRefused):
            check_service("https://match.example", proxies)
        refused.append("yes")
        return "precheck_failed"

    match.refusal = refusal
    _scan(monkeypatch, tmp_path, _backend(), match)
    assert (used, refused) == ([way], ["yes"])
    assert (match_proxy("https://match.example") is not None) is (way == "by name")
    assert "hunter2" not in repr(match)


def test_the_check_logs_no_address(
    service: SimpleNamespace, caplog: pytest.LogCaptureFixture, capfd: pytest.CaptureFixture[str]
) -> None:
    configure_logging("INFO")
    caplog.set_level(logging.INFO)
    check_service(service.url, {})
    service.answer.status = 503
    with pytest.raises(MatchServiceUnreachable):
        check_service(service.url, {})
    assert len(service.seen) == 2
    text = caplog.text + "".join(capfd.readouterr())
    assert "match.example" not in text and "127.0.0.1" not in text


def test_an_address_too_long_to_store_is_refused() -> None:
    # The longest name there is fits, and does not with its port.
    host = ".".join(["a" * 63] * 3 + ["b" * 61])
    assert len(host) == 253
    assert MatchTarget(1, f"https://{host}").host == host
    with pytest.raises(MatchAddressRefused):
        match_origin(f"https://{host}:8443")


# -- a scan without a match ------------------------------------------------------

#: ``repr`` of the policy before source matching existed, made with the code of
#: main 33f06485b and these settings.
POLICY_BEFORE = (Path(__file__).parents[3] / "fixtures" / "source-match" / "policy-no-match.txt")


def test_the_policy_without_a_match_is_the_one_from_before(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SCAN_DOCKER_VOLUME_STRATEGY", "named")
    monkeypatch.setenv("SCAN_WORKSPACE_VOLUME", "workspace")
    monkeypatch.setenv("SCAN_WORKSPACE_MOUNT", "/ws")
    monkeypatch.setenv("SCAN_TRIVY_CACHE_VOLUME", "trivy")
    monkeypatch.setenv("SCAN_BOMLENS_IMAGE", "registry.example/bomlens:1@sha256:" + "a" * 64)
    monkeypatch.setenv("HTTPS_PROXY", "http://u:p@proxy.example:3128")
    # Nothing here may make a difference.
    monkeypatch.setenv("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
    monkeypatch.setenv(URL_ENV, URL)
    monkeypatch.setenv(KEY_ENV, KEY)
    monkeypatch.delenv("SCAN_BOMLENS_NETWORK")
    policy, options = engine.build_policy(
        deep_license=False, include_non_shipped=False, registry_settings=True
    )
    found = re.sub(r" at 0x[0-9a-f]+", "", f"{policy!r}\n{options!r}\n")
    found = re.sub(r"[ug]id=\d+", "", found)
    assert found == re.sub(r"[ug]id=\d+", "", POLICY_BEFORE.read_text(encoding="utf-8"))
    # Not in its ``repr``.
    assert policy.log_mask_values == ()


def test_a_scan_without_a_match_asks_nobody(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def never(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("a scan without a match must not get here")

    monkeypatch.setattr(socket, "getaddrinfo", never)
    monkeypatch.setattr(socket.socket, "connect", never)
    for name in ("match_origin", "check_service", "copy_ca", "SourceMatchRun"):
        monkeypatch.setattr(source_match, name, never)
    monkeypatch.setattr("services.source_match_pause._client", never)
    monkeypatch.setenv("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
    metadata = _scan(monkeypatch, tmp_path, _backend(), None)
    assert "source_match" not in metadata


# -- a scan with one ---------------------------------------------------------------


def _specs(backend: FakeBackend) -> dict[str, Any]:
    return {run.label: run.spec for run in backend.runs}


def test_only_stage_2_gets_the_match_and_the_network(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    ca = tmp_path / "ca.pem"
    ca.write_text(PEM)
    monkeypatch.setenv("SSL_CERT_FILE", str(ca))
    monkeypatch.setenv("HTTPS_PROXY", "http://u:p@proxy.example:3128")
    scan_uuid = uuid.uuid4()
    plain, matched = _backend(), _backend()
    _scan(monkeypatch, tmp_path, plain, None, scan_uuid)
    match = _match()
    metadata = _scan(monkeypatch, tmp_path, matched, match, scan_uuid)
    before, after = _specs(plain), _specs(matched)

    # The scan's folder has a random name; everything else must be the same.
    def bare(spec: Any) -> Any:
        mounts = tuple((m.target, m.volume, m.read_only) for m in spec.mounts)
        return replace(spec, name="", scratch_subpath="", mounts=mounts, labels={})

    for label in before.keys() - {"stage2"}:
        assert bare(before[label]) == bare(after[label]), label
    old, new = before["stage2"], after["stage2"]
    assert (old.network, new.network) == ("none", "egress")
    added = {k: v for k, v in new.env.items() if old.env.get(k) != v}
    assert added == {
        "IDENTIFY_VENDORED": "true",
        "BOMLENS_KEEP_MATCHES": "true",
        "COCOAPODS_CDN_URL": "https://127.0.0.1:1",
        "SYFT_CHECK_FOR_APP_UPDATE": "false",
        "TRIVY_SKIP_VERSION_CHECK": "true",
        URL_ENV: SecretRef("source-match", URL_ENV),
        KEY_ENV: SecretRef("source-match", KEY_ENV),
        "HTTPS_PROXY": SecretRef("worker-env", "HTTPS_PROXY"),
        "BOMLENS_EXTRA_CA_CERTS": "/bomlens-ca/extra.pem",
    }
    assert old.env.keys() <= new.env.keys()
    assert "SCANOSS_SNIPPETS" not in new.env
    assert {m.target for m in new.mounts} - {m.target for m in old.mounts} == {
        "/bomlens-ca/extra.pem"
    }
    assert metadata["source_match"] == {"attempted": True, "reason": None}

    # And without: the same container as a scan that never heard of a match.
    given = replace(new, env={k: v for k, v in new.env.items() if k not in NO_UPDATE_CHECKS})
    assert bare(match.without(given)) == bare(old)


@pytest.mark.parametrize("reason", ["project_disabled", "precheck_failed"])
def test_a_refusal_runs_the_scan_as_one_without_a_match(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, reason: str
) -> None:
    asked_after: list[list[str]] = []
    backend = _backend()
    match = _match()

    def refuse(_proxies: Any) -> str:
        asked_after.append([r.label for r in backend.runs])
        return reason

    match.refusal = refuse
    metadata = _scan(monkeypatch, tmp_path, backend, match)
    (stage2,) = backend.runs_of("stage2")
    assert stage2.spec.network == "none"
    assert not any(isinstance(v, SecretRef) for v in stage2.spec.env.values())
    assert not {*SWITCHES, *NO_UPDATE_CHECKS} & set(stage2.spec.env)
    # Once, and after everything that can take long.
    assert asked_after == [["plan", "stage1"]]
    assert metadata["source_match"] == {"attempted": False, "reason": reason}


def test_neither_address_nor_key_is_in_a_record_or_a_log(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    said = f"POST {URL}/scan/direct to match.internal.example with {KEY}\n".encode()
    lines: list[str] = []
    match = _match()
    metadata = _scan(
        monkeypatch,
        tmp_path,
        _backend(Behaviour(effect=write_result("source-ok"), output=said)),
        match,
        line_sink=lambda _stage: lambda _stream, line: lines.append(line),
    )
    out, err = capfd.readouterr()
    assert any("POST" in line for line in lines)
    for text in (json.dumps(metadata), "\n".join(lines), out, err, repr(match)):
        assert KEY not in text and "match.internal.example" not in text


def test_a_key_that_cannot_be_read_leaves_the_match_out(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    def broken() -> str:
        raise RuntimeError(f"cannot decrypt {KEY}")

    for read_key in (broken, lambda: "", lambda: "two\nlines", lambda: "x" * 5000):
        backend = _backend()
        metadata = _scan(monkeypatch, tmp_path, backend, _match(read_key=read_key))
        assert metadata["source_match"] == {"attempted": False, "reason": "precheck_failed"}
        assert backend.runs_of("stage2")[0].spec.network == "none"
    assert KEY not in "".join(capfd.readouterr())


# -- time --------------------------------------------------------------------------


def _time_left(match: SourceMatchRun, seconds: float) -> SourceMatchRun:
    match.seconds_left = lambda: seconds
    return match


@pytest.mark.parametrize(
    ("seconds_left", "limit"),
    [
        (10_000, 1800),
        (3600, 1500),  # 3600 less a second stage 2 (1800) and 300 to store it
        (1800 + 300 + 70, 70),
        (1800 + 300 + 50, None),
        (0, None),
    ],
)
def test_a_match_gets_the_time_a_second_run_leaves(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, seconds_left: int, limit: int | None
) -> None:
    backend = _backend()
    match = _time_left(_match(), seconds_left)
    metadata = _scan(monkeypatch, tmp_path, backend, match)
    (stage2,) = backend.runs_of("stage2")
    if limit is None:
        assert (stage2.spec.network, stage2.spec.timeout) == ("none", 1800)
        assert metadata["source_match"] == {"attempted": False, "reason": "no_time_left"}
    else:
        assert stage2.spec.network == "egress"
        assert limit - 5 <= stage2.spec.timeout <= limit


def test_what_came_before_the_match_counts_twice(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The second run needs the time of stage 1 again."""
    match = _match()
    clock = [1000.0]
    monkeypatch.setattr(source_match, "time", SimpleNamespace(monotonic=lambda: clock[0]))

    def long(run: Any) -> None:  # noqa: ARG001
        clock[0] += 400

    match.seconds_left = lambda: 3600 - (clock[0] - 1000)
    backend = _backend().behave("stage1", Behaviour(effect=long))
    _scan(monkeypatch, tmp_path, backend, match)
    assert backend.runs_of("stage2")[0].spec.timeout == 3600 - 400 - 400 - 1800 - 300


def test_a_match_that_uses_up_its_time_is_followed_by_one_scan_without_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    backend = _backend(Behaviour(hang=True), Behaviour(effect=write_result("source-ok")))
    metadata = _scan(monkeypatch, tmp_path, backend, _match())
    assert [r.spec.network for r in backend.runs_of("stage2")] == ["egress", "none"]
    assert len(backend.runs_of("stage1")) == 2
    assert metadata["source_match"] == {"attempted": True, "reason": "timed_out"}


def test_the_names_put_back_are_those_of_the_scan_without_the_match(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The second scan runs stage 1 again. Its names are read, not the first ones."""
    listed = "GPL-2.0-only, Apache-2.0"

    def bom(license_: dict[str, str]) -> dict[str, Any]:
        purl = "pkg:npm/a@1"
        component = {"name": "a", "version": "1", "purl": purl, "licenses": [{"license": license_}]}
        return {"bomFormat": "CycloneDX", "components": [component]}

    def stage1(name: str) -> Behaviour:
        def write(run: Any) -> None:
            (run.host("/out") / "demo_1.0.0_bom.json").write_text(
                json.dumps(bom({"name": name}))
            )

        return Behaviour(effect=write)

    backend = _backend(Behaviour(hang=True), Behaviour(effect=write_result("source-ok")))
    backend.behave("stage1", stage1("MIT, GPL-3.0-only"), stage1(listed))
    runs: list[Any] = []
    run_source = engine.run_source
    monkeypatch.setattr(engine, "run_source", lambda **given: runs.append(run_source(**given)))
    metadata = _scan(monkeypatch, tmp_path, backend, _match())
    assert metadata["source_match"] == {"attempted": True, "reason": "timed_out"}

    final = bom({"id": "Apache-2.0"})
    assert restore_listed_names(final, runs[0].stage1_names) == bom({"name": listed})


def test_a_match_that_runs_out_of_memory_is_followed_by_one_scan_without_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    killed = Behaviour(exit_code=137, oom=True)
    backend = _backend(killed, Behaviour(effect=write_result("source-ok")))
    metadata = _scan(monkeypatch, tmp_path, backend, _match())
    assert [r.spec.network for r in backend.runs_of("stage2")] == ["egress", "none"]
    assert metadata["source_match"] == {"attempted": True, "reason": "no_result"}

    for match, runs in ((_match(), 2), (None, 1)):
        backend = _backend(killed)
        with pytest.raises(engine.EngineWroteNoResult):
            _scan(monkeypatch, tmp_path, backend, match)
        assert len(backend.runs_of("stage2")) == runs


@pytest.mark.parametrize(("expected", "started"), [(1440, True), (1441, False)])
def test_a_match_needs_more_time_than_stage_2_takes_without_one(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, expected: int, started: bool
) -> None:
    monkeypatch.setattr(source_match, "time", SimpleNamespace(monotonic=lambda: 0.0))
    match = _time_left(_match(), 3600)  # leaves 1500
    match.expected_seconds = expected
    _scan(monkeypatch, tmp_path, _backend(), match)
    assert (match.attempted, match.reason) == ((True, None) if started else (False, "no_time_left"))


@pytest.mark.parametrize(
    ("limit", "expected", "fair"),
    [
        (600, None, True),
        (599, None, False),
        (600, 300, True),
        (799, 400, False),
        (800, 400, True),
        # All the time stage 2 may take is enough for any project.
        (1800, 1700, True),
        (1799, 1700, False),
    ],
)
def test_which_match_had_time_enough_to_blame_the_service(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    limit: int,
    expected: float | None,
    fair: bool,
) -> None:
    monkeypatch.setattr(source_match, "time", SimpleNamespace(monotonic=lambda: 0.0))
    match = _time_left(_match(), 1800 + 300 + limit)
    match.expected_seconds = expected
    _scan(monkeypatch, tmp_path, _backend(), match)
    assert (match.attempted, match.fair_time) == (True, fair)


def test_the_lower_case_name_of_a_proxy_wins() -> None:
    for names in (("https_proxy", "HTTPS_PROXY"), ("HTTPS_PROXY", "https_proxy")):
        found = source_match._by_scheme({name: name for name in names})
        assert found == {"https": "https_proxy"}


def test_kubernetes_needs_no_network_name() -> None:
    match = _match(secret_name="match-service")
    match.set_up(on_kubernetes=True, has_network=False)
    assert match.problem is None


def test_a_scan_that_times_out_again_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    backend = _backend(Behaviour(hang=True))
    with pytest.raises(engine.EngineWroteNoResult):
        _scan(monkeypatch, tmp_path, backend, _match())
    assert len(backend.runs_of("stage2")) == 2


@pytest.mark.parametrize("matching", [False, True])
def test_only_a_timeout_of_a_match_is_run_again(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, matching: bool
) -> None:
    """Not one of a scan without a match, nor a match that failed another way."""
    backend = _backend(Behaviour(exit_code=1) if matching else Behaviour(hang=True))
    with pytest.raises(engine.EngineWroteNoResult):
        _scan(monkeypatch, tmp_path, backend, _match() if matching else None)
    assert len(backend.runs_of("stage2")) == 1


def test_a_cancelled_scan_is_not_run_again(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cancelled: list[bool] = []

    def stop(run: Any) -> None:  # noqa: ARG001
        cancelled.append(True)

    backend = _backend(Behaviour(hang=True, effect=stop))
    with pytest.raises(engine.EngineScanCancelled):
        _scan(
            monkeypatch, tmp_path, backend, _match(), is_cancelled=lambda: bool(cancelled)
        )
    assert len(backend.runs_of("stage2")) == 1


def test_only_the_container_that_sends_is_stopped_for_the_match(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    asked: list[int] = []
    match = _match()
    backend = _backend(Behaviour(hang=True), Behaviour(effect=write_result("source-ok")))

    def withdrawn() -> str | None:
        asked.append(len(backend.runs))
        return "project_disabled" if len(asked) > 2 else None

    match.withdrawn = withdrawn
    metadata = _scan(monkeypatch, tmp_path, backend, match)
    assert [r.spec.network for r in backend.runs_of("stage2")] == ["egress", "none"]
    # While that one ran, and never again.
    sending = backend.runs.index(backend.runs_of("stage2")[0]) + 1
    assert asked == [sending] * 3
    assert metadata["source_match"] == {"attempted": True, "reason": "project_disabled"}


def test_a_cancelled_scan_ends_its_container_without_asking_the_switch() -> None:
    match = _match()
    match.withdrawn = lambda: pytest.fail("the switch was read")
    assert match.watch(lambda: True)() is True
    assert (match.stopped, match.reason) == (False, None)


@pytest.mark.parametrize("asked", ["scan_ended", "withdrawn"])
@pytest.mark.parametrize("how", ["raises", "never answers"])
def test_a_match_nobody_can_ask_about_is_stopped_in_time(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, asked: str, how: str
) -> None:
    monkeypatch.setattr(source_match, "WATCH_SECONDS", 0.2)
    release = threading.Event()
    match = _match()
    running = threading.Event()

    def ask() -> None:
        if not running.is_set():
            return
        if how == "raises":
            raise RuntimeError("closed")
        release.wait(30)

    setattr(match, asked, ask)
    backend = _backend(
        Behaviour(hang=True, effect=lambda _run: running.set()),
        Behaviour(effect=write_result("source-ok")),
    )
    started = time.monotonic()
    try:
        metadata = _scan(monkeypatch, tmp_path, backend, match)
    finally:
        release.set()
    assert time.monotonic() - started < 15
    assert [r.spec.network for r in backend.runs_of("stage2")] == ["egress", "none"]
    assert metadata["source_match"] == {"attempted": True, "reason": "precheck_failed"}
    assert match.problem == source_match.SWITCH_UNREADABLE


@pytest.mark.parametrize("asked", ["scan_ended", "withdrawn"])
def test_the_time_limit_of_the_task_is_not_taken_for_a_switch_nobody_can_read(
    asked: str,
) -> None:
    """The worker raises it wherever the task is, here while it waits."""
    match = _match()

    def out_of_time() -> None:
        raise SoftTimeLimitExceeded

    setattr(match, asked, out_of_time)
    with pytest.raises(SoftTimeLimitExceeded):
        match.watch(lambda: False)()
    assert (match.stopped, match.reason, match.problem) == (False, None, None)


def test_the_time_limit_of_the_task_ends_a_scan_that_sets_its_match_up(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def out_of_time() -> str:
        raise SoftTimeLimitExceeded

    backend = _backend()
    with pytest.raises(SoftTimeLimitExceeded):
        _scan(monkeypatch, tmp_path, backend, _match(read_key=out_of_time))
    assert backend.runs == []


def test_a_scan_cancelled_when_its_match_was_stopped_is_not_run_again(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    match = _match()
    match.withdrawn = lambda: "project_disabled" if backend.runs_of("stage2") else None
    backend = _backend(Behaviour(hang=True))
    with pytest.raises(engine.EngineScanCancelled):
        _scan(monkeypatch, tmp_path, backend, match, is_cancelled=lambda: match.stopped)
    assert len(backend.runs_of("stage2")) == 1


def test_a_container_that_cannot_start_with_the_match_starts_without(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    backend = _backend(Behaviour(fail_start=True), Behaviour(effect=write_result("source-ok")))
    metadata = _scan(monkeypatch, tmp_path, backend, _match())
    assert [r.spec.network for r in backend.runs_of("stage2")] == ["egress", "none"]
    assert len(backend.runs_of("stage1")) == 1
    assert metadata["source_match"] == {"attempted": True, "reason": "no_result"}


# -- where the values come from ------------------------------------------------------


def test_docker_reads_the_values_of_this_scan_and_the_workers_for_the_rest() -> None:
    match = _match()
    match.set_up(on_kubernetes=False, has_network=True)
    resolve = match.resolver(lambda ref: f"worker:{ref.key}")
    assert resolve(SecretRef("source-match", URL_ENV)) == URL
    assert resolve(SecretRef("source-match", KEY_ENV)) == KEY
    assert resolve(SecretRef("worker-env", "HTTPS_PROXY")) == "worker:HTTPS_PROXY"
    with pytest.raises(engine.BomLensEngineError):
        resolve(SecretRef("source-match", "OTHER"))


def test_a_service_without_a_key_gets_none() -> None:
    match = _match(read_key=None)
    match.set_up(on_kubernetes=False, has_network=True)
    assert KEY_ENV not in match.env({})


@pytest.mark.parametrize("has_key", [False, True])
def test_kubernetes_gets_names_and_nothing_is_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, has_key: bool
) -> None:
    monkeypatch.setenv("SCAN_ENGINE_BACKEND", "kubernetes")
    monkeypatch.setenv("SCAN_ENGINE_K8S_NAMESPACE", "portal")
    monkeypatch.setenv("SCAN_ENGINE_K8S_WORKSPACE_CLAIM", "workspace")
    monkeypatch.setenv("SCAN_ENGINE_K8S_TRIVY_CLAIM", "trivy")
    match = _match(secret_name="match-service", secret_has_key=has_key, read_key=pytest.fail)
    match.set_up(on_kubernetes=True, has_network=True)
    policy, _ = engine.build_policy(
        deep_license=False, include_non_shipped=False, registry_settings=True, match=match
    )
    refs = {v for v in policy.stage2_env.values() if isinstance(v, SecretRef)}
    names = (URL_ENV, KEY_ENV) if has_key else (URL_ENV,)
    assert refs == {SecretRef("match-service", name) for name in names}
    assert policy.stage2_network
    assert set(policy.log_mask_values) >= {URL, "match.internal.example"}


@pytest.mark.parametrize(
    ("changes", "on_kubernetes", "has_network"),
    [
        ({}, True, True),
        ({"secret_name": "match-service"}, False, True),
        ({"secret_name": "Not_A_Name"}, True, True),
        ({}, False, False),
    ],
)
def test_a_registration_that_does_not_fit_the_engine_is_refused(
    changes: dict[str, Any], on_kubernetes: bool, has_network: bool
) -> None:
    with pytest.raises(MatchNotSetUp) as caught:
        _match(**changes).set_up(on_kubernetes=on_kubernetes, has_network=has_network)
    assert KEY not in str(caught.value) and "Not_A_Name" not in str(caught.value)


def test_the_ca_bundle_is_copied_when_it_is_one(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    source = tmp_path / "ca.pem"
    assert source_match.copy_ca(tmp_path) is None
    monkeypatch.setenv("SSL_CERT_FILE", str(source))
    assert source_match.copy_ca(tmp_path) is None
    source.write_text("not a certificate")
    assert source_match.copy_ca(tmp_path) is None
    source.write_text(PEM)
    source.chmod(0o600)
    (tmp_path / "scan").mkdir()
    # A link left there is replaced, not written through.
    (tmp_path / "scan" / "bomlens-ca.pem").symlink_to(tmp_path / "victim")
    copy = source_match.copy_ca(tmp_path / "scan")
    assert copy is not None and copy.read_text() == PEM
    assert (copy.stat().st_mode & 0o777, copy.is_symlink()) == (0o644, False)
    assert not (tmp_path / "victim").exists()


def test_the_screen_says_what_kind_of_host_it_refused() -> None:
    for name, what in (("code host", {}), ("match service", {"what": "match service"})):
        with pytest.raises(CodeHostValidationError, match=f"^{name} is missing"):
            screen_code_host("", **what)
        with pytest.raises(CodeHostValidationError, match=f"^{name} "):
            screen_code_host("127.0.0.1", **what)
