# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Package registry addresses handed to the engine's stage 1
(``integrations/bomlens/registry_env.py`` and its use in ``engine.py``).

The runner package installed here is the pinned one, so the checks against it
fail when a bump drops a name or starts refusing a value BomLens Portal accepts.
"""

from __future__ import annotations

import json
import os
import re
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import bomlens_runner as package
import pytest
import structlog
import yaml
from bomlens_runner.plan import REGISTRY_ENV_NAMES, is_registry_env
from bomlens_runner.policy import PolicyError, _check_env

from integrations.bomlens import engine, registry_env
from integrations.bomlens.registry_env import ENGINE_REGISTRY_ENV, NOT_PASSED

REPO_ROOT = Path(__file__).resolve().parents[6]
GUIDES = [
    REPO_ROOT / "docs-site/docs/admin-guide/dynamic-scan-executor.md",
    REPO_ROOT
    / "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/admin-guide"
    / "dynamic-scan-executor.md",
]

TOKEN = "tok3nInThePath"
ADDRESS = f"https://nexus.example.com:8443/{TOKEN}/simple"
ADDRESS_NAMES = sorted(n for n, form in ENGINE_REGISTRY_ENV.items() if form == "address")
CARGO_INDEX = "CARGO_REGISTRIES_CORP_INDEX"
CARGO_PROTOCOL = "CARGO_REGISTRIES_CORP_PROTOCOL"

GOOD = {
    **dict.fromkeys(ADDRESS_NAMES, ADDRESS),
    "CARGO_REGISTRY_DEFAULT": "corp",
    CARGO_INDEX: "sparse+https://nexus.example.com/cargo/",
    CARGO_PROTOCOL: "sparse",
    "GOPRIVATE": "*.corp.example,git.example.com/team",
    "GONOSUMDB": "*.corp.example",
    "GONOPROXY": "*",
}


@pytest.fixture(autouse=True)
def _worker_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in list(os.environ):
        if (
            is_registry_env(name)
            or name in NOT_PASSED
            or name.startswith("SCAN_BOMLENS_")
            or name.lower() in ("http_proxy", "https_proxy", "no_proxy", "goproxy", "gosumdb")
        ):
            monkeypatch.delenv(name)
    monkeypatch.setenv("SCAN_ENGINE_BACKEND", "docker")
    monkeypatch.setenv("SCAN_DOCKER_VOLUME_STRATEGY", "named")
    monkeypatch.setenv("SCAN_WORKSPACE_VOLUME", "trustedoss_workspace")
    monkeypatch.setenv("SCAN_WORKSPACE_MOUNT", str(tmp_path))
    monkeypatch.setenv("SCAN_TRIVY_CACHE_VOLUME", "trustedoss_trivy")


def _source_policy() -> Any:
    policy, _ = engine.build_policy(
        deep_license=False, include_non_shipped=False, registry_settings=True
    )
    return policy


def _run_source(tmp_path: Path, **overrides: Any) -> engine.EngineRun:
    args: dict[str, Any] = {
        "scan_uuid": uuid.uuid4(),
        "scan_dir": tmp_path,
        "source": tmp_path / "src",
        "project": "p",
        "version": "1",
        "fetch_license": False,
        "deep_license": False,
        "include_non_shipped": False,
        "withhold_login": lambda: None,
    }
    return engine.run_source(**{**args, **overrides})


def _result() -> Any:
    return SimpleNamespace(
        output_dir=Path("/x/out"),
        manifest=SimpleNamespace(run_status="succeeded"),
        plan_status="ok",
        plan_reason=None,
        detected_ecosystem="python",
        source_restored=None,
    )


# --------------------------------------------------------------------------
# The names
# --------------------------------------------------------------------------


@pytest.mark.parametrize("name", [*sorted(ENGINE_REGISTRY_ENV), CARGO_INDEX, CARGO_PROTOCOL])
def test_the_pinned_runner_takes_every_name_and_it_reaches_stage_1(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert is_registry_env(name)
    monkeypatch.setenv(name, GOOD[name])
    assert _source_policy().stage1_env[name] == GOOD[name]


def test_every_name_the_runner_takes_was_looked_at() -> None:
    """A bump that adds a name fails here until it is listed on one side."""
    decided = set(ENGINE_REGISTRY_ENV) | set(NOT_PASSED) | {"GITHUB_API_URL"}
    assert REGISTRY_ENV_NAMES <= decided, sorted(REGISTRY_ENV_NAMES - decided)


def test_a_name_the_runner_does_not_take_stops_the_scan_before_a_container(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        registry_env, "ENGINE_REGISTRY_ENV", {**ENGINE_REGISTRY_ENV, "NOT_A_NAME": "address"}
    )
    monkeypatch.setenv("NOT_A_NAME", ADDRESS)
    monkeypatch.setattr(engine, "run_source_scan", lambda *a, **k: pytest.fail("started"))
    with pytest.raises(engine.BomLensEngineError, match="NOT_A_NAME") as caught:
        _run_source(tmp_path)
    assert TOKEN not in str(caught.value)


def test_unset_and_empty_names_change_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    before = dict(_source_policy().stage1_env)
    for name in (*ENGINE_REGISTRY_ENV, *NOT_PASSED, CARGO_INDEX, "GOSUMDB"):
        monkeypatch.setenv(name, "")
    with structlog.testing.capture_logs() as logs:
        assert dict(_source_policy().stage1_env) == before
    assert not [e for e in logs if e["event"].startswith("bomlens_registry_env")]


@pytest.mark.parametrize("name", [*NOT_PASSED, "CARGO_REGISTRIES_CORP_TOKEN"])
def test_a_name_that_is_not_passed_only_warns_and_keeps_its_value_out(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(name, f"https://u:p@{TOKEN}.example")
    with structlog.testing.capture_logs() as logs:
        policy = _source_policy()
    assert name not in policy.stage1_env
    assert [e["name"] for e in logs if e["event"] == "bomlens_registry_env_not_passed"] == [name]
    assert TOKEN not in repr(logs)


def test_the_portals_own_github_setting_is_neither_passed_nor_warned_about(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_API_URL", "https://api.github.com")
    with structlog.testing.capture_logs() as logs:
        assert "GITHUB_API_URL" not in _source_policy().stage1_env
    assert "GITHUB_API_URL" not in repr(logs)


def test_no_deployment_file_fills_in_a_name_by_itself() -> None:
    """A name compose or the chart gives a value would reach the engine on
    installs where nobody set it, which is why GITHUB_API_URL is not listed."""
    names = {*ENGINE_REGISTRY_ENV, *NOT_PASSED}
    compose = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    given = set(compose["x-backend-env"]) | set(compose["services"]["worker-engine"]["environment"])
    # The extraction sees the case this test is for.
    assert "GITHUB_API_URL" in given
    templates = REPO_ROOT / "charts/trustedoss/templates"
    for file in ("configmap-env.yaml", "deployment-worker-engine.yaml", "_helpers.tpl"):
        text = (templates / file).read_text(encoding="utf-8")
        given |= set(re.findall(r"^\s*(?:- name: )?([A-Za-z][A-Za-z0-9_]+)(?::|$)", text, re.M))
    assert {"SCAN_ENGINE", "SCAN_ENGINE_BACKEND"} <= given
    assert not given & names
    assert not [n for n in given if n.startswith("CARGO_REGISTRIES_")]


# --------------------------------------------------------------------------
# The values
# --------------------------------------------------------------------------

LOGINS = [
    "https://u:p@h.example/",
    "https://u@h.example/",
    "https:/u:p@h.example",
    "https:\\\\u:p@h.example",
    "https:\\u:p@h.example",
    "https:u:p@h.example",
    "https:///u:p@h.example",
    "sparse+https://u:p@h.example/",
    "https://u%3Ap%40h.example/",
    "https://h.example/a@b",
    "https://h.example/ https://u:p@h.example/",
    "https://h.example,https://u:p@h.example",
    "h.example|https://u:p@h.example",
    "u:p@h.example",
    "//u:p@h.example",
]
BAD_ADDRESSES = [
    "h.example/simple",
    "ftp://h.example/",
    "file:///etc/passwd",
    "HTTPS:h.example",
    "https:/h.example",
    "https:\\\\h.example",
    "https://h.example\\x",
    "https://",
    "https:///simple",
    "https://h.example:99999/",
    "https://h.example:0/",
    "https://h.example:/",
    "https://h.example:x/",
    "https://[::1/",
    "https://[not-an-address]/",
    "https://[fe80::1%25eth0]/",
    "https://-h.example/",
    "https://h..example/",
    "https://h.example/?token=x",
    "https://h.example/#x",
    "https://h.example/ https://pypi.org/simple",
    "https://h.example/,https://pypi.org/simple",
    "https://h.example/|https://pypi.org/simple",
    " https://h.example/",
    "https://h.example/\t",
    "https://h.example/\n",
    "https://h.example/\u00e9",
    "https://u:p\uff20h.example/",
    "https://localhost/",
    "https://LOCALHOST:8081/",
    "https://x.localhost/",
    "https://127.0.0.1/",
    "https://127.8.9.1/",
    "https://127.1/",
    "https://2130706433/",
    "https://[::1]/",
    "https://[::ffff:127.0.0.1]/",
    "https://0.0.0.0/",
    "https://h.example/" + "a" * 1024,
]


@pytest.mark.parametrize("value", [*LOGINS, *BAD_ADDRESSES])
@pytest.mark.parametrize("name", ["PIP_INDEX_URL", CARGO_INDEX])
def test_a_wrong_address_fails_the_scan_and_only_the_name_is_told(
    name: str, value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(name, value)
    with structlog.testing.capture_logs() as logs:
        with pytest.raises(engine.BomLensEngineError) as caught:
            _source_policy()
    message = str(caught.value)
    assert message.startswith(f"{name} in the engine worker's environment is not usable: ")
    assert value not in message
    assert value not in repr(logs)


@pytest.mark.parametrize(
    ("value", "rule"),
    [
        ("https://u:p@h.example/", "user name or password"),
        ("https://h.example/a%40b", "user name or password"),
        ("https://a.example/,https://b.example/", "not a list"),
        ("https://h.example\\x", "backslash"),
        ("ftp://h.example/", "must start with"),
        ("https:/h.example/", "must start with"),
        ("https://h.example/?a=b", "query"),
        ("https://h.example/#a", "fragment"),
        ("https://h.example:0/", "host and port"),
        ("https://localhost/", "machine itself"),
        ("https://h.example/\t", "printable ASCII"),
        ("https://h.example/" + "a" * 1024, "longer than 1024"),
    ],
)
def test_each_rule_refuses_for_its_own_reason(value: str, rule: str) -> None:
    """Several rules overlap; without this one could go and another still refuse."""
    problem = registry_env.problem_with("address", value)
    assert problem is not None and rule in problem


@pytest.mark.parametrize("name", [*sorted(ENGINE_REGISTRY_ENV), CARGO_INDEX, CARGO_PROTOCOL])
@pytest.mark.parametrize("value", LOGINS)
def test_no_name_takes_a_login_in_any_shape(
    name: str, value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises(engine.BomLensEngineError, match="user name or password"):
        _source_policy()


@pytest.mark.parametrize("name", sorted(GOOD))
def test_what_the_runner_refuses_the_portal_refuses_too(name: str) -> None:
    """One way only: BomLens Portal is the stricter side."""
    form = registry_env._form_of(name)
    assert form is not None
    corpus = [*LOGINS, *BAD_ADDRESSES, "https://[x", "a\x00b", "a\rb", "x" * 5000, GOOD[name]]
    refused = 0
    for value in corpus:
        try:
            _check_env({name: value}, frozenset(), "stage 1", registry=True)
        except PolicyError:
            refused += 1
            assert registry_env.problem_with(form, value) is not None, value
    assert refused >= 8
    assert registry_env.problem_with(form, GOOD[name]) is None


@pytest.mark.parametrize(
    "value",
    [
        "https://nexus.example.com",
        "https://nexus.example.com:8443/repository/pypi/simple/",
        "https://nexus_1/simple",
        "https://10.0.0.5/simple",
        "https://[fd00::5]:8443/simple",
        "https://nexus.example.com./x~y/%20/",
    ],
)
def test_a_plain_mirror_address_is_taken(value: str) -> None:
    assert registry_env.problem_with("address", value) is None


def test_plain_http_is_taken_with_a_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PIP_INDEX_URL", f"http://nexus.example.com/{TOKEN}")
    monkeypatch.setenv("NPM_URL", ADDRESS)
    with structlog.testing.capture_logs() as logs:
        assert "PIP_INDEX_URL" in _source_policy().stage1_env
    warned = [e for e in logs if e["event"] == "bomlens_registry_env_plain_http"]
    assert [e["name"] for e in warned] == ["PIP_INDEX_URL"]
    assert TOKEN not in repr(logs)


def test_only_a_cargo_index_may_be_sparse() -> None:
    value = "sparse+https://nexus.example.com/cargo/"
    assert registry_env.problem_with("cargo-index", value) is None
    assert registry_env.problem_with("address", value) is not None
    assert registry_env.problem_with("cargo-index", "sparse+http://nexus.example.com/") is not None
    assert registry_env.problem_with("cargo-index", "sparse+https://localhost/") is not None


@pytest.mark.parametrize(
    ("form", "value"),
    [
        ("cargo-protocol", "http"),
        ("cargo-protocol", "Git"),
        ("cargo-name", "Corp"),
        ("cargo-name", "a b"),
        ("cargo-name", "https://h.example/"),
    ],
)
def test_the_other_cargo_settings_have_their_own_form(form: str, value: str) -> None:
    assert registry_env.problem_with(form, value) is not None


@pytest.mark.parametrize(
    "value", ["*", "?*", "*.*", "[a-z]*.[a-z]*", "*/x", "git.corp.example,*", "*o*", "*."]
)
def test_a_pattern_with_no_fixed_part_of_the_host_cannot_switch_checksums_off(value: str) -> None:
    for name in ("GOPRIVATE", "GONOSUMDB"):
        problem = registry_env.problem_with(ENGINE_REGISTRY_ENV[name], value)
        assert problem is not None and "checksum" in problem
    assert registry_env.problem_with(ENGINE_REGISTRY_ENV["GONOPROXY"], value) is None


@pytest.mark.parametrize("name", ["GOPRIVATE", "GONOSUMDB", "GONOPROXY"])
def test_go_patterns_follow_gos_own_syntax(name: str) -> None:
    form = ENGINE_REGISTRY_ENV[name]
    for good in (
        "git.corp.example",
        "*.corp.example/team/*,",
        "git[0-9].corp.example",
        "git[^a-c\\]].corp.example",
        "g\\*t.corp.example",
    ):
        assert registry_env.problem_with(form, good) is None, good
    for bad in (
        ",",
        "h.example/[a",
        "h.example/[]",
        "h.example/[^]",
        "h.example/[a-]",
        "h.example/[-a]",
        "h.example/x\\",
        "a.example, b.example",
        "https://git.corp.example",
        "a.example|b.example",
    ):
        assert registry_env.problem_with(form, bad) is not None, bad


@pytest.mark.parametrize(
    "value",
    [
        "sum.example+abc+key https://u:p@sum.example",
        "sum.example+abc+key https:/u:p@sum.example",
        "sum.example+abc+key https://u%40sum.example",
    ],
)
def test_a_login_in_the_checksum_database_address_is_refused(
    value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GOSUMDB", value)
    with pytest.raises(engine.BomLensEngineError, match="GOSUMDB") as caught:
        _source_policy()
    assert "sum.example" not in str(caught.value)


@pytest.mark.parametrize("value", ["off", "sum.golang.org", "sum.example+a+k https://sum.example"])
def test_the_other_checksum_settings_go_through(
    value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GOSUMDB", value)
    assert _source_policy().stage1_env["GOSUMDB"] == value


GOPROXY_LOGINS = [
    "https://u:p@goproxy.example,direct",
    "https:/u:p@goproxy.example",
    "https:\\\\u:p@goproxy.example",
    "https:u:p@goproxy.example",
    "https:///u:p@goproxy.example",
    "https://u%3Ap%40goproxy.example/",
    "direct|https:/u:p@goproxy.example",
]


@pytest.mark.parametrize("value", GOPROXY_LOGINS)
def test_a_login_in_goproxy_is_refused_in_any_shape(
    value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GOPROXY", value)
    with pytest.raises(engine.BomLensEngineError, match="GOPROXY.*user name or password") as caught:
        _source_policy()
    assert "goproxy.example" not in str(caught.value)


@pytest.mark.parametrize(
    "value",
    ["direct", "off", "https://a.example|https://b.example,direct", "goproxy.example/x,off"],
)
def test_the_rest_of_goproxy_goes_through_as_before(
    value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GOPROXY", value)
    assert _source_policy().stage1_env["GOPROXY"] == value


def test_a_login_the_runner_finds_in_goproxy_fails_an_image_scan_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """As the guide says; the image scan's policy is the one it had before."""
    monkeypatch.setenv("GOPROXY", GOPROXY_LOGINS[0])
    with pytest.raises(engine.BomLensEngineError, match="GOPROXY") as caught:
        engine.build_policy(deep_license=False, include_non_shipped=False)
    assert "goproxy.example" not in str(caught.value)


def test_an_image_scan_neither_checks_nor_takes_the_settings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PIP_INDEX_URL", "https://u:p@h.example/")
    monkeypatch.setenv("NPM_URL", ADDRESS)
    seen: list[Any] = []

    def image(policy: Any, backend: Any, **kwargs: Any) -> Any:  # noqa: ARG001
        seen.append(policy)
        return _result()

    monkeypatch.setattr(engine, "run_image_scan", image)
    monkeypatch.setattr(engine, "DockerBackend", lambda options, cli=None: object())
    engine.run_image(
        scan_uuid=uuid.uuid4(), scan_dir=tmp_path, target="alpine:3.19", project="p", version="1"
    )
    assert "NPM_URL" not in {**seen[0].stage1_env, **seen[0].image_env}


# --------------------------------------------------------------------------
# Where a value could be left behind
# --------------------------------------------------------------------------


def _printing(lines: list[str], end: Any) -> Any:
    def run(policy: Any, backend: Any, **kwargs: Any) -> Any:  # noqa: ARG001
        for line in lines:
            kwargs["on_log"]("cdxgen", line)
        if isinstance(end, BaseException):
            raise end
        return end

    return run


@pytest.fixture
def _given(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PIP_INDEX_URL", ADDRESS + "/")
    monkeypatch.setenv(CARGO_INDEX, f"sparse+https://cargo.example/{TOKEN}/")
    monkeypatch.setenv("GOPROXY", f"https://go.example/{TOKEN},direct")
    monkeypatch.setenv("GOSUMDB", f"sum.example+a+k https://sum.example/{TOKEN}")
    monkeypatch.setenv("UV_INDEX_URL", f"https://uv.example:443/{TOKEN}/uv")
    monkeypatch.setattr(engine, "DockerBackend", lambda options, cli=None: object())


LINES = [
    f"Looking in indexes: {ADDRESS}",
    f"GET {ADDRESS}/flask/ 404",
    f"GET {ADDRESS.replace('nexus', 'NEXUS')}/flask/ 404",
    f"Updating https://cargo.example/{TOKEN}/config.json",
    f"go: https://go.example/{TOKEN}/x/@v/list: 404",
    f"verifying: https://sum.example/{TOKEN}/lookup/x",
    f"error: https://uv.example/{TOKEN}/uv/flask/",
    "HTTPSConnectionPool(host='nexus.example.com', port=8443): "
    f"Max retries exceeded with url: /{TOKEN}/simple/flask/",
]


@pytest.mark.usefixtures("_given")
def test_the_scan_log_lines_do_not_carry_an_address(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: list[str] = []
    monkeypatch.setattr(engine, "run_source_scan", _printing(LINES, _result()))
    _run_source(tmp_path, line_sink=lambda _stage: lambda _stream, line: seen.append(line))
    assert len(seen) == len(LINES)
    assert not [line for line in seen if TOKEN in line]
    # The rest of the line stays, so the log is still of use.
    assert seen[1] == "GET ***/flask/ 404"


@pytest.mark.usefixtures("_given")
@pytest.mark.parametrize("line", LINES)
def test_the_failure_tail_and_the_worker_log_do_not_carry_an_address(
    line: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # The second line is cut inside the address by the tail's own limit.
    cut = "x " * ((engine._TAIL_LINE_MAX_CHARS - 40) // 2) + line
    failure = package.EngineWroteNoResult("stage 2 exited 1 without a manifest")
    monkeypatch.setattr(engine, "run_source_scan", _printing([cut, line], failure))
    kept: list[Any] = []
    real_tail = engine._Output.tail

    def spy(self: Any, stage: str) -> list[str]:
        kept.append(self)
        return real_tail(self, stage)

    monkeypatch.setattr(engine._Output, "tail", spy)
    with structlog.testing.capture_logs() as logs:
        with pytest.raises(engine.EngineWroteNoResult) as caught:
            _run_source(tmp_path)
    assert "last output: " in str(caught.value) and "***" in str(caught.value)
    assert TOKEN not in str(caught.value)
    event = next(e for e in logs if e["event"] == "bomlens_engine_no_result")
    assert event["output_tail"]
    assert TOKEN not in repr(logs)
    assert TOKEN[:4] not in repr(kept[0].tails)


@pytest.mark.usefixtures("_given")
@pytest.mark.parametrize("fails", [False, True])
def test_the_metadata_names_what_was_passed_and_holds_no_value(
    fails: bool, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    end = package.EngineWroteNoResult("no manifest") if fails else _result()
    monkeypatch.setattr(engine, "run_source_scan", _printing(LINES, end))
    records: list[engine.RunRecord] = []
    try:
        _run_source(tmp_path, on_finish=records.append)
    except engine.EngineWroteNoResult:
        assert fails
    metadata = records[0].metadata
    assert metadata is not None
    assert metadata["registry_env"] == [
        CARGO_INDEX,
        "GOPROXY",
        "GOSUMDB",
        "PIP_INDEX_URL",
        "UV_INDEX_URL",
    ]
    assert TOKEN not in json.dumps(metadata)


def test_with_nothing_set_a_line_is_left_as_it_is() -> None:
    assert registry_env.output_mask({"GOPROXY": "direct"})(ADDRESS) == ADDRESS


def test_an_address_that_starts_with_another_is_hidden_whole() -> None:
    mask = registry_env.output_mask(
        {
            "NPM_URL": "https://h.example/a",
            "PYPI_URL": ADDRESS,
            "NUGET_URL": f"https://h.example/a/{TOKEN}",
        }
    )
    assert mask(f"GET https://h.example/a/{TOKEN}/x") == "GET ***/x"


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("GET http://nexus/x", "GET ***/x"),
        ("GET http://nexus:80/x", "GET ***/x"),
        ("cannot reach http://nexus.", "cannot reach ***."),
        ("(http://nexus)", "(***)"),
        ("GET http://nexus-other/x", "GET http://nexus-other/x"),
        ("GET http://nexus.example.com/x", "GET http://nexus.example.com/x"),
        ("GET http://nexus:8081/x", "GET http://nexus:8081/x"),
        ("GET http://nexus2/x", "GET http://nexus2/x"),
    ],
)
def test_a_host_is_hidden_up_to_its_end(line: str, expected: str) -> None:
    assert registry_env.output_mask({"NPM_URL": "http://nexus/"})(line) == expected


@pytest.mark.parametrize(
    ("name", "value", "line"),
    [
        ("NPM_URL", "https://h.example:443", "GET https://h.example/x"),
        ("NPM_URL", "https://h.example:443", "GET https://h.example:443/x"),
        ("CARGO_REGISTRIES_CORP_INDEX", "sparse+https://h.example/", "GET https://h.example/x"),
        ("NPM_URL", "https://H.Example/", "GET https://h.example/x"),
    ],
)
def test_the_whole_address_goes_in_the_spelling_a_tool_prints(
    name: str, value: str, line: str
) -> None:
    """With no path, so hiding a path on its own cannot stand in for this."""
    assert registry_env.output_mask({name: value})(line) == "GET ***/x"


def test_a_name_appended_to_a_path_without_a_slash_does_not_show_the_token() -> None:
    mask = registry_env.output_mask({"NPM_URL": f"https://h.example/{TOKEN}"})
    assert mask(f"GET https://h.example/{TOKEN}lodash") == "GET ***lodash"


def test_a_path_that_starts_with_another_is_hidden_whole() -> None:
    """The shorter path belongs to the longer address, so the addresses' order is not enough."""
    mask = registry_env.output_mask(
        {
            "NPM_URL": "https://very-long-host.corp.example.com/repository",
            "PIP_INDEX_URL": "https://h.ex/repository/tok3nABC",
        }
    )
    assert mask("url: /repository/tok3nABC/flask") == "url: ***/flask"
    assert mask("GET https://h.ex/repository/tok3nABC/flask") == "GET ***/flask"


@pytest.mark.parametrize("line", ["https://h.example/aa/k/x", "https://h.example:443/aa/k/x"])
def test_a_written_default_port_does_not_count_as_length(line: str) -> None:
    given = {"NPM_URL": "https://h.example:443/aa", "PIP_INDEX_URL": "https://h.example/aa/k"}
    assert registry_env.output_mask(given)(f"GET {line}") == "GET ***/x"


def test_the_host_stays_where_npm_hides_the_path_itself() -> None:
    """As npm printed it in a real scan; the guide says the host can stay."""
    mask = registry_env.output_mask({"NPM_CONFIG_REGISTRY": f"http://h.example:8931/{TOKEN}/"})
    line = "npm error 404 Not Found - GET http://h.example:8931/***/*** - Not found"
    assert mask(line) == line


def test_a_short_path_alone_is_left_in_place() -> None:
    mask = registry_env.output_mask({"PIP_INDEX_URL": "https://h.example/simple"})
    assert mask("url: /simple/flask, https://h.example/simple/x") == "url: /simple/flask, ***/x"


@pytest.mark.parametrize("scheme", ["", "https:/", "https:"])
def test_a_goproxy_entry_without_a_full_scheme_is_hidden_too(scheme: str) -> None:
    mask = registry_env.output_mask({"GOPROXY": f"direct,{scheme}go.example/{TOKEN}|off"})
    line = mask(f"go: {scheme}go.example/{TOKEN}/x: direct off")
    assert line == "go: ***/x: direct off"


def test_the_checksum_databases_name_and_go_patterns_are_not_hidden() -> None:
    given = {"GOSUMDB": "sum.golang.org", "GOPRIVATE": "git.example.com"}
    line = "sum.golang.org git.example.com"
    assert registry_env.output_mask(given)(line) == line


# --------------------------------------------------------------------------
# The guides
# --------------------------------------------------------------------------


@pytest.mark.parametrize("guide", GUIDES, ids=["en", "ko"])
def test_the_guide_lists_every_name_passed_and_not_passed(guide: Path) -> None:
    text = guide.read_text(encoding="utf-8")
    section = re.search(r"\{#engine-registries\}\n(.*?)\n### ", text, re.S)
    assert section is not None
    passed, _, refused = section.group(1).partition("{#engine-registries-not-passed}")
    assert refused
    named = set(re.findall(r"`([A-Za-z0-9_<>]+)`", passed))
    assert set(ENGINE_REGISTRY_ENV) <= named, sorted(set(ENGINE_REGISTRY_ENV) - named)
    assert {"CARGO_REGISTRIES_<NAME>_INDEX", "CARGO_REGISTRIES_<NAME>_PROTOCOL"} <= named
    table = set(re.findall(r"`([A-Z0-9_]+)`", refused))
    assert {*NOT_PASSED, "GITHUB_API_URL"} <= table


@pytest.mark.parametrize("guide", GUIDES, ids=["en", "ko"])
def test_the_values_the_guide_shows_are_ones_the_portal_takes(guide: Path) -> None:
    text = guide.read_text(encoding="utf-8")
    section = re.search(r"\{#engine-registries\}\n(.*?)\n### ", text, re.S)
    assert section is not None
    shown = 0
    for block in re.findall(r"```yaml\n(.*?)```", section.group(1), re.S):
        stack = [yaml.safe_load(block)]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                for key, value in node.items():
                    form = registry_env._form_of(str(key))
                    if form is not None:
                        shown += 1
                        assert registry_env.problem_with(form, value) is None, key
                    stack.append(value)
            elif isinstance(node, list):
                stack.extend(node)
    assert shown >= 4
