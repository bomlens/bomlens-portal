"""govulncheck adapter unit tests (v2.3 r1).

govulncheck is a heavy Go binary; unit tests must NEVER spawn it. We cover:

  - Stream parsing: reachable (call-level trace) vs not-reachable (module/package
    trace only), GO-id → CVE/GHSA alias fan-out, "True wins over False".
  - Both stream shapes: newline-delimited AND concatenated objects.
  - Graceful skips (run_govulncheck returns empty + analysed=False, never raises):
    binary missing, not a Go module, timeout, real failure (non-zero + no JSON).
  - Successful run that found vulns (exit code 3) is treated as analysed.
  - Adversarial / malformed output (parametrized): broken JSON, trailing garbage,
    non-dict objects, huge output, null/odd id tokens, oversized id, alias bomb.
  - subprocess is always mocked; the real binary is never invoked.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from integrations import govulncheck as gv

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _osv(go_id: str, aliases: list[str] | None = None) -> dict[str, Any]:
    return {"osv": {"id": go_id, "aliases": aliases or []}}


def _finding(go_id: str, *, reachable: bool) -> dict[str, Any]:
    """A finding whose trace is call-level (reachable) or package-only."""
    if reachable:
        trace = [
            {"module": "example.com/app"},
            {"module": "github.com/vuln/pkg", "package": "pkg", "function": "Vulnerable"},
        ]
    else:
        trace = [
            {"module": "example.com/app"},
            {"module": "github.com/vuln/pkg", "package": "pkg"},
        ]
    return {"finding": {"osv": go_id, "trace": trace}}


def _stream(objs: list[dict[str, Any]], *, joiner: str = "\n") -> str:
    return joiner.join(json.dumps(o) for o in objs)


def _packages(files: dict[str, list[str]], *, standard: tuple[str, ...] = ()) -> str:
    """What ``go list -json`` prints: one object after another."""
    return "\n".join(
        json.dumps(
            {
                "ImportPath": name,
                "GoFiles": names,
                **({"Standard": True} if name in standard else {}),
            },
            indent=1,
        )
        for name, names in files.items()
    )


class _Proc:
    """Stand-in for subprocess.CompletedProcess."""

    def __init__(self, *, stdout: str = "", stderr: str = "", returncode: int = 0) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


def _patch_run(
    monkeypatch: pytest.MonkeyPatch,
    *,
    stdout: str = "",
    stderr: str = "",
    returncode: int = 0,
    raises: BaseException | None = None,
) -> None:
    def _fake(argv: list[str], **_k: Any) -> _Proc:
        if argv[0] == "go":
            return _Proc(stdout=_packages({"example.com/app": ["main.go"]}))
        if raises is not None:
            raise raises
        return _Proc(stdout=stdout, stderr=stderr, returncode=returncode)

    monkeypatch.setattr("integrations.govulncheck.subprocess.run", _fake)


@pytest.fixture
def go_module(tmp_path: Path) -> Path:
    """A directory that looks like a Go module (has go.mod)."""
    (tmp_path / "go.mod").write_text("module example.com/app\n\ngo 1.22\n", encoding="utf-8")
    return tmp_path


@pytest.fixture(autouse=True)
def _govulncheck_on_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pretend govulncheck is installed (overridden per-test where needed)."""
    monkeypatch.setattr(
        "integrations.govulncheck.shutil.which", lambda _: "/usr/local/bin/govulncheck"
    )


# ---------------------------------------------------------------------------
# Stream parsing — verdicts
# ---------------------------------------------------------------------------


def test_reachable_finding_marks_true(monkeypatch: pytest.MonkeyPatch, go_module: Path) -> None:
    stream = _stream(
        [
            _osv("GO-2023-1111", ["CVE-2023-1111", "GHSA-aaaa-bbbb-cccc"]),
            _finding("GO-2023-1111", reachable=True),
        ]
    )
    _patch_run(monkeypatch, stdout=stream, returncode=3)

    result = gv.run_govulncheck(module_dir=go_module)

    assert result.analysed is True
    assert result.verdicts["GO-2023-1111"] is True
    # Verdict fanned out onto the aliases (DT findings key on CVE/GHSA).
    assert result.verdicts["CVE-2023-1111"] is True
    assert result.verdicts["GHSA-AAAA-BBBB-CCCC"] is True


def test_package_only_trace_marks_false(
    monkeypatch: pytest.MonkeyPatch, go_module: Path
) -> None:
    stream = _stream(
        [
            _osv("GO-2023-2222", ["CVE-2023-2222"]),
            _finding("GO-2023-2222", reachable=False),
        ]
    )
    _patch_run(monkeypatch, stdout=stream, returncode=3)

    result = gv.run_govulncheck(module_dir=go_module)

    assert result.analysed is True
    assert result.verdicts["GO-2023-2222"] is False
    assert result.verdicts["CVE-2023-2222"] is False


def test_true_wins_over_false_for_same_osv(
    monkeypatch: pytest.MonkeyPatch, go_module: Path
) -> None:
    """Two findings for one OSV — a single reachable trace makes it reachable."""
    stream = _stream(
        [
            _osv("GO-2023-3333", ["CVE-2023-3333"]),
            _finding("GO-2023-3333", reachable=False),
            _finding("GO-2023-3333", reachable=True),
        ]
    )
    _patch_run(monkeypatch, stdout=stream, returncode=3)

    result = gv.run_govulncheck(module_dir=go_module)

    assert result.verdicts["GO-2023-3333"] is True
    assert result.verdicts["CVE-2023-3333"] is True


def test_a_record_without_a_finding_gives_no_verdict(
    monkeypatch: pytest.MonkeyPatch, go_module: Path
) -> None:
    """govulncheck prints a record for every known vulnerability of a module it
    read. Only a finding says that the build holds an affected version."""
    stream = _stream(
        [
            _osv("GO-2023-4444", ["CVE-2023-4444", "CVE-2023-4446"]),
            _osv("GO-2023-4445", ["CVE-2023-4445", "CVE-2023-4446"]),
            _finding("GO-2023-4445", reachable=False),
        ]
    )
    _patch_run(monkeypatch, stdout=stream, returncode=3)

    result = gv.run_govulncheck(module_dir=go_module)

    # The CVE both records share is not answered by the one with a finding.
    assert result.verdicts == {"GO-2023-4445": False, "CVE-2023-4445": False}
    # All of the code was seen, so the analysis is not a partial one.
    assert (result.reason, result.left_out) == (None, frozenset())


def test_concatenated_stream_no_newlines(
    monkeypatch: pytest.MonkeyPatch, go_module: Path
) -> None:
    """Newer govulncheck emits objects with no separators — must still parse."""
    stream = _stream(
        [
            _osv("GO-2023-5555", ["CVE-2023-5555"]),
            _finding("GO-2023-5555", reachable=True),
        ],
        joiner="",
    )
    _patch_run(monkeypatch, stdout=stream, returncode=3)

    result = gv.run_govulncheck(module_dir=go_module)

    assert result.verdicts["CVE-2023-5555"] is True


def test_clean_run_no_vulns_is_analysed_empty(
    monkeypatch: pytest.MonkeyPatch, go_module: Path
) -> None:
    """exit 0, only config/progress messages → analysed=True, empty verdicts."""
    stream = _stream(
        [{"config": {"go_version": "go1.22"}}, {"progress": {"message": "Scanning..."}}]
    )
    _patch_run(monkeypatch, stdout=stream, returncode=0)

    result = gv.run_govulncheck(module_dir=go_module)

    assert result.analysed is True
    assert result.verdicts == {}


# ---------------------------------------------------------------------------
# Graceful skips — never raises, returns analysed=False
# ---------------------------------------------------------------------------


def test_not_installed_returns_empty(
    monkeypatch: pytest.MonkeyPatch, go_module: Path
) -> None:
    monkeypatch.setattr("integrations.govulncheck.shutil.which", lambda _: None)

    result = gv.run_govulncheck(module_dir=go_module)

    assert result.analysed is False
    assert result.verdicts == {}


def test_not_a_go_module_returns_empty(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # No go.mod in tmp_path → skip before even checking the binary.
    result = gv.run_govulncheck(module_dir=tmp_path)

    assert result.analysed is False
    assert result.verdicts == {}


def test_timeout_returns_empty(monkeypatch: pytest.MonkeyPatch, go_module: Path) -> None:
    _patch_run(
        monkeypatch,
        raises=subprocess.TimeoutExpired(cmd="govulncheck", timeout=1),
    )

    result = gv.run_govulncheck(module_dir=go_module)

    assert result.analysed is False
    assert result.verdicts == {}


def test_spawn_oserror_returns_empty(
    monkeypatch: pytest.MonkeyPatch, go_module: Path
) -> None:
    _patch_run(monkeypatch, raises=OSError("exec format error"))

    result = gv.run_govulncheck(module_dir=go_module)

    assert result.analysed is False


def test_real_failure_nonzero_no_json_returns_empty(
    monkeypatch: pytest.MonkeyPatch, go_module: Path
) -> None:
    """A genuine failure (bad build) exits non-zero with no parseable stdout."""
    _patch_run(
        monkeypatch,
        stdout="",
        stderr="go: build failed",
        returncode=1,
    )

    result = gv.run_govulncheck(module_dir=go_module)

    assert result.analysed is False
    assert result.verdicts == {}


# ---------------------------------------------------------------------------
# Adversarial / malformed output (parametrized) — must never raise
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "stdout",
    [
        pytest.param("", id="empty"),
        pytest.param("not json at all", id="plain-text"),
        pytest.param("{ broken json", id="broken-open-brace"),
        pytest.param("[1, 2, 3]", id="json-array-not-objects"),
        pytest.param("null", id="bare-null"),
        pytest.param("12345", id="bare-number"),
        pytest.param('{"osv": "not-a-dict"}', id="osv-not-dict"),
        pytest.param('{"finding": []}', id="finding-not-dict"),
        pytest.param('{"unknown_key": {"x": 1}}', id="unknown-key"),
        pytest.param('{"osv": {"id": 999}}', id="osv-id-not-string"),
        pytest.param('{"finding": {"osv": null, "trace": []}}', id="finding-null-osv"),
        pytest.param('{"finding": {"osv": "GO-1", "trace": "bad"}}', id="trace-not-list"),
        pytest.param(
            '{"osv": {"id": "GO-1", "aliases": "not-a-list"}}', id="aliases-not-list"
        ),
        pytest.param('{"osv": {"id": "GO-1"}}\x00\x00trailing', id="null-bytes-tail"),
    ],
)
def test_adversarial_output_never_raises(
    monkeypatch: pytest.MonkeyPatch, go_module: Path, stdout: str
) -> None:
    _patch_run(monkeypatch, stdout=stdout, returncode=3)

    # The key contract: no exception escapes, we always get a ReachabilityResult.
    result = gv.run_govulncheck(module_dir=go_module)
    assert isinstance(result, gv.ReachabilityResult)
    # None of these adversarial blobs should yield a True verdict.
    assert not any(result.verdicts.values())


def test_oversized_id_token_is_dropped(
    monkeypatch: pytest.MonkeyPatch, go_module: Path
) -> None:
    huge_id = "GO-" + "9" * 5000
    stream = _stream(
        [
            {"osv": {"id": huge_id, "aliases": ["CVE-2023-9999"]}},
            {"finding": {"osv": huge_id, "trace": [{"function": "X"}]}},
        ]
    )
    _patch_run(monkeypatch, stdout=stream, returncode=3)

    result = gv.run_govulncheck(module_dir=go_module)

    # The oversized id never becomes a key (length guard); no verdicts survive.
    assert huge_id.upper() not in result.verdicts
    assert "CVE-2023-9999" not in result.verdicts


def test_alias_bomb_is_capped(monkeypatch: pytest.MonkeyPatch, go_module: Path) -> None:
    aliases = [f"CVE-2023-{i:05d}" for i in range(5000)]
    stream = _stream(
        [
            {"osv": {"id": "GO-2023-BOMB", "aliases": aliases}},
            _finding("GO-2023-BOMB", reachable=True),
        ]
    )
    _patch_run(monkeypatch, stdout=stream, returncode=3)

    result = gv.run_govulncheck(module_dir=go_module)

    # The GO-id verdict is still there; alias fan-out is bounded (per-OSV cap)
    # so the map cannot balloon from one record.
    assert result.verdicts["GO-2023-BOMB"] is True
    cve_keys = [k for k in result.verdicts if k.startswith("CVE-2023-")]
    assert len(cve_keys) <= gv._MAX_ALIASES_PER_OSV


def test_huge_output_is_truncated_not_oom(
    monkeypatch: pytest.MonkeyPatch, go_module: Path
) -> None:
    """A stdout over the byte cap is truncated before parsing (no OOM, no raise)."""
    monkeypatch.setenv("GOVULNCHECK_MAX_OUTPUT_BYTES", "200")
    valid = _stream([_osv("GO-2023-7777"), _finding("GO-2023-7777", reachable=True)])
    # Pad far beyond the 200-byte cap with junk so the slice triggers.
    stream = valid + ("x" * 10_000)
    _patch_run(monkeypatch, stdout=stream, returncode=3)

    result = gv.run_govulncheck(module_dir=go_module)

    assert isinstance(result, gv.ReachabilityResult)
    # We still parse the valid prefix that fits under the cap.
    assert result.analysed is True


# ---------------------------------------------------------------------------
# What an analysis without cgo may say
# ---------------------------------------------------------------------------

_APP = {"example.com/app": ["main.go"], "net": ["net.go"]}
_BOTH = _stream(
    [
        _osv("GO-1", ["CVE-1"]),
        _osv("GO-2", ["CVE-2"]),
        _finding("GO-1", reachable=True),
        _finding("GO-2", reachable=False),
    ]
)
_FULL = {"GO-1": True, "CVE-1": True, "GO-2": False, "CVE-2": False}
_ONLY_REACHED = {"GO-1": True, "CVE-1": True}


class _Tools:
    """``go list`` with cgo on and off, then govulncheck."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.on: _Proc | BaseException = _Proc(stdout=_packages(_APP, standard=("net",)))
        self.off: _Proc | BaseException = _Proc(stdout=_packages(_APP, standard=("net",)))
        self.vulns = _Proc(stdout=_BOTH)
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        monkeypatch.setattr(
            "integrations.govulncheck.shutil.which", lambda _n: "/usr/local/bin/govulncheck"
        )
        monkeypatch.setattr("integrations.govulncheck.subprocess.run", self.run)

    def run(self, argv: list[str], **kwargs: Any) -> _Proc:
        self.calls.append((argv, kwargs))
        if argv[0] == "govulncheck":
            return self.vulns
        answer = self.on if kwargs["env"]["CGO_ENABLED"] == "1" else self.off
        if isinstance(answer, BaseException):
            raise answer
        return answer


@pytest.fixture
def tools(monkeypatch: pytest.MonkeyPatch) -> _Tools:
    return _Tools(monkeypatch)


def test_the_analysis_runs_without_cgo_after_the_comparison(
    tools: _Tools, go_module: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GOFLAGS", "-mod=vendor")
    monkeypatch.setenv("CGO_ENABLED", "1")
    result = gv.run_govulncheck(module_dir=go_module)
    assert [(argv[0], kw["env"]["CGO_ENABLED"]) for argv, kw in tools.calls] == [
        ("go", "1"),
        ("go", "0"),
        ("govulncheck", "0"),
    ]
    # Compiling needs the headers that are not there. Dependencies have cgo
    # files too.
    assert "-compiled" not in tools.calls[0][0]
    assert "-deps" in tools.calls[0][0]
    assert {kw["cwd"] for _argv, kw in tools.calls} == {str(go_module)}
    envs = [{k: v for k, v in kw["env"].items() if k != "CGO_ENABLED"} for _a, kw in tools.calls]
    assert envs[0] == envs[1] == envs[2]
    assert envs[0]["GOFLAGS"] == "-mod=vendor"
    assert result == gv.ReachabilityResult(verdicts=_FULL, analysed=True, reason=None)


@pytest.mark.parametrize(
    "off",
    [
        _Proc(stdout=_packages({**_APP, "example.com/app": ["other.go"]}, standard=("net",))),
        _Proc(stdout=_packages({"net": ["net.go"]}, standard=("net",))),
        _Proc(stdout=_packages({**_APP, "example.com/dep": ["x.go"]}, standard=("net",))),
        _Proc(stdout=_packages(_APP, standard=("net",)), returncode=1),
        _Proc(stdout=""),
        _Proc(stdout=_packages(_APP, standard=("net",)) + "{"),
        _Proc(stdout="[]"),
        _Proc(stdout="{}"),
        subprocess.TimeoutExpired("go", 1),
        FileNotFoundError("go"),
        UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad"),
    ],
    ids=[
        "other-file",
        "package-gone",
        "package-more",
        "failed",
        "empty",
        "cut",
        "not-an-object",
        "no-name",
        "timeout",
        "no-go",
        "not-text",
    ],
)
@pytest.mark.parametrize("which", ["on", "off"])
def test_not_reachable_is_kept_only_when_all_code_was_seen(
    tools: _Tools, go_module: Path, off: Any, which: str
) -> None:
    setattr(tools, which, off)
    result = gv.run_govulncheck(module_dir=go_module)
    assert result == gv.ReachabilityResult(
        verdicts=_ONLY_REACHED,
        analysed=True,
        reason="partial",
        left_out=frozenset({"GO-2", "CVE-2"}),
    )


@pytest.mark.parametrize("field", ["CgoFiles", "SwigFiles", "SwigCXXFiles"])
def test_files_of_c_code_count_in_the_comparison(
    tools: _Tools, go_module: Path, field: str
) -> None:
    package = {"ImportPath": "example.com/app", "GoFiles": ["main.go"]}
    tools.on = _Proc(stdout=json.dumps({**package, field: ["c.x"]}))
    tools.off = _Proc(stdout=json.dumps(package))
    assert field in " ".join(gv._GO_LIST_ARGV)
    assert gv.run_govulncheck(module_dir=go_module).reason == "partial"


@pytest.mark.parametrize("names", [["stdlib"], ["toolchain"], ["golang.org/x/net", "stdlib"]])
@pytest.mark.parametrize("reached", [True, False])
def test_the_standard_library_is_never_called_not_reachable(
    tools: _Tools, go_module: Path, names: list[str], reached: bool
) -> None:
    """Its version is the worker's, not the one the project is built with."""
    entry = _osv("GO-2", ["CVE-2"])
    entry["osv"]["affected"] = [{"package": {"name": name}} for name in names]
    tools.vulns = _Proc(
        stdout=_stream(
            [
                _osv("GO-1", ["CVE-1"]),
                entry,
                _finding("GO-1", reachable=False),
                _finding("GO-2", reachable=reached),
            ]
        )
    )
    result = gv.run_govulncheck(module_dir=go_module)
    kept = {"GO-1": False, "CVE-1": False}
    assert result.verdicts == ({**kept, "GO-2": True, "CVE-2": True} if reached else kept)
    assert result.reason is None


def test_other_files_in_the_standard_library_leave_nothing_out(
    tools: _Tools, go_module: Path
) -> None:
    """Every program that uses ``net`` has this difference."""
    tools.off = _Proc(stdout=_packages({**_APP, "net": ["stub.go"]}, standard=("net",)))
    assert gv.run_govulncheck(module_dir=go_module) == gv.ReachabilityResult(
        verdicts=_FULL, analysed=True, reason=None
    )


@pytest.mark.parametrize(
    ("path", "kept"),
    [
        ("service_windows.go", False),
        ("cmd/agent/main_windows.go", False),
        ("node_modules/x/x.go", False),
        ("main_test.go", True),
        ("_old.go", True),
        (".old.go", True),
        ("_tools/gen.go", True),
        (".cache/gen.go", True),
        ("testdata/a.go", True),
        ("vendor/example.com/dep/dep_windows.go", True),
        ("cmd/vendor/run_windows.go", False),
        ("notes.txt", True),
        # Another module: the task looks for those.
        ("other/x.go", True),
    ],
)
def test_a_file_of_the_module_that_is_not_built_leaves_code_out(
    tools: _Tools, go_module: Path, path: str, kept: bool
) -> None:
    for name in ("main.go", "util/util.go", path):
        (go_module / name).parent.mkdir(parents=True, exist_ok=True)
        (go_module / name).write_text("package x\n")
    if path.startswith("other/"):
        (go_module / "other" / "go.mod").write_text("module y\n")
    listed = "\n".join(
        json.dumps({"ImportPath": name, "Dir": str(go_module / folder), "GoFiles": [file]})
        for name, folder, file in (("m", "", "main.go"), ("m/util", "util", "util.go"))
    )
    tools.on = tools.off = _Proc(stdout=listed)
    assert "Dir" in " ".join(gv._GO_LIST_ARGV)
    result = gv.run_govulncheck(module_dir=go_module)
    assert result.verdicts == (_FULL if kept else _ONLY_REACHED)
    assert result.reason == (None if kept else "partial")


def test_the_module_is_found_through_a_link_to_its_folder(
    tools: _Tools, go_module: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    (go_module / "main.go").write_text("package main\n")
    link = tmp_path_factory.mktemp("links") / "module"
    link.symlink_to(go_module)
    package = {"ImportPath": "m", "Dir": str(go_module), "GoFiles": ["main.go"]}
    tools.on = tools.off = _Proc(stdout=json.dumps(package))
    assert gv.run_govulncheck(module_dir=link).reason is None


def test_a_folder_that_cannot_be_read_leaves_code_out(
    tools: _Tools, go_module: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def walk(_top: str, onerror: Any) -> Any:
        onerror(PermissionError("no"))
        return iter(())

    monkeypatch.setattr("integrations.govulncheck.os.walk", walk)
    assert gv.run_govulncheck(module_dir=go_module).reason == "partial"


def test_a_cut_or_failed_analysis_keeps_only_what_is_reached(
    tools: _Tools, go_module: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    padded = _BOTH + "\n" + " " * 5000
    tools.vulns = _Proc(stdout=padded)
    cut = gv.run_govulncheck(module_dir=go_module, max_output_bytes=len(padded) - 1)
    tools.vulns = _Proc(stdout=_BOTH, returncode=1)
    failed = gv.run_govulncheck(module_dir=go_module)
    tools.vulns = _Proc(stdout=_BOTH)
    monkeypatch.setattr(gv, "_MAX_OBJECTS", 4)
    many = gv.run_govulncheck(module_dir=go_module)
    for result in (cut, failed, many):
        assert (result.verdicts, result.reason) == (_ONLY_REACHED, "partial")


def test_a_comparison_with_too_much_output_leaves_code_out(
    tools: _Tools, go_module: Path
) -> None:
    assert isinstance(tools.off, _Proc)
    listed = tools.off.stdout + "\n" + " " * 5000
    tools.on = tools.off = _Proc(stdout=listed)
    whole = gv.run_govulncheck(module_dir=go_module, max_output_bytes=len(listed))
    assert (whole.verdicts, whole.reason) == (_FULL, None)
    cut = gv.run_govulncheck(module_dir=go_module, max_output_bytes=len(listed) - 1)
    assert (cut.verdicts, cut.reason) == (_ONLY_REACHED, "partial")


def test_the_comparison_leaves_time_for_the_analysis(
    tools: _Tools, go_module: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [0.0]
    monkeypatch.setattr("integrations.govulncheck.time.monotonic", lambda: now[0])
    run = tools.run

    def slow(argv: list[str], **kwargs: Any) -> _Proc:
        now[0] += 30
        return run(argv, **kwargs)

    monkeypatch.setattr("integrations.govulncheck.subprocess.run", slow)
    gv.run_govulncheck(module_dir=go_module, timeout_seconds=100)
    assert [kw["timeout"] for _argv, kw in tools.calls] == [50, 20, 40]


@pytest.mark.parametrize(
    ("raises", "reason"),
    [(subprocess.TimeoutExpired("govulncheck", 1), "timeout"), (OSError("no"), "failed")],
)
def test_an_analysis_that_did_not_run_says_why(
    monkeypatch: pytest.MonkeyPatch, go_module: Path, raises: BaseException, reason: str
) -> None:
    _patch_run(monkeypatch, raises=raises)
    monkeypatch.setattr(
        "integrations.govulncheck.shutil.which", lambda _n: "/usr/local/bin/govulncheck"
    )
    assert gv.run_govulncheck(module_dir=go_module).reason == reason
    monkeypatch.setattr("integrations.govulncheck.shutil.which", lambda _n: None)
    assert gv.run_govulncheck(module_dir=go_module).reason == "not_installed"
