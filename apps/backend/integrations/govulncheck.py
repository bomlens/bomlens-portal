# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""govulncheck adapter — Go call-graph reachability analyser (v2.3 r1).

``govulncheck`` (golang.org/x/vuln/cmd/govulncheck) does *static call-graph*
vulnerability analysis for Go modules: it cross-references the module's import
graph and call graph against the Go vulnerability database (OSV records, ids
like ``GO-2023-1234`` that carry CVE / GHSA *aliases*) and reports, per
vulnerability, whether the vulnerable symbol is actually **reachable** from the
analysed code — not merely present as a dependency.

We run it as ``govulncheck -json ./...`` from the module directory and parse the
streaming JSON to extract, for each OSV id (and its aliases), a single
reachability verdict:

    reachable=True   the OSV appears in a ``finding`` whose trace reaches a
                     concrete *function* frame — i.e. govulncheck found a call
                     path into the vulnerable symbol.
    reachable=False  the OSV has a ``finding``, so the build holds an affected
                     version, but NO call-level trace was reported: present but,
                     per the call graph, not reachable.

An ``osv`` record without a ``finding`` gives no verdict: govulncheck prints one
for every known vulnerability of the modules it read, whatever their version. A
record that names the standard library or the toolchain never gives ``False``
either: it is judged on the Go version of the worker, not of the project.

This is a **best-effort enrichment**, NOT a primary scan stage (CLAUDE.md core
rule #3: it still runs inside Celery, never inline). Every failure mode —
binary missing, not a Go module, non-zero exit, timeout, broken / hostile JSON —
degrades to an EMPTY result + a WARNING log. The caller
(``tasks.scan_reachability``) leaves the affected findings' ``reachable`` column
NULL ("not analysed") and the scan it enriches is unaffected.

Output format (govulncheck 1.x ``-json``)
-----------------------------------------
A *stream* of JSON objects (NOT a single document — older builds emit one object
per line, newer ones a concatenated/whitespace-separated stream). Each object
has exactly one top-level key:

    {"config":   {...}}            run metadata (Go version, db, scan level)
    {"progress": {...}}            human progress messages
    {"osv":      {<OSV entry>}}    a vulnerability definition; ``id`` is the GO-
                                   id, ``aliases`` lists CVE-*/GHSA-* ids.
    {"finding":  {"osv": "<id>",   one observed instance of an OSV in the graph;
                  "trace": [...]}} the trace frames go shallow→deep. A frame with
                                   a ``function`` key is a call-level frame; a
                                   trace whose frames are module/package-only
                                   means "present but not called".

We tolerate unknown keys, missing keys, non-dict objects, and trailing garbage:
adversarial / truncated output yields whatever clean verdicts we could parse
(possibly none), never an exception that escapes the adapter.

cgo
---
govulncheck runs with ``CGO_ENABLED=0``: the worker image has no C headers, and
with cgo on, every module that uses ``net`` or ``os/user`` stops at the compile
of a C file. Code behind ``import "C"`` or ``//go:build cgo`` is then not
analysed, so ``go list`` compares the files of the module and all its
dependencies with cgo on and off first. It compiles nothing and needs no
headers. ``reachable=False`` is kept only when the files are the same; when they
differ, or this cannot be told, only ``reachable=True`` is kept. The standard
library is not compared: its files say nothing about the code of the project.

Files left out for another reason
---------------------------------
The analysis also builds for one operating system, one architecture and no build
tags. A ``.go`` file of the module that ``go list`` does not name has the same
effect as a difference above. Such files of the dependencies are not looked for.

Both commands run with the same environment and directory, so the toolchain a
``go.mod`` asks for, a ``go.work`` above it, a ``vendor`` folder and the
operator's ``GOFLAGS`` apply to both alike.

Security
--------
``govulncheck`` is a vetted local binary; the command is a hardcoded argv list
(no shell, no user-interpolated flags). ``cwd`` is the worker-created module
directory. The subprocess receives a scrubbed env (worker secrets removed) via
``integrations._subprocess_env``. Bandit S603/S404 are false positives for this
controlled invocation (documented inline).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # noqa: S404 — vetted local binary, hardcoded argv, no shell
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import structlog

from core.config import govulncheck_max_output_bytes, govulncheck_timeout_seconds
from integrations._secret_scrub import scrubbed_head
from integrations._subprocess_env import scrubbed_env_for_prep

log = structlog.get_logger("integrations.govulncheck")

# Stable label persisted in ``vulnerability_findings.reachability_source``. Kept
# well under the column width (VARCHAR(64)).
SOURCE_LABEL = "govulncheck"

# The exact, fixed argv. ``govulncheck`` is resolved via $PATH (the worker image
# symlinks the installed binary onto /usr/local/bin — mirrors how the scancode
# adapter shells to the bare ``scancode`` name). No user input is interpolated;
# ``-json`` selects the machine-readable stream and ``./...`` analyses every
# package in the module. Bandit S607 (partial executable path) is accepted for
# this controlled, $PATH-resolved invocation, same as scancode/Trivy.
_GOVULNCHECK_ARGV = ["govulncheck", "-json", "./..."]  # noqa: S607

# The files of every package the module builds, dependencies included. Without
# ``-compiled`` nothing is compiled. ``-buildvcs=false``: no version stamp.
_GO_FILE_FIELDS = ("GoFiles", "CgoFiles", "SwigFiles", "SwigCXXFiles")
_GO_LIST_ARGV = [
    "go",
    "list",
    "-deps",
    "-buildvcs=false",
    "-json=ImportPath,Standard,Dir," + ",".join(_GO_FILE_FIELDS),
    "./...",
]

# Modules of the Go distribution itself.
_GO_ITSELF = frozenset({"stdlib", "toolchain"})

# The part of the time limit the comparison may take. Its first command also
# fetches the modules, which govulncheck then finds in the cache.
_COMPARE_SHARE = 0.5

# Cap on how many distinct OSV/alias ids we surface from one run, mirroring the
# scancode adapter's detection cap: a pathological / hostile output cannot
# balloon the verdict map the caller iterates and writes to the DB.
_MAX_VERDICTS = 5000

# Objects read from one stream. Verdicts of "not reachable" are not kept when a
# stream has more: a finding among the rest could say otherwise.
_MAX_OBJECTS = _MAX_VERDICTS * 4

# Per-id cap on aliases we fan a verdict out to (a real OSV carries a handful of
# CVE/GHSA aliases; an adversarial record could list thousands).
_MAX_ALIASES_PER_OSV = 64

# An id token we are willing to key a verdict on. Real ids are GO-YYYY-NNNN /
# CVE-YYYY-NNNNN / GHSA-xxxx-xxxx-xxxx — all short, ASCII, no separators that
# could smuggle a traversal / injection downstream. We bound the length so a
# hostile giant "id" string cannot bloat memory or the DB lookup; the matcher in
# the task validates against the real ``vulnerabilities.external_id`` set anyway.
_MAX_ID_LEN = 128


# ---------------------------------------------------------------------------
# Errors (all caught internally → empty result; surfaced only for tests)
# ---------------------------------------------------------------------------


class GovulncheckError(RuntimeError):
    """Base class for govulncheck adapter errors."""


class GovulncheckNotInstalled(GovulncheckError):
    """The ``govulncheck`` binary is not on $PATH."""


class GovulncheckNotAModule(GovulncheckError):
    """The target directory has no ``go.mod`` — nothing to analyse."""


class GovulncheckTimeout(GovulncheckError):
    """govulncheck ran longer than the per-run wall-clock limit."""


class GovulncheckFailed(GovulncheckError):
    """govulncheck exited non-zero in a way that yielded no parseable output."""


@dataclass(frozen=True)
class ReachabilityResult:
    """Verdict map from one govulncheck run.

    ``verdicts`` maps an uppercased vulnerability id (the OSV GO-id AND each of
    its CVE/GHSA aliases, all pointing at the same verdict) to a bool:
    ``True`` = reachable (a call-level trace was found), ``False`` = present but
    not reachable. An id absent from the map was never seen by govulncheck and
    the caller must leave it NULL ("not analysed").

    ``analysed`` is ``True`` only when govulncheck actually ran to a usable
    result (even if it found zero vulnerabilities). It is ``False`` for every
    graceful-skip path (binary missing, not a module, timeout, unusable output)
    so the caller can distinguish "ran, nothing reachable" from "did not run".

    ``reason`` is a ``scan_outcome.STAGE_REASONS`` word: why it did not run, or
    ``partial`` when it ran but some "not reachable" verdicts were left out
    because part of the code was not seen. ``None`` for a full analysis.

    ``left_out`` holds the ids those verdicts would have answered for.
    """

    verdicts: dict[str, bool]
    analysed: bool
    reason: str | None = None
    left_out: frozenset[str] = frozenset()


def _not_analysed(reason: str) -> ReachabilityResult:
    return ReachabilityResult(verdicts={}, analysed=False, reason=reason)


@dataclass(frozen=True)
class _Package:
    """What ``go list`` says about one package."""

    standard: bool
    folder: str
    files: tuple[tuple[str, ...], ...]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def run_govulncheck(
    *,
    module_dir: Path,
    timeout_seconds: int | None = None,
    max_output_bytes: int | None = None,
) -> ReachabilityResult:
    """Run ``govulncheck -json ./...`` in ``module_dir`` and return verdicts.

    Best-effort: ANY failure returns empty verdicts with ``analysed=False``
    and a ``reason`` after a WARNING log. It NEVER raises into the caller.
    The typed exceptions exist for unit-test assertions; the public contract is
    "you always get a ReachabilityResult".

    Args:
        module_dir: Directory containing the Go module (``go.mod``).
        timeout_seconds: Override ``GOVULNCHECK_TIMEOUT_SECONDS``.
        max_output_bytes: Override ``GOVULNCHECK_MAX_OUTPUT_BYTES`` (the parsed
            stdout is size-capped before deserialisation so a hostile module
            cannot OOM the worker via a giant report).

    Returns:
        ReachabilityResult — empty + ``analysed=False`` on any skip / failure.
    """
    try:
        return _run(
            module_dir=module_dir,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
        )
    except GovulncheckNotInstalled:
        log.warning("govulncheck_not_installed", module_dir=str(module_dir))
        return _not_analysed("not_installed")
    except GovulncheckNotAModule:
        log.warning("govulncheck_not_a_module", module_dir=str(module_dir))
        return _not_analysed("failed")
    except GovulncheckTimeout:
        log.warning("govulncheck_timeout", module_dir=str(module_dir))
        return _not_analysed("timeout")
    except GovulncheckFailed as exc:
        log.warning("govulncheck_failed", module_dir=str(module_dir), error=str(exc)[:300])
        return _not_analysed("failed")
    except Exception as exc:  # noqa: BLE001 — best-effort: never fail the caller
        # An unexpected bug in our own parsing must not break the reachability
        # task (which is itself best-effort). Log and degrade to "not analysed".
        log.warning(
            "govulncheck_unexpected_error",
            module_dir=str(module_dir),
            error=str(exc)[:300],
        )
        return _not_analysed("failed")


def _list_go_files(
    *, module_dir: Path, env: dict[str, str], timeout: float, cap: int
) -> dict[str, _Package] | None:
    """The packages by import path; ``None`` when any part of the answer is
    missing."""
    try:
        proc = subprocess.run(  # noqa: S603 - vetted binary, fixed argv, no shell
            _GO_LIST_ARGV,
            cwd=str(module_dir),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
        )
    except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
        log.warning("go_list_not_run", module_dir=str(module_dir), error=type(exc).__name__)
        return None
    if proc.returncode != 0 or len(proc.stdout) > cap:
        log.warning(
            "go_list_failed",
            module_dir=str(module_dir),
            returncode=proc.returncode,
            stderr=scrubbed_head(proc.stderr or "", 200),
        )
        return None
    packages: dict[str, _Package] = {}
    text = proc.stdout.strip()
    decoder = json.JSONDecoder()
    at = 0
    try:
        while at < len(text):
            package, at = decoder.raw_decode(text, at)
            packages[package["ImportPath"]] = _Package(
                standard=package.get("Standard") is True,
                folder=str(package.get("Dir", "")),
                files=tuple(tuple(package.get(name) or ()) for name in _GO_FILE_FIELDS),
            )
            while at < len(text) and text[at].isspace():
                at += 1
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        log.warning("go_list_not_understood", module_dir=str(module_dir))
        return None
    return packages or None


def may_be_built(name: str) -> bool:
    """Whether a file of this name can be part of a Go build, tests aside."""
    return name.endswith(".go") and not name.endswith("_test.go") and name[0] not in "_."


def _own_go_files(module_dir: str) -> set[str]:
    """The ``.go`` files of the module, tests aside, whether or not they are
    built here. Not those of a module below it. Raises ``OSError``."""

    def stop(error: OSError) -> None:
        raise error

    found: set[str] = set()
    for folder, below, names in os.walk(module_dir, onerror=stop):
        if folder != module_dir and "go.mod" in names:
            below.clear()
            continue
        # A folder named vendor holds dependencies only at the module's root.
        aside = {"testdata", "vendor"} if folder == module_dir else {"testdata"}
        below[:] = [n for n in below if n[0] not in "_." and n not in aside]
        found.update(os.path.join(folder, name) for name in names if may_be_built(name))
    return found


def _leaves_code_out(
    *, module_dir: Path, env: dict[str, str], seconds: float, cap: int
) -> bool:
    """Whether code of the module or a dependency is not in the analysis, or
    this cannot be told: compare what is built with cgo on and off, and that
    with the files of the module."""
    deadline = time.monotonic() + seconds
    found: list[dict[str, _Package]] = []
    for enabled in ("1", "0"):
        packages = _list_go_files(
            module_dir=module_dir,
            env={**env, "CGO_ENABLED": enabled},
            timeout=max(deadline - time.monotonic(), 0.1),
            cap=cap,
        )
        if packages is None:
            return True
        found.append({name: p for name, p in packages.items() if not p.standard})
    with_cgo, without = found
    if with_cgo != without:
        return True
    built = {
        os.path.join(os.path.realpath(package.folder), name)
        for package in without.values()
        for names in package.files
        for name in names
    }
    try:
        missing = _own_go_files(os.path.realpath(module_dir)) - built
    except OSError as exc:
        log.warning("go_files_not_read", module_dir=str(module_dir), error=type(exc).__name__)
        return True
    if missing:
        log.info("go_files_not_built", module_dir=str(module_dir), count=len(missing))
    return bool(missing)


def _run(
    *,
    module_dir: Path,
    timeout_seconds: int | None,
    max_output_bytes: int | None,
) -> ReachabilityResult:
    """Inner runner that raises typed errors; wrapped by :func:`run_govulncheck`."""
    if not (module_dir / "go.mod").is_file():
        raise GovulncheckNotAModule(f"no go.mod in {module_dir}")
    if shutil.which("govulncheck") is None:
        raise GovulncheckNotInstalled("govulncheck not on $PATH")

    timeout = timeout_seconds if timeout_seconds is not None else govulncheck_timeout_seconds()
    cap = max_output_bytes if max_output_bytes is not None else govulncheck_max_output_bytes()
    env = scrubbed_env_for_prep()
    started = time.monotonic()
    unseen = _leaves_code_out(
        module_dir=module_dir, env=env, seconds=timeout * _COMPARE_SHARE, cap=cap
    )

    try:
        proc = subprocess.run(  # noqa: S603 — vetted binary, fixed argv, no shell
            _GOVULNCHECK_ARGV,
            cwd=str(module_dir),
            capture_output=True,
            text=True,
            timeout=max(timeout - (time.monotonic() - started), 0.1),
            check=False,
            env={**env, "CGO_ENABLED": "0"},
        )
    except subprocess.TimeoutExpired as exc:
        raise GovulncheckTimeout(str(exc)) from exc
    except OSError as exc:
        # FileNotFoundError despite the which() check (race / mount), or the
        # workspace mounted noexec — treat as "could not run".
        raise GovulncheckFailed(f"spawn failed: {exc}") from exc

    stdout = proc.stdout or ""
    # govulncheck exits non-zero (3) WHEN it finds vulnerabilities — that is a
    # SUCCESSFUL run with results, not a failure. A real failure (bad flags,
    # build error) also exits non-zero but emits little/no parseable JSON on
    # stdout. So we don't gate on returncode: we parse stdout and only treat it
    # as a failure when nothing parseable came back AND the exit was non-zero.
    if len(stdout.encode("utf-8", errors="ignore")) > cap:
        # Truncating the stream mid-object would corrupt the tail record; we
        # still parse what fits — the streaming parser tolerates a broken final
        # object. Bound the slice in characters generously above the byte cap.
        stdout = stdout[: cap]
        # A finding past the cut would have said "reachable".
        unseen = True
    if proc.returncode not in (0, 3):
        unseen = True

    verdicts, left_out = _parse_stream(stdout, unseen=unseen)

    if not verdicts and not left_out and proc.returncode not in (0, 3):
        raise GovulncheckFailed(
            f"exit={proc.returncode}, stderr={scrubbed_head(proc.stderr or '', 200)!r}"
        )

    log.info(
        "govulncheck_finished",
        module_dir=str(module_dir),
        returncode=proc.returncode,
        verdict_count=len(verdicts),
        reachable_count=sum(1 for v in verdicts.values() if v),
        left_out_count=len(left_out),
    )
    return ReachabilityResult(
        verdicts=verdicts,
        analysed=True,
        reason="partial" if left_out else None,
        left_out=left_out,
    )


# ---------------------------------------------------------------------------
# Streaming JSON parser
# ---------------------------------------------------------------------------


def _parse_stream(
    text: str, *, unseen: bool = False
) -> tuple[dict[str, bool], frozenset[str]]:
    """Parse a govulncheck ``-json`` stream into an id → reachable verdict map,
    and the ids that have no verdict because part of the code was not seen.

    Two passes over the decoded objects:

      1. Collect ``osv`` records to build GO-id → [aliases] so a verdict on a
         GO-id can fan out to its CVE/GHSA aliases (DT findings key on those).
      2. Walk ``finding`` records: a finding with a call-level (``function``)
         trace frame marks its OSV reachable=True; a finding without one
         contributes reachable=False *unless already True*. ``True`` always
         wins over ``False`` for the same id. See the module docstring for the
         ids that get no ``False``.

    Tolerant of: line-delimited OR concatenated objects, non-dict objects,
    missing keys, unknown keys, and trailing garbage (parses the valid prefix).
    """
    osv_aliases: dict[str, list[str]] = {}
    # Verdict keyed by GO-id first; aliases are merged in at the end so an
    # alias-only contradiction can't lose to ordering.
    go_verdict: dict[str, bool] = {}
    # Every OSV that appeared at all (osv record or finding).
    seen_osv: set[str] = set()
    # OSVs in the standard library or the toolchain.
    of_go_itself: set[str] = set()

    objects = 0
    for obj in _iter_json_objects(text):
        objects += 1
        if not isinstance(obj, dict):
            continue
        if "osv" in obj and isinstance(obj["osv"], dict):
            entry = obj["osv"]
            osv_id = _clean_id(entry.get("id"))
            if osv_id is None:
                continue
            seen_osv.add(osv_id)
            if _names_go_itself(entry):
                of_go_itself.add(osv_id)
            aliases = entry.get("aliases")
            if isinstance(aliases, list):
                cleaned = [
                    a for a in (_clean_id(x) for x in aliases[:_MAX_ALIASES_PER_OSV])
                    if a is not None
                ]
                if cleaned:
                    osv_aliases.setdefault(osv_id, []).extend(cleaned)
        elif "finding" in obj and isinstance(obj["finding"], dict):
            finding = obj["finding"]
            osv_id = _clean_id(finding.get("osv"))
            if osv_id is None:
                continue
            seen_osv.add(osv_id)
            reachable = _trace_is_reachable(finding.get("trace"))
            # True wins; never downgrade a previously-True verdict.
            if reachable:
                go_verdict[osv_id] = True
            else:
                go_verdict.setdefault(osv_id, False)

    unseen = unseen or objects >= _MAX_OBJECTS
    undecided = {
        osv_id
        for osv_id in seen_osv
        if not go_verdict.get(osv_id)
        and (unseen or osv_id not in go_verdict or osv_id in of_go_itself)
    }
    for osv_id in undecided:
        go_verdict.pop(osv_id, None)
    verdicts = _fan_out_aliases(go_verdict, osv_aliases)
    # One CVE can be in two OSVs. The undecided one may be the one that is
    # reached, so the other does not answer for it.
    without_verdict = set(undecided)
    for osv_id in undecided:
        for alias in osv_aliases.get(osv_id, ()):
            if not verdicts.get(alias):
                verdicts.pop(alias, None)
                without_verdict.add(alias)
    return verdicts, frozenset(sorted(without_verdict)[:_MAX_VERDICTS] if unseen else ())


def _names_go_itself(entry: dict[str, object]) -> bool:
    """Whether an OSV record names the standard library or the toolchain, alone
    or beside a module."""
    affected = entry.get("affected")
    for item in affected if isinstance(affected, list) else ():
        module = item.get("package") if isinstance(item, dict) else None
        if isinstance(module, dict) and module.get("name") in _GO_ITSELF:
            return True
    return False


def _iter_json_objects(text: str) -> Iterator[object]:
    """Yield top-level JSON objects from a possibly-concatenated stream.

    ``json.JSONDecoder.raw_decode`` reads one value at a time and reports how far
    it got, so we can walk a stream of objects with no separators (the newer
    govulncheck format) OR one-per-line (older). On a decode error we skip a
    single character and retry — this drops trailing garbage / a truncated final
    object without aborting the whole parse.
    """
    decoder = json.JSONDecoder()
    idx = 0
    n = len(text)
    # Bound the number of objects so a hostile stream of millions of tiny
    # objects cannot pin the worker.
    emitted = 0
    while idx < n and emitted < _MAX_OBJECTS:
        # Skip whitespace between objects.
        while idx < n and text[idx] in " \t\r\n":
            idx += 1
        if idx >= n:
            break
        try:
            obj, end = decoder.raw_decode(text, idx)
        except (json.JSONDecodeError, ValueError):
            # Not a valid value at this position — skip one char and retry. This
            # is how we tolerate a corrupt/truncated tail or interleaved noise.
            idx += 1
            continue
        if end <= idx:  # pragma: no cover — defensive against a zero-width decode
            idx += 1
            continue
        idx = end
        emitted += 1
        yield obj


def _trace_is_reachable(trace: object) -> bool:
    """True iff any trace frame names a concrete ``function`` (call-level).

    govulncheck trace frames go shallow→deep; a frame carrying a non-empty
    ``function`` field means the analyser found a call path INTO the vulnerable
    symbol. A trace of only module/package frames means "present but not
    called" → not reachable. A missing / non-list trace is treated as not
    reachable (it cannot demonstrate a call path).
    """
    if not isinstance(trace, list):
        return False
    for frame in trace:
        if isinstance(frame, dict):
            fn = frame.get("function")
            if isinstance(fn, str) and fn.strip():
                return True
    return False


def _fan_out_aliases(
    go_verdict: dict[str, bool], osv_aliases: dict[str, list[str]]
) -> dict[str, bool]:
    """Merge each GO-id verdict onto its CVE/GHSA aliases.

    DT findings key on CVE/GHSA ids (``vulnerabilities.external_id``), but
    govulncheck reports GO-ids — so a verdict is only useful if it also lands on
    the aliases. ``True`` always wins on a collision. Capped at ``_MAX_VERDICTS``
    total entries so a hostile alias explosion cannot balloon the map.
    """
    out: dict[str, bool] = {}

    def _put(key: str, value: bool) -> None:
        if len(out) >= _MAX_VERDICTS and key not in out:
            return
        if out.get(key):  # already True — never downgrade
            return
        out[key] = value

    for go_id, verdict in go_verdict.items():
        _put(go_id, verdict)
        for alias in osv_aliases.get(go_id, ()):
            _put(alias, verdict)
    return out


def _clean_id(value: object) -> str | None:
    """Validate + normalise a vulnerability id token from untrusted JSON.

    Returns the uppercased, stripped id when it is a non-empty string within the
    length bound, else ``None``. Uppercasing matches how the task compares
    against ``vulnerabilities.external_id`` (GO-/CVE-/GHSA- ids are conventionally
    upper). We do NOT charset-filter here — the task only ever uses these as
    dict keys / equality probes against a known id set, so a weird token simply
    never matches; rejecting only oversized / non-string keeps the parser
    permissive without creating a downstream injection surface.
    """
    if not isinstance(value, str):
        return None
    token = value.strip()
    if not token or len(token) > _MAX_ID_LEN:
        return None
    return token.upper()


__all__ = [
    "GovulncheckError",
    "GovulncheckFailed",
    "GovulncheckNotAModule",
    "GovulncheckNotInstalled",
    "GovulncheckTimeout",
    "ReachabilityResult",
    "SOURCE_LABEL",
    "may_be_built",
    "run_govulncheck",
]
