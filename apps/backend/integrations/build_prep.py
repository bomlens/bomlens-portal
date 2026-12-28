# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Build preparation: the lockfiles cdxgen needs, before it reads the source.

Runs the scanned project's own build tools, so only ``worker-build`` calls it
(``integrations.build_worker.job``).
"""

from __future__ import annotations

import re
import shutil
import subprocess  # noqa: S404 - fixed argument lists, no shell
import tomllib
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import structlog

from integrations._secret_scrub import scrubbed_head
from integrations._subprocess_env import scrubbed_env_for_prep

log = structlog.get_logger("integrations.build_prep")

#: Told why a step ended degraded: ``failed``, ``timeout`` or ``not_installed``.
OutcomeHook = Callable[[str], None]

# Per-language step timeout. 5 minutes is enough for `bundle lock` /
# `cargo generate-lockfile` / `go mod tidy` / `dotnet restore` on the
# pilot repos in the 2026-05-07 matrix (none exceeded ~60s) while still
# capping a runaway resolver before it eats the scan's 60-min budget.
_PREP_STEP_TIMEOUT_SECONDS = 300



def new_repository(project: Path) -> None:
    """An empty repository where the checkout had one. The source comes without
    its history; build tools that ask git for a version stop without one."""
    who = ["-c", "user.name=build", "-c", "user.email=build@localhost"]
    for command in (
        ["git", "init", "--quiet"],
        ["git", *who, "commit", "--quiet", "--allow-empty", "--message", "source"],
    ):
        done = subprocess.run(  # noqa: S603 - fixed arguments
            command, cwd=project, env=scrubbed_env_for_prep(), capture_output=True, check=False
        )
        if done.returncode != 0:
            return


def prepare_for_cdxgen(
    *, source_dir: Path, scan_uuid: uuid.UUID, on_outcome: OutcomeHook
) -> None:
    """Run language-specific lockfile / dependency-resolution steps before
    handing the workspace to cdxgen.

    cdxgen reads existing lockfiles (Gemfile.lock / Cargo.lock / go.sum /
    `obj/project.assets.json`) to enumerate transitive dependencies. When
    those are absent the SBOM only lists direct deps - or zero, depending
    on the ecosystem.

    Each step runs at most once per scan and is best-effort: a failure
    logs a warning and the scan continues. We never raise from here - the
    surrounding `_run_pipeline` would map any exception onto the scan's
    terminal-failure path, but a missing transitive deps list is a
    degraded-output scenario, not a fatal one.
    """
    timeout = _PREP_STEP_TIMEOUT_SECONDS

    if (source_dir / "Gemfile").exists() and not (source_dir / "Gemfile.lock").exists():
        _run_prep("bundle lock", ["bundle", "lock"], source_dir, timeout, scan_uuid, on_outcome)
    if (source_dir / "Cargo.toml").exists() and not (source_dir / "Cargo.lock").exists():
        _run_prep(
            "cargo generate-lockfile",
            ["cargo", "generate-lockfile"],
            source_dir,
            timeout,
            scan_uuid,
            on_outcome,
        )
    if (source_dir / "go.mod").exists():
        # `go mod tidy` is idempotent - re-running with go.sum already
        # present just verifies the graph. Run unconditionally so a
        # partial / out-of-date go.sum is healed before cdxgen reads it.
        _run_prep("go mod tidy", ["go", "mod", "tidy"], source_dir, timeout, scan_uuid, on_outcome)
    if any(source_dir.glob("*.csproj")) and shutil.which("dotnet"):
        _run_prep(
            "dotnet restore", ["dotnet", "restore"], source_dir, timeout, scan_uuid, on_outcome
        )

    # Lockfile-only ecosystems where the worker image has no resolver binary
    # (no `yarn`, no `poetry`) and we cannot run a live install offline. cdxgen
    # parses these from on-disk manifests instead - see G4 fixtures batch.
    _prepare_yarn(source_dir=source_dir, scan_uuid=scan_uuid)
    _prepare_poetry(source_dir=source_dir, scan_uuid=scan_uuid)

    # npm LAST, on purpose: `_prepare_yarn` may have just removed an empty
    # `yarn.lock`. Only after that does a lockless `package.json` need a
    # ``--package-lock-only`` generation - otherwise cdxgen full-installs
    # node_modules and scrapes nested dependency ``flake.lock`` files, emitting
    # phantom ``pkg:nix/*`` components (node-yarn fixtures e2e regression).
    _prepare_npm(source_dir=source_dir, scan_uuid=scan_uuid, on_outcome=on_outcome)


def _prepare_npm(*, source_dir: Path, scan_uuid: uuid.UUID, on_outcome: OutcomeHook) -> None:
    """Generate a *lockfile-only* npm lock for a lockless npm project.

    Why: cdxgen, given a ``package.json`` with no lockfile, runs a full
    ``npm install`` to materialise ``node_modules`` and then resolves deps from
    it. That has two problems observed in the fixtures e2e:

    1. **Spurious components** - cdxgen recurses (``-r``) into the freshly
       installed ``node_modules`` and parses *nested, dependency-shipped*
       manifests (e.g. a ``flake.lock`` bundled inside ``node_modules/lodash``),
       emitting phantom ``pkg:nix/nixpkgs`` / ``pkg:nix/flake-utils`` components
       that are NOT dependencies of the scanned project.
    2. Cost - a full install is slower and pulls every package's contents.

    Pre-generating the lock with ``npm install --package-lock-only`` produces
    ``package-lock.json`` (the full *transitive* graph) WITHOUT a
    ``node_modules`` tree, so cdxgen reads the lock and never walks installed
    package internals - accurate transitive deps, no nested-manifest noise.

    Best-effort and offline-tolerant: skipped when ``npm`` is absent or a lock
    already exists; a failure (no network, private registry) logs a warning and
    cdxgen still falls back to ``package.json`` direct deps.
    """
    package_json = source_dir / "package.json"
    if not package_json.is_file():
        return
    existing_locks = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
    if any((source_dir / name).is_file() for name in existing_locks):
        return  # A lock already exists - cdxgen parses it; do not full-install.
    if not shutil.which("npm"):
        return
    _run_prep(
        "npm package-lock-only",
        [
            "npm",
            "install",
            "--package-lock-only",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
        ],
        source_dir,
        _PREP_STEP_TIMEOUT_SECONDS,
        scan_uuid,
        on_outcome,
    )


def _prepare_yarn(*, source_dir: Path, scan_uuid: uuid.UUID) -> None:
    """Heal a yarn project whose ``yarn.lock`` is empty or missing.

    cdxgen's npm path *prefers* ``yarn.lock`` over ``package.json`` when the
    lock is present: it parses the lock and never falls back to the manifest.
    An **empty** ``yarn.lock`` (0 bytes - common when teams gitignore the
    lock, as the node-yarn fixture does) therefore yields 0 components even
    though ``package.json`` lists real dependencies.

    The worker image ships no ``yarn`` binary and a real ``yarn install``
    needs network anyway, so we cannot regenerate the lock offline. Instead
    we remove the empty/whitespace-only lock so cdxgen falls back to
    ``package.json`` and at least enumerates the **direct** dependencies. A
    populated ``yarn.lock`` (transitive graph already resolved) is left
    untouched - it is the richer source.
    """
    package_json = source_dir / "package.json"
    yarn_lock = source_dir / "yarn.lock"
    if not package_json.is_file() or not yarn_lock.is_file():
        return
    try:
        # An empty lock is the broken case. We treat whitespace-only as empty
        # too - some tools touch a placeholder header line with no entries.
        if yarn_lock.read_text(encoding="utf-8", errors="replace").strip():
            return  # Populated lock - cdxgen has the full transitive graph.
        yarn_lock.unlink()
    except OSError as exc:
        log.warning(
            "prep_yarn_unlock_failed",
            scan_id=str(scan_uuid),
            error=str(exc),
        )
        return
    log.info(
        "prep_yarn_empty_lock_removed",
        scan_id=str(scan_uuid),
        detail="empty yarn.lock removed so cdxgen falls back to package.json",
    )


def _prepare_poetry(*, source_dir: Path, scan_uuid: uuid.UUID) -> None:
    """Synthesize a ``requirements.txt`` for a lock-less legacy Poetry project.

    cdxgen resolves ``[tool.poetry.dependencies]`` (Poetry's legacy,
    non-PEP-621 table) only by shelling out to ``poetry``. The worker image
    ships no ``poetry`` binary (``spawnSync poetry ENOENT``) and there is no
    ``poetry.lock`` to parse, so cdxgen reports 0 components - even though the
    manifest pins concrete versions.

    cdxgen *does* parse ``requirements.txt`` via its pip path without any
    extra tooling, so we translate each pinned, exact-version Poetry dep into
    a ``name==version`` requirements line. This is best-effort and intended to
    surface **direct** dependencies; the full transitive graph still requires
    a real ``poetry.lock`` (devops hand-off if transitive depth matters).

    We never overwrite an existing ``requirements.txt`` (operator's source of
    truth), never act when a ``poetry.lock`` exists (richer), and skip
    PEP-621 ``[project.dependencies]`` projects - cdxgen handles those
    natively.
    """
    pyproject = source_dir / "pyproject.toml"
    if not pyproject.is_file():
        return
    if (source_dir / "poetry.lock").is_file():
        return  # cdxgen reads the lock - full graph available.
    if (source_dir / "requirements.txt").is_file():
        return  # Do not clobber an existing requirements source.

    try:
        with pyproject.open("rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        log.warning(
            "prep_poetry_pyproject_unreadable",
            scan_id=str(scan_uuid),
            error=str(exc),
        )
        return

    poetry_deps = (
        data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        if isinstance(data.get("tool"), dict)
        else {}
    )
    if not isinstance(poetry_deps, dict) or not poetry_deps:
        return  # Not a legacy-Poetry layout (PEP-621 handled by cdxgen).

    lines = _poetry_deps_to_requirements(poetry_deps)
    if not lines:
        log.info(
            "prep_poetry_no_pinned_deps",
            scan_id=str(scan_uuid),
            detail="no exact-version poetry deps to translate",
        )
        return

    try:
        (source_dir / "requirements.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    except OSError as exc:
        log.warning(
            "prep_poetry_requirements_write_failed",
            scan_id=str(scan_uuid),
            error=str(exc),
        )
        return
    log.info(
        "prep_poetry_requirements_synthesized",
        scan_id=str(scan_uuid),
        deps=len(lines),
    )


def _poetry_deps_to_requirements(poetry_deps: dict[str, Any]) -> list[str]:
    """Translate a ``[tool.poetry.dependencies]`` table to pip requirement lines.

    Poetry version specs use the caret/tilde families plus PEP-440 operators.
    cdxgen's requirements parser keys components off an exact ``==`` pin, so we
    only emit lines for **exact** pins (a bare ``"2.31.0"`` or an explicit
    ``"==2.31.0"``). Range specs (``^1``, ``~=2``, ``>=1,<2``, ``*``) cannot be
    pinned to a single version offline, and a table-form dep (git/path/extras)
    has no installable version here - both are skipped rather than guessed.
    The ``python`` interpreter constraint is always dropped (not a package).
    """
    requirements: list[str] = []
    for name, spec in poetry_deps.items():
        if name.lower() == "python":
            continue
        if not isinstance(spec, str):
            continue  # Table form: {git=..}, {path=..}, {version=.., extras=..}.
        version = spec.strip()
        if version.startswith("=="):
            version = version[2:].strip()
        # Reject any spec that still carries a range/wildcard operator after
        # stripping a leading ``==``. Exact pins are bare digits-and-dots(+pre).
        if not re.fullmatch(r"[0-9][0-9A-Za-z.\-+!]*", version):
            continue
        requirements.append(f"{name}=={version}")
    return requirements


def _run_prep(
    name: str,
    cmd: list[str],
    cwd: Path,
    timeout: int,
    scan_uuid: uuid.UUID,
    on_outcome: OutcomeHook,
) -> None:
    """Best-effort prep - log failure but don't abort the scan.

    cdxgen still produces a partial SBOM from raw source if prep fails,
    so a Gemfile-only repo with a flaky network is degraded but not
    broken. We capture stdout/stderr (text) so structlog can record
    actionable failure context - limited to 500 chars to bound a runaway
    resolver's diagnostic spew, which has been seen on cargo network
    timeouts.

    Security: ``cmd`` is a hardcoded list that originates in
    ``prepare_for_cdxgen`` (no user input). ``cwd`` is the scan's own
    workspace directory, which the worker created earlier in this
    pipeline. There is no shell interpolation. Bandit's S603 warning
    ("subprocess call - check for execution of untrusted input") is a
    false positive for this controlled invocation.

    The subprocess receives a scrubbed env (``scrubbed_env_for_prep``) - worker
    secrets like ``DT_API_KEY`` / ``SECRET_KEY`` / ``DATABASE_URL`` /
    ``*_WEBHOOK_URL`` are not inherited, so a hostile clone cannot use
    a malicious NuGet feed or Go ``replace`` directive to exfiltrate
    them through resolver telemetry.
    """
    try:
        result = subprocess.run(  # noqa: S603 - see docstring
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=scrubbed_env_for_prep(),
        )
        log.info(
            "prep_finished",
            step=name,
            scan_id=str(scan_uuid),
            returncode=result.returncode,
        )
        if result.returncode != 0:
            # Same defence as integrations/cdxgen.py's CdxgenFailed (security
            # review HIGH, private-registry-auth-mount PR): `npm install
            # --package-lock-only` / `dotnet restore` can hit a
            # credential-bearing private-registry URL and echo it into
            # stderr on failure. This step never raises (best-effort prep),
            # so it does not reach scan.error_message, but the raw bytes
            # still must not land in the structured log unscrubbed.
            # Hidden before it is cut to 500: a value the cut falls in no longer
            # matches. The first cut only bounds what the patterns read.
            log.warning(
                "prep_failed",
                step=name,
                scan_id=str(scan_uuid),
                stderr=scrubbed_head(result.stderr or "", 500),
            )
            on_outcome("failed")
    except subprocess.TimeoutExpired:
        log.warning(
            "prep_timeout",
            step=name,
            scan_id=str(scan_uuid),
            timeout=timeout,
        )
        on_outcome("timeout")
    except OSError as exc:
        # FileNotFoundError (no language layer in the worker image) +
        # PermissionError (workspace mounted noexec) + the wider OSError
        # family - all are "host condition is degraded, prep cannot run"
        # rather than "scan should abort". Log and let cdxgen extract
        # whatever it can from the bare source. We deliberately do NOT
        # catch bare ``Exception`` here so a real bug in our wrapper still
        # bubbles up to the surrounding terminal-failure path.
        log.warning(
            "prep_unavailable",
            step=name,
            scan_id=str(scan_uuid),
            cmd=cmd[0],
            error=str(exc),
        )
        on_outcome("not_installed" if isinstance(exc, FileNotFoundError) else "failed")
