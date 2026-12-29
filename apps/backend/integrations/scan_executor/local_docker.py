# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""On-prem sidecar executor — run cdxgen in an environment-specific container.

For an Android source tree the worker has no Android SDK, so the Android Gradle
Plugin cannot resolve the dependency graph and cdxgen yields 0 components. This
executor routes ``detected_env == "android"`` to a one-shot
``sbom-scanner-android-sdk<API>`` sidecar (started via the host Docker socket)
that runs ``gradle :app:dependencies`` + cdxgen on a copy of the source. The
worker reads the SBOM and the lockfiles from that copy and continues with its
own (sign / scancode / trivy / persist).

Every other environment goes to ``worker-build``; increment 5 widens the routed
set. The whole path is gated behind ``SCAN_EXECUTOR=local_docker``
(default ``inprocess``); it is on-prem only (the Docker socket is a host-escape
surface — increment 6 hardens it behind a socket proxy + egress allow-list).

Constraints handled here:
- The workspace is a *named volume*; the sidecar is given the folder with the
  copy and nothing else, at the scan's own path, see :mod:`._docker_volume`.
- The sidecar runs only on the network ``SCAN_SIDECAR_NETWORK`` names.
- The build-prep script is passed *inline* (``sh -c <script>``) because a script
  on the worker's filesystem cannot be bind-mounted into the sidecar (same
  named-volume constraint).
- Celery's SIGTERM revoke does not reach the sidecar (not a child), so the
  container is force-removed in a ``finally``. A hard SIGKILL can still orphan it;
  a startup reaper is deferred to increment 6.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
from pathlib import Path

import structlog

from core.config import scan_backend_mode
from integrations import cdxgen as cdxgen_adapter
from integrations._line_streamer import LineCallback, run_with_line_streaming
from integrations._secret_scrub import scrubbed_head
from integrations.build_prep import new_repository
from integrations.build_worker import archive, protocol
from integrations.scan_executor import source_detect
from integrations.scan_executor._docker_volume import DockerVolumeError, folder_run_args
from integrations.scan_executor.base import (
    CancelCheck,
    PrepHook,
    PrepOutcomeHook,
    SbomGenRequest,
    SbomGenResult,
    ScanExecutor,
    StageHook,
)
from integrations.scan_executor.inprocess import InProcessExecutor

log = structlog.get_logger("integrations.scan_executor.local_docker")

# General multi-language build-prep, shipped beside this module and passed inline
# to the sidecar (covers gradle/cargo/go/pip/dotnet/swift/bundle; cdxgen handles
# maven/npm/composer itself). Verified to reproduce the Android 67-component graph.
_BUILD_PREP_SOURCE = Path(__file__).with_name("build_prep_source.sh")

# Which detected environments route to a sidecar (default: the verified gap only).
# node/go/rust/ruby/java/python/php/dotnet resolve identically in our all-in-one
# worker (Colima-verified), so routing them is opt-in for isolation, not detection.
_DEFAULT_ROUTED_ENVS = "android"

# Sentinel for SCAN_LOCAL_DOCKER_ENVS that routes every environment, rather than
# requiring an operator to enumerate each one by name. Scanning source whose
# build tooling is not trusted (self-resource-validation-plan-2026-08-30.md
# §6-3: a large cohort of public repositories) needs every ecosystem isolated,
# and a hand-written list is one missed language away from an unsandboxed
# build running arbitrary code on the worker.
_ALL_ENVS_SENTINEL = "all"

# Matches the cdxgen adapter's default per-stage timeout.
_DEFAULT_SIDECAR_TIMEOUT = 30 * 60

# Gradle spawns many helper processes; keep the pids cap generous.
_DEFAULT_PIDS_LIMIT = "4096"

# Capability hardening (increment 6). Drop ALL Linux capabilities, then add back
# only the minimal set build tools need. Verified on Colima against the Android
# gradle/AGP build: `--cap-drop=ALL` alone yields 0 components ("No packages
# found"); restoring these five (file ownership + setuid/setgid for process
# forking) restores the full 67-component graph. This removes the ~9 Docker
# default caps a scan never needs (NET_RAW, NET_BIND_SERVICE, MKNOD, SYS_CHROOT,
# KILL, AUDIT_WRITE, SETPCAP, SETFCAP, NET_BIND). Operators can retune both knobs
# for other ecosystems (CLAUDE.md rule #11).
_DEFAULT_CAP_DROP = "ALL"
_DEFAULT_CAP_ADD = "CHOWN,DAC_OVERRIDE,FOWNER,SETGID,SETUID"

# Bound the untrusted build's resources by default so it cannot OOM the host
# (which would crash-loop Postgres on a shared box). pids alone does not bound
# memory. Operators retune via env (rule #11).
_DEFAULT_MEMORY = "4g"
_DEFAULT_CPUS = "2"

# Sidecar labels so an orphan reaper can find exactly our containers.
_LABEL_ROLE = "bomlens_portal.role=scan-sidecar"

# Redact a PEM private-key block if an untrusted build echoes one to stderr
# (the streamed log lines pass through the shared credential scrubber, but that
# one does not match PEM blocks — and a key would never be present at all once
# the named-volume default stops sharing /cosign; this is defense in depth).
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)


class _UnpinnedImageError(RuntimeError):
    """The resolved sidecar image is not reproducibly pinned (floating tag)."""


def _allow_unpinned_image() -> bool:
    return os.getenv("SCAN_ALLOW_UNPINNED_IMAGE", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def _routed_envs() -> frozenset[str] | None:
    """Detected environments to route to a sidecar (SCAN_LOCAL_DOCKER_ENVS).

    ``None`` means the ``"all"`` sentinel: every environment routes.

    Two fail-open shapes get corrected here rather than left to fall through
    silently (security review, self-resource-validation-plan-2026-08-30.md
    §6-3):

    - An explicitly blank/whitespace value (as opposed to unset) would
      otherwise parse to an empty set -- "route nothing", which drops even
      the default's Android isolation rather than falling back to it.
      ``os.getenv(name, default)`` only substitutes the default when the
      variable is unset, not when it is set to blank, so that fallback has
      to happen here.
    - ``"all"`` matched only the whole trimmed string, so a natural-looking
      value like ``"android,all"`` (combining the two forms the docs show)
      silently fell through to the per-token branch and produced
      ``{"android", "all"}`` -- functionally identical to ``"android"``
      alone, since no detected environment is ever literally ``"all"``, and
      with no warning that most of what was asked for was ignored.
    """
    raw = os.getenv("SCAN_LOCAL_DOCKER_ENVS", _DEFAULT_ROUTED_ENVS).strip()
    if not raw:
        log.warning(
            "scan_local_docker_envs_blank_falls_back_to_default",
            default=_DEFAULT_ROUTED_ENVS,
        )
        raw = _DEFAULT_ROUTED_ENVS
    parts = [e.strip() for e in raw.split(",") if e.strip()]
    if any(p.lower() == _ALL_ENVS_SENTINEL for p in parts):
        if len(parts) > 1:
            log.warning(
                "scan_local_docker_envs_all_combined_with_others",
                raw=raw,
                detail=(
                    "'all' already routes every environment; the other "
                    "entries are redundant and were ignored"
                ),
            )
        return None
    return frozenset(parts)


def _is_routed(detected_env: str) -> bool:
    routed = _routed_envs()
    return routed is None or detected_env in routed


def _pids_limit() -> str:
    return os.getenv("SCAN_SIDECAR_PIDS_LIMIT", _DEFAULT_PIDS_LIMIT)


def _safe_token(name: str, value: str) -> str:
    """Reject an env value that could smuggle an extra ``docker run`` flag.

    Values flow into the argv as single tokens, but a value containing
    whitespace (``"host --privileged"``) or a leading dash could be re-read as a
    separate flag if a future edit splits it. Fail closed on anything suspicious.
    """
    v = value.strip()
    if not v or v != value or " " in v or "\t" in v or v.startswith("-"):
        raise DockerVolumeError(
            f"unsafe value for {name!r}: must be a single bare token, got {value!r}",
        )
    return v


def _cap_flag_args(env_name: str, default: str, flag: str) -> list[str]:
    """Expand a comma-separated capability list into repeated ``flag`` args."""
    args: list[str] = []
    for cap in os.getenv(env_name, default).split(","):
        cap = cap.strip()
        if cap:
            args += [flag, cap]
    return args


def _security_run_args() -> list[str]:
    """Sidecar isolation flags: no privilege escalation, pids cap, dropped caps."""
    args = [
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        _pids_limit(),
    ]
    args += _cap_flag_args("SCAN_SIDECAR_CAP_DROP", _DEFAULT_CAP_DROP, "--cap-drop")
    args += _cap_flag_args("SCAN_SIDECAR_CAP_ADD", _DEFAULT_CAP_ADD, "--cap-add")
    return args


#: What reading an answer of another shape raises.
_NOT_NETWORKS = (ValueError, TypeError, AttributeError)


def _own_networks() -> set[str]:
    """Names and ids of the networks this worker is on; none outside a container."""
    if not os.path.exists("/.dockerenv") and not os.path.exists("/run/.containerenv"):
        return set()
    asked = ["docker", "container", "inspect", "--format", "{{json .NetworkSettings.Networks}}"]
    try:
        done = subprocess.run(  # noqa: S603 - fixed arguments
            [*asked, _safe_token("the host name", socket.gethostname())],
            capture_output=True,
            check=True,
            timeout=30,
        )
        joined = json.loads(done.stdout)
        return {*joined, *(network["NetworkID"] for network in joined.values())}
    except (OSError, subprocess.SubprocessError, LookupError, *_NOT_NETWORKS) as exc:
        raise DockerVolumeError("the networks of this worker could not be read") from exc


def _refuse_a_shared_network(network: str) -> None:
    """The names the BomLens engine refuses for its own containers, and the
    network of worker-build."""
    # Imported here: the engine imports this package's base classes.
    from integrations.bomlens.engine import REFUSED_NETWORKS

    refused = {"host", "none", "bridge", "default", "trustedoss-scan-build", *REFUSED_NETWORKS}
    if (
        network.lower() in refused
        or ":" in network
        # An id would name a refused network without its name.
        or re.fullmatch(r"[0-9a-f]{12,64}", network)
        or network in _own_networks()
    ):
        raise DockerVolumeError(
            f"SCAN_SIDECAR_NETWORK={network!r} is not a network of its own",
        )


class LocalDockerExecutor(ScanExecutor):
    """Run the SBOM-generation stage in a per-environment Docker sidecar."""

    name = "local_docker"

    def generate_sbom(
        self,
        request: SbomGenRequest,
        *,
        prep: PrepHook | None = None,
        stage: StageHook | None = None,
        line_callback: LineCallback | None = None,
        cancel_check: CancelCheck | None = None,
        on_prep_outcome: PrepOutcomeHook | None = None,
    ) -> SbomGenResult:
        # Mock backend (tests / smoke) is an in-process concern — never spawn a
        # real sidecar for it.
        if scan_backend_mode() == "mock":
            return InProcessExecutor().generate_sbom(
                request, stage=stage, line_callback=line_callback, cancel_check=cancel_check
            )

        # Route only the configured environments to a sidecar; everything else
        # runs in worker-build. DEFAULT = "android": Colima verification (2026-06-14)
        # showed our all-in-one worker resolves transitive deps for
        # node/go/rust/ruby/java/python/php/dotnet IDENTICALLY to the dedicated
        # cdxgen images (e.g. node 68==68, rust 15==15), so routing those buys no
        # detection gain on-prem; Android is the one verified gap (0→67, no SDK in
        # the worker). Operators wanting per-build isolation (or scanning source
        # whose build tooling isn't trusted, e.g. a cohort of public repos) widen
        # the set via SCAN_LOCAL_DOCKER_ENVS, up to and including "all" (see docs).
        if not _is_routed(request.detected_env):
            log.info(
                "local_docker_uses_worker_build",
                scan_id=str(request.scan_uuid),
                detected_env=request.detected_env,
                reason="env_not_routed",
            )
            return self._fallback(request, stage, line_callback, cancel_check, on_prep_outcome)

        if shutil.which("docker") is None:
            log.warning(
                "local_docker_no_docker_cli_uses_worker_build",
                scan_id=str(request.scan_uuid),
            )
            return self._fallback(request, stage, line_callback, cancel_check, on_prep_outcome)

        # Sidecar owns prep internally; advance stages to preserve the progress
        # contract, then run the container.
        if stage is not None:
            stage("prep")
        if stage is not None:
            stage("cdxgen")
        try:
            return self._run_sidecar(request, line_callback=line_callback)
        except (DockerVolumeError, _UnpinnedImageError):
            # Misconfiguration (no workspace volume named / unpinned image / unsafe
            # env value) must not fail the scan; use worker-build and warn.
            log.warning(
                "local_docker_config_unsafe_uses_worker_build",
                scan_id=str(request.scan_uuid),
                exc_info=True,
            )
            # Stages already advanced; fallback re-advances harmlessly (idempotent).
            return self._fallback(request, stage, line_callback, cancel_check, on_prep_outcome)

    # ----------------------------------------------------------------- helpers

    def _fallback(
        self,
        request: SbomGenRequest,
        stage: StageHook | None,
        line_callback: LineCallback | None,
        cancel_check: CancelCheck | None,
        on_prep_outcome: PrepOutcomeHook | None,
    ) -> SbomGenResult:
        # Imported here: the client imports this package's base classes.
        from integrations.build_worker.client import BuildWorkerExecutor

        # What no sidecar takes goes to worker-build, never to this worker.
        return BuildWorkerExecutor().generate_sbom(
            request,
            stage=stage,
            line_callback=line_callback,
            cancel_check=cancel_check,
            on_prep_outcome=on_prep_outcome,
        )

    def _resolve_image(self, request: SbomGenRequest) -> str:
        """Pick the sidecar image for the detected environment.

        Android uses its API-tagged SDK image (the detection gap); every other
        routed env uses the matching cdxgen language image. The image must be
        reproducibly pinned (rule #9) unless the operator allows unpinned for dev.
        """
        env = request.detected_env
        if env == "android":
            # K-f2: read compileSdk from the RESOLVED project root (the dir
            # detection ran on) — the gradle files live in the git-clone root,
            # a level below source_dir, and this read is non-recursive.
            api = source_detect.android_compile_sdk(request.effective_root)
            image = source_detect.android_image(api)
        else:
            image = source_detect.image_for_env(env)
        if not source_detect.image_is_pinned(image) and not _allow_unpinned_image():
            raise _UnpinnedImageError(
                f"refusing to run unpinned image {image!r}; pin its tag "
                "(semver or sha256:<digest>) or set SCAN_ALLOW_UNPINNED_IMAGE=1 for dev",
            )
        return image

    def _run_sidecar(
        self, request: SbomGenRequest, *, line_callback: LineCallback | None
    ) -> SbomGenResult:
        image = self._resolve_image(request)
        request.output_dir.mkdir(parents=True, exist_ok=True)
        sbom_path = request.output_dir / protocol.SBOM_NAME
        copy = self._copy_source(request)
        container = f"bomlens-portal-scan-{request.scan_uuid.hex}"
        timeout = request.timeout_seconds or _DEFAULT_SIDECAR_TIMEOUT

        cmd = self._docker_cmd(
            request, image=image, sbom_path=sbom_path, container=container, copy=copy
        )
        log.info(
            "local_docker_sidecar_start",
            scan_id=str(request.scan_uuid),
            detected_env=request.detected_env,
            image=image,
            container=container,
        )

        try:
            completed = run_with_line_streaming(
                cmd,
                timeout_seconds=timeout,
                cwd=None,
                env=None,  # the docker CLI inherits the worker env (PATH/DOCKER_HOST)
                line_callback=line_callback,
                stage="cdxgen",
            )
        except subprocess.TimeoutExpired as exc:
            raise cdxgen_adapter.CdxgenTimeout(
                f"{request.detected_env} sidecar exceeded {timeout}s "
                f"for scan {request.scan_uuid}",
            ) from exc
        finally:
            # --rm handles the normal exit; this reclaims a container left alive by
            # a timeout-killed CLI or an interrupted/cancelled run. Best-effort.
            self._force_remove(container)

        if completed.returncode != 0:
            # The sidecar runs untrusted build code that could echo a secret to
            # stderr; redact PEM private-key blocks and credentials before this
            # lands in the persisted scan error, and before it is cut.
            stderr = scrubbed_head(
                _PRIVATE_KEY_RE.sub(
                    "***(private key redacted)***",
                    completed.stderr.decode("utf-8", errors="replace"),
                ),
                1000,
            )
            raise cdxgen_adapter.CdxgenFailed(
                f"{request.detected_env} sidecar exited {completed.returncode}: {stderr}",
            )
        # Imported here: the client imports this package's base classes.
        from integrations.build_worker.client import load_sbom

        self._take_results(request, copy, sbom_path)
        sbom = load_sbom(sbom_path)
        shutil.rmtree(copy, ignore_errors=True)
        log.info(
            "local_docker_sidecar_succeeded",
            scan_id=str(request.scan_uuid),
            detected_env=request.detected_env,
            components=len(sbom.get("components", [])),
            sbom_size_bytes=sbom_path.stat().st_size,
        )
        return SbomGenResult(
            sbom_path=sbom_path,
            sbom=sbom,
            executor=self.name,
            image=image,
            detected_env=request.detected_env,
        )

    def _copy_source(self, request: SbomGenRequest) -> Path:
        """A copy of the source for the sidecar, laid out as the scan's folder.
        Without version control folders, whose settings can hold a login."""
        scan_dir = request.source_dir.parent
        copy = scan_dir / "sidecar"
        shutil.rmtree(copy, ignore_errors=True)
        source = copy / request.source_dir.name
        source.mkdir(parents=True)
        packed = scan_dir / "sidecar.tar"
        try:
            archive.pack_source(request.source_dir, packed)
            with packed.open("rb") as body:
                archive.unpack_source(body, source)
        except archive.ArchiveRefused as exc:
            raise cdxgen_adapter.CdxgenFailed(f"the source could not be copied: {exc}") from exc
        finally:
            packed.unlink(missing_ok=True)
        if (request.effective_root / ".git").exists():
            new_repository(copy / request.effective_root.relative_to(scan_dir))
        return copy

    def _take_results(self, request: SbomGenRequest, copy: Path, sbom_path: Path) -> None:
        """Take the SBOM and the lockfiles out of the copy: regular files below
        it only, through no link, within the size limits."""
        scan_dir = request.source_dir.parent
        root = request.effective_root
        wanted = [(sbom_path, protocol.SBOM_NAME)]
        wanted += [(root / name, name) for name in protocol.LOCKFILE_NAMES]
        for target, name in wanted:
            data = archive.read_beneath(
                copy, copy / target.relative_to(scan_dir), protocol.max_file_bytes(name)
            )
            if data is None:
                if name == protocol.SBOM_NAME:
                    raise cdxgen_adapter.CdxgenFailed(
                        f"{request.detected_env} sidecar produced no usable SBOM",
                    )
                continue
            taken = request.output_dir / f".taken-{name}"
            taken.write_bytes(data)
            archive.put_file(taken, target)

    def _docker_cmd(
        self,
        request: SbomGenRequest,
        *,
        image: str,
        sbom_path: Path,
        container: str,
        copy: Path,
    ) -> list[str]:
        build_prep = _BUILD_PREP_SOURCE.read_text(encoding="utf-8")
        cmd = ["docker", "run", "--rm", "--name", container]
        # Label so an orphan reaper can target exactly our sidecars.
        cmd += ["--label", _LABEL_ROLE, "--label", f"bomlens_portal.scan={request.scan_uuid.hex}"]
        cmd += _security_run_args()

        # Resource bounds default ON (untrusted build must not OOM the host).
        memory = _safe_token(
            "SCAN_SIDECAR_MEMORY", os.getenv("SCAN_SIDECAR_MEMORY", _DEFAULT_MEMORY)
        )
        cmd += ["--memory", memory]
        cpus = _safe_token(
            "SCAN_SIDECAR_CPUS", os.getenv("SCAN_SIDECAR_CPUS", _DEFAULT_CPUS)
        )
        cmd += ["--cpus", cpus]

        # The build needs package registries, so it gets a network, but only one
        # chosen for it: the default bridge and the host's reach other services.
        network = _safe_token("SCAN_SIDECAR_NETWORK", os.getenv("SCAN_SIDECAR_NETWORK", ""))
        _refuse_a_shared_network(network)
        cmd += ["--network", network]

        cmd += folder_run_args(copy, request.source_dir.parent)
        # Sidecar env is a CURATED ALLOW-LIST — never the worker's environment.
        # Worker secrets (SECRET_KEY / DATABASE_URL / *_WEBHOOK_URL / API keys)
        # MUST NOT reach an untrusted-build sidecar; only these three benign,
        # cdxgen-relevant vars are forwarded. (Enforced by a negative test.)
        cmd += ["-e", "HOME=/tmp/sbomhome"]
        if request.fetch_license:
            cmd += ["-e", "FETCH_LICENSE=true"]
        if request.verbose:
            cmd += ["-e", "CDXGEN_DEBUG_MODE=debug"]

        # --entrypoint sh ... -c <script> <argv0> <src> <out> <spec>
        # Validate the (operator-controlled) image ref as a single bare token too,
        # for defense-in-depth symmetry with the resource knobs.
        cmd += [
            "--entrypoint",
            "sh",
            _safe_token("image", image),
            "-c",
            build_prep,
            "build-prep",
            # K-f2: scan the resolved project root, not the outer source_dir —
            # for a git scan the clone is a level below and the sidecar targets
            # a single directory (no cdxgen -r recursion from the mount root).
            str(request.effective_root),
            str(sbom_path),
            request.spec_version,
        ]
        return cmd

    def _force_remove(self, container: str) -> None:
        rm_argv = ["docker", "rm", "-f", container]  # noqa: S607 — vetted binary, fixed argv
        try:
            subprocess.run(  # noqa: S603 — fixed argv, no shell
                rm_argv,
                capture_output=True,
                check=False,
                timeout=30,
            )
        except Exception:  # noqa: BLE001 — cleanup is strictly best-effort
            log.warning("local_docker_force_remove_failed", container=container)


__all__ = ["LocalDockerExecutor"]
