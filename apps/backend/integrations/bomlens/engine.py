# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""BomLens Portal's side of the BomLens engine runner (``bomlens-runner``).

The package runs the engine's execution plan, stage 1 and stage 2 or the image
scan in containers and removes them again. This module is the only place that
imports it. It builds the package's policy from BomLens Portal's settings, keeps the
checks the package does more loosely than BomLens Portal did, and turns its outcomes
and errors into the ones the scan tasks already handle.

What stays here, on purpose:

* the mirror prefix check (:func:`stage1_image_prefix`): the package admits a
  prefix that is only a registry host, which would allow every image in it;
* the refusal of a run whose stage 1 could not start: the package carries on
  with stage 2 then (a reduced scan), BomLens Portal fails the scan, as before;
* the refusal of a missing Trivy database, and of the compose networks of the
  database and the Docker API as an egress network;
* the last lines the result container printed, cleaned of credentials and
  control characters, in the error of a run that left no manifest;
* the scan-cancellation poll, which reads the scan's status.

Nothing here reads a result: :mod:`integrations.bomlens.contract` and
:mod:`tasks.bomlens_result` still do, from the folder the package fills.
"""

from __future__ import annotations

import os
import secrets
import shutil
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import structlog
from bomlens_runner import (
    BomLensError as PackageError,
)
from bomlens_runner import (
    ContainerStillRunning,
    EngineContainer,
    Images,
    RunnerPolicy,
    ScanCancelled,
    SecretRef,
    Timeouts,
    Volume,
    run_image_scan,
    run_match_review,
    run_source_scan,
)
from bomlens_runner import (
    EngineWroteNoResult as PackageWroteNoResult,
)
from bomlens_runner.backend import (
    LABEL_COMPONENT,
    LABEL_NETWORK,
    LABEL_PART_OF,
    LABEL_SCAN,
    NETWORK_NONE,
    PART_OF,
    VOLUME_WORKSPACE,
    ContainerSpec,
    MountSpec,
)
from bomlens_runner.docker import DockerBackend, DockerOptions
from bomlens_runner.kubernetes import KubeApi, KubernetesBackend, KubernetesOptions
from celery.exceptions import SoftTimeLimitExceeded

from core.config import (
    bomlens_deep_license_image,
    bomlens_image,
    bomlens_image_scan_timeout_seconds,
    bomlens_network,
    bomlens_stage1_image_prefix,
    bomlens_stage1_read_only_root,
    bomlens_stage1_repositories,
    bomlens_stage1_timeout_seconds,
    bomlens_stage2_timeout_seconds,
    bomlens_trivy_cache_volume,
    engine_k8s_fs_group,
    engine_k8s_image_pull_secrets,
    engine_k8s_namespace,
    engine_k8s_node_selector,
    engine_k8s_priority_class,
    engine_k8s_secret_name,
    engine_k8s_service_account,
    engine_k8s_trivy_claim,
    engine_k8s_workspace_claim,
    portal_instance_id,
    scan_engine_backend,
    workspace_root,
)
from integrations.bomlens import contract, registry_env, registry_files, source_match
from integrations.bomlens.engine_util import (
    ERROR_TAIL_LINE_CHARS,
    ERROR_TAIL_LINES,
    PROXY_ADDRESS_ENV,
    PROXY_ENV,
    BomLensEngineError,
    image_target,
    output_tail,
    passable_value,
    stage1_image_prefix,
    trivy_db_max_age_days,
)
from integrations.bomlens.stage1_names import LicenseEntryNames, read_names

log = structlog.get_logger("integrations.bomlens.engine")

#: Docker networks that are the compose files' own (database, Docker API), on
#: top of the ones the package refuses (``host``, ``none``, ``bridge``,
#: ``default``). An engine container on either would reach BomLens Portal's database.
REFUSED_NETWORKS: Final = ("trustedoss", "trustedoss-docker-api")

#: The label that scopes engine containers to this installation
#: (``BOMLENS_PORTAL_INSTANCE_ID``). The reaper lists only containers carrying
#: it with this installation's value.
INSTANCE_LABEL: Final = "bomlens_portal.instance"

#: The same label as releases before 0.27.0 wrote it. Nothing starts a
#: container with it any more; the reaper still lists it for one release, so a
#: container a stopped worker of the previous release left behind is removed.
LEGACY_INSTANCE_LABEL: Final = "trusca.instance"


def instance_labels(label: str = INSTANCE_LABEL) -> dict[str, str]:
    """``{label: this installation's id}``, read per call."""
    return {label: portal_instance_id()}


#: The last lines of each stage's output kept for an error message.
_TAIL_LINES_KEPT: Final = 60
_TAIL_LINE_MAX_CHARS: Final = 4096

#: Names the stage 1 container may take from the worker's environment, when the
#: worker has them set: the proxy, the Go module proxy and the build knobs. The
#: other package registry settings are in :mod:`integrations.bomlens.registry_env`.
STAGE1_WORKER_ENV: Final = frozenset(
    {
        "BOMLENS_KEEP_BUILD_OUTPUT",
        "BOMLENS_MAVEN_FULL_GRAPH",
        "BOMLENS_ANDROID_FULL_GRAPH",
        "BOMLENS_NODE_FULL_GRAPH",
        "BOMLENS_PHP_FULL_GRAPH",
        "BOMLENS_NO_COPYRIGHT",
        "BOMLENS_NO_CARGO_LICENSE",
        "BOMLENS_PREP_TIMEOUT",
        "GOPROXY",
        "GOSUMDB",
    }
)

#: The secret store name the worker's own environment answers to.
_WORKER_SECRETS: Final = "worker-env"

#: Volume names the package validates as claim names. Docker mounts the names
#: in :class:`~bomlens_runner.docker.DockerOptions`, so these are placeholders.
_WORKSPACE_VOLUME: Final = "workspace"
_TRIVY_VOLUME: Final = "trivy-db"

#: The package's own error texts carry no value, path or output (its design),
#: so they are kept as written, only bounded.
_MESSAGE_MAX_CHARS: Final = 300


def _message(exc: Exception) -> str:
    text = str(exc)
    return text if len(text) <= _MESSAGE_MAX_CHARS else text[: _MESSAGE_MAX_CHARS - 3] + "..."


class EngineScanCancelled(Exception):  # noqa: N818 - reads as the event it reports
    """The scan was cancelled while the engine ran."""


class EngineWroteNoResult(BomLensEngineError):
    """The result container exited without a manifest."""


# --------------------------------------------------------------------------
# Policy and backend
# --------------------------------------------------------------------------


def _worker_env(
    names: frozenset[str] | tuple[str, ...], secret_store: str = _WORKER_SECRETS
) -> dict[str, object]:
    """The listed names that the worker's environment sets, fit to hand on.

    A proxy address that names a loopback host is left out (the container is
    not the worker's host). A proxy address with a login in it is passed as a
    reference, so it never sits in a command line or a Job: the Docker backend
    resolves it from the worker's environment when it creates the container
    (``secret_store`` is :data:`_WORKER_SECRETS`), and on Kubernetes it is a
    ``secretKeyRef`` into the Secret ``secret_store`` names, whose key is the
    variable's name.
    """
    env: dict[str, object] = {}
    for name in sorted(names):
        value = passable_value(name)
        if value is None:
            continue
        if name in PROXY_ADDRESS_ENV and "@" in value:
            if not secret_store:
                raise BomLensEngineError(
                    f"{name} holds a login and SCAN_ENGINE_K8S_SECRET_NAME names no Secret to "
                    "hand it to the engine Pods in; put the address in that Secret or remove "
                    "the login"
                )
            env[name] = SecretRef(secret_store, name)
            continue
        env[name] = value
    return env


def _resolve_secret(ref: SecretRef) -> str:
    """Answer a :class:`SecretRef` from the worker's environment."""
    if ref.name != _WORKER_SECRETS:
        raise BomLensEngineError(
            "an engine setting refers to a secret store BomLens Portal does not have"
        )
    value = os.environ.get(ref.key)
    if value is None:
        raise BomLensEngineError("an engine setting refers to a variable the worker does not have")
    return value


def _kubernetes_options() -> tuple[Volume, Volume, KubernetesOptions]:
    """The volumes and the Job options when the engine runs on Kubernetes.

    The worker and the engine Pods share one PersistentVolumeClaim for the scan
    workspaces and one for the Trivy database, which the Pods mount read-only;
    the worker mounts them where ``WORKSPACE_HOST_PATH`` and ``TRIVY_CACHE_DIR``
    say. Both claims must be ones several Pods can mount at once.
    """
    workspace_claim, trivy_claim = engine_k8s_workspace_claim(), engine_k8s_trivy_claim()
    if not workspace_claim:
        raise BomLensEngineError("SCAN_ENGINE_K8S_WORKSPACE_CLAIM is not set")
    if not trivy_claim:
        raise BomLensEngineError(
            "SCAN_ENGINE_K8S_TRIVY_CLAIM is not set; stage 2 has no Trivy database to read"
        )
    from integrations.trivy import trivy_cache_dir

    namespace = engine_k8s_namespace()
    if not namespace:
        try:
            namespace = KubeApi.in_cluster_namespace()
        except OSError:
            raise BomLensEngineError(
                "SCAN_ENGINE_K8S_NAMESPACE is not set and the worker has no service account "
                "namespace to read"
            ) from None
    fs_group = engine_k8s_fs_group()
    options = KubernetesOptions(
        namespace=namespace,
        workspace_claim=workspace_claim,
        trivy_db_claim=trivy_claim,
        service_account=engine_k8s_service_account() or None,
        image_pull_secrets=engine_k8s_image_pull_secrets(),
        node_selector=engine_k8s_node_selector(),
        priority_class=engine_k8s_priority_class() or None,
        fs_group=fs_group if fs_group is not None else os.getgid(),
    )
    return (
        Volume(_WORKSPACE_VOLUME, Path(workspace_root())),
        Volume(_TRIVY_VOLUME, Path(os.path.realpath(trivy_cache_dir()))),
        options,
    )


def _volumes(
    instance_label: str = INSTANCE_LABEL,
) -> tuple[Volume, Volume | None, DockerOptions | KubernetesOptions]:
    """The workspace and Trivy database volumes and the options of the backend for them.

    ``SCAN_ENGINE_BACKEND=kubernetes`` selects the Job backend
    (:func:`_kubernetes_options`). Otherwise ``SCAN_DOCKER_VOLUME_STRATEGY`` selects
    named volumes (compose) or host folders (a worker on the Docker host), read
    per call.

    ``SCAN_DOCKER_VOLUME_STRATEGY`` selects named volumes (compose) or host
    folders (a worker on the Docker host), read per call. ``volumes_from`` has
    no equivalent: it would hand the worker's volumes, the signing key
    included, to containers that run the scanned project's build.
    """
    if scan_engine_backend() == "kubernetes":
        return _kubernetes_options()
    strategy = os.getenv("SCAN_DOCKER_VOLUME_STRATEGY", "named").strip().lower()
    instance = instance_labels(instance_label)
    network = bomlens_network() or None
    if strategy == "named":
        volume = os.getenv("SCAN_WORKSPACE_VOLUME", "").strip()
        if not volume:
            raise BomLensEngineError("SCAN_WORKSPACE_VOLUME is not set")
        trivy = bomlens_trivy_cache_volume()
        if not trivy:
            raise BomLensEngineError(
                "SCAN_TRIVY_CACHE_VOLUME is not set; stage 2 has no Trivy database to read"
            )
        local_root = Path(os.getenv("SCAN_WORKSPACE_MOUNT", "/tmp/trustedoss"))  # noqa: S108
        options = DockerOptions(
            volume_strategy="named",
            workspace=volume,
            trivy_db=trivy,
            egress_network=network,
            refuse_networks=REFUSED_NETWORKS,
            instance_labels=instance,
            secrets=_resolve_secret,
        )
        return (
            Volume(_WORKSPACE_VOLUME, local_root),
            Volume(_TRIVY_VOLUME, Path("/")),
            options,
        )
    if strategy == "bind":
        from integrations.trivy import trivy_cache_dir

        cache = Path(os.path.realpath(trivy_cache_dir()))
        if not (cache / "db").is_dir():
            raise BomLensEngineError("the worker's Trivy database has not been downloaded yet")
        root = Path(workspace_root())
        options = DockerOptions(
            volume_strategy="bind",
            workspace=str(root),
            trivy_db=str(cache),
            egress_network=network,
            refuse_networks=REFUSED_NETWORKS,
            instance_labels=instance,
            secrets=_resolve_secret,
        )
        return Volume(_WORKSPACE_VOLUME, root), Volume(_TRIVY_VOLUME, cache), options
    raise BomLensEngineError(
        f"SCAN_DOCKER_VOLUME_STRATEGY={contract.clip(strategy)!r} is not usable by the BomLens "
        "engine (use named or bind)"
    )


def build_policy(
    *,
    deep_license: bool,
    include_non_shipped: bool,
    registry_settings: bool = False,
    match: source_match.SourceMatchRun | None = None,
    match_ca: Path | None = None,
) -> tuple[RunnerPolicy, DockerOptions | KubernetesOptions]:
    """The package's policy and backend options from BomLens Portal's settings, read per call.

    ``registry_settings`` checks the worker's package registry settings and
    hands them to stage 1. Only a source scan asks for it: an image scan has no
    stage 1, so a wrong address there must not fail it. ``GOPROXY`` is in the
    policy of both, as before, and a login the runner finds in it fails both.

    ``match`` gives stage 2 the network and the match service. ``match_ca`` is a
    CA bundle in the scan's folder for the containers that reach the network.
    """
    prefix = stage1_image_prefix(bomlens_stage1_image_prefix())
    getuid, getgid = getattr(os, "getuid", None), getattr(os, "getgid", None)
    if getuid is None or getgid is None:
        raise BomLensEngineError("the BomLens engine needs a POSIX worker")
    workspace, trivy_db, options = _volumes()
    on_kubernetes = isinstance(options, KubernetesOptions)
    secret_store = engine_k8s_secret_name() if on_kubernetes else _WORKER_SECRETS
    stage1_env = _worker_env(STAGE1_WORKER_ENV | frozenset(PROXY_ENV), secret_store)
    if registry_settings:
        stage1_env.update(registry_env.registry_env(stage1_env))
    stage2_env: dict[str, object] = {"BOMLENS_TRIVY_DB_MAX_AGE_DAYS": str(trivy_db_max_age_days())}
    if include_non_shipped:
        stage1_env["BOMLENS_INCLUDE_NON_SHIPPED"] = "true"
        stage2_env["BOMLENS_INCLUDE_NON_SHIPPED"] = "true"
    image_env = _worker_env(frozenset(PROXY_ENV), secret_store)
    image_env["BOMLENS_TRIVY_DB_MAX_AGE_DAYS"] = str(trivy_db_max_age_days())
    if match is not None:
        stage2_env.update(
            match.env(_worker_env(PROXY_ENV, secret_store))
        )
        if isinstance(options, DockerOptions):
            options = replace(options, secrets=match.resolver(_resolve_secret))
    try:
        images = Images.parse(
            bomlens_image(), bomlens_deep_license_image() if deep_license else None
        )
        policy = RunnerPolicy(
            images=images,
            workspace=workspace,
            trivy_db=trivy_db,
            stage1_repositories=bomlens_stage1_repositories(prefix),
            stage1_image_prefix=prefix,
            timeouts=Timeouts(
                stage1=bomlens_stage1_timeout_seconds(),
                stage2=bomlens_stage2_timeout_seconds(),
                image=bomlens_image_scan_timeout_seconds(),
            ),
            uid=getuid(),
            gid=getgid(),
            stage1_read_only_root=bomlens_stage1_read_only_root(),
            stage1_env=stage1_env,
            stage2_env=stage2_env,
            image_env=image_env,
            # On Kubernetes the Jobs carry the instance as a label (the Docker
            # backend gets it through its own options), which is what scopes the
            # reaper's listing to this installation.
            labels=instance_labels() if on_kubernetes else {},
            deep_license=deep_license,
            stage2_network=match is not None,
            log_mask_values=match.mask_values() if match is not None else (),
            extra_ca_file=match_ca,
        )
    except PackageError as exc:
        raise BomLensEngineError(_message(exc)) from None
    return policy, options


def _engine_gid(options: DockerOptions | KubernetesOptions) -> int:
    """The group the engine's containers read the workspace with.

    On Kubernetes the Pods' ``fsGroup``, which the cluster may set to another
    group than the worker's. On Docker, the worker's own.
    """
    if isinstance(options, KubernetesOptions) and options.fs_group is not None:
        return int(options.fs_group)
    return os.getgid()


# --------------------------------------------------------------------------
# Running
# --------------------------------------------------------------------------


@dataclass
class _Output:
    """What each stage printed: lines go on to the scan log, the end is kept."""

    sink: Callable[[str], Callable[[str, str], None]] | None
    tails: dict[str, deque[str]] = field(default_factory=dict)
    callbacks: dict[str, Callable[[str, str], None]] = field(default_factory=dict)
    #: The stage that printed last: the one a run with no result is about.
    last_stage: str | None = None
    #: Hides the registry addresses the run was given. Applied to the whole
    #: line, before anything cuts it: a cut address would no longer match.
    mask: Callable[[str], str] = lambda line: line

    def __call__(self, stage: str, line: str) -> None:
        line = self.mask(line)
        self.last_stage = stage
        tail = self.tails.setdefault(stage, deque(maxlen=_TAIL_LINES_KEPT))
        tail.append(line[:_TAIL_LINE_MAX_CHARS])
        if self.sink is None:
            return
        callback = self.callbacks.get(stage)
        if callback is None:
            callback = self.callbacks[stage] = self.sink(stage)
        # The package merges stderr into stdout, so every line reads as stdout.
        callback("stdout", line)

    def tail(self, stage: str) -> list[str]:
        """The last cleaned lines of ``stage``'s output."""
        lines = self.tails.get(stage)
        if not lines:
            return []
        return output_tail("\n".join(lines).encode("utf-8", errors="replace"))


@dataclass(frozen=True)
class EngineRun:
    """A finished run: the folder the engine wrote, and how it went.

    ``stage1_window`` is when stage 1 really ran (started and ended, UTC): the
    manifest's ``generate`` step is stamped by stage 2 and says nothing about it.
    """

    output_dir: Path
    verified_dir: Path
    metadata: dict[str, Any]
    run_status: str | None
    stage1_window: tuple[datetime, datetime] | None = None
    #: The free-text license names stage 1 wrote (source scans only).
    stage1_names: LicenseEntryNames = field(default_factory=dict)


@dataclass
class RunRecord:
    """What a run did, for the scan's metadata. ``metadata`` is ``None`` when the
    run ended before the package returned (an error), the image is always known."""

    image_ref: str
    image_digest: str
    metadata: dict[str, Any] | None = None


#: The progress labels the scan pipeline shows, by the package's stage names.
_STAGE_LABELS: Final = {"prep": "prep", "cdxgen": "cdxgen", "postprocess": "scancode"}


def _stage_hook(on_stage: Callable[[str], None] | None) -> Callable[[str], None] | None:
    """``on_stage`` under the labels the pipeline shows. A cancellation raised by
    it stops the run as the package's own does."""
    if on_stage is None:
        return None

    def announce(name: str) -> None:
        try:
            on_stage(_STAGE_LABELS.get(name, name))
        except EngineScanCancelled:
            raise ScanCancelled("the scan was cancelled") from None

    return announce


def _cancel_poll(is_cancelled: Callable[[], bool] | None) -> Callable[[], bool] | None:
    """``is_cancelled``, read on every call until it says yes, then not again.

    The package asks about once a second while a container runs, and before it
    starts the next one. Answering the second kind from a cache would let a
    container start after the scan was cancelled, so nothing is cached but the
    answer yes.
    """
    if is_cancelled is None:
        return None
    cancelled = False

    def poll() -> bool:
        nonlocal cancelled
        if not cancelled:
            cancelled = bool(is_cancelled())
        return cancelled

    return poll


def _fresh_verified_dir(scan_dir: Path) -> Path:
    """A new folder for the adapter's verified copies, beside the engine's folder.

    Not inside the folder the containers mount: no container, the ownership
    reset included, has it mounted. Whatever was there (a link included) is
    removed, not followed. Called after every engine container is gone.
    """
    path = scan_dir / "bomlens-verified"
    if path.is_symlink():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path


def _failure(exc: PackageError, output: _Output | None) -> Exception:
    """The BomLens Portal error for a package error. Without ``output`` it does not
    quote what the containers printed."""
    if isinstance(exc, ScanCancelled):
        return EngineScanCancelled("the scan was cancelled")
    if isinstance(exc, PackageWroteNoResult):
        if output is None:
            log.error("bomlens_engine_no_result")
            return EngineWroteNoResult("BomLens " + _message(exc))
        result_stage = output.last_stage or ""
        tail = output.tail(result_stage)
        log.error("bomlens_engine_no_result", stage=result_stage, output_tail=tail)
        short = " | ".join(line[:ERROR_TAIL_LINE_CHARS] for line in tail[-ERROR_TAIL_LINES:])
        # "BomLens " in front keeps the wording the scan's error always had.
        return EngineWroteNoResult(
            "BomLens " + _message(exc) + (f"; last output: {short}" if short else "")
        )
    return BomLensEngineError(_message(exc))


def _docker_backend(options: DockerOptions) -> Any:
    return DockerBackend(options)


def _kubernetes_backend(options: KubernetesOptions) -> Any:
    """The package's Job backend, with the API address and token the pod was given.

    Built for each run, not kept: the package reads the service account token
    once when it builds the client, and the token a pod is given expires.
    """
    try:
        return KubernetesBackend(KubeApi.in_cluster(), options)
    except PackageError as exc:
        raise BomLensEngineError(_message(exc)) from None
    except OSError:
        raise BomLensEngineError(
            "the engine worker has no service account token to reach the Kubernetes API with"
        ) from None


def _make_backend(options: DockerOptions | KubernetesOptions) -> Any:
    if isinstance(options, KubernetesOptions):
        return _kubernetes_backend(options)
    return _docker_backend(options)


def engine_backend(instance_label: str = INSTANCE_LABEL) -> Any:
    """The package's backend as the settings describe it, for what is not a run.

    The reaper lists and removes engine containers with it. On Docker its
    options carry the instance label, so the backend only ever sees this
    installation's containers; on Kubernetes the reaper asks for that label.
    ``instance_label`` is :data:`LEGACY_INSTANCE_LABEL` only for the reaper's
    pass over the containers of the release before 0.27.0.
    """
    _, _, options = _volumes(instance_label)
    try:
        return _make_backend(options)
    except PackageError as exc:
        raise BomLensEngineError(_message(exc)) from None


@dataclass
class _Stage:
    """One container as it ended: what the scan's run record keeps."""

    image: str
    started: datetime
    ended: datetime
    exit_code: int | None = None
    oom_killed: bool = False
    timed_out: bool = False
    start_error: str | None = None


#: The runner's name for the container of stage 2.
_STAGE2: Final = "engine-stage2"


class _RecordingBackend:
    """The package's backend, with a record of every container it ran.

    The package returns its own record only when the run ends well. A run that
    fails (a stage 2 that wrote no result, a container that would not stop)
    still has to say how its containers ended, so the record is kept here.
    """

    def __init__(self, inner: Any, *, egress_network: str | None, named: bool) -> None:
        self._inner = inner
        self._egress_network = egress_network
        #: Whether a stage that needs the registries must be given a network by name.
        self._named = named
        #: The scan's source match, which decides how stage 2 runs.
        self.match: source_match.SourceMatchRun | None = None
        self.stages: dict[str, _Stage] = {}
        #: Called right before stage 2 starts, with everything before it gone.
        self.before_stage2: Callable[[], None] | None = None

    @property
    def reset_ownership(self) -> bool:
        return bool(self._inner.reset_ownership)

    # What the runner looks up on its backend with ``getattr``. Without them it
    # takes the wrapped backend for one that cannot do it, in silence: the
    # login of a proxy address would not be masked in the stage 1 log.

    @property
    def secret_mounts(self) -> bool:
        return bool(getattr(self._inner, "secret_mounts", False))

    @property
    def secret_group_read(self) -> bool:
        return bool(getattr(self._inner, "secret_group_read", False))

    def secret_for_masking(self, ref: SecretRef) -> str | None:
        """A secret's value for the runner's log masker; ``None`` when the
        backend does not resolve it itself (Kubernetes)."""
        resolve = getattr(self._inner, "secret_for_masking", None)
        value = resolve(ref) if callable(resolve) else None
        return value if isinstance(value, str) else None

    def preflight(self) -> None:
        self._inner.preflight()

    def remove_leftovers(self, scan_label: str) -> None:
        self._inner.remove_leftovers(scan_label)

    def list_engine_containers(self, labels: Any = None) -> Any:
        return self._inner.list_engine_containers(labels)

    def remove_engine_container(self, name: str) -> bool:
        return bool(self._inner.remove_engine_container(name))

    def run(self, spec: Any, on_line: Callable[[str], None], cancelled: Callable[[], bool]) -> Any:
        if spec.component == _STAGE2 and self.before_stage2 is not None:
            self.before_stage2()
        if self.match is None:
            return self._run(spec, on_line, cancelled)
        given = spec
        spec = self.match.admit(given)
        sends = source_match.URL_ENV in spec.env
        outcome = self._run(spec, on_line, self.match.watch(cancelled) if sends else cancelled)
        if outcome.start_error and sends:
            # Nothing has run, so it can start again as it is. On Kubernetes a
            # Secret that is gone, or has no such key, looks like this.
            self.match.reason = source_match.NO_RESULT
            outcome = self._run(self.match.without(given), on_line, cancelled)
        return outcome

    def _run(self, spec: Any, on_line: Callable[[str], None], cancelled: Callable[[], bool]) -> Any:
        if spec.network == "egress" and self._named and not self._egress_network:
            # Refused before the container exists, as the stage that needs the
            # package registries must not be put on a network BomLens Portal did not choose.
            raise BomLensEngineError(
                "this stage needs the package registries and SCAN_BOMLENS_NETWORK is not set"
            )
        key = spec.component.removeprefix("engine-")
        started = datetime.now(UTC)
        stage = _Stage(image=spec.image, started=started, ended=started)
        self.stages[key] = stage
        # The events the golden comparison report reads for its container table.
        log.info(
            "bomlens_container_start",
            stage=key,
            image=spec.image,
            network=spec.network,
            container=spec.name,
        )
        try:
            outcome = self._inner.run(spec, on_line, cancelled)
        finally:
            stage.ended = max(started, datetime.now(UTC))
        stage.exit_code = outcome.exit_code
        stage.oom_killed = bool(outcome.oom_killed)
        stage.timed_out = bool(outcome.timed_out)
        stage.start_error = outcome.start_error
        log.info(
            "bomlens_container_exit",
            stage=key,
            exit_code=stage.exit_code,
            oom_killed=stage.oom_killed,
            timed_out=stage.timed_out,
        )
        return outcome


def _recording_backend(options: DockerOptions | KubernetesOptions) -> _RecordingBackend:
    """The backend for ``options`` with the record around it.

    The Docker backend refuses an egress network it must not join (``host``, the
    compose networks, an id) when it is built, so that is an error here, before
    any container. On Kubernetes there is no network to name: the Pods carry the
    package's network label and the cluster's NetworkPolicy does the rest.
    """
    if isinstance(options, KubernetesOptions):
        return _RecordingBackend(_kubernetes_backend(options), egress_network=None, named=False)
    try:
        return _RecordingBackend(
            _docker_backend(options), egress_network=options.egress_network, named=True
        )
    except PackageError as exc:
        # Most often the egress network: the package refuses the default
        # ``bridge`` network too, where containers reach each other.
        raise BomLensEngineError(f"{_message(exc)} (check SCAN_BOMLENS_NETWORK)") from None


def _stage1_window(stages: dict[str, _Stage]) -> tuple[datetime, datetime] | None:
    stage = stages.get("stage1")
    return (stage.started, stage.ended) if stage is not None else None


def _run_metadata(stages: dict[str, _Stage], result: Any | None, *, image: bool) -> dict[str, Any]:
    """What the scan's ``scan_engine_run`` records, in the keys it always had.

    The package's own record nests the containers under ``stages``; the keys
    here are the ones the administrator guide names and the scan record kept
    since the first engine release, so they stay. ``result`` is the package's
    record, ``None`` when the run ended before it returned one.
    """
    stage1, stage2, whole = stages.get("stage1"), stages.get("stage2"), stages.get("image")
    if image:
        return {
            "mode": "image",
            "engine_image": whole.image if whole is not None else None,
            "exit_code": whole.exit_code if whole is not None else None,
            "timed_out": bool(whole.timed_out) if whole is not None else False,
        }
    plan_reason = result.plan_reason if result is not None else None
    ecosystem = result.detected_ecosystem if result is not None else None
    return {
        "plan_status": result.plan_status if result is not None else None,
        "plan_reason": contract.clip(plan_reason) if plan_reason else None,
        "detected_ecosystem": contract.clip(ecosystem) if ecosystem else None,
        "stage1_image": stage1.image if stage1 is not None else None,
        "stage1_exit_code": stage1.exit_code if stage1 is not None else None,
        "stage1_oom": bool(stage1.oom_killed) if stage1 is not None else False,
        "stage1_timed_out": bool(stage1.timed_out) if stage1 is not None else False,
        "source_restored": result.source_restored if result is not None else None,
        "stage2_image": stage2.image if stage2 is not None else None,
        "stage2_exit_code": stage2.exit_code if stage2 is not None else None,
        "stage2_seconds": (
            round((stage2.ended - stage2.started).total_seconds()) if stage2 is not None else None
        ),
    }


def _check_stage1(stages: dict[str, _Stage]) -> None:
    """Refuse a run whose stage 1 container could not be started.

    The package then runs stage 2 on what is left, which is a reduced scan.
    A container that cannot start is also what a changed mount or a missing
    network looks like, so BomLens Portal fails the scan instead.
    """
    stage = stages.get("stage1")
    if stage is not None and stage.start_error:
        raise BomLensEngineError("the BomLens stage 1 container could not be started")


def run_source(
    *,
    scan_uuid: uuid.UUID,
    scan_dir: Path,
    source: Path,
    project: str,
    version: str,
    fetch_license: bool,
    deep_license: bool,
    include_non_shipped: bool,
    withhold_login: Callable[[], str | None],
    on_stage: Callable[[str], None] | None = None,
    line_sink: Callable[[str], Callable[[str, str], None]] | None = None,
    is_cancelled: Callable[[], bool] | None = None,
    on_finish: Callable[[RunRecord], None] | None = None,
    match: source_match.SourceMatchRun | None = None,
) -> EngineRun:
    """Run the engine on a source tree. Every container is gone when this returns.

    ``withhold_login`` says why this scan must not get the registry files, or
    ``None`` when it may. It is asked right before they would be copied, and
    only when there are any. It has no default: a caller has to decide.
    ``on_stage`` is told ``prep``, ``cdxgen`` and ``scancode`` before each step.
    ``on_finish`` is called once, also when the run raised.
    ``match`` is the scan's source match. A stage 2 that uses up its time or its
    memory with it, or that is stopped for the match being turned off, is followed
    by one run of the whole scan without it.
    """
    usable = match
    if match is not None:
        match.begin()
        try:
            match.set_up(
                on_kubernetes=scan_engine_backend() == "kubernetes",
                has_network=bool(bomlens_network()),
            )
        except SoftTimeLimitExceeded:
            raise
        except Exception as exc:  # noqa: BLE001 - a scan goes on without its match
            if isinstance(exc, source_match.MatchAddressRefused | source_match.MatchNotSetUp):
                match.problem = str(exc)
            log.warning("source_match_not_set_up", problem=match.problem or type(exc).__name__)
            match.reason, usable = source_match.PRECHECK_FAILED, None
    policy, options = build_policy(
        deep_license=deep_license,
        include_non_shipped=include_non_shipped,
        registry_settings=True,
        match=usable,
        match_ca=source_match.copy_ca(scan_dir) if usable is not None else None,
    )
    output = _Output(line_sink, mask=registry_env.output_mask(policy.stage1_env))
    image = policy.stage2_image
    record = RunRecord(image.ref, image.digest)
    result: Any = None
    mounts: dict[str, Path] = {}
    withheld: str | None = None
    names: LicenseEntryNames = {}
    still_running = False
    try:
        backend = _recording_backend(options)
        backend.match = usable

        def keep_names() -> None:
            nonlocal names
            names = read_names(scan_dir / "bomlens" / "out")

        backend.before_stage2 = keep_names

        def scan() -> Any:
            return run_source_scan(
                replace(policy, caller_mounts=mounts),
                backend,
                scan_id=scan_uuid.hex,
                project=project,
                version=version,
                scan_dir=scan_dir,
                source=source,
                fetch_license=fetch_license,
                on_stage=_stage_hook(on_stage),
                on_log=output,
                cancel=_cancel_poll(is_cancelled),
            )

        try:
            # Copied last, so nothing between here and the removal below can
            # leave a copy behind but a killed worker (the reaper's case).
            if registry_files.present_files():
                withheld = withhold_login()
                if withheld is None:
                    mounts = registry_files.copy_for_scan(scan_dir, _engine_gid(options))
            try:
                result = scan()
            except ScanCancelled:
                if usable is None or not usable.stopped:
                    raise
                # Not the scan, only its match. What the container wrote is
                # incomplete, so everything starts over. A scan cancelled
                # meanwhile stops there.
                log.warning("source_match_stopped", reason=usable.reason)
                result = scan()
            except PackageWroteNoResult:
                stage2 = backend.stages.get("stage2")
                if usable is None or usable.reason or stage2 is None:
                    raise
                if not (stage2.timed_out or stage2.oom_killed):
                    raise
                usable.ran_out_of = "time" if stage2.timed_out else "memory"
                # With a reason set, the backend leaves the match out.
                if not stage2.timed_out:
                    usable.reason = source_match.NO_RESULT
                elif usable.fair_time:
                    usable.reason = source_match.TIMED_OUT
                else:
                    usable.reason = source_match.NO_TIME_LEFT
                log.warning("source_match_scanning_again", reason=usable.reason)
                result = scan()
        except PackageError as exc:
            still_running = isinstance(exc, ContainerStillRunning)
            raise _failure(exc, output) from None
        finally:
            # The runner has returned and starts nothing more, the restore run
            # after a killed stage 1 included. All its containers are gone,
            # unless it says one would not stop: that one still has the copies
            # mounted, so they are left to the reaper, which waits for it.
            if not still_running:
                registry_files.remove(scan_dir)
            elif mounts:
                log.warning("bomlens_registry_files_kept_for_container", scan_dir=scan_dir.name)
            record.metadata = {
                **_run_metadata(backend.stages, result, image=False),
                # Names only, never a value.
                "registry_env": registry_env.passed_names(policy.stage1_env),
                "registry_files": sorted(mounts),
                "registry_files_withheld": withheld,
                **({"source_match": match.record()} if match is not None else {}),
            }
        _check_stage1(backend.stages)
        return EngineRun(
            output_dir=result.output_dir,
            verified_dir=_fresh_verified_dir(scan_dir),
            metadata=record.metadata,
            run_status=result.manifest.run_status if result.manifest else None,
            stage1_window=_stage1_window(backend.stages),
            stage1_names=names,
        )
    finally:
        _finish(on_finish, record)


def run_image(
    *,
    scan_uuid: uuid.UUID,
    scan_dir: Path,
    target: str,
    project: str,
    version: str,
    line_sink: Callable[[str], Callable[[str, str], None]] | None = None,
    is_cancelled: Callable[[], bool] | None = None,
    on_finish: Callable[[RunRecord], None] | None = None,
) -> EngineRun:
    """Scan a container image with the engine. Every container is gone when this returns.

    ``target`` is what :func:`image_target` gave (``registry:<reference>``); the
    package adds the scheme itself, so it gets the reference alone.
    """
    policy, options = build_policy(deep_license=False, include_non_shipped=False)
    output = _Output(line_sink)
    image = policy.images.engine
    record = RunRecord(image.ref, image.digest)
    result: Any = None
    try:
        backend = _recording_backend(options)
        try:
            result = run_image_scan(
                policy,
                backend,
                scan_id=scan_uuid.hex,
                target=target.removeprefix("registry:"),
                project=project,
                version=version,
                scan_dir=scan_dir,
                on_log=output,
                cancel=_cancel_poll(is_cancelled),
            )
        except PackageError as exc:
            raise _failure(exc, output) from None
        finally:
            record.metadata = {
                **_run_metadata(backend.stages, None, image=True),
                "image_target": target,
            }
        return EngineRun(
            output_dir=result.output_dir,
            verified_dir=_fresh_verified_dir(scan_dir),
            metadata=record.metadata,
            run_status=result.manifest.run_status if result.manifest else None,
        )
    finally:
        _finish(on_finish, record)


def run_review(
    *, action: str, run_id: uuid.UUID, work_dir: Path, inputs_dir: Path, **decisions: Any
) -> Path:
    """Run one review action on the kept files of a source match in ``inputs_dir``,
    and return the folder of its result.

    One container without a network. ``run_id`` is no scan's, so the reaper leaves
    the container to its own deadline. ``work_dir`` is this run's alone.
    """
    policy, options = build_policy(deep_license=False, include_non_shipped=False)
    try:
        result = run_match_review(
            policy,
            _recording_backend(options),
            action=action,
            scan_id=run_id.hex,
            scan_dir=work_dir,
            result_dir=inputs_dir,
            on_log=_Output(None),
            **decisions,
        )
    except PackageError as exc:
        # The output can name libraries and files of the source.
        raise _failure(exc, None) from None
    return Path(result.output_dir)


def take_ownership(scan_dir: Path, scan_id: str, backend: Any | None = None) -> bool:
    """Give what a scan's containers left in its engine folder to the worker.

    The runner does this at the end of a source scan. A killed worker never got
    there, and cannot remove what stage 1 wrote as root. Same container as the
    runner's: the engine image, no network, a read-only root, the one folder.
    It also gives the owner every right on the folders, as a build can take the
    owner's own away. ``chmod -R`` does not follow a link it finds.

    It carries the scan's label, so a second reclaim leaves the scan alone
    while it runs, and the reaper keeps it until its deadline. Its name is its
    own: a start that fails removes the container of the same name. Only for a
    scan none of whose other containers is left.

    ``False`` when there is nothing to do it on: Kubernetes, where a Pod's
    ``/tmp`` is not in the workspace and ``fsGroup`` decides, and a worker that
    is root itself.
    """
    policy, options = build_policy(deep_license=False, include_non_shipped=False)
    client = backend or _make_backend(options)
    if not getattr(client, "reset_ownership", False) or not policy.uid:
        return False
    folder = scan_dir / "bomlens"
    if scan_dir.is_symlink() or folder.is_symlink() or not folder.is_dir():
        return False
    try:
        subpath = folder.relative_to(policy.workspace.local_root).as_posix()
    except ValueError:
        raise BomLensEngineError("the scan's folder is not in the engine's workspace") from None
    component = "engine-chown"
    spec = ContainerSpec(
        name=f"bomlens-{scan_id}-reclaim-{secrets.token_hex(4)}",
        component=component,
        image=policy.images.engine.run_ref,
        user="0:0",
        entrypoint=("sh",),
        args=(
            "-c",
            f"chown -R -h {policy.uid}:{policy.gid} /w/engine && chmod -R u+rwX /w/engine",
        ),
        workdir=None,
        env={},
        mounts=(MountSpec("/w/engine", VOLUME_WORKSPACE, subpath, False),),
        network=NETWORK_NONE,
        read_only_root=True,
        capabilities=tuple(policy.root_capabilities),
        limits=policy.limits,
        timeout=policy.timeouts.chown,
        labels={
            **policy.labels,
            LABEL_PART_OF: PART_OF,
            LABEL_COMPONENT: component,
            LABEL_SCAN: scan_id,
            LABEL_NETWORK: NETWORK_NONE,
        },
        pull_timeout=policy.timeouts.pull,
    )
    try:
        outcome = client.run(spec, lambda _line: None, lambda: False)
    except PackageError as exc:
        raise BomLensEngineError(_message(exc)) from None
    return bool(outcome.exit_code == 0)


def _finish(on_finish: Callable[[RunRecord], None] | None, record: RunRecord) -> None:
    """Hand the record on; a failure of the callback must not replace the run's outcome."""
    if on_finish is None:
        return
    try:
        on_finish(record)
    except Exception:  # noqa: BLE001 - a record of the run must not fail it
        log.warning("bomlens_run_record_failed", exc_info=True)


__all__ = [
    "INSTANCE_LABEL",
    "LEGACY_INSTANCE_LABEL",
    "REFUSED_NETWORKS",
    "BomLensEngineError",
    "EngineContainer",
    "EngineRun",
    "EngineScanCancelled",
    "RunRecord",
    "EngineWroteNoResult",
    "build_policy",
    "engine_backend",
    "image_target",
    "instance_labels",
    "run_image",
    "run_source",
    "stage1_image_prefix",
    "trivy_db_max_age_days",
]
