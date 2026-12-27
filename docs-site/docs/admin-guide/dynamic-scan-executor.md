---
id: dynamic-scan-executor
title: Dynamic scan executor
description: How the opt-in local_docker executor launches per-environment build sidecars over the host Docker socket, the security defaults that contain an untrusted build, and how to configure it safely on-prem.
sidebar_label: Dynamic scan executor
---

# Dynamic scan executor

Some projects cannot be analysed by reading their manifests alone — an Android app, for instance, needs its Gradle build to run before cdxgen can see the resolved dependency graph. The **dynamic scan executor** runs the SBOM-generation stage (build-prep + cdxgen) inside a *per-environment* container that already carries the right toolchain. A build is arbitrary code execution, so this page is mostly about containment.

:::note Audience
Every operator reads [Scan engine](./scan-engine.md), which describes the default engine of Compose and Helm installs. This page (`local_docker`) is for `super_admin` readers who want to know why that executor is refused and how to turn it off; it is no longer a procedure to follow. For the per-scan lifecycle, see [Scans](../user-guide/scans.md).
:::

:::danger `local_docker` no longer runs scans
A worker that can reach the Docker API now refuses every task but the BomLens engine's, so `SCAN_EXECUTOR=local_docker` cannot be used on a scan worker. See [step 1](#give-the-worker-docker-access) below; the rest of this page describes the executor for reference.
:::

## Two executors {#two-executors}

| Executor | What runs the build | When to use |
|---|---|---|
| `inprocess` (default) | The Celery worker runs cdxgen as a worker-local subprocess, exactly as before. | Everything that builds inside the worker image (npm, Maven, pip on the worker's toolchain). |
| `local_docker` | The worker launches a per-environment **sidecar** container (currently the Android SDK image, `sbom-scanner-android-sdk<API>`) over the host Docker socket, runs build-prep + cdxgen there, and collects the resulting CycloneDX SBOM. | On-prem when a project needs a toolchain the worker image does not carry. |

`local_docker` falls back to `inprocess` for any environment that has no routed image and for a worker without the Docker CLI — so turning it on never breaks the scans that already worked.

### Which environments are routed {#which-environments-are-routed}

By default `SCAN_LOCAL_DOCKER_ENVS=android` — **only Android** routes to a sidecar. This is deliberate. We measured the same projects through the all-in-one worker and through the dedicated cdxgen language images: for `node`, `go`, `rust`, `ruby`, `java`, `python`, `php`, and `dotnet` the component counts are **identical** (the worker already carries those toolchains, and cdxgen resolves the transitive graph the same way). Android is the one real gap — the worker has no Android SDK, so the Gradle plugin cannot resolve the dependency graph and yields **0** components, while the SDK sidecar yields the full graph.

So routing those other languages buys you no detection improvement on-prem. If you want each language build to run **isolated** from the worker anyway, widen the set:

<!-- docs-uat: id=dynamic-scan-executor-routed-envs kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
SCAN_LOCAL_DOCKER_ENVS=android,node,go,rust,ruby,java,python,php,dotnet
```

Or route every environment with the `all` sentinel, rather than enumerating each one:

<!-- docs-uat: id=dynamic-scan-executor-routed-envs-all kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
SCAN_LOCAL_DOCKER_ENVS=all
```

This is the setting to use when the source being scanned is not trusted (for example, a large cohort of public repositories pulled in for validation rather than a customer's own code): a hand-written list is one missed language away from an unsandboxed build running arbitrary code on the worker, and `all` also covers `cpp`, `mixed`, and `unknown`, which fall back to the all-in-one image and are easy to leave off a manual list.

Each routed language pulls its cdxgen image on first use (multi-GB each). The language images are pinned by the `CDXGEN_IMAGE_TAG` (`v12`) tag, so they are accepted without the unpinned-image override; only Android's `:latest` needs `SCAN_ANDROID_IMAGE_TAG` pinned.

:::warning On-prem, single-tenant only
`local_docker` gives the worker access to the host Docker socket, which is **root-equivalent control of the host**. The repositories it scans are untrusted input — a malicious `build.gradle` or Gradle plugin runs as part of the build. Never enable this on a multi-tenant or internet-exposed deployment. The multi-tenant SaaS path is a separate, sandboxed model (see [Limitations](#limitations)).
:::

## What contains the build {#what-contains-the-build}

These defaults are applied by the executor in code — you do not have to set them to get them. They exist because the sidecar runs untrusted build code.

- **Volume scope.** The strategy is `named` by default: the sidecar mounts **only** `SCAN_WORKSPACE_VOLUME` (the scan tree) and nothing else. The alternative, `volumes_from`, re-mounts *every* worker volume — including the cosign SBOM-signing key — into the untrusted build. It is refused unless you set both `SCAN_VOLUMES_FROM_ACK=1` and `SCAN_WORKER_CONTAINER`. Leave it on `named`.
- **Capabilities.** The sidecar runs with `--cap-drop=ALL` and only the minimal set added back (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID`, `SETUID`), plus `--security-opt no-new-privileges` so the build cannot escalate.
- **Resource bounds.** `--memory 4g`, `--cpus 2`, and `--pids-limit 4096` are on by default. An untrusted build cannot OOM the host or fork-bomb it.
- **Environment.** The sidecar receives only `HOME`, `FETCH_LICENSE`, and `CDXGEN_DEBUG_MODE`. Worker secrets are never passed through.
- **Image pinning.** A `:latest` tag is refused. `docker-compose.yml` defaults `SCAN_ANDROID_IMAGE_TAG` to `latest`, so you must set it: pin it to a semver or a `sha256:<digest>`. For local development only, `SCAN_ALLOW_UNPINNED_IMAGE=1` lifts the refusal.
- **Secret masking.** PEM private-key blocks that appear on the sidecar's stderr are masked before the line reaches the scan log.

## Turn it on (opt-in) {#turn-it-on-opt-in}

The worker image already ships with the Docker CLI, so the only decisions are how the worker reaches Docker and how the sidecar's network is isolated.

### 1. Give the worker Docker access {#give-the-worker-docker-access}

This step can no longer be taken on a worker that runs scans. The worker that runs `local_docker` sidecars needs the Docker API, and that same worker also runs the scanned project's build whenever an environment is not routed, plus every other scan and default-queue task. Code from a scanned repository on a worker with the Docker API can start a privileged container and take the host, so BomLens Portal now refuses it:

- A worker where `DOCKER_HOST` is set, a Docker socket is mounted at `/var/run/docker.sock` or `/run/docker.sock`, or the name `docker-socket-proxy` resolves runs the BomLens engine's tasks only. Every other task, the source scan task included, fails with that reason.
- Build preparation, cdxgen and govulncheck refuse to start on such a worker.

A deployment that mounted the socket or set `DOCKER_HOST` on its scan worker for `local_docker` therefore stops scanning until that access is removed; `docker-compose.dev.yml` no longer mounts the socket. For builds isolated in their own containers, use the BomLens engine, which keeps the Docker API on a worker of its own ([Scan engine](./scan-engine.md)). `local_docker` is not recommended for any deployment and will be removed.

### 2. Isolate sidecar egress {#2-isolate-sidecar-egress}

A Gradle build needs to reach package registries (Google's Maven, Maven Central), so the sidecar keeps internet egress, but it must not be able to reach `postgres`, `redis`, or the backend. Put the sidecar on a **separate** network from the app services by setting `SCAN_SIDECAR_NETWORK` to the dedicated `scan-egress` network. Compose treats it as external: `install.sh` and `upgrade.sh` create it, or you create it by hand (see [Scan engine](./scan-engine.md)):

<!-- docs-uat: id=dynamic-scan-executor-network kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# In the portal's .env — <project> is the compose project prefix
SCAN_SIDECAR_NETWORK=trustedoss-scan-egress   # must exist before the workers start
```

If you leave `SCAN_SIDECAR_NETWORK` unset, the sidecar lands on the default bridge — where it can reach internal services — and the worker logs a startup **warning**. In production, constrain egress further to only the registries you need (Google, Maven) with a firewall or egress proxy.

### 3. Pin the workspace volume and the image {#3-pin-the-workspace-volume-and-the-image}

Set `SCAN_WORKSPACE_VOLUME` to the compose-prefixed volume name, and pin the sidecar image to a fixed version:

<!-- docs-uat: id=dynamic-scan-executor-pins kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# In the portal's .env
SCAN_EXECUTOR=local_docker
SCAN_WORKSPACE_VOLUME=<project>_workspace   # compose-prefixed name of the `workspace` volume
SCAN_ANDROID_IMAGE_TAG=<semver>                   # a version you chose, or sha256:<digest>; compose defaults to latest, which is refused
```

After editing `.env`, create the containers again: `docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d` (see [Apply a change to `.env`](../installation/docker-compose.md#apply-env-changes)). The executor keys are read at runtime via `os.getenv`.

## Verify it worked {#verify-it-worked}

<!-- docs-uat: id=dynamic-scan-executor-verify-routing kind=manual tier=manual -->
1. Trigger a source scan against an Android project. The worker log shows the executor routing to the sidecar (the resolved image tag and `local_docker` strategy are logged at the start of the SBOM stage), not an in-process cdxgen subprocess.
<!-- docs-uat: id=dynamic-scan-executor-verify-sidecar kind=manual tier=manual -->
2. While the scan runs, `docker ps --filter label=bomlens_portal.role=scan-sidecar` lists exactly one sidecar. Inspect it: `docker inspect <id>` shows `CapDrop: [ALL]`, the named workspace volume as its only mount, and the `scan-egress` network.
<!-- docs-uat: id=dynamic-scan-executor-verify-sbom kind=manual tier=manual -->
3. The scan reaches `succeeded` with a non-empty component count, and the sidecar is gone from `docker ps` after completion.

## Limitations {#limitations}

:::warning Orphan sidecar after a hard kill
On a graceful scan finish the executor removes its sidecar. On a hard `SIGKILL` of the worker, a sidecar can be orphaned. Identify orphans by the label `bomlens_portal.role=scan-sidecar` (`trusca.role=scan-sidecar` for a sidecar started before 0.27.0) and remove them by hand; an automatic reaper is a follow-up increment.
:::

- **Multi-tenant SaaS is out of scope.** This model trusts the host boundary, which a single tenant controls. The SaaS path uses a Kubernetes Job per scan with a gVisor sandbox instead — a separate follow-up increment, not this executor.
- **Only the Android environment is routed today.** Every other environment still runs `inprocess`; `local_docker` adds environments incrementally.

## Sections that moved {#moved-sections}

Sections of this page moved to other pages. A link that still uses an old anchor of this page lands here. Use the new place:

- [Scan engine](./scan-engine.md)<span id="scan-engine"></span><span id="engine-how-it-runs"></span><span id="how-a-bomlens-scan-runs"></span><span id="engine-container-scans"></span><span id="container-image-scans-on-the-engine"></span><span id="engine-trivy-db-age"></span><span id="trivy-database-age"></span><span id="engine-containers"></span><span id="what-each-engine-container-gets"></span><span id="engine-workers"></span><span id="which-worker-runs-what"></span><span id="engine-turn-on"></span><span id="the-engine-under-compose"></span><span id="engine-helm"></span><span id="the-engine-on-helm-default"></span><span id="limits-of-the-engine-workers-permissions"></span><span id="keep-the-in-process-engine"></span><span id="upgrade-and-rollback"></span><span id="engine-image-licences"></span><span id="licenses-of-the-engine-images"></span><span id="licences-of-the-engine-images"></span><span id="engine-turn-off"></span><span id="turn-the-engine-off"></span><span id="engine-verify"></span><span id="check-that-it-ran"></span><span id="engine-not-yet"></span><span id="not-in-this-preview"></span>

## Environment variable reference {#environment-variable-reference}

These mirror the **Dynamic scan executor** section of `.env.example`. All are read at runtime via `os.getenv`. Edit `.env` and create the containers again: `docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d` (see [Apply a change to `.env`](../installation/docker-compose.md#apply-env-changes)). See [Environment variables → Scan pipeline](../reference/env-variables.md#scan-pipeline) for the canonical reference.

The settings of the BomLens engine (`SCAN_ENGINE`, `SCAN_CONTAINER_ENGINE`, `SCAN_BOMLENS_*`, `SCAN_TRIVY_CACHE_VOLUME`) are on [Scan engine](./scan-engine.md#engine-environment).

| Key | Default | Description |
|---|---|---|
| `SCAN_EXECUTOR` | `inprocess` | `inprocess` runs cdxgen as a worker subprocess; `local_docker` launches a per-environment sidecar over the Docker socket (on-prem only). |
| `SCAN_LOCAL_DOCKER_ENVS` | `android` | Comma-separated environments routed to a sidecar, or `all` to route every one. Only `android` is a detection gap; widen for per-build isolation (see below). |
| `SCAN_DOCKER_VOLUME_STRATEGY` | `named` | `named` mounts only the workspace volume into the sidecar; `volumes_from` re-mounts every worker volume (refused without the ack below, and always refused by the BomLens engine); `bind` is for the BomLens engine on a worker that runs on the Docker host itself. |
| `SCAN_WORKSPACE_VOLUME` | none | Required for `named`: the compose-prefixed workspace volume name (e.g. `<project>_workspace`). Unset falls back to in-process. |
| `SCAN_WORKSPACE_MOUNT` | `/tmp/trustedoss` | Mount point of the workspace volume inside the sidecar (production: `/workspace`). |
| `SCAN_WORKER_CONTAINER` | — | Required for `volumes_from`: explicit reference to the worker container. |
| `SCAN_VOLUMES_FROM_ACK` | — | Set `1` to accept the `volumes_from` over-share. Not recommended — it exposes the cosign signing key to the build. |
| `SCAN_SIDECAR_PIDS_LIMIT` | `4096` | Process limit on the sidecar (fork-bomb guard). |
| `SCAN_SIDECAR_MEMORY` | `4g` | Memory ceiling on the sidecar (host OOM guard). |
| `SCAN_SIDECAR_CPUS` | `2` | CPU limit on the sidecar. |
| `SCAN_SIDECAR_CAP_DROP` | `ALL` | Linux capabilities dropped before the minimal set is added back. |
| `SCAN_SIDECAR_CAP_ADD` | `CHOWN,DAC_OVERRIDE,FOWNER,SETGID,SETUID` | The minimal capabilities added back for build-prep. |
| `SCAN_SIDECAR_NETWORK` | none | Isolated egress network for the sidecar (recommended: `trustedoss-scan-egress`). Unset uses the default bridge with a startup warning. |
| `CDXGEN_IMAGE_TAG` | `v12` | cdxgen language-image tag. |
| `CDXGEN_ALLINONE_IMAGE` | `ghcr.io/cyclonedx/cdxgen:v12.5.0` | All-in-one image for mixed / unknown environments. |
| `SCAN_ANDROID_IMAGE_PREFIX` | `ghcr.io/sktelecom/sbom-scanner-android-sdk` | Image prefix for the Android sidecar; the API level is appended. |
| `SCAN_ANDROID_IMAGE_TAG` | none; compose: `latest` (refused, set your own) | Pinned semver or `sha256:<digest>` for the Android image. `:latest` is refused. |
| `SCAN_ALLOW_UNPINNED_IMAGE` | — | Set `1` to allow a `:latest` tag. Development only. |
| `SCAN_ANDROID_API_DEFAULT` | `34` | Fallback Android `compileSdk` when a project does not declare one. |
| `CDXGEN_SPEC_VERSION` | `1.5` | CycloneDX spec version cdxgen emits (set `1.6` for CycloneDX 1.6). Applies to both executors. |
| `CDXGEN_FETCH_LICENSE` | `false` | `true` lets cdxgen resolve component licenses (slower). Applies to both executors. |

## See also {#see-also}

- [Scans](../user-guide/scans.md) — the per-scan lifecycle and progress view
- [Scan retention](./scan-retention.md) — how the SBOMs these scans produce are kept and reclaimed
- [Environment variables → Scan pipeline](../reference/env-variables.md#scan-pipeline)
