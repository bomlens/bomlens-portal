---
id: release-verification
title: Verify a release image
description: Prove that a published BomLens Portal container image was built by this repository, and read the SLSA provenance and SBOM that ship inside it.
sidebar_label: Verify a release image
sidebar_position: 11
---

# Verify a release image

Every BomLens Portal release publishes three multi-architecture images to GitHub Container Registry. Each one carries two things a consumer can check without trusting the registry listing:

- **SLSA provenance and an SBOM**, attached to the image itself as attestation manifests. They record how the image was built and what went into it, per architecture.
- **A signed GitHub build provenance attestation**, which binds the image digest to the repository, workflow, and commit that produced it. It is signed under GitHub's OIDC identity through [Sigstore](https://www.sigstore.dev/), so a third party can check it without any key from us.

This page is for anyone who self-hosts BomLens Portal and wants to prove that what they pulled is what we published.

:::note Scope
This covers **container images**. The SBOM that BomLens Portal generates for *your* projects is a different artifact with its own signature; see [Verify SBOM signatures](./sbom-signature-verification.md). For the git tag a release was cut from, see [Release tags](#verify-the-release-tag).
:::

## Prerequisites

- [Docker](https://docs.docker.com/get-docker/) with Buildx (bundled with Docker Desktop and recent Docker Engine).
- The [GitHub CLI](https://cli.github.com/) `gh`, version 2.49 or newer, for `gh attestation verify`.
- Outbound access to `ghcr.io`. Verifying the GitHub attestation additionally reaches Sigstore's transparency log; see [Air-gapped deployments](#air-gapped-deployments).

## 1. Pin the image by digest

Tags can be repointed. A digest cannot, so resolve the tag once and use the digest everywhere after that.

```bash
IMAGE=ghcr.io/bomlens/bomlens-portal-backend
VERSION=0.31.0   # the release you are verifying

DIGEST=$(docker buildx imagetools inspect "${IMAGE}:${VERSION}" \
  --format '{{ json .Manifest }}' | jq -r '.digest')
echo "${IMAGE}@${DIGEST}"
```

Pull by that digest, and put the digest into your compose file or Helm values rather than the tag if you want the deployment pinned.

## 2. Check who built it

`gh attestation verify` fetches the signed provenance for the digest and checks it against the repository you expect.

```bash
gh attestation verify "oci://${IMAGE}@${DIGEST}" --repo bomlens/bomlens-portal
```

A successful run reports the verified predicate and the workflow that produced the image. If the digest was not built by that repository's release workflow, the command exits non-zero.

To be stricter, pin the workflow as well, so an attestation produced by some other workflow in the same repository does not satisfy the check:

```bash
gh attestation verify "oci://${IMAGE}@${DIGEST}" \
  --repo bomlens/bomlens-portal \
  --signer-workflow bomlens/bomlens-portal/.github/workflows/release.yml
```

### Releases built before the repository moved {#releases-before-the-move}

Releases up to and including v0.26.0 were built while the repository was `trustedoss/trusca`, and their provenance names that repository. Since the move to `bomlens/bomlens-portal`, `--repo trustedoss/trusca` no longer finds those attestations, and the new name does not match what was signed. Verify an image from those releases by its organization, or by the attestation stored next to the image in the registry:

Those releases were published under the old image path, so set `IMAGE` to it first (here the backend image):

```bash
IMAGE=ghcr.io/trustedoss/trusca-backend
```

```bash
gh attestation verify "oci://${IMAGE}@${DIGEST}" \
  --owner trustedoss \
  --signer-workflow trustedoss/trusca/.github/workflows/release.yml

gh attestation verify "oci://${IMAGE}@${DIGEST}" --repo trustedoss/trusca --bundle-from-oci
```

## 3. Read the provenance and the SBOM

These come from inside the image index, so they need no network beyond the registry itself.

```bash
# How each architecture was built: build type, source commit, parameters.
docker buildx imagetools inspect "${IMAGE}@${DIGEST}" --format '{{ json .Provenance }}'

# What is inside each architecture.
docker buildx imagetools inspect "${IMAGE}@${DIGEST}" --format '{{ json .SBOM }}'
```

Both return an object keyed by platform (`linux/amd64`, `linux/arm64`), so pick the platform you run:

```bash
docker buildx imagetools inspect "${IMAGE}@${DIGEST}" --format '{{ json .Provenance }}' \
  | jq '.["linux/amd64"].SLSA.buildDefinition'
```

The SBOM here describes the built image, including its base layers. It is not the same document as the source-tree CycloneDX SBOM attached to the GitHub Release, which covers the repository's own dependency manifest. Both are published; they answer different questions.

## 4. What each check proves

| Check | Answers | Does not answer |
|---|---|---|
| Digest pinning (§1) | You are running exactly these bytes | Who produced them |
| `gh attestation verify` (§2) | This digest was built by this repository's workflow at a known commit | Whether that commit is one you trust |
| Provenance (§3) | How the image was assembled, per architecture | Whether the build inputs were themselves verified |
| Image SBOM (§3) | What packages the image contains | Whether they have known vulnerabilities. Scan the image for that |

None of these replace reviewing what changed in a release. They establish that the artifact you pulled is the artifact we built.

## Air-gapped deployments

The attestations in §3 travel inside the image index, so they work anywhere the image itself can be pulled, including from an internal mirror.

`gh attestation verify` is different. By default it fetches the attestation from GitHub and checks it against Sigstore's public trust material, so a host with no outbound access needs both of those brought in first.

Because the release pushes the attestation to the registry alongside the image, an internal mirror that copied the image referrers can serve it:

```bash
gh attestation verify "oci://${IMAGE}@${DIGEST}" --repo bomlens/bomlens-portal --bundle-from-oci
```

If the host cannot reach Sigstore either, export the trust material on a connected machine and carry both files across:

```bash
# On a connected machine
gh attestation trusted-root > trusted_root.jsonl
gh attestation download "oci://${IMAGE}@${DIGEST}" --repo bomlens/bomlens-portal

# On the air-gapped host, against the files you carried over
gh attestation verify "oci://${IMAGE}@${DIGEST}" \
  --bundle sha256:<digest>.jsonl \
  --custom-trusted-root trusted_root.jsonl \
  --repo bomlens/bomlens-portal
```

The simplest option remains verifying on a connected machine and mirroring the **digest** internally. A digest carries the guarantee with it.

## Release tags {#verify-the-release-tag}

Release git tags are not signed, so there is no tag signature to verify. Do not
rely on `git verify-tag` for a release; it has nothing to check.

To establish that what you run came from this repository's release workflow,
use the checks on this page: the image digest (section 1), the signed build
provenance attestation (section 2), and the SLSA provenance and SBOM attached
to the image (section 3). The provenance names the source commit the image was
built from, so you can compare it with the commit a tag points to:

```bash
git ls-remote https://github.com/bomlens/bomlens-portal.git "refs/tags/v${VERSION}^{}"
```

## The `unknown/unknown` entry in the package listing

The GHCR package page lists an extra `unknown/unknown` architecture beside `linux/amd64` and `linux/arm64`. That entry is the attestation manifest. Attestations are stored as manifests inside the image index with their platform deliberately set to `unknown/unknown` so no runtime mistakes them for something to execute.

It is a display artifact of the registry UI, not an extra image. Pulling by tag or digest resolves to the right architecture as normal. Releases published before attestations were enabled do not show the entry, so a listing that lacks it is simply an older image.
