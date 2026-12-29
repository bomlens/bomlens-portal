---
id: sbom-signature-verification
title: Verify SBOM signatures (cosign)
description: Download a BomLens Portal SBOM signature bundle and verify it externally with cosign verify-blob, plus operator key setup for key-based and keyless signing.
sidebar_label: Verify SBOM signatures
---

# Verify SBOM signatures (cosign)

When a signing key is configured, every source scan signs its CycloneDX SBOM with [cosign](https://docs.sigstore.dev/cosign/overview/) and builds an in-toto / SLSA provenance attestation. Container scans and uploaded SBOMs are not signed. This page shows a consumer how to download the signing artifacts and verify them **outside** the portal, and shows an operator how to configure the signing key.

:::note Audience
Two readers:

- **Verifiers** (sections 1–4): anyone who consumes a BomLens Portal SBOM and wants to prove it is intact and was signed by a known deployment. Assumes a shell and the ability to install a CLI binary.
- **Operators** (section 5) — the person who deploys the portal and owns the signing key. Assumes Linux + Docker Compose proficiency and familiarity with [environment variables](../reference/env-variables.md).
:::

## Prerequisites

For verification:

1. A BomLens Portal account with at least the **Viewer** [role](../reference/glossary.md#rbac-roles) on the project's team (the signature endpoints reuse the same access control as the SBOM export, so an outsider sees `404`).
2. The project has at least one **succeeded** scan, and signing was configured on the deployment that ran it (see [section 5](#5-operator-key-setup)). A scan that was never signed has no signature artifacts.
3. [cosign](https://docs.sigstore.dev/cosign/installation/) installed on the machine that verifies (see [section 2](#2-install-cosign)).

## 1. Why sign an SBOM?

An [SBOM](../reference/glossary.md#sca-core) tells a consumer *what is inside* a release. A **signature** answers two further questions the SBOM alone cannot:

- **Integrity** — were the SBOM bytes altered after the deployment produced them? A signature over the exact bytes detects any tampering.
- **Provenance** — *how* was the SBOM produced, and by whom? The [in-toto](https://in-toto.io/) / [SLSA](https://slsa.dev/) provenance attestation records the build platform identity and version.

Neither says that the list itself is complete or true. The scan runs the project's own build to find its dependencies, so the content is what that build reported when the deployment signed it.

This is the supply-chain-security expectation set by [Executive Order 14028](https://www.cisa.gov/topics/cyber-threats-and-advisories/cybersecurity-best-practices/secure-by-design/sbom), and the [2026 SBOM minimum elements](https://www.cisa.gov/resources-tools/resources/2026-minimum-elements-software-bill-materials-sbom), which replace the NTIA elements of 2021: a consumer should be able to verify an artifact's authenticity without trusting the channel it arrived over.

### Key-based vs keyless

cosign supports two trust models. BomLens Portal supports both; **key-based is the default** for self-hosted and on-prem deployments. Signing stays off until you set a key or turn on keyless.

| Model | How the deployment signs | What the verifier needs | When |
|---|---|---|---|
| **Key-based** (default) | A cosign key pair; the private key signs, the public key is published | `cosign.pub` (the public key) | Self-hosted / on-prem. Needs no OIDC provider and no internet access |
| **Keyless** (opt-in) | A short-lived [Fulcio](https://docs.sigstore.dev/certificate_authority/overview/) certificate bound to an OIDC identity; the signature is logged in [Rekor](https://docs.sigstore.dev/logging/overview/) | the Fulcio **certificate** plus the expected **identity** and **OIDC issuer** | CI-driven deployments with an OIDC provider and outbound access to a Sigstore instance |

The verification command differs between the two — both are covered in [section 4](#4-verify).

#### The public Rekor log {#rekor}

Rekor is a public transparency log at `rekor.sigstore.dev`. An entry holds the signature, the public key or certificate, and the SHA-256 digest of the SBOM, not the SBOM itself. Anyone can read it and **nobody can delete it**.

| Signed with | Written to the log | If the worker cannot reach the log |
|---|---|---|
| Key pair (default) | no | the scan is signed |
| Key pair, `COSIGN_KEY_REKOR_UPLOAD_ENABLED=true` | yes | the scan stays unsigned |
| Keyless | always, because such a signature cannot be verified without it | the scan stays unsigned |

The log also shows when a signature was made. **A signature without an entry does not prove its time**: the creation date in `VERIFY.md` and the dates in the attestation are what the deployment says, and whoever holds the private key can sign with any date. Turn the upload on if your verifiers need that proof and a permanent public record is acceptable.

Versions up to 0.31.0 always wrote key signatures to the log. See [Upgrade](../installation/upgrade.md#signing-public-log).

:::info Best-effort signing
Signing is best-effort. If the worker has no cosign binary, no key is configured, or cosign fails, the scan still **succeeds** but the SBOM is left unsigned. The worker logs a warning with the reason, and if signing is configured the scan's **Overview** lists it as failed. An unsigned scan has no signature artifacts, so the download endpoints return `404`. See [Troubleshooting](#troubleshooting).
:::

## 2. Install cosign

Install cosign on the machine that performs verification. The commands below work with cosign v2.6 and v3.1; v3 also prints that `--signature` is deprecated.

```bash
# macOS (Homebrew)
brew install cosign

# Linux (binary)
curl -sSfL -o cosign \
  "https://github.com/sigstore/cosign/releases/latest/download/cosign-linux-amd64"
chmod +x cosign && sudo mv cosign /usr/local/bin/

# Verify the install
cosign version
```

See the [cosign installation guide](https://docs.sigstore.dev/cosign/installation/) for other platforms.

## 3. Download the signing artifacts

The signature endpoints serve the project's **latest signed scan whose files are stored**. They choose it the way the [SBOM export](../user-guide/sbom.md) chooses its scan, but only among those scans: a succeeded scan of the default branch comes before one of any other branch, then the newest wins. A pull request scan therefore does not replace the signature of the default branch.

If no scan of the default branch has stored files, you get the signature of another branch or of a pull request scan. Check `X-Signed-Scan-Ref` before you use a signature as the one of your default branch.

It can be an older scan than the one the export and the project pages show, because container scans, uploaded SBOMs and failed signings leave no signature, and a signed scan whose files could not be kept is passed over. Every download names its scan in the response headers `X-Signed-Scan-Id`, `X-Signed-Scan-At` (creation time) and `X-Signed-Scan-Ref` (branch or ref, percent-encoded, left out when there is none). **Reports** tab → **SBOM downloads** shows the same after a download, and so does `VERIFY.md`. The bundle always holds files of one scan; if you download files one by one, check that their scan ids match.

:::caution The SBOM you verify is the one in the bundle
The signature covers the SBOM file the scan produced, which only the bundle contains. The [SBOM export](../user-guide/sbom.md#download-from-the-api) writes a new document from the scan's results in every format, `cyclonedx-json` included, so `cosign verify-blob` fails on an exported file.
:::

The portal keeps these files for that one scan only. After you change the default branch, it goes on serving the scan it has until a signed scan of the new branch succeeds. Files of other scans, and those of a deleted scan or project, are removed at the next cleanup, which runs every 6 hours. A signed scan that a newer scan of the same branch superseded is itself deleted after `SCAN_RETENTION_SUPERSEDED_GRACE_DAYS` (default 7), signature included, even if the newer scan was not signed. If you need the signature of an older release, keep its bundle with the release.

### The bundle (recommended)

The **signature bundle** is a single zip containing everything needed to verify, so prefer it over the individual files. The zip contains:

| File | Always present? | Purpose |
|---|---|---|
| `sbom-<slug>.cdx.json` | yes | the CycloneDX SBOM the scan produced: the signed bytes |
| `sbom-<slug>.cdx.json.sig` | yes | the detached cosign signature over the SBOM |
| `cosign.pub` | key-based only | the cosign public key the scan was signed with |
| `sbom-<slug>.cdx.json.cert.pem` | keyless only | the Fulcio signing certificate (keyless verification) |
| `sbom-<slug>.intoto.jsonl` | when attestation succeeded | the in-toto / SLSA provenance attestation |
| `sbom-<slug>.attest.cert.pem` | keyless + attestation | the Fulcio certificate for the attestation |
| `VERIFY.md` | yes | verification instructions tailored to what the bundle contains |

`<slug>` is the project's URL slug; the zip itself is named `sbom-signature-<slug>.zip`.

The SBOM in the bundle can contain the address of an internal package registry the scan resolved from ([details](../admin-guide/scan-engine.md#engine-registries)), so check it before you send the bundle outside your organization.

Download it from the API (replace the placeholders):

API keys are not accepted here. Send the access token that `POST /auth/login`
returns (valid for 30 minutes).

```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -L -OJ \
  "https://<your-host>/v1/projects/${PROJECT_ID}/sbom/signature-bundle"
```

`-OJ` saves the file under the server-supplied name (`sbom-signature-<slug>.zip`). Substitute `<your-host>` with your deployment's host and `${PROJECT_ID}` / `${ACCESS_TOKEN}` with your values.

:::tip Read VERIFY.md first
Each bundle ships a `VERIFY.md` whose commands name the **exact** files in *that* bundle (key-based vs keyless, attestation present or not). When the bundle's contents and this page disagree, trust `VERIFY.md` — it is generated from the artifacts you actually received.
:::

### Individual artifacts

If you only need one file, each is also a discrete endpoint. All require the same Viewer access and return the artifact of the same scan as the bundle (or `404` if it does not exist).

| Endpoint | Returns | Notes |
|---|---|---|
| `GET /v1/projects/{project_id}/sbom/signature` | `sbom-<slug>.cdx.json.sig` | the detached signature |
| `GET /v1/projects/{project_id}/sbom/public-key` | `cosign.pub` | key-based deployments only; `404` when keyless |
| `GET /v1/projects/{project_id}/sbom/certificate` | `sbom-<slug>.cdx.json.cert.pem` | keyless deployments only; `404` when key-based |
| `GET /v1/projects/{project_id}/sbom/attestation` | `sbom-<slug>.intoto.jsonl` | the SLSA provenance attestation |
| `GET /v1/projects/{project_id}/sbom/attestation-certificate` | `sbom-<slug>.attest.cert.pem` | keyless attestation only |

The signed SBOM has no endpoint of its own; take it from the bundle.

:::note Public material only
These endpoints serve **only** public artifacts: the SBOM, the signature, the Fulcio certificate, the attestation, and the cosign **public** key. The private signing key and its password are never returned or logged by the portal. The public-key endpoint serves only the `PUBLIC KEY` and `CERTIFICATE` blocks of the key file, and nothing at all if a private key is anywhere in it.
:::

## 4. Verify

Unzip the bundle, then run the command that matches your deployment's signing model.

:::warning Use a public key you received separately
The `cosign.pub` in the bundle shows only that the files in the bundle belong together. Someone who replaces the bundle can sign with their own key and put that key in. To prove who signed, get `cosign.pub` from the operator through another channel once, keep it, and pass that file to `--key` in the commands below.
:::

```bash
unzip sbom-signature-<slug>.zip -d sbom-verify
cd sbom-verify
```

### Key-based (default)

```bash
cosign verify-blob \
  --key <path-to-your-copy>/cosign.pub \
  --insecure-ignore-tlog=true \
  --signature sbom-<slug>.cdx.json.sig \
  sbom-<slug>.cdx.json
```

A successful run prints:

```
Verified OK
```

The command needs no internet access.

#### When to leave out `--insecure-ignore-tlog` {#verify-offline}

By default cosign requires an entry in the [Rekor log](#rekor), and a key signature has none unless the operator turned the upload on. With `--insecure-ignore-tlog=true` cosign checks the signature against the public key alone, and warns that it skipped the log. The check of the bytes and the key is the same.

`VERIFY.md` in the bundle says whether the signature is in the log. If it is, as for every scan signed before the upgrade that [changed the default](../installation/upgrade.md#signing-public-log), you can leave the option out of the key-based commands on this page. cosign then also looks the entry up, which needs internet access. With the option, these signatures verify too.

### Keyless (Fulcio)

Keyless verification additionally pins the signer's **identity** and **OIDC issuer** — substitute the values your operator published (for example, a CI workflow identity and its issuer URL).

```bash
cosign verify-blob \
  --certificate sbom-<slug>.cdx.json.cert.pem \
  --certificate-identity <expected-identity> \
  --certificate-oidc-issuer <expected-issuer> \
  --signature sbom-<slug>.cdx.json.sig \
  sbom-<slug>.cdx.json
```

A successful run prints `Verified OK`. A mismatch (altered SBOM bytes, the wrong key or certificate, or an identity that does not match) exits non-zero with an error that contains:

```
invalid signature when validating ASN.1 encoded signature
```

`Verified OK` means the SBOM bytes are intact **and** were signed by the key or identity you passed.

### Inspect the provenance attestation

When the bundle contains `sbom-<slug>.intoto.jsonl`, decode its payload to read how the SBOM was produced. The in-toto Statement carries the build platform `builder.id` / `builder.version` and the SBOM-generation context:

```bash
jq -r '.payload' sbom-<slug>.intoto.jsonl | base64 -d | jq .
```

To cryptographically verify the attestation (not just decode it):

```bash
# Key-based
cosign verify-blob-attestation \
  --key <path-to-your-copy>/cosign.pub \
  --insecure-ignore-tlog=true \
  --type slsaprovenance1 \
  --signature sbom-<slug>.intoto.jsonl \
  sbom-<slug>.cdx.json

# Keyless
cosign verify-blob-attestation \
  --certificate sbom-<slug>.attest.cert.pem \
  --certificate-identity <expected-identity> \
  --certificate-oidc-issuer <expected-issuer> \
  --type slsaprovenance1 \
  --signature sbom-<slug>.intoto.jsonl \
  sbom-<slug>.cdx.json
```

### Verify it worked

- `cosign verify-blob` prints `Verified OK` and exits `0`.
- `jq` decodes the attestation payload and the `predicate.runDetails.builder.id` matches the builder your operator configured (`SLSA_BUILDER_ID`).
- The digest of the bundle's SBOM is the subject digest in the attestation:

  ```bash
  sha256sum sbom-<slug>.cdx.json
  jq -r '.payload' sbom-<slug>.intoto.jsonl | base64 -d | jq -r '.subject[0].digest.sha256'
  ```

## 5. Operator key setup

This section is for the person deploying the portal. Pick one model.

:::warning Read this before you turn signing on
Keyless signing, and signing with a key pair when `COSIGN_KEY_REKOR_UPLOAD_ENABLED=true`, write to the **public** [Rekor log](#rekor).

- It happens for every signed source scan, once for the SBOM signature and once for the attestation.
- Anyone can read an entry: the signature, your public key or certificate and the SHA-256 digest of the SBOM. The SBOM itself is not sent.
- **An entry cannot be deleted**, not by you and not after you turn the upload or signing off.

With a key pair and the default settings nothing is sent. Signing itself is off until you set `COSIGN_KEY_PATH` or `COSIGN_KEYLESS=true`.
:::

### Key-based (default)

1. Generate a cosign key pair with the bundled helper. It writes `cosign.key` (encrypted private key) and `cosign.pub` (public key), and prints the `.env` wiring:

   ```bash
   bash scripts/cosign-keygen.sh --out ./secrets/cosign
   ```

   cosign prompts for a password to encrypt the private key at rest (or reads `COSIGN_PASSWORD` if exported). The helper runs on the host and needs cosign on your PATH (see [Install cosign](#2-install-cosign)). Running it in a worker container does not work: the script is not in the image, and `/cosign` is mounted read-only.

   cosign writes `cosign.key` readable by its owner only, and the worker runs as uid 1000. If another account ran the helper, give the file to that uid:

   ```bash
   sudo chown 1000:1000 ./secrets/cosign/cosign.key
   ```

   To keep your own account as the owner, use the group instead: `sudo chgrp 1000 ./secrets/cosign/cosign.key && chmod 640 ./secrets/cosign/cosign.key`. Do not make the file readable by everyone. The numbers are those of the host: an account there that has uid 1000, or is in group 1000, can read the key too. Check with `getent passwd 1000` and `getent group 1000`. A key the worker cannot read leaves scans unsigned, with `permission denied` in the worker log.

2. Encrypt the private-key password with the app's Fernet key so it can live in `.env` as ciphertext (never plaintext). Run it **inside** the worker so it uses the same key the app decrypts with at signing time:

   ```bash
   docker-compose run --rm worker-scan \
     python -c "import sys;from core.crypto import encrypt_secret;print(encrypt_secret(sys.argv[1]))" 'YOUR_KEY_PASSWORD'
   ```

   A passwordless key is allowed — leave `COSIGN_KEY_PASSWORD_ENCRYPTED` unset.

3. Wire the keys into `.env` (the worker mounts `COSIGN_KEYS_HOST_PATH` read-only at `/cosign`):

   ```bash
   COSIGN_KEYLESS=false
   COSIGN_KEY_PATH=/cosign/cosign.key
   COSIGN_KEY_PASSWORD_ENCRYPTED=<paste the ciphertext from step 2>
   COSIGN_KEYS_HOST_PATH=./secrets/cosign
   ```

   To record the signatures in the public Rekor log as well, add `COSIGN_KEY_REKOR_UPLOAD_ENABLED=true`. Any value that is neither true nor false leaves the scans unsigned.

4. **Distribute `cosign.pub` to your verifiers**: publish it next to your releases or hand it out via a trusted channel. Do not rely on the copy in the bundle or at the [public-key endpoint](#individual-artifacts): it comes over the same channel as the files it is meant to check.

:::warning Protect the private key
`cosign.key` is the deployment's signing authority. Keep it out of version control (the bundled `.gitignore` excludes `secrets/`), mount it **read-only** into the worker, and back it up securely. The portal passes the key's path and password to cosign at signing time and never returns or logs either. Your operational tooling should not either.
:::

### Keyless (opt-in)

Keyless signing needs **no key pair**. cosign drives its own OIDC identity (an ambient CI token or a configured provider) and logs the signature to Rekor. Set:

```bash
COSIGN_KEYLESS=true
```

Signing uses the public Fulcio and Rekor. A private Sigstore instance cannot be used at present: cosign ignores `SIGSTORE_FULCIO_URL` and `SIGSTORE_REKOR_URL`. Publish the **expected identity** and **OIDC issuer** to your verifiers so they can pass `--certificate-identity` / `--certificate-oidc-issuer` to `cosign verify-blob`.

### Provenance builder identity

The attestation stamps a builder identity into the provenance. Set these so a verifier can pin provenance to a known builder:

| Key | Default | Purpose |
|---|---|---|
| `SLSA_BUILDER_ID` | a vendor-neutral URI | URI naming this build platform in the provenance `builder.id` |
| `TRUSTEDOSS_VERSION` | bundled portal version | stamped into `builder.version` and the SBOM-generation context |

See [Environment variables → cosign signing](../reference/env-variables.md) for the full key list and runtime semantics.

#### Builder and build type before 0.27.0 {#builder-before-0-27}

From 0.27.0 the default `builder.id` is `https://github.com/bomlens/bomlens-portal/worker` and the `buildType` is `https://github.com/bomlens/bomlens-portal/buildtypes/source-scan@v1`. SBOMs signed earlier keep what they were signed with: `https://github.com/trustedoss/trusca/worker` and `https://github.com/trustedoss/trusca/buildtypes/source-scan@v1`. An installation whose `.env` already sets `SLSA_BUILDER_ID` keeps that value after the upgrade, because the upgrade script only adds missing keys. While both kinds of SBOM are in circulation, accept both pairs:

```bash
jq -r '.payload' sbom-<slug>.intoto.jsonl | base64 -d | jq -e '
  .predicate as $p
  | ($p.runDetails.builder.id | IN(
      "https://github.com/bomlens/bomlens-portal/worker",
      "https://github.com/trustedoss/trusca/worker"))
  and ($p.buildDefinition.buildType | IN(
      "https://github.com/bomlens/bomlens-portal/buildtypes/source-scan@v1",
      "https://github.com/trustedoss/trusca/buildtypes/source-scan@v1"))'
```

`jq -e` exits non-zero when either value is something else. Drop the old values from the policy once every SBOM you still rely on was signed by 0.27.0 or later.

## Troubleshooting

### `404` on a signature endpoint — the scan was not signed

The signature endpoints return `404` when the project has no signed scan with stored files, or that scan has no file of that kind. The usual causes:

- **Signing was never configured** — the deployment ran with no cosign key (`COSIGN_KEY_PATH` unset) and `COSIGN_KEYLESS=false`. Configure a key ([section 5](#5-operator-key-setup)) and re-run the scan.
- **The worker has no cosign binary** — only the worker image ships cosign; a custom worker may have dropped it. Check the worker logs for a `cosign_not_found` / signing warning.
- **The project has no source scan**: container scans and uploaded SBOMs are not signed.
- **The worker could not reach the Rekor log**, with keyless signing or `COSIGN_KEY_REKOR_UPLOAD_ENABLED=true`: cosign fails and the scan is left unsigned. See [The public Rekor log](#rekor).
- **`COSIGN_KEY_REKOR_UPLOAD_ENABLED` is neither true nor false**: the worker logs `rekor_upload_setting_invalid` and does not sign.
- **No signature files are stored**: the `detail` says so. Run a new scan. The files are gone if the scan ran on 0.30.2 or earlier, which removed them when the scan finished, if the scan they belonged to was deleted, or if a backup was restored without the workspace.
- **The files could not be kept**: the same `detail`, when no earlier scan has its files. The files may be larger than `SBOM_DOWNLOAD_MAX_BYTES` in total (default 64 MiB), or the copy failed. The worker logs `signing_files_preserve_failed` with the reason, and the scan's **Overview** lists SBOM signing as failed.
- **No succeeded scan yet** — run a scan and wait for it to reach `Completed`.

A `503` means that the server cannot read the stored files. The server log has the reason under `sbom_signature_storage_unreadable`.

The `404` body is an RFC 7807 `application/problem+json` envelope whose `detail` names the actionable reason.

### `404` on `/public-key` but `/certificate` works (or vice versa)

This is expected and tells you which model the deployment uses:

- **Key-based** → `/sbom/public-key` returns `cosign.pub`; `/sbom/certificate` returns `404`. Verify with `--key cosign.pub`.
- **Keyless** → `/sbom/certificate` returns the Fulcio cert; `/sbom/public-key` returns `404`. Verify with `--certificate …`.

The bundle picks the right file automatically, which is another reason to prefer it.

### `cosign verify-blob` fails with "invalid signature"

The SBOM bytes do not match the signature. Use the SBOM and the signature from the **same** bundle. An SBOM from the export endpoint or the **SBOM downloads** buttons is a different document and never matches. Also confirm you did not re-format or re-save the file, because any edit breaks the signature. For keyless, also confirm `--certificate-identity` / `--certificate-oidc-issuer` match the values your operator published.

### `cosign verify-blob` fails on the transparency log

The error names Rekor, the transparency log or the TUF repository. The signature is not in the log, or the machine cannot reach it. Add `--insecure-ignore-tlog=true`, as `VERIFY.md` shows for a signature without an entry. See [When to leave out `--insecure-ignore-tlog`](#verify-offline).

### `413` on a download

The artifact or bundle exceeds the deployment's configured download size cap. This is a server-side guard, not a client-fixable error — contact the operator.

## See also

- [SBOM](../user-guide/sbom.md): the export formats, which are not signed
- [Glossary](../reference/glossary.md) — SBOM, SCA, VEX, and RBAC role definitions
- [Environment variables](../reference/env-variables.md) — the `COSIGN_*` and `SLSA_*` keys
- [API reference (Redoc)](pathname:///reference/api) — the generated endpoint contract
- [Report an issue](https://github.com/bomlens/bomlens-portal/issues/new/choose), if verification fails unexpectedly
