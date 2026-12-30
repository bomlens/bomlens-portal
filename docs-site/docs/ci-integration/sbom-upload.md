---
id: sbom-upload
title: Upload an SBOM
description: Upload a CycloneDX or SPDX SBOM that an external tool already produced. BomLens Portal queues a scan that matches CVEs, classifies declared licenses, scores conformance, and runs the build gate.
sidebar_label: Upload an SBOM
---

# Upload an SBOM

Already have an SBOM (software bill of materials) from another tool? Upload it to an existing BomLens Portal project and BomLens Portal matches its components against vulnerability data, classifies declared licenses, builds the dependency graph, scores the SBOM's conformance, and runs the build gate, without cloning or scanning your source. Both **CycloneDX-JSON** and **SPDX** (JSON or Tag-Value) are accepted.

The endpoint is `POST /v1/projects/{project_id}/sbom-ingest`. It is asynchronous: a successful request returns `202 Accepted` with a queued scan row, and you poll the scan to read the result.

:::note Audience
Engineers and CI pipelines that produce a CycloneDX JSON SBOM with a tool of their own (for example a build that runs cdxgen) and want BomLens Portal to analyze it. You need a BomLens Portal API key; see [API keys](../admin-guide/api-keys.md).
:::

:::caution Not a Dependency-Track endpoint
BomLens Portal is **not** Dependency-Track API compatible. The Dependency-Track flow (`POST /api/v1/bom` with an `X-Api-Key` header, an `autoCreate` form field, and a base64 `bom` field) does not work here. Use the BomLens Portal endpoint, the `Authorization: Bearer` header, and the multipart fields documented below. The project must already exist; there is no auto-create.
:::

## Prerequisites

- A BomLens Portal API key in the `tos_<prefix>_<secret>` format. Create one at **/integrations → API keys → Create API key** and set "What this key may do" to Read and write: a read-only key, which is the default, is refused with `403` because an upload creates a scan. See [API keys](../admin-guide/api-keys.md) for the scope model.
- The target **project already exists**. Copy its UUID from the project's address: the last part of `/projects/<uuid>`. Uploading an SBOM does not create a project.
- The API key's scope covers that project: a `project`-scoped key bound to it, or a `team`-scoped key for a project the team owns. The user who issued the key must be `developer` or higher in the project's own group.
- A **CycloneDX-JSON** document (supported `specVersion` values are `1.2` through `1.7`; 1.7 adds the ML-BOM fields — see [AI SBOM conformance](../user-guide/ai-sbom-conformance.md)) **or** an **SPDX** document in JSON or Tag-Value form. Trivy auto-detects the format for CVE matching; SPDX is mapped to CycloneDX for component persistence. SPDX RDF/XML is not accepted.
- No scan is currently queued or running for the same `ref` of the project (one in-flight scan per project and `ref`; a second for the same `ref` returns `409`, while an upload with another `ref` is accepted at the same time).

## Upload an SBOM

Send the document as `multipart/form-data`:

| Field | Required | Example | Description |
|---|---|---|---|
| `sbom` | yes | `@bom.cdx.json` | The CycloneDX JSON SBOM file. |
| `ref` | no | `main` | The git ref the SBOM was produced from (branch name, tag, or full ref). BomLens Portal normalizes it into a retention key. |
| `release` | no | `v1.2.3` | A release or version label for the resulting snapshot. |

Authenticate with the API key as a bearer token. The header is `Authorization: Bearer <API_KEY>` — **not** `X-Api-Key`.

Replace `<your-host>` with the address of your portal. `ACCESS_TOKEN` and the IDs in the examples (`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`) come from [Get a token and the IDs](../reference/api-overview.md#get-a-token-and-ids).

```bash
printf 'header = "Authorization: Bearer %s"\n' "$TRUSTEDOSS_API_KEY" |
  curl -q -K - -X POST \
  https://<your-host>/v1/projects/<PROJECT_ID>/sbom-ingest \
  -F "sbom=@bom.cdx.json" \
  -F "ref=main" \
  -F "release=v1.2.3"
```

Substitute `<PROJECT_ID>` with the project UUID and set `TRUSTEDOSS_API_KEY` in your environment. A cdxgen-based pipeline can produce `bom.cdx.json` in a build step and upload it with the command above.

On success the response is `202 Accepted` with the queued scan row:

```json
{
  "id": "3f9a2c10-7b4e-4d2a-9c11-0e8f5d6a1b22",
  "project_id": "<PROJECT_ID>",
  "kind": "sbom",
  "status": "queued",
  "ref": "main",
  "release": "v1.2.3"
}
```

`kind` is always `sbom` for an uploaded SBOM, and `status` starts at `queued`. Keep the `id` — that is the scan id you poll next.

## Watch the scan finish

Poll the scan with the same bearer token until it reaches a terminal state (`succeeded`, `failed`, or `cancelled`). This is the same polling pattern the [GitHub Actions](./github-actions.md) integration uses.

```bash
printf 'header = "Authorization: Bearer %s"\n' "$TRUSTEDOSS_API_KEY" |
  curl -q -K - https://<your-host>/v1/scans/<SCAN_ID>
```

`status` moves `queued → running → succeeded`. A reasonable cadence is one poll every 30 seconds. Once `status` is `succeeded`, open the project in the portal to read components, vulnerabilities, and licenses.

## Read the conformance verdict

When you upload an SBOM, BomLens Portal scores its **quality** against a fixed bar before (and regardless of) matching, so a "shell" SBOM with no versions, no package URLs, or no dependency graph is flagged rather than silently producing an empty result. Read the verdict with:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$TRUSTEDOSS_API_KEY" |
  curl -q -K - \
  https://<your-host>/v1/projects/<PROJECT_ID>/scans/<SCAN_ID>/conformance
```

The response is the verdict for that scan:

```json
{
  "scan_id": "<SCAN_ID>",
  "project_id": "<PROJECT_ID>",
  "source_format": "cyclonedx",
  "result": "warn",
  "n_fail": 0,
  "n_warn": 1,
  "component_count": 42,
  "purl_coverage_pct": 100,
  "license_coverage_pct": 96,
  "hash_coverage_pct": 0,
  "checks": [
    { "id": "purl", "label": "PURL coverage (>= 90%)", "required": true, "status": "pass", "detail": "100% (42/42)", "missing": [] },
    { "id": "hash", "label": "Hash coverage (>= 50%, recommended)", "required": false, "status": "warn", "detail": "0% (0/42)", "missing": [] }
  ]
}
```

- **`result`** is `pass`, `warn`, or `fail`. `fail` means a **mandatory** check failed; `warn` means every mandatory check passed but a **recommended** one (license or hash coverage) fell short; `pass` means all checks passed.
- **Mandatory checks**: a timestamp, tool info, a top-level component with name and version, 100% component name+version, PURL coverage at or above `SBOM_CONFORMANCE_PURL_MIN_PCT` (default `90`), no `pkg:generic` placeholders, and a transitive dependency graph.
- **Recommended checks** (warn only): license coverage at or above `SBOM_CONFORMANCE_LICENSE_MIN_PCT` (default `80`) and hash coverage at or above `SBOM_CONFORMANCE_HASH_MIN_PCT` (default `50`).
- **Regulatory field checks** (CycloneDX only, verdict-neutral): five per-component field coverage checks at or above `SBOM_CONFORMANCE_FIELD_MIN_PCT` (default `80`) — see [Regulatory field checks](#regulatory-field-checks-advisory) below. They never change `result`.
- A `fail` verdict does **not** abort the ingest: BomLens Portal still matches CVEs and classifies licenses so you get the partial result alongside the concrete reasons. Use the verdict to decide whether to accept a supplier's SBOM or send it back.
- `purl_coverage_pct`, `license_coverage_pct`, and `hash_coverage_pct` are `null` for SPDX Tag-Value documents, which are scored on presence rather than per-package coverage.
- An SBOM with **zero package components** does not fail the coverage checks: with nothing to measure, PURL coverage reports `no packages to measure` and passes instead of scoring 0%. In a CycloneDX document, dataset components (`"type": "data"` — a training dataset in an ML-BOM, say) are excluded from the package-natured checks (name+version, PURL, and four of the regulatory field checks) but still count toward license and checksum coverage, which they can carry. One guard rides along: a document whose components are **all** typed `"data"` is not a plausible ML-BOM, so instead of passing on the empty denominator, its name+version and PURL checks report `all components are typed "data"` and degrade the verdict to `warn`.

When the uploaded document contains a `machine-learning-model` component, `checks[]` additionally carries the 51 advisory G7 AI SBOM minimum-element entries (tagged with `cluster` and `source`) — see [AI SBOM conformance](../user-guide/ai-sbom-conformance.md).

A `404` here means the project is not accessible to you, or the scan has no verdict yet (it is not an ingested SBOM scan, or its ingest has not reached the conformance stage).

### Regulatory field checks (advisory)

On **CycloneDX** documents the verdict carries five additional per-component field checks, named by the field-level regulatory baselines — BSI TR-03183-2 (the German technical guideline for the EU Cyber Resilience Act) and, historically, the US minimum elements. SPDX documents keep the nine checks above. CycloneDX documents additionally carry the 23 [2026 minimum element](../user-guide/ai-sbom-conformance.md#the-2026-sbom-minimum-elements) checks, which are advisory in the same way.

All five are **advisory and verdict-neutral**: they are `required: false` and additionally excluded from the `n_warn` counter, so they never change the pass / warn / fail result. They describe how well the SBOM would answer a regulator, and feed the [regulatory crosswalk](#regulatory-crosswalk) below. The coverage bar for all five is `SBOM_CONFORMANCE_FIELD_MIN_PCT` (default `80`).

| Check id | What it measures | Measured over |
|---|---|---|
| `hash-algorithm` | Components carrying a **SHA-512** checksum. | All components. |
| `component-creator` | Components naming their creator — `authors`, `publisher`, `supplier`, or `manufacturer`. | Package components. |
| `component-filename` | Components carrying a `bsi:component:filename` property. | Package components. |
| `artifact-uri` | Components carrying a `vcs` or `distribution` external reference (source or distribution URI). | Package components. |
| `file-properties` | Components carrying all three `bsi:component:executable` / `bsi:component:archive` / `bsi:component:structured` properties. | Package components. |

Nested components count. A CycloneDX component may declare its own `components` array (a bundled dependency, or the packages of an image layer), and every entry in it is persisted and scored exactly like a top-level one. It is matched against vulnerabilities too; see [Nested components](#nested-components).

"Package components" means every component except `"type": "data"` and `"type": "file"`. Neither can answer a package question — a file on disk has no package version, and purl defines no type for one — so counting them would report a document as short on fields its entries cannot hold. File entries are asked instead for the identifier they can carry, by the recommended `file-hash` check. The coverage details name how many components were measured and how many sat outside, because a percentage alone cannot tell you whether it was measured over two components or fifty.

This verdict is a quality bar, not evidence that a document was not tampered with. It judges what the SBOM says about the components it lists; it cannot see a component that was left out, or one re-typed as a file to keep it out of the package checks. A document whose components are ALL of the excluded types does not pass on the empty denominator: it has identified no package, and the mandatory checks exist to answer questions that need one, so both are downgraded to a warning. `file-properties` has one extra behavior: when **no** component in the document carries the property trio, no producer in the chain inspected the delivered files, so the check reports `requires inspecting the delivered files (no automated source in this scan)` with `source: "na"` — a human-review item, not a coverage failure.

### Regulatory crosswalk

The conformance response cross-references each check to the regulatory documentation requirements its subject touches, across four frameworks:

| Framework | Scope in the crosswalk |
|---|---|
| **BSI TR-03183-2** — SBOM data fields (EU Cyber Resilience Act) | Section-level references (5.1, 5.2.1, 5.2.2, 5.2.4), mapped from eight core checks and all five regulatory field checks. |
| **CISA 2026** — US SBOM minimum elements | The 17 data fields and 6 practices of the [2026 minimum elements](../user-guide/ai-sbom-conformance.md#the-2026-sbom-minimum-elements), which replace the NTIA elements of 2021. Mapped one requirement per element, from the `cisa-*` checks. CycloneDX only — an SPDX submission carries its BSI row alone. |
| **EU AI Act** — Annex IV technical documentation | Via the [G7 AI SBOM checks](../user-guide/ai-sbom-conformance.md) — ML-BOMs only. |
| **AI Framework Act (Korea)** | Via the G7 checks — ML-BOMs only. |

Two response fields carry the crosswalk:

- Each entry in `checks[]` gains a `regulations` array — `{framework, ref, basis, short, short_ko}` — where `basis` quotes the interpretive ground for the link. A check with no defensible mapping gets an empty array.
- The response gains a top-level `regulatory_crosswalk` block: the disclaimer (`disclaimer` / `disclaimer_ko`) plus one rollup row per framework that has at least one mapped check — `total`, `present` (mapped checks that pass), `gap` (warn with an automated source), `review` (answerable only by a human, `source: "na"`), and the mapped `elements[]`. The scan detail page's conformance panel shows the same per-framework rollup. The block is `null` when nothing maps (an unrecognized-format document).

An excerpt for the example scan above (elements truncated to two):

```json
"regulatory_crosswalk": {
  "disclaimer": "…",
  "disclaimer_ko": "…",
  "frameworks": [
    {
      "id": "bsi-tr-03183-2",
      "title": "BSI TR-03183-2 — SBOM data fields (EU CRA)",
      "short": "BSI TR-03183-2",
      "source": "Regulation (EU) 2024/2847 Annex I Part II(1); BSI TR-03183-2 v2.1.0 (2025-08-20)",
      "total": 13,
      "present": 10,
      "gap": 2,
      "review": 1,
      "elements": [
        { "id": "hash", "label": "Hash coverage (>= 50%, recommended)", "status": "warn", "source": null, "detail": "0% (0/42)", "refs": ["Section 5.2.2"] },
        { "id": "file-properties", "label": "Delivered-file properties (executable/archive/structured)", "status": "warn", "source": "na", "detail": "requires inspecting the delivered files (no automated source in this scan)", "refs": ["Section 5.2.2"] }
      ]
    }
  ]
}
```

The join happens at read time against a vendored catalogue, so verdicts stored by earlier scans pick up mapping updates without a re-scan. A failed mandatory check counts toward a framework's `total` only — a mandatory failure already fails the whole submission, and the crosswalk is not a second verdict.

:::note Not a compliance determination
The crosswalk is a **documentation-preparation aid**. As shipped, the conformance payload carries this disclaimer verbatim:

BomLens Portal does not certify or determine compliance with the EU AI Act, the Korean AI Framework Act, the EU Cyber Resilience Act, or any other regulation. This crosswalk covers only the documentation elements an SBOM can carry; obligations that an SBOM cannot express (bias and fairness assessment, risk management, human oversight) are out of its scope and must be met through separate documents. It makes documentation gaps visible so a person can prepare; interpreting it against a specific product's legal obligations is a person's job.
:::

## Verify it worked

After the scan reaches `succeeded`:

- The project's **Components** tab lists the packages from the SBOM, and the component count is greater than zero.
- The **Vulnerabilities** tab shows CVE (Common Vulnerabilities and Exposures) findings that Trivy matched against the components.
- The **Compliance** tab shows the declared licenses carried in the SBOM.
- The **Overview** tab shows the dependency graph and the project risk score.

If the project has a build gate policy, the gate runs on the uploaded SBOM exactly as it does for a source scan.

## What an uploaded SBOM fills in

An uploaded SBOM carries only what the producing tool wrote into it, so BomLens Portal can enrich some surfaces and not others.

**Filled in:**

- Component list — every component in the SBOM.
- Vulnerabilities — CVE findings, matched by Trivy against the components by PURL.
- Declared licenses — the license each component declares in the SBOM.
- Dependency graph — built from the SBOM's `dependencies`.
- Build gate: Critical CVEs, forbidden-classification licenses and known-malicious packages trip the gate, so a CI step that calls this endpoint and then checks the gate can block a build the same way a source scan does.

**Not filled in (these come only from a source or repository scan):**

- Detected licenses — the license texts a source scan finds in the files themselves (scancode). An uploaded SBOM is never cloned or scanned, so there is nothing to detect.
- Registry-concluded licenses — the reconciled license a source scan derives from registry metadata.
- SBOM signature and attestation — an uploaded SBOM is not signed (cosign), so the signature, certificate, and attestation download endpoints have nothing to serve for it.
- Source preservation — no source is fetched or kept.

If you need detected licenses, signing, or source preservation, run a source scan against the repository instead — see [Scans](../user-guide/scans.md).

## SBOMs written by BomLens 1.15.13 or later {#bomlens-format}

BomLens 1.15.13 lists the scanned image, binary or firmware as a component of its own, and names the Go standard library `pkg:github/golang/go@go<version>`, which Trivy does not match. With `BOMLENS_FORMAT_COMPAT_ENABLED` on (the default; `false` turns it off, see [Environment variables](../reference/env-variables.md)), an uploaded CycloneDX document whose `metadata.tools` names BomLens is read as BomLens Portal reads the engine's own scans:

- The scanned artifact is left out of the components and the dependency graph. It is the `bomlens:scan-target` component that the document's `metadata.component` depends on (the first component when there is no dependency graph); components it contains are kept, and a mark anywhere else is ignored.
- The standard library is stored as `pkg:golang/stdlib@<version>`, and Trivy reads a copy that uses the same name, so its findings attach.

The uploaded file is not changed. The scan metadata records how many components were left out and renamed (`bomlens_format_compat`). SPDX uploads and documents from other tools are read as before.

## Operating-system packages

A vulnerability scanner matches an operating-system package — an rpm, a deb, an apk — against that distribution's advisory database, and it chooses the database from an `operating-system` component in the document rather than from the package identifiers. An SBOM can therefore list every rpm on an image, each PURL well formed, and still report zero vulnerabilities because it never names the distribution.

When an uploaded SBOM has distribution packages but no such component, BomLens Portal infers one from the packages themselves and scans a copy that carries it. The scan log records what was added and how much of the document supported it:

```
[os-context] synthesized operating-system component centos 7 (412/415 distro packages) for CVE matching
```

Three things bound this:

- The upload is never modified. The document you sent is what the conformance verdict scores. The SBOM download is written from the scan's results, and an upload has no signature bundle because it is not signed. The enriched copy exists only for the duration of the scan.
- A distribution is inferred, never guessed. An rpm states its major release in an `.elN` suffix or a `distro=` qualifier; a deb or apk states it only in `distro=`. Packages that state nothing, or that name a distribution BomLens Portal has no mapping for, contribute nothing and the document is scanned as it arrived. A wrong distribution would produce findings against packages that were never affected, which is worse than producing none.
- A document that already carries an `operating-system` component is left alone.

SPDX uploads work the same way, with one exception: no operating system is added to a Tag-Value document. The distribution packages of an OS-less Tag-Value upload are [counted as left out](#several-distributions). Use SPDX-JSON or CycloneDX if your producer omits the operating system.

In SPDX, the operating system is a package whose `SPDXID` begins `SPDXRef-OperatingSystem`; `primaryPackagePurpose` alone does not make one.

## Firmware and device SBOMs {#component-types}

CycloneDX lets a component be typed `firmware`, `device`, `device-driver`, `machine-learning-model`, `data` or `cryptographic-asset`. The vulnerability scanner does not read these types: on the SBOM's subject (`metadata.component`) they fail the scan, and on an entry in `components` they leave that entry out of the matching. BomLens Portal scans a copy that types the subject as `application` and such entries as `library`, and writes one line in the scan log saying how many it renamed. As with the operating-system component above, your upload is not modified.

## Nested components {#nested-components}

The vulnerability scanner does not match a component that sits inside another component's `components` array. BomLens Portal scans a copy that lists every such component at the top level, up to 64 levels deep, and your upload is not modified. A `bom-ref` used by several components is made unique in that copy.

## Distribution names {#distribution-names}

Some generators name a distribution by the `ID` in its `/etc/os-release`, which the vulnerability scanner does not read. In the copy it scans, BomLens Portal renames the operating system and the `rpm` purl namespace. Your upload, the component list and exported SBOMs keep the names you sent.

| Written as | Scanned as |
| --- | --- |
| `almalinux` | `alma` |
| `amzn` | `amazon` |
| `rhel` | `redhat` |
| `ol` | `oracle` |
| `mariner` | `cbl-mariner` |
| `sle-micro`, `sl-micro`, `sle-micro-rancher` | `slem` (namespace `suse`) |
| `opensuse-leap`, `opensuse-tumbleweed` (namespace) | `opensuse` |
| `sles` (namespace) | `suse` |
| `opensuse` (operating system) | `opensuse-leap` |
| `azure-linux` (namespace) | the operating system's `azurelinux` or `cbl-mariner` |

Distributions with advisories of their own, such as CentOS Stream, Fedora, Raspbian or Kali, are not renamed. The same names are translated in SPDX documents, JSON and Tag-Value.

This applies to the copy BomLens Portal scans. The first report of a scan run by the [BomLens engine](../admin-guide/scan-engine.md) is made by the engine, which translates fewer names: version 1.15.7 (0.31.0) reads `rhel` and the `sles` namespace only, and version 1.19.0 and later (from 0.31.1) translate `rhel`, `sles`, `ol`, `almalinux` and `amzn` only.

## Several distributions in one SBOM {#several-distributions}

The vulnerability scanner matches one operating system per SBOM. It applies that system's advisories to the distribution packages of its kind (`rpm`, `deb` or `apk`) whose purl namespace is its own, or empty. This applies to flat documents as well as nested ones.

- An operating system on the SBOM's subject (`metadata.component`) or at the top level of `components` wins over nested ones. Otherwise the distribution with the most packages is used, counting those under its nested operating system and those outside any image that name it. On a tie, the one named outside the images wins, then the first in the document.
- Ubuntu and Alpine releases are told apart by major and minor version, openSUSE Leap and SUSE Linux Enterprise by the whole version, others by major version.
- Packages under a nested operating system of another distribution or release are left out of the matching.
- Only packages of the operating system's kind are matched. With no operating system, none is.
- A package whose purl namespace names another distribution is left out: `pkg:deb/ubuntu/...` under Debian, or `pkg:rpm/redhat/...` under Rocky Linux. SUSE Linux Enterprise uses the namespace `suse` and openSUSE `opensuse`. [Other names for one distribution](#distribution-names) are renamed first.
- Packages under an operating system the scanner does not support, such as Fedora, are not matched. CentOS Stream is one when the operating system is named `centos-stream`; named `centos`, as in its os-release, it is matched as CentOS.
- Red Hat Enterprise Linux and CentOS are matched for releases 6 to 9. Packages of any other release, 10 included, or of one with no version, are left out, and the rest of the SBOM is scanned.
- The operating system name is read as written. `Debian` with a capital letter is not recognised, and no distribution package is matched under it.
- The release is not checked for packages outside a nested operating system. A flat document that mixes releases of one distribution is matched against one of them.

In SPDX, the packages left out are removed from the scanned copy together with the relationships and `documentDescribes` entries that name them. The rules above about nested operating systems are about CycloneDX.

When packages are left out, the scan log and the project overview say how many of each kind, and the scan counts as incomplete for the [build gate](github-actions.md#gate-axes) when the incomplete-scan check is on. Upload one SBOM per image to match them all.

## Limits

| Limit | Default | Environment variable | Exceeded |
|---|---|---|---|
| Upload size | 32 MiB | `SBOM_INGEST_MAX_BYTES` | `413` |
| Component count | 50,000 | `SBOM_INGEST_MAX_COMPONENTS` | `422` |

An operator can raise or lower either limit per deployment; see [Environment variables](../reference/env-variables.md).

## Errors

All errors are RFC 7807 (Problem Details for HTTP APIs) responses with the `application/problem+json` content type.

| Status | When |
|---|---|
| `403` | The API key is read-only, the caller (for an API key, its issuer) is not a member of the project's owning team or is below `developer` in the project's own group, or a project-scoped API key targets a different project. |
| `404` | The project does not exist, or it is hidden from the caller (existence-hide). |
| `409` | A scan is already queued or running for this project and `ref`, or the project is archived. |
| `413` | The upload exceeds the size cap (`SBOM_INGEST_MAX_BYTES`). |
| `415` | The upload's media type and filename are both wrong. Use `application/json` / `application/vnd.cyclonedx+json` / `application/spdx+json` / `text/spdx` / `application/octet-stream`, or a `.json` / `.cdx.json` / `.spdx` / `.tag` filename. |
| `422` | The upload is not a valid CycloneDX-JSON or SPDX (JSON/Tag-Value) document — wrong `bomFormat`, an unsupported CycloneDX `specVersion`, malformed `components`/`packages`, more than `SBOM_INGEST_MAX_COMPONENTS`, or too deeply nested. |
| `429` | Rate limited, or the team's concurrent-scan cap is reached. The response carries a `Retry-After` header. |

## Troubleshooting

### `401 Unauthorized`

The bearer token is missing, malformed, or expired. Confirm the header is `Authorization: Bearer <API_KEY>`; BomLens Portal does not read an `X-Api-Key` header. Re-paste the key from the API key modal; it is exactly `tos_` + 8 characters + `_` + 32 characters.

### `403 Forbidden`

The `detail` names the cause. The key may be read-only (the default): issue a new key with "What this key may do" set to Read and write. Its scope may not cover the project, or its issuer may be below `developer` in the project's own group. Re-issue the key with scope `project` bound to that project, or scope `team` for a project the team owns, as a user who is `developer` or higher there. See [API keys](../admin-guide/api-keys.md).

### `409 Conflict`

A scan is already queued or running for this project and `ref`. BomLens Portal allows one in-flight scan per `(project, ref)`; an upload without `ref` counts as one `ref` of its own, so two uploads without `ref` collide. Wait for it to finish (poll `GET /v1/scans/{scan_id}`), then retry. A `409` also fires when the project is archived; restore it first.

### `415 Unsupported Media Type`

BomLens Portal accepts CycloneDX-JSON and SPDX (JSON or Tag-Value). Confirm the upload sets an accepted media type (`application/json`, `application/vnd.cyclonedx+json`, `application/spdx+json`, `text/spdx`, `application/octet-stream`) or a recognised filename (`.json`, `.cdx.json`, `.spdx`, `.tag`). SPDX RDF/XML and CycloneDX XML are not accepted here.

### `422 Unprocessable Entity`

The upload is not an ingestible CycloneDX or SPDX SBOM. For CycloneDX, check that `bomFormat` is `CycloneDX` and `specVersion` is between `1.2` and `1.7`; for SPDX, that the document carries `spdxVersion` (JSON) or a `SPDXVersion:` line (Tag-Value). The component/package count must be within `SBOM_INGEST_MAX_COMPONENTS`, and the document must not be pathologically nested. The `detail` field names the specific reason. When the document is over the component limit, the body also carries `sbom_component_limit`, the limit as a number.

### `429 Too Many Requests`

You hit the per-user scan-creation rate limit, or the team reached its concurrent-scan cap. Honor the `Retry-After` header and retry after the stated delay.

## See also

- [GitHub Actions](./github-actions.md) — trigger a source scan and gate the build from a workflow
- [API keys](../admin-guide/api-keys.md) — the `tos_` key format and scope model
- [Scans](../user-guide/scans.md) — source and container scans, and what each one fills in
- [Scan retention](../admin-guide/scan-retention.md) — how `ref` and `release` group and keep scans
- [Environment variables](../reference/env-variables.md) — the ingest size and component limits
