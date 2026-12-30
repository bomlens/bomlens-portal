---
id: sbom
title: SBOM
description: Export CycloneDX (JSON/XML) and SPDX (JSON/Tag-Value) SBOMs and generate the NOTICE file in BomLens Portal.
sidebar_label: SBOM
---

# SBOM

The portal generates **Software Bill of Materials** (SBOM) artifacts from the latest successful scan. Four interchange formats are supported, plus an attribution `NOTICE` file.

:::note Export vs. upload
This page is about **exporting** an SBOM that BomLens Portal generated from a scan. To go the other way and **upload** an SBOM your own tooling already produced (CycloneDX or SPDX) so BomLens Portal matches CVEs and scores its conformance, see [Upload an SBOM](../ci-integration/sbom-upload.md) and [Scans → SBOM upload](./scans.md#received-sboms-uploaded).
:::

![Project detail - Reports tab, SBOM downloads section with the format buttons and last-scan summary](/img/screenshots/user-sbom-tab.png)

:::note Audience
Engineers shipping releases, compliance leads filing artifacts, customers fulfilling SBOM requests under [EO 14028](https://www.cisa.gov/topics/cyber-threats-and-advisories/cybersecurity-best-practices/secure-by-design/sbom). Read access via team membership.
:::

## Supported formats

| Format | Query value (`format=`) | MIME | Use case |
|---|---|---|---|
| **CycloneDX 1.6 (JSON)** | `cyclonedx-json` | `application/vnd.cyclonedx+json` | Modern de-facto standard for SCA tooling. Includes VEX. |
| **CycloneDX 1.6 (XML)** | `cyclonedx-xml` | `application/vnd.cyclonedx+xml` | Same data; XML for legacy tooling. |
| **SPDX 2.3 (JSON)** | `spdx-json` | `application/spdx+json` | Broadly accepted in regulated industries. |
| **SPDX 2.3 (Tag-Value)** | `spdx-tv` | `text/spdx` | The original SPDX line-based format. |

All four formats are produced from the same internal model, so component lists are identical (modulo format-specific fields).

## What's included per component

Each component carries its name, version, Package URL (PURL), and the licenses
detected for it:

- **Licenses** — populated from the scan's license findings. CycloneDX uses the
  per-component `licenses` array (preferring the *concluded* verdict, then
  *declared*, then *detected*); SPDX fills `licenseDeclared` and
  `licenseConcluded` as SPDX license expressions. Components with no detected
  license, and licenses with no SPDX identifier (`LicenseRef-*`), emit the
  spec sentinel `NOASSERTION` in SPDX (CycloneDX still carries the license
  name). `copyrightText` is currently always `NOASSERTION`.
  When several licenses apply to a component, CycloneDX carries them as one
  `AND` expression, such as `GPL-3.0-only AND MIT`. In it, a license without an
  SPDX identifier becomes a `LicenseRef-` made from its name.
- **Top-level version** — `metadata.component.version` reflects the scanned
  release: if the scan was submitted with a `release` label (e.g. `v1.2.3`),
  that label is used; otherwise the scan id is used as a stable fallback.

- **Document metadata** — the SBOM a scan produces (the one that is signed and
  offered for download) and the one this page exports both record what the 2026
  SBOM minimum
  elements ask an SBOM to state about itself: the generation context
  (`metadata.lifecycles` — `pre-build` for a source scan, `post-build` for a
  container scan; an ingested supplier document is re-exported without a phase,
  because converting someone else's document does not make us its author), the
  tool and its version, the author when [`SBOM_AUTHOR`](../reference/env-variables.md)
  declares one, and a document-level statement that any empty field is one this
  scan could not establish rather than one being withheld. A component whose
  version could not be established carries that marking instead of a version
  string, so a reader is not shown a placeholder as if it were an answer.

## Dependency graph and completeness {#completeness}

The CycloneDX exports (JSON and XML) carry a `dependencies` section with the scan's dependency graph: the project first, then one entry for every listed component, with an empty `dependsOn` when it depends on nothing. SPDX exports do not carry it.

They also state how complete the document is, with CycloneDX `compositions`: one statement for the component list (`assemblies`) and one for the graph (`dependencies`), each `complete`, `incomplete` or `unknown`. `complete` means no failure the scan recorded could have dropped a component or an edge. It does not mean the SBOM lists everything the software contains: a manifest without its lockfile still yields direct dependencies only, and the record cannot see that. The document property `bomlens-portal:composition-basis` says why the verdict is what it is.

| Verdict | When | `bomlens-portal:composition-basis` |
|---|---|---|
| `complete` | The scan recorded its stages, none that can lose dependencies failed, and a graph came with the components. | `no_known_gap` |
| `incomplete` | SBOM generation fell back to a simpler method, build preparation or the CocoaPods fill-in degraded, the scan found nothing although manifests were present, or the `policy-filtered` profile removed components. | `stage_degraded:<stage>`, `empty_with_manifests`, `profile_filter` |
| `unknown` | The scan predates the stage record (rescan to get a verdict), the source declared no manifest, the document was uploaded rather than generated, or components were listed with no graph (the graph statement only). | `not_recorded`, `no_manifests`, `ingested_document`, `no_graph` |

These statements are about the component list and the graph. Packages that vulnerability matching [left out](../ci-integration/sbom-upload.md#several-distributions) do not change them, though the [build gate](../ci-integration/github-actions.md#gate-axes) counts such a scan as incomplete.

The stages behind `incomplete` are the ones the Overview tab lists under [When a scan skips part of its work](./scans.md#scan-gaps).

## Byte-stable output

All four exports are **byte-stable**: re-exporting the same scan produces identical bytes. This makes diffing, signing, and caching trivial.

The portal achieves byte-stability by:

- Sorting components by `purl` (lexicographic).
- Sorting license expressions alphabetically within each component.
- Pinning `serialNumber` (CycloneDX) / `documentNamespace` (SPDX) to a deterministic value derived from `(project_id, scan_id)`.
- Omitting timestamps from the body (the SBOM's metadata records the scan finish time, which is stable per scan).

## Download from the UI

1. Open the project.
2. Click the **Reports** tab and scroll to **SBOM downloads**. The **SBOM** card's **Jump to SBOM downloads** link takes you there.
3. Click **Download CycloneDX JSON**, the default export and the section's primary button, or one of the other formats (CycloneDX XML, SPDX JSON, SPDX Tag-Value).

![Reports tab, SBOM downloads - four format download buttons (CycloneDX JSON/XML, SPDX JSON/Tag-Value)](/img/screenshots/user-sbom-format-buttons.png)

The file name is `sbom-<project-slug>.<ext>`.

## Download from the API

<!-- docs-uat: id=sbom-cyclonedx-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/sbom?format=cyclonedx-json expect=status:200 tier=nightly -->
The API serves the SBOM in CycloneDX JSON:

<!-- docs-uat: id=sbom-spdx-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/sbom?format=spdx-json expect=status:200 tier=nightly -->
…and in SPDX JSON (same endpoint, different `format`):

API keys are not accepted here. Send the access token that `POST /auth/login`
returns (valid for 30 minutes).

Replace `<your-host>` with the address of your portal. `ACCESS_TOKEN` and the IDs in the examples (`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`) come from [Get a token and the IDs](../reference/api-overview.md#get-a-token-and-ids).

<!-- docs-uat: id=sbom-api-download kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
# CycloneDX JSON
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -L -OJ \
  "https://<your-host>/v1/projects/${PROJECT_ID}/sbom?format=cyclonedx-json"

# SPDX JSON
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -L -OJ \
  "https://<your-host>/v1/projects/${PROJECT_ID}/sbom?format=spdx-json"
```

`format` accepts: `cyclonedx-json`, `cyclonedx-xml`, `spdx-json`, `spdx-tv`.

By default the endpoint exports the **latest succeeded** scan's SBOM. To export an earlier version, add `?release=v4.0` (the release label you gave the scan) or `?scan_id=<id>`. The same two parameters work on `/notice`. When both are given, `scan_id` wins.

A release label can only be set when a scan starts. For a version you shipped without one, see [Keep a scan forever](../admin-guide/scan-retention.md#keep-a-scan-forever-release-label).

:::caution Audit evidence: label the scans you ship
External auditors typically ask for the SBOM at a specific release point
(e.g. "what shipped in 4.0?"). Give the scan of each shipped version a release
label when you trigger it, and export it later with `?release=<label>`. In the portal, type the label in the **Version** field of the scan dialog ([Scans](./scans.md#from-the-ui)); that scans the default branch, so label a tag over the API with `metadata.ref` and `metadata.release`. From CI, set the `release` input of the GitHub Action or `TRUSTEDOSS_RELEASE` in the GitLab template and the Jenkinsfile, from 0.32.0 ([From CI, on a tag push](../admin-guide/scan-retention.md#release-label-from-ci)). A scan
that carries a release label is not removed by the retention policy. A scan
without a label is removed after the grace period (7 days by default) once a newer scan of the same ref replaces it, so a
version you may need to prove later has to be labeled.
:::

## Policy profiles {#policy-profiles}

By default the export is the raw inventory. An optional **policy profile**
applies your team's [license policy](./components-and-licenses.md#license-classification)
to the export, so a distribution SBOM reflects your organization's rules:

- **Policy annotated** — every violating component is flagged **in place**
  without removing anything. CycloneDX components gain
  `bomlens-portal:policy:category` / `bomlens-portal:policy:spdx` `properties`; SPDX packages
  gain a `REVIEW` annotation. Forbidden **and** conditional components are
  annotated, so a reviewer sees *why* each is a concern inside the SBOM.
- **Policy filtered** — forbidden components are **dropped** from the export
  (along with the vulnerability entries that referenced them), and the number
  removed is recorded on the document
  (`bomlens-portal:policy:excluded_count` / a document annotation).

When no team or organization policy is configured, the profile falls back to
the built-in classification catalog, so a forbidden GPL is still flagged.

Select the profile in the **SBOM downloads** section of the **Reports** tab, or pass `profile` on the API:

API keys are not accepted here. Send the access token that `POST /auth/login`
returns (valid for 30 minutes).

<!-- docs-uat: id=sbom-profile-annotated-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/sbom?format=cyclonedx-json&profile=policy-annotated expect=status:200 tier=nightly -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -L -OJ \
  "https://<your-host>/v1/projects/${PROJECT_ID}/sbom?format=cyclonedx-json&profile=policy-annotated"
```

`profile` accepts: `policy-annotated`, `policy-filtered`. A profiled download
is named distinctly (`sbom-<project>-<profile>.<ext>`) so it is never mistaken
for the canonical export.

:::caution Exports are not signed
The cosign [signature](../ci-integration/sbom-signature-verification.md) covers the
SBOM file the scan produced. Every export, with or without a profile, is written
on demand and has **no signature**, so `cosign verify-blob` against it fails.
When you need a verifiable SBOM, download the signature bundle, which holds the
signed file.
:::

## NOTICE file

For Apache-2.0 §4(d) compliance and similar attribution obligations, the portal auto-generates a NOTICE attribution body from the project's latest scan.

The file contains:

- A header with the project name and generation timestamp.
- One section per detected license, listing the components (`name @ version`)
  under that license, each with a copyright line. A component the SBOM recorded
  as data rather than code is marked `[dataset]` after its version — an AI SBOM
  credits training data and libraries in the same list, and a dataset's license
  governs the data, which is a different obligation to reason about.
- Each license section's attribution obligations (e.g. *attribution*,
  *notice*) with a short description and a policy reference link.
- A closing **License Texts** section with the full text of every license
  observed in the project.
- A **License review needed** section listing any component whose license
  carries an AI-specific restriction flag (behavioral-use or non-commercial);
  see [AI license review flags](./components-and-licenses.md#ai-license-review-flags).

### Copyright lines

Each component entry carries the copyright statement the scan's SBOM recorded
for it (`cdxgen` reads it from package metadata). When the SBOM recorded no
copyright holder, the line is never left blank: it falls back to an explicit
note that the SBOM carries no copyright holder, pointing at the component's
registry URL so you can retrieve the statement from the source. A manual
per-component override in the component drawer is on the [roadmap](#roadmap).

### License texts

The document closes with a **License Texts** section reproducing the full
canonical text of each license that appears in the project. The portal bundles
the SPDX (Software Package Data Exchange) text for 56 well-known licenses —
MIT, Apache-2.0, the BSD, GPL / LGPL / AGPL, MPL, EPL, and CDDL families, and
the Creative Commons licenses that datasets and documentation carry, among
others. A license whose text is not bundled is not silently dropped: its
entry falls back to the license's reference-URL link to the canonical text.
With this section the NOTICE artifact itself satisfies the catalog's
`license_text_inclusion_required` obligation — see the
[obligation catalog](../reference/obligation-catalog.md#structured-obligation-fields).

### Supported formats

The NOTICE endpoint accepts a `format` query value (default `text`):

| Format | Query value (`format=`) | MIME | Extension | Use case |
|---|---|---|---|---|
| **Plain text** | `text` | `text/plain` | `.txt` | Drop into a release tarball's `NOTICE` file. The default. |
| **Markdown** | `markdown` | `text/markdown` | `.md` | Render in a docs site or PR description. |
| **HTML** | `html` | `text/html` | `.html` | A self-contained document (inline `<style>`, no scripts) for an attribution page. |

The output is byte-stable across exports for a given scan and format — diffable across releases.

### Download

- **UI:** Project → **Compliance** tab → the **NOTICE file** group at the right end of the toolbar → pick a format (**Text** or **HTML**) → **Download**. The **NOTICE** card on the **Reports** tab downloads the same file. The browser saves `NOTICE-<project>.<ext>`. The markdown variant is available from the API.
- **API:**

  API keys are not accepted here. Send the access token that `POST /auth/login`
  returns (valid for 30 minutes).

  ```bash
  # Plain text (default)
  printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
    curl -q -K - -sS -L -OJ \
    "https://<your-host>/v1/projects/${PROJECT_ID}/notice?format=text&download=true"

  # HTML
  printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
    curl -q -K - -sS -L -OJ \
    "https://<your-host>/v1/projects/${PROJECT_ID}/notice?format=html&download=true"
  ```

  `format` accepts `text`, `markdown`, `html`. Pass `download=true` so the response carries `Content-Disposition: attachment` and `-OJ` saves it under the server-supplied file name (`NOTICE-<project>.<ext>`); omit it to stream the body inline.

An organization can add a preface and footer to every project's NOTICE (a distribution notice, a legal disclaimer) without touching the license/component/obligation content above; see [NOTICE templates](../admin-guide/notice-templates.md).

## VEX exports

CycloneDX SBOMs include the project's VEX state for every finding. SPDX does not have a native VEX representation, so SPDX exports omit per-finding state; pair an SPDX export with a separate CycloneDX VEX document if your downstream consumer expects it.

Each entry in the SBOM's `vulnerabilities[]` array carries the CVE id, its
source database, the VEX analysis, and `affects[].ref` pointing at the
affected component's `bom-ref` within the same document (so consumers can
join findings to components without parsing PURLs).

The VEX states map directly to CycloneDX's `analysis.state`; the analyst's
free-text note (when present) is carried in `analysis.detail`:

| Portal state | CycloneDX VEX `state` | `analysis.detail` |
|---|---|---|
| `New` | `in_triage` | (none) |
| `Analyzing` | `in_triage` | analyst note |
| `Exploitable` | `exploitable` | analyst note |
| `Not affected` | `not_affected` | analyst note |
| `False positive` | `false_positive` | analyst note |
| `Suppressed` | `not_affected` | analyst note |
| `Fixed` | `resolved` | analyst note |

The closed CycloneDX `analysis.justification` enum (`code_not_present`, …) is
**never** emitted: its members have a precise meaning that cannot be inferred
from free-form analyst prose, so the note stays in `analysis.detail`.

Once a project's vulnerability verdicts are moved to the finding layer (see
[Resolved automatically, and back again](./triage.md#finding-lifecycle)),
the state is read for the exported scan, the way a past scan shows it:

- It is the verdict a person gave as it is now. A verdict changed after the
  scan ran shows in a new export of that scan, so the bytes of an export
  change when a verdict does.
- The automatic resolution of the default branch is never exported. A
  finding the default branch resolved on its own is exported with the
  verdict a person gave, `in_triage` when nobody gave one, never `resolved`.
- On a scan that is not a default branch scan, a person's `fixed` is
  exported as `in_triage`, without its note, because the fix on the default
  branch says nothing about that branch.

## Verify it worked

<!-- docs-uat: id=sbom-cyclonedx-validate kind=manual tier=manual -->
1. The downloaded SBOM passes a validator — for CycloneDX, run [`cyclonedx validate`](https://github.com/CycloneDX/cyclonedx-cli):

   ```bash
   cyclonedx validate --input-file sbom-checkout-service.json
   ```

<!-- docs-uat: id=sbom-spdx-validate kind=manual tier=manual -->
2. SPDX validates with [`spdx-tools`](https://github.com/spdx/tools-python):

   ```bash
   pyspdxtools -i sbom-checkout-service.json
   ```

<!-- docs-uat: id=sbom-byte-identical kind=manual tier=manual -->
3. Re-downloading the same scan produces a byte-identical file:

   ```bash
   sha256sum sbom-checkout-service.json sbom-checkout-service.json.again
   # → identical hashes
   ```

## Troubleshooting

### Empty SBOM when no scan has succeeded yet

If the project has no succeeded scan yet, the export still returns a valid SBOM document with empty `components`/`packages` lists (HTTP 200) so downstream tooling can parse it.

### `422` from `/sbom?format=…`

The query string used a value the API does not accept. Use one of the four canonical query values from the table above — in particular, **the SPDX Tag-Value format is `spdx-tv` (not `spdx-tag-value`)**.

### `404` for a project you cannot access

The SBOM and NOTICE endpoints **existence-hide**: a caller who is not a member
of the project's team receives `404` (not `403`), the same response as a
project id that does not exist. This is deliberate — unlike the project-detail
endpoint (which returns `403`), the SBOM/NOTICE bodies expose structural detail
(component names, versions), so the endpoints refuse to confirm a project even
exists to a non-member. Join the owning team to get access.

### A copyright line shows a registry link instead of a holder

The scan's SBOM recorded no copyright holder for that component — `cdxgen`
found none in the package metadata. The NOTICE never leaves the line blank; it
notes the missing holder and points at the component's registry URL instead,
so you can retrieve the copyright statement from the upstream source directly.
A manual per-component override in the component drawer is on the
[roadmap](#roadmap). The SPDX export is a separate surface and still emits
`copyrightText: NOASSERTION`.

## Compliance evidence trail {#compliance-evidence-trail}

External auditors typically ask portal operators five questions. This
table tells you which are answerable today and which require
workarounds.

| Auditor question | Answer source | Limitation |
|------------------|----------------------|------------|
| "Show me the SBOM as of release X" | `/sbom?release=X`, for a scan that carries a release label | Only labeled scans are kept |
| "Who downloaded the SBOM / NOTICE in the last quarter?" | The **Recent activity** table of the project's **Reports** tab, or `GET /v1/projects/{id}/reports/history` (the `report_downloads` table). A super admin sees every project under [Download history](../admin-guide/download-history.md) | Kept for `REPORT_DOWNLOAD_RETENTION_DAYS` (default 365 days) |
| "Show me when GPL was first detected on project X" | Not in `audit_logs`. Read the remaining scans from the oldest with `GET /v1/projects/{id}/licenses?scan_id=<id>` | A scan the retention policy removed cannot be checked |
| "Show me every approval verdict in 2026 Q1" | `audit_logs` on `component_approvals.update` + `decision_note` | Yes — full evidence chain |
| "Prove no audit row was tampered with" | Append-only trigger (migration 0012) | See [audit log](../admin-guide/audit-log.md#schema) |

## Supplier submission compatibility

The export satisfies common corporate supplier SBOM requirements (e.g.
[SK Telecom's supplier guide](https://sktelecom.github.io/guide/supply-chain/for-suppliers/requirements/)):
standard format/version (CycloneDX, SPDX 2.3), ISO-8601 timestamp, tool
metadata, per-component name + version + PURL, licenses, and transitive
dependencies (when the scanned source includes or can resolve lockfiles).

Two caveats to be aware of before submitting:

- **`pkg:generic/` PURLs are rejected by some programs.** A generic PURL means
  the scanner could not classify the component's ecosystem; supply lockfiles /
  build artifacts so cdxgen can assign an ecosystem-specific type.
- **Licenses without an SPDX id** appear as `NOASSERTION` in SPDX expressions
  (the CycloneDX `license.name` still carries the label).

## Roadmap

Items the manual previously promised that are not in this release; tracked for later releases.

- The **vulnerability report** _is_ implemented - as **PDF**, and since v0.13.0 also as **Excel (`.xlsx`)**; see [Vulnerabilities → Download a report (PDF or Excel)](./reports.md#download-a-report-pdf-or-excel) (`GET /v1/projects/{id}/vulnerability-report.pdf` / `.xlsx`). Still **not** implemented: a standalone **Components Excel** export and the **Compliance PDF**; those will land in a later release. Stakeholders who need a components table today should consume the SBOM (CycloneDX JSON) via their preferred tooling.
- Manual copyright override in the component drawer for NOTICE assembly — planned.

## See also

- [Verify SBOM signatures (cosign)](../ci-integration/sbom-signature-verification.md) — prove the SBOM is intact and signed by this deployment
- [Components & licenses](./components-and-licenses.md)
- [Vulnerabilities](./vulnerabilities.md)
- [API overview](../reference/api-overview.md)
