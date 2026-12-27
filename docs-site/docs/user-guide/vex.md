---
id: vex
title: VEX documents — export & import
description: Export the project's triage as a standalone OpenVEX or CycloneDX VEX document, import an external one to auto-apply its statements, and drive both from the UI.
sidebar_label: VEX documents
---

# VEX documents — export & import

A VEX (Vulnerability Exploitability eXchange) document records *which CVEs
actually affect your product*. Inside the portal that record lives on each
finding as its [VEX status](./triage.md#vex-state-machine); this page
covers moving it across the boundary as a **standards document** — exporting
your triage for downstream consumers, and importing someone else's (or a
previously exported) document back onto your findings.

:::note Audience
Engineers exchanging triage with suppliers or downstream consumers. Export
needs only that you can see the project (`viewer` or higher); import is a
bulk-triage action and requires Team Admin.
:::

## Export a VEX document

Beyond the VEX state embedded in a CycloneDX **SBOM**, the portal can export a
standalone **VEX document** built purely from the project's current finding
triage. A VEX (Vulnerability Exploitability eXchange) document tells downstream
consumers *which CVEs actually affect your product* — so a consumer can suppress
the noise from CVEs you have already analyzed as `not_affected` or `fixed`.

Two formats are supported:

| Format | Query value (`format=`) | MIME | Use case |
|---|---|---|---|
| **OpenVEX 0.2.0** | `openvex` | `application/json` | The minimal, vendor-neutral OpenVEX schema. Default. |
| **CycloneDX 1.5 VEX** | `cyclonedx` | `application/json` | A CycloneDX BOM carrying only `vulnerabilities[]` + analysis — pairs with a CycloneDX SBOM. |

By default the document is built from the **latest succeeded** scan's findings.
A project with no succeeded scan (or no findings) still exports a valid, empty
VEX document (HTTP 200) so downstream tooling can parse it.

To export one release, add `release=<label>` (or `scan_id=<id>`, which wins
when both are given), the same anchor the SBOM export takes. An unknown label
returns `404`. In the UI, the **VEX** menu exports the release you are viewing.
The document id (OpenVEX `@id`, CycloneDX `serialNumber`) differs per snapshot,
and the file name of a pinned export ends with the first eight characters of
the scan id. Verdicts are read as described below for the exported scan.

### Status mapping

Each internal VEX state maps to the target format's status vocabulary. The
free-text justification you entered during triage is carried verbatim into a
free-text field — it is **never** force-fit onto the OpenVEX `justification`
enum (whose members have precise legal meaning the portal cannot infer from
arbitrary analyst prose).

| Portal state | OpenVEX `status` | CycloneDX `analysis.state` |
|---|---|---|
| **New** | `under_investigation` | `in_triage` |
| **Analyzing** | `under_investigation` | `in_triage` |
| **Exploitable** | `affected` | `exploitable` |
| **Not affected** | `not_affected` | `not_affected` |
| **False positive** | `not_affected` | `false_positive` |
| **Suppressed** | `not_affected` | `not_affected` |
| **Fixed** | `fixed` | `resolved` |

The justification text lands in OpenVEX `impact_statement` and in CycloneDX
`analysis.detail`.

:::caution Suppressed leaves as not affected
**Suppressed** is still open work for the build gate, which keeps counting it, but the export reports it as `not_affected`. A customer who reads the exported document sees "not affected". Use **Suppressed** only when you accept that, and record **Not affected** or **False positive** when that is what is true.
:::

Once a project's vulnerability verdicts are moved to the finding layer (see
[Resolved automatically, and back again](./triage.md#finding-lifecycle)),
the statements are read for the exported scan, the way a past scan shows
it. Each carries the verdict a person gave as it is now, so a verdict
changed after the scan ran shows in a new export of that scan. The automatic
resolution of the default branch is never exported: a finding the default
branch resolved on its own carries the person's verdict, or
`under_investigation` when there is none. On a scan that is not a default
branch scan, a person's `fixed` is exported as `under_investigation`
without its justification.

### Byte-stable output

Like the SBOM export, the VEX export is **byte-stable**: re-exporting the same
scan produces identical bytes, so the document can be signed, cached, and
diffed across releases. Statements are sorted by `(CVE id, purl)`, the document
id is derived deterministically from the scan id, and the timestamp reflects the
scan's persisted completion time (not the moment of export).

### Download from the API

Replace `<your-host>` with the address of your portal. `ACCESS_TOKEN` and the IDs in the examples (`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`) come from [Get a token and the IDs](../reference/api-overview.md#get-a-token-and-ids).

<!-- docs-uat: id=vulns-vex-export-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vex?format=openvex expect=status:200 tier=nightly -->
Export the VEX document over the API. This endpoint does not accept API keys, so
send the access token that `POST /auth/login` returns (valid for 30 minutes):

<!-- docs-uat: id=vulns-api-vex-export kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
# OpenVEX (default)
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -L -OJ \
  "https://<your-host>/v1/projects/${PROJECT_ID}/vex?format=openvex"

# CycloneDX VEX
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -L -OJ \
  "https://<your-host>/v1/projects/${PROJECT_ID}/vex?format=cyclonedx"
```

`format` accepts `openvex` or `cyclonedx`. The file name is
`vex-<project-slug>.<ext>`, or `vex-<project-slug>-<scan-id-prefix>.<ext>` with
`release` or `scan_id`.

| Status | Meaning |
|---|---|
| `200` | VEX document download. |
| `401` | Not authenticated — supply a valid token. |
| `404` | Project does not exist, or the caller is not a member of its team (existence-hidden, same posture as the SBOM export). Also an unknown `release` label or an unusable `scan_id`. |
| `422` | Unknown `format` — use `openvex` or `cyclonedx`. |

:::note Access
Downloading the VEX document needs only that you can see the project (`viewer`
or higher). Cross-team callers receive `404`, not `403`, so a non-member cannot tell whether the project exists.
:::

## Import a VEX document (consume)

The portal can also **import** an external VEX document (OpenVEX or CycloneDX
VEX) and auto-apply its statements to your findings, suppressing triage noise.
This is the inverse of [exporting a VEX document](#export-a-vex-document):
export captures your triage as a standards document; import applies someone
else's (or a previously-exported) document back onto your findings.

Typical uses:

- A vendor or upstream maintainer publishes a VEX document saying a CVE is
  **not affected** in their package — import it instead of re-triaging by hand.
- You exported a VEX document, edited it in another tool, and want the decisions
  back in the portal.
- A CI step generated a VEX document you want to consume on the next sync.

### Permissions

VEX import is a **bulk-triage** action (a single upload can transition many
findings), so it requires **Team Admin** within the project's team (the same
bar as moving a finding *into* `Suppressed`). A `developer` who is a team member
receives `403`; a non-member receives `404` (existence-hidden, same posture as
export).

### How matching works

Each VEX statement is matched to a finding by **vulnerability id** (CVE/GHSA/OSV
name) **+ component purl** against your project's **latest succeeded** scan. A
statement that resolves to no finding (the CVE isn't in this scan, or the purl
doesn't match) is **skipped with a reason** — it never errors the whole import.

With `BOMLENS_FORMAT_COMPAT_ENABLED` on (the default; `false` turns it off), a statement naming the Go standard library as `pkg:github/golang/go@go<version>` (BomLens 1.15.13 or later) also matches a finding stored as `pkg:golang/stdlib@<version>`. No other purl is rewritten.

### Status mapping (VEX → portal)

The import reverse-maps each VEX status to a single canonical portal state:

| OpenVEX `status` | CycloneDX `analysis.state` | Portal state |
|---|---|---|
| `not_affected` | `not_affected` | **Not affected** |
| — | `false_positive` | **False positive** |
| `affected` | `exploitable` | **Exploitable** |
| `fixed` | `resolved` | **Fixed** |
| `under_investigation` | `in_triage` | **Analyzing** |

`under_investigation` / `in_triage` map to **Analyzing** (not `New`): `New` is
the discovery inbox and nothing transitions *into* it.

### Legal transitions are preserved

Import obeys the same [VEX state machine](./triage.md#vex-state-machine) as the manual
workflow. Because every verdict routes through `Analyzing`, importing (say)
`not_affected` onto a finding that is still **New** applies the **legal two-step
path** `New → Analyzing → Not affected` automatically, and the audit log records
**both** steps. The justification from the VEX document (`impact_statement` /
`analysis.detail`) is preserved on the finding.

Each audit entry of an import names the document: its format, `@id` (OpenVEX)
or `serialNumber` (CycloneDX), author (OpenVEX `author`, or the first tool
CycloneDX lists) and timestamp, with the VEX status the statement carried.
Each of these is kept to 256 bytes, and a document id that is an `http(s)` URL
loses any user name, token, query string and fragment embedded in it.

The finding keeps the author as the document wrote it. In the audit log each
email address in the author is replaced by its SHA-256 hash
(`{"text": "Product Security <***>", "emails": [{"sha256": "..."}]}`), because
audit entries cannot be edited or erased later; two entries from one author
still carry the same hash.

A document may carry at most 10,000 statements (`VEX_IMPORT_MAX_STATEMENTS`).
An import writes while it holds the project's findings, and stops with `503` if
that takes more than 30 seconds; nothing is kept and you can split the document.

A statement that names a status your organization gives to two people (gate
policy "approval required") is skipped with `approval_required`: open a request
for that finding instead.

### Idempotency & round-trip

Importing the same document twice is safe: a finding already in the target state
is **skipped** (`already_at_target`), not re-written. Exporting your triage and
immediately re-importing it is a **no-op** — the portal's export/import
round-trip is status-stable.

### Import from the API

Import does not accept API keys either, so send an access token.

<!-- docs-uat: id=vulns-api-vex-import kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -X POST \
  -F "upload=@vex.openvex.json;type=application/json" \
  "https://<your-host>/v1/projects/${PROJECT_ID}/vex/import"
```

The response is a JSON summary:

```json
{
  "format": "openvex",
  "matched": 12,
  "applied": 9,
  "skipped": 3,
  "errors": [
    {
      "vulnerability": "CVE-2024-0001",
      "product": "pkg:npm/left-pad@1.0.0",
      "reason": "unknown_component",
      "detail": "CVE-2024-0001 has no finding on pkg:npm/left-pad@1.0.0 in the latest scan"
    }
  ]
}
```

- `matched` — findings a statement resolved to.
- `applied` — findings whose status actually changed.
- `skipped` — findings/statements deliberately not applied (no-op, unknown
  vuln/purl, …).
- `errors[].reason` — one of `unknown_vulnerability`, `unknown_component`,
  `ambiguous_match`, `unmapped_status`, `illegal_transition`,
  `already_at_target`, `forbidden_transition`, `approval_required`,
  `malformed_statement`.

| Status | Meaning |
|---|---|
| `200` | Import ran — see the summary (even when 0 applied). |
| `401` | Not authenticated. |
| `403` | Authenticated, member of the team, but not Team Admin. |
| `404` | Project missing or caller not a team member (existence-hidden). |
| `409` | The project is archived; restore it first. Until an upgrade moves the project's SCA verdicts to its security findings, an archived project still imports. Body is `application/problem+json`. |
| `409` | The findings changed while the document was imported (another change wrote them at the same moment). Nothing was kept; import the document again. |
| `413` | The uploaded document exceeds the size limit (`VEX_IMPORT_MAX_BYTES`, default 8 MiB) or the statement limit (`VEX_IMPORT_MAX_STATEMENTS`, default 10,000). |
| `422` | The document is not valid JSON, or is neither OpenVEX nor CycloneDX VEX. Body is `application/problem+json`. |
| `429` | Too many finding changes from you in a short time; the import shares one budget with status, assignment and approval changes (`SECURITY_FINDING_MUTATION_RATE_LIMIT`). Retry after `Retry-After`. |
| `503` | A scan of the project is being saved, another change holds its findings, or the import ran past 30 seconds. Nothing was written; retry after `Retry-After`. |

## VEX in the UI

Everything above is also available without the API, from the **Vulnerabilities tab**
toolbar.

<span id="export-and-import-buttons"></span>

### The VEX menu

The toolbar has one **VEX** menu, at the right end next to **View** and
**Export CSV**. It holds everything below.

- **Export VEX**: **OpenVEX** and **CycloneDX VEX**. Choose either to download
  the current triage as a standalone VEX document. The download goes through
  your authenticated session (the token never appears in the URL), the same as
  the SBOM and PDF report downloads. Export is a read, so anyone who can see the
  project can use it, and it works on a past scan too.
- **Import VEX**: opens a dialog where you choose an OpenVEX or CycloneDX VEX
  JSON file and upload it. The format is auto-detected. After the import runs the
  dialog shows a summary with three counts on one line: **Matched** (findings a
  statement resolved to), **Applied** (findings whose status actually changed),
  and **Skipped**, plus a per-statement list of skip reasons for anything that
  did not apply (unknown CVE/component, illegal transition, already at target, …).
  Import is a bulk-triage action: the menu item is **only enabled for Team Admin**
  (and `super_admin`). A `developer` sees it disabled with a tooltip explaining
  the requirement. On a past scan it is disabled too, because the scan is a
  read-only snapshot. A `403`, `413`, or `422` from the server is shown inline as a
  plain-language message, so the dialog never leaves you guessing.

### Filter: VEX-suppressed only

The **VEX-suppressed only** filter is not in the bar at first. Choose **Add filter**
and pick **VEX** to add it, and a checkbox appears. Turn it on to keep only the
findings loaded so far whose status was set by a VEX import
(`analysis_source = vex_import`). That is handy for eyeballing exactly what a
document you just imported changed. The filter works on the rows already loaded
in the browser (the table loads 100 at a time as you scroll), and while it is on,
**Export CSV** is disabled and the filter chips show no counts. The toggle is
mirrored into the URL (`?vex_suppressed=1`) so it survives a reload and can be
shared as a deep link. Rows set by a VEX import also carry a small **VEX** badge
next to their status, paired with the label (not color alone) so the provenance
is visible at a glance.

### Provenance badge in the drawer

Open a finding whose status came from an import and the drawer shows a **VEX
provenance** panel: the consuming document's author, id (`@id` /
`serialNumber`), timestamp, the VEX status the matching statement carried, when
the import ran, and the imported justification. All of these fields come from the
uploaded document and are rendered strictly as **text** — the portal never
interprets them as HTML, so a justification or author containing markup is shown
verbatim and is inert.

