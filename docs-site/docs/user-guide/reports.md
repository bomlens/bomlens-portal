---
id: reports
title: Reports
description: Download the project vulnerability report as a PDF or an Excel workbook, from the screen or the API.
sidebar_label: Reports
---

# Reports

The **Reports** tab of a project produces the vulnerability report. The findings it lists are described in [Vulnerabilities](./vulnerabilities.md).

## Download a report (PDF or Excel) {#download-a-report-pdf-or-excel}

The portal renders a project-level **vulnerability report** from the latest successful scan: a risk summary, the severity and license distribution, the vulnerabilities (with CVE id, CVSS, EPSS, KEV state, and affected component), and the component list. It is generated on demand - there is no batch job to schedule. Two formats are offered: a **PDF** for reading / sharing, and an **Excel (`.xlsx`)** workbook (three sheets - Overview, Components, Vulnerabilities) for filtering and pivoting the data yourself.

### Download from the UI {#download-from-the-ui}

1. Open the project.
2. Click the **Reports** tab.
3. On the **Vulnerability report** card, click **Download PDF report** or **Download Excel**. The button shows **Generating…** while the document is built, then the download starts.

The file name is `vulnerability-report-<project>.pdf` or `vulnerability-report-<project>.xlsx`. Any inline error from the last attempt appears beside the buttons, and each download is recorded in the Reports tab's export-history table.

:::note Excel formula-injection safety
Cell values sourced from scanned third-party metadata (component names, purls, CVE summaries) are neutralised before export: a value that begins with `=`, `+`, `-`, or `@` is written as literal text, so opening the workbook can never execute a package name as a spreadsheet formula.
:::

### Download from the API {#download-from-the-api}

<!-- docs-uat: id=vulns-report-pdf-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerability-report.pdf expect=status:200 retry=5x2s tier=nightly -->
Fetch the report over the API. The PDF endpoint returns the PDF bytes:

API keys are not accepted here. Send the access token that `POST /auth/login`
returns (valid for 30 minutes).

Replace `<your-host>` with the address of your portal. `ACCESS_TOKEN` and the IDs in the examples (`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`) come from [Get a token and the IDs](../reference/api-overview.md#get-a-token-and-ids).

<!-- docs-uat: id=vulns-api-report-pdf kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -L -OJ \
  "https://<your-host>/v1/projects/${PROJECT_ID}/vulnerability-report.pdf"
```

<!-- docs-uat: id=vulns-report-xlsx-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerability-report.xlsx expect=status:200 retry=5x2s tier=nightly -->
The Excel endpoint returns the `.xlsx` workbook bytes:

<!-- docs-uat: id=vulns-api-report-xlsx kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS -L -OJ \
  "https://<your-host>/v1/projects/${PROJECT_ID}/vulnerability-report.xlsx"
```

The PDF response is `application/pdf`; the Excel response is `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`. Both carry `Content-Disposition: attachment` (the `-OJ` flags tell curl to save under the server-supplied file name) and always reflect the **latest succeeded** scan - pinning to a specific historical scan id is not supported in this release.

| Status | Meaning |
|---|---|
| `200` | PDF download. |
| `401` | Not authenticated - supply a valid token. |
| `404` | Project does not exist, or the caller is not a member of its team (existence-hidden, same posture as the SBOM export). |
| `500` | The PDF renderer failed; the body is `application/problem+json`. Retry, then check the worker image (see Troubleshooting). |

:::note Access
Downloading the report requires that you can see the project (`viewer` or higher). Cross-team callers receive `404`, not `403`, so a non-member cannot tell whether the project exists.
:::

An organization can set a header line, replace the "BomLens Portal" brand text, and narrow which columns the PDF/HTML report renders; see [Report format templates](../admin-guide/report-format-templates.md). The PDF endpoint also accepts `vulnerability_columns` / `component_columns` query parameters to override the organization default for a single request.
