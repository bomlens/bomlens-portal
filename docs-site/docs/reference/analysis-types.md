---
id: analysis-types
title: Analysis types
description: "The kinds of analysis BomLens Portal runs (source SBOM scan, container image scan, build gate, reachability): what each consumes, the tool behind it, and what it produces."
sidebar_label: Analysis types
---

# Analysis types

BomLens Portal runs several distinct **kinds** of analysis over your code and its dependencies. Each kind consumes a different input, runs a different tool, and produces a different result: a set of findings, a quality score, or a pass/fail build verdict. This page is the entry-point matrix for deciding **what to run**: pick the analysis that answers your question, then follow the cross-link to the page that documents it in depth.

:::note Audience
New adopters and platform owners choosing which analysis to run, and reviewers mapping BomLens Portal's capabilities to an internal checklist. Familiarity with SBOMs (Software Bill of Materials, the dependency inventory of a build), CVEs (Common Vulnerabilities and Exposures), and CI build gates helps. For term definitions see the [glossary](./glossary.md).
:::

:::note This is a matrix of pipelines, not data signals
This page lists the **analysis pipelines**: source scan, container scan, uploaded check results, build gate, reachability. Its companion, [Data sources → Per-finding data signals](./data-sources.md#per-finding-signals), is a matrix of the **data signals** each finding carries (NVD · OSV · GHSA · EPSS · KEV, plus CVSS, CWE, fixed version, and so on). Read the two together: this page is *which analysis runs*; that page is *what data each vulnerability finding carries*.
:::

## The matrix

| Analysis | Consumes (input) | Tool | Produces | When to use | Details |
|---|---|---|---|---|---|
| **Source SBOM scan** | A Git repository (or an uploaded source archive) | The BomLens engine (the default under compose and Helm), or the in-process `cdxgen` → scancode → `trivy sbom` pipeline | A CycloneDX SBOM, declared + detected licenses with legal-tier classification, and matched CVEs | The default. You want the full component inventory, licenses, and vulnerabilities for a project's dependency tree. | [Scans → Scan kinds](../user-guide/scans.md#scan-kinds), [SBOM](../user-guide/sbom.md) |
| **Container image scan** | A built container image reference (`name:tag`) | Trivy | CVEs in the OS packages and in the language packages installed in the image, and a base-image OS end-of-life (EOSL) verdict | You ship a container and want to know about vulnerabilities in the image, not just in your source's dependencies. | [Scans → Scan a container image](../user-guide/scans.md#scan-a-container-image), [Container OS end-of-life](../user-guide/scans.md#container-os-eol) |
| **Uploaded security check results** | A SARIF document from an external tool (static analysis, secret detection, infrastructure-as-code or dynamic testing) | The upload API; no scanner runs in the portal | Stored security findings with their own states and, optionally, a per-gate policy | Your pipeline already runs these tools and you want their results next to the portal's findings. | [SARIF upload API](./sarif-upload-api.md), [Check policies API](./check-policies-api.md) |
| **Build gate** | The findings and licenses from a completed scan | Portal gate evaluator | A pass/fail build verdict (CI exit code `0` or `1`) | You want a build to fail automatically on a forbidden license or a vulnerability over threshold — the CI enforcement point. | [Approvals](../user-guide/approvals.md), [License policies](./license-policies.md), [GitHub Actions](../ci-integration/github-actions.md) |
| **Reachability analysis** | Preserved Go source of a scanned module | `govulncheck` (Go) | A per-finding reachable / not-reachable / not-analysed signal (Go findings only) | You want to prioritise findings whose vulnerable code is actually called. **Go only today; see the status note below.** | [Roadmap](https://github.com/bomlens/bomlens-portal/blob/main/ROADMAP.md) |

All five ship and run today. Reachability ships **for Go** via `govulncheck`; read the note below for its scope: it covers Go modules only, and findings in every other ecosystem are not yet analysed.

## Source SBOM scan {#source-detail}

A source scan is the default analysis. `cdxgen` (a CycloneDX SBOM generator covering 30+ ecosystems) walks the repository and emits an SBOM of the dependency tree with **declared** licenses read from each package's metadata. scancode then reads your own first-party source for **detected** licenses (best-effort). Finally `trivy sbom` matches the SBOM against the local Trivy DB to produce CVE findings, and the built-in classifier assigns each license a legal tier (`allowed` / `conditional` / `forbidden` / `unknown`).

The result feeds every project tab — Components, Licenses, Vulnerabilities, SBOM. See [Architecture → Scan pipeline](./architecture.md#scan-pipeline) for the stage-by-stage flow and [Scans](../user-guide/scans.md) for how to trigger one.

An **uploaded SBOM** (an SBOM your own build already produced) is a variant of this kind: BomLens Portal scores its conformance, persists its components, and runs the same `trivy sbom` matching, without cloning or building your source. See [SBOM upload](../user-guide/scans.md#received-sboms-uploaded).

## Container image scan {#container-detail}

A container scan targets a **built image** rather than source. Trivy inspects the image's OS packages (Alpine `apk`, Debian `deb`, RHEL `rpm`, and so on) and the language packages installed in it for known CVEs. A source scan complements this: it sees your repository's full dependency tree, including development dependencies that never reach the image. It also reports whether the image's base OS release is past its **end-of-service-life**: a release that no longer receives upstream security fixes will never be patched for CVEs disclosed after it retired, so the recommendation is to rebuild on a supported release.

See [Scan a container image](../user-guide/scans.md#scan-a-container-image) and [Base-image OS end-of-life](../user-guide/scans.md#container-os-eol).

## Build gate {#gate-detail}

The build gate is not a scanner: it **evaluates** the output of a completed scan against your rules to reach a build verdict. By default it fails on an open Critical vulnerability, a `forbidden` license and a known-malicious package; an operator can add EPSS, CISA KEV, end-of-life and incomplete-scan conditions. [What the build gate counts](../user-guide/merge-gates.md#gate-conditions) lists every condition. It returns a pass/fail result. In CI, a failing gate exits with code `1` to block the build. Thresholds and posture are set through `GATE_*` environment variables (see [Environment variables](./env-variables.md)) and, per team or organization, through a [license policy](./license-policies.md) that re-classifies licenses dynamically before counting.

One condition is not a threshold. A component the
[malicious-package snapshot](../user-guide/components-and-licenses.md#known-malicious-packages)
flags **blocks regardless of severity**, because a package published to attack
its installers has no honest version to upgrade to — the response is removal
plus rotating the credentials the build could reach. Turn the axis off with
`GATE_MALICIOUS_ENABLED=false`; note that the count then reads 0 because
nothing was checked, not because nothing was found.

A false positive would otherwise stop every build until the advisory is
retracted upstream, which takes days. A [license policy](./license-policies.md)
can therefore carry `malicious_exceptions` — a package identifier, a reason,
and a **required expiry**. The exception removes the component from the gate count
only: its badge, filter entry and drawer row stay exactly as they were, and the
block returns on its own when the exception lapses.


See [Approvals](../user-guide/approvals.md) for the human workflow around conditional licenses and [GitHub Actions](../ci-integration/github-actions.md) for the CI wiring.

## Reachability analysis {#reachability-detail}

:::note Ships for Go; other ecosystems not yet analysed
Reachability ships today **for Go**. After every successful source scan, [`worker-build`](../admin-guide/scan-engine.md#build-worker) runs `govulncheck` as a best-effort follow-up (`govulncheck` is built into the worker image). It is on by default and can be turned off with `REACHABILITY_ENABLED=false` to shed worker load. It never fails the originating scan. If the source is not preserved, the project is not a Go module, `worker-build` does not answer, or `govulncheck` is missing or times out, findings simply stay "not analysed".

For each **Go** finding (a `pkg:golang/` component whose CVE / GHSA / GO id `govulncheck` reported), the analyser stamps a verdict: `reachable = true` (the vulnerable symbol is reachable on the call graph), `reachable = false` (the analyser ran but the symbol is not reachable), or `reachable = null` (not analysed). The signal is surfaced by the reachability badge, the `?reachable=true|false|unknown` filter, and the `sort=reachable` ranking, and it can inform the policy/build gate.

The analysis builds for Linux on the worker's architecture, without cgo and without build tags. It does not see code that is built only with C (`import "C"`, `//go:build cgo`), for another operating system or architecture, or with a build tag. Before it runs, the files built with and without cgo are compared, for the module and all its dependencies, and the module's own `.go` files are compared with those that are built. Test files, `testdata`, the `vendor` folder at the module's root and names that start with `_` or `.` do not count. A generator script marked `//go:build ignore` and a `tools.go` with a build tag do, so a module that has one gets no `reachable = false`. Many repositories have such a file, or one for another operating system: expect `reachable = false` in few of them. Where a file is missing, where a Go file of the repository is a symbolic link, or where this cannot be compared, only `reachable = true` is stored and the rest stays "not analysed". If that leaves a Go finding without a verdict, the scan's **Overview** lists reachability analysis among the steps that did not complete, with the cause "part of the code not analyzed". One Go module per repository is analysed: the one at the root, or the one closest to it. When the repository has other Go modules, a `go.work` file or Go files outside the module's folder, only `reachable = true` is stored, because the code that was not analysed can still reach the rest. A folder that is a symbolic link is not followed or noticed.

`reachable = false` means that the build holds an affected version and no call reaches the vulnerable code. Two kinds of Go finding stay "not analysed" even after a complete analysis: one for which `govulncheck` finds no affected version in the build, and one whose record names the Go standard library or toolchain, which is judged on the worker's Go version and not on yours. Files of a dependency that are built only for another operating system or architecture are not looked for, so `reachable = false` says nothing about calls from them.

**Findings in other ecosystems (Java, JS/TS, Python, and so on) are not yet analysed**: they stay `reachable = null` and are shown as "potentially affected".
:::

Track the multi-language roadmap on the [roadmap](https://github.com/bomlens/bomlens-portal/blob/main/ROADMAP.md).

## Verify it worked

<!-- docs-uat: id=analysis-types-pipelines-match-scans kind=manual tier=manual -->
1. Run a source scan of a Go project. The **Components** and **Vulnerabilities** tabs fill in.

<!-- docs-uat: id=analysis-types-reachability-go kind=manual tier=manual -->
2. Open a finding of a Go module. Its reachability reads **Reachable**, **Not reachable** or **Not analyzed**.

## Troubleshooting

- **"Which analysis do I run for licenses and CVEs?"** A source scan — it produces both in one run. The build gate then turns those results into a build verdict.
- **"My container scan did not report a dependency of my application."** A container scan sees what is installed in the image: OS packages and the language packages it carries. Dependencies that exist only in your source tree, such as development dependencies, are not in the image. Run a source scan for the full dependency tree; the two are complementary.
- **"The reachability badge is blank on every finding."** Expected on non-Go findings, and on Go findings when reachability could not run (source not preserved, `REACHABILITY_ENABLED=false`, or `govulncheck` missing or timed out) or saw only part of the code: the finding stays "not analysed" and the compact list renders nothing for that state. Go findings that were analysed show a reachable / not-reachable badge. See the [status note](#reachability-detail).

## See also

- [Scans](../user-guide/scans.md) — trigger source and container scans, watch progress.
- [SBOM](../user-guide/sbom.md) — export and read the SBOM a source scan produces.
- [Architecture](./architecture.md) — services, scan pipeline stages, Trivy matching.
- [Data sources](./data-sources.md) — the per-finding data signals (NVD · OSV · GHSA · EPSS · KEV) behind each vulnerability.
- [License policies](./license-policies.md) — how the build gate classifies and gates licenses.
