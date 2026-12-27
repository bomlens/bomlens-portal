---
id: fixing-vulnerabilities
title: Fix vulnerabilities
description: The version that fixes a CVE, the recommended upgrade of a component, the worklist grouped by upgrade, and the remediation panel.
sidebar_label: Fix vulnerabilities
---

# Fix vulnerabilities

This page covers how to fix the findings that the [Vulnerabilities](./vulnerabilities.md) tab lists: the version that fixes a CVE, the recommended upgrade of a component, the worklist grouped by upgrade, and the remediation panel.

## Fixed version - the version that remediates the CVE {#fixed-version--the-version-that-remediates-the-cve}

The finding drawer's **Affected** section shows a **fixed version** next to each affected component: the version you can upgrade *that component* to so it no longer carries *that CVE*. It answers the first question every triager asks - "what do I bump it to?".

### It is per-(component × CVE), not per-CVE {#it-is-per-component--cve-not-per-cve}

A single CVE is often patched at **different versions across different packages**, and a single package can be patched at **different versions for different CVEs**. So the fixed version is stored on the individual finding (the `(component, CVE)` pairing), not on the CVE globally. Two components affected by the same CVE can legitimately show two different fixed versions - that is expected, not a bug.

### Where the value comes from {#where-the-value-comes-from}

The scan pipeline reads the fixed version that Trivy reports for the finding (the `FixedVersion` field). When Trivy lists several versions, the first valid one is used, not the lowest.

The collected string is validated before it is stored: control characters, oversized values, range operators (`^`, `>=`), and anything that is not a plausible version token are rejected to "unknown" rather than persisted.

### When it is blank {#when-it-is-blank}

The drawer shows no **Fixed in** line (and the API returns `null`) when:

- The Trivy DB reports no fix for this component / CVE (the upstream advisory has no patched version yet: a true zero-day or an as-yet-unfixed CVE), **or**
- the finding was discovered by an older scan that pre-dates this collection. Re-scan the project to backfill it, **or**
- the finding comes from a container scan run by the in-process engine, which does not store a fixed version. The default BomLens engine does. Look up the package version in the distribution's own advisory for the image.

A blank fixed version means **"no fix version is known"**, not "no fix exists". Always confirm against the upstream advisory before concluding a CVE is unfixable.

### Read it from the API {#read-it-from-the-api-1}

The fixed version appears as `fixed_version` on the finding detail's affected components and on the component drawer's nested CVE references:

API keys are not accepted here. Send the access token that `POST /auth/login`
returns (valid for 30 minutes).

Replace `<your-host>` with the address of your portal. `ACCESS_TOKEN` and the IDs in the examples (`TEAM_ID`, `PROJECT_ID`, `SCAN_ID`) come from [Get a token and the IDs](../reference/api-overview.md#get-a-token-and-ids).

<!-- docs-uat: id=vulns-api-finding-detail kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
# finding detail - fixed_version on each affected component
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS \
  "https://<your-host>/v1/vulnerability_findings/${FINDING_ID}"
```

```json
{
  "cve_id": "CVE-2021-44228",
  "affected_components": [
    {
      "name": "log4j-core",
      "version": "2.14.1",
      "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      "fixed_version": "2.17.1"
    }
  ]
}
```

:::note Upgrade recommendations build on this
The fixed version is the input to the **upgrade recommendation (recommended version)**: once each finding knows its fix version, the portal computes the minimal safe bump per component. See [Upgrade recommendation (recommended version)](#upgrade-recommendation-recommended-version).
:::

## Upgrade recommendation (recommended version) {#upgrade-recommendation-recommended-version}

While the [fixed version](#fixed-version--the-version-that-remediates-the-cve) answers "what patches *this* CVE", the **recommended version** answers the next question - "what one version do I bump this component to so it is clean?". It is the **minimum safe upgrade**: the lowest version that resolves **all** of the component's open CVEs at once.

The finding drawer shows it in a **Recommended upgrade** panel, below the summary and above the references and affected components.

### How it is computed {#how-it-is-computed}

A single component can carry several open CVEs, each fixed at its own version. The recommended version is the **semantic-version maximum** of those per-CVE [fixed versions](#fixed-version--the-version-that-remediates-the-cve) - the lowest version that is at least every individual fix:

- Component `log4j-core@2.14.1` has two open CVEs, fixed at `2.16.0` and `2.17.1`. The recommended version is **`2.17.1`** - bumping to it clears both.

Only **open** findings count. CVEs you have dispositioned (`Not affected`, `False positive`, `Fixed`) are excluded - exactly the same set the [build gate](./vulnerability-signals.md#severity-model) considers, so the recommendation never tells you to chase a CVE you already closed.

### Priority signals {#priority-signals}

Three signals tell a "fix this now" upgrade from a "fix it eventually" one. The panel and the cards of the [By upgrade view](#group-by-upgrade) show the first two; the third only orders the list:

- **Direct dependency** - the component is one you declared yourself (graph depth `1`), so you can bump it in your own manifest immediately. A transitive dependency shows no badge - you fix it by upgrading the direct parent that pulls it in (see [Direct vs. transitive](./components-and-licenses.md#dependency-depth)).
- **Highest severity** - the most severe CVE among the component's open findings.
- **Highest EPSS**: the highest [exploitation probability](./vulnerability-signals.md#epss--exploitation-probability) among them. It is used to order the upgrades and is returned by the API as `max_epss`; the panel and the card headers do not show it, but each finding row of an expanded card shows its own EPSS.

These signals **order** the recommendations (a direct, high-EPSS, critical upgrade is the one to do first); they never change the recommended *version* itself.

### When there is no recommendation {#when-there-is-no-recommendation}

The portal deliberately declines to recommend a version - and says why - rather than suggest a misleading partial upgrade:

- **No known fix version** - at least one of the component's open CVEs has no [fixed version](#fixed-version--the-version-that-remediates-the-cve) (a true zero-day, or a finding scanned by an older build that pre-dates this collection). Bumping to the maximum of the *known* fixes would falsely imply the component is fully clean, so the panel shows a "no recommendation" hint instead.
- **Unparseable fix versions** - every available fix string was malformed and could not be compared.

A "no recommendation" state is informational, not an error - confirm the un-fixed CVEs against their upstream advisories.

### In the CI build-gate comment {#in-the-ci-build-gate-comment}

The SCA PR comment the [build gate](../ci-integration/github-actions.md) posts includes a **Recommended upgrades** section listing the highest-priority bumps (direct and most severe first), each as `component current → recommended` with the CVEs it resolves. It only appears when there is at least one actionable upgrade.

### Read it from the API {#read-it-from-the-api-2}

The finding detail (`GET /v1/vulnerability_findings/{finding_id}`) carries an `upgrade_recommendation` object:

```json
{
  "cve_id": "CVE-2021-44228",
  "upgrade_recommendation": {
    "recommended_version": "2.17.1",
    "reason": "ok",
    "direct": true,
    "max_severity": "critical",
    "max_epss": 0.974,
    "finding_count": 2
  }
}
```

`reason` is `ok` (a version was computed), `no_fix_version`, `unparseable_version`, or `no_open_findings`; `recommended_version` is `null` for every value except `ok`.

## Group by upgrade - the remediation worklist {#group-by-upgrade}

The [recommended version](#upgrade-recommendation-recommended-version) is computed per component, but the flat findings table is organised per CVE - so a component with five open CVEs occupies five rows, all fixed by the same single bump. The **By upgrade** view inverts the table: instead of "every open finding, one row each", it shows **every upgrade the project needs, one card each** - the whole remediation worklist at a glance.

Switch views with the toolbar's **Group by** control: **Flat** (the default findings table) ⇄ **By upgrade**. The choice is per-visit - navigating away from the tab returns you to Flat.

![Vulnerabilities tab - By upgrade view with one remediation cluster per component, most-actionable first](/img/screenshots/user-vulns-group-by-upgrade.png)

### Reading a cluster {#reading-a-cluster}

Each card is one component's **minimum safe upgrade** - the same value the drawer's [Recommended upgrade](#upgrade-recommendation-recommended-version) panel shows, aggregated across the whole project:

- The header reads **Upgrade `{component}` `{current}` → `{recommended}`**, with a **Fixes N** count: how many open findings that single bump resolves.
- The same three [priority signals](#priority-signals) order the list, most-actionable first: a **Direct** badge (a dependency you declared yourself, so you can bump it in your own manifest), the highest severity, and the highest EPSS among the cluster's findings. The header shows the badge and the severity, plus a **KEV** badge when a finding in the card is listed in KEV.
- Expand a card to see the individual findings it covers - each carries its own **Fixed in `{version}`** - and clicking one opens the same finding drawer as the flat table.

Components whose open findings have **no published fix** are grouped under **No upgrade available** rather than given a misleading partial bump; the card states the reason ("Some CVEs have no fix version yet" or "Fix version could not be parsed").

The view shows the 50 most actionable upgrades by default (the API accepts up to 200 with `limit`). When there are more, the summary line says so, for example "Showing the 50 most actionable of 63 upgrades", and still gives the total number of findings they resolve.

### In lock-step with the build gate {#in-lock-step-with-the-build-gate}

Only **open** findings are clustered, which is exactly the set the [build gate](./vulnerability-signals.md#severity-model) counts. Findings you have closed as `Not affected`, `False positive` or `Fixed` are excluded; `Suppressed` findings stay in because the gate still counts them. The summary line above the cards ("Upgrades: N · Findings they resolve: M") describes precisely the work that stands between the project and a clean gate.

### Read it from the API {#read-it-from-the-api-3}

<!-- docs-uat: id=vulns-upgrade-clusters-api kind=api auth=admin url=/v1/projects/${PROJECT_ID}/vulnerabilities/upgrade-clusters expect=status:200 tier=nightly -->
The view is served by a single endpoint:

API keys are not accepted here. Send the access token that `POST /auth/login`
returns (valid for 30 minutes).

<!-- docs-uat: id=vulns-api-upgrade-clusters kind=shell ctx=host tier=manual waiver=example-curl-placeholder-host-and-api-key -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${ACCESS_TOKEN}" |
  curl -q -K - -sS \
  "https://<your-host>/v1/projects/${PROJECT_ID}/vulnerabilities/upgrade-clusters"
```

A cluster in the response looks like this (finding fields abbreviated):

```json
{
  "scan_id": "0197fa2e-…",
  "total_findings": 9,
  "clusters": [
    {
      "component_name": "log4j-core",
      "component_purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
      "current_version": "2.14.1",
      "recommended_version": "2.17.1",
      "reason": "ok",
      "direct": true,
      "max_severity": "critical",
      "max_epss": 0.974,
      "finding_count": 2,
      "findings": [{ "cve_id": "CVE-2021-44228", "fixed_version": "2.17.1" }]
    }
  ]
}
```

Clusters are computed against the project's **latest succeeded** scan by default; pass `?scan_id=` to anchor them to a specific succeeded scan instead - the same snapshot semantics as the findings list, so an id that is not one of this project's succeeded scans returns `404`. A project with no succeeded scan (or no open findings) returns `200` with an empty `clusters` list and `total_findings: 0`. Reading the view requires that you can see the project (`viewer` or higher), the same bar as the findings list.

### Remediation panel {#remediation-panel}

Below the findings, the tab has a **Remediation** panel, closed at first. Choose **Open remediation** to expand it. It previews the npm version bumps that the recommendations imply and, for a Team Admin, opens a remediation pull request on the linked repository. See [Remediation dry run](../reference/remediation-dry-run.md) and [Remediation pull request](../reference/remediation-pull-request.md). A bookmark with the old `?tab=remediation` opens this panel.
