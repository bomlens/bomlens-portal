---
title: What to fix first
description: How finding priority, services and risk model v2 fit together, and what each of them shows when an input is unknown.
sidebar_label: What to fix first
---

# What to fix first

Three features help you decide what to fix first. This page says which one
answers which question and links to the page that describes it.

| Question | Feature | Turned on by | Supported from | Described in |
|---|---|---|---|---|
| Which finding of this project comes first? | Finding priority: a tier and the reasons for it | `PRIORITY_STORAGE_ENABLED` | 0.31.0 | [Priority](./devsecops-findings.md#priority) |
| Which finding matters most for what we run? | Services: projects grouped with their exposure and environment | `SERVICES_ENABLED` | 0.31.0 | [Services](./services.md) |
| Which project or check carries the most risk now? | Risk model v2: one score per check | `RISK_V2_ENABLED` | 0.32.0 | [Risk model v2](./projects.md#risk-model-v2) |

All three are off by default. None of them changes a build gate result: the
gate keeps its own conditions. The one exception is a check policy that sets
a [priority threshold](../reference/check-policies-api.md#block-priority)
(`block_priority`, behind its own setting `BLOCK_PRIORITY_ENABLED`): there a
stored priority can make a gate fail, and one not computed yet makes it wait.
An administrator turns them on as described in
[Turning on prioritisation](../admin-guide/prioritisation.md).

## The path through the screens {#path}

1. On a project's **DevSecOps** tab, open **Findings** and sort by
   **Priority** ([Priority on the screens](./devsecops-findings.md#priority-screens)).
2. Open the priority cell of a finding to read its reason codes. The
   [rule table](./devsecops-findings.md#priority-rules) says what each code
   does to the tier.
3. Declare the exposure and environment of what you run as a
   [service](./services.md). The service page lists its most urgent open
   findings with the tier they have for that service. The stored tier of a
   finding and the order of the findings list stay the same.
4. On the project's **Overview** tab, read **Risk by check** to see which check
   carries the risk and which checks are unknown.
5. With services and risk model v2 both on, the Dashboard lists
   [services by risk](./dashboard.md#services-by-risk).

## What unknown means {#unknowns}

An unknown value is never treated as a safe one.

| Where | What is unknown | What you see |
|---|---|---|
| Finding priority | KEV status, EPSS, reachability or a fixed version | A reason code ending in `_unknown`. The tier is not lowered |
| Finding priority | Severity | The code `severity_unknown`, and the same base tier as `high` |
| Finding priority | Not computed yet | **Not computed** |
| Services | Exposure or environment | Counts like an internet-facing production service |
| Risk model v2 | A check with no successful run (`never`), whose newest attempt failed (`failed`) or whose findings are not judged yet (`not_judged`) | No score for that check, never 0 |
| Risk model v2 | Severity of an open finding | Counts as medium |
| Dashboard services | No linked project has a known score | **Unknown** |

## How risk model v2 differs from v1 {#v1-and-v2}

v1 counts the components of the latest successful scan. v2 counts the open
findings of every check as they are now, applies people's verdicts and marks a
check it knows nothing about as unknown. Releases, the release comparison and
the reports stay on v1. The full comparison is in
[v1 and v2](./projects.md#v1-and-v2).

## See also

- [DevSecOps findings](./devsecops-findings.md)
- [Services](./services.md)
- [Turning on prioritisation](../admin-guide/prioritisation.md)
