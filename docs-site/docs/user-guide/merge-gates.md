---
id: merge-gates
title: Merge gates and gate verdicts
description: Set how each security check gate blocks, read the verdict the portal posts on a commit, and ask for an exception when a finding has to be accepted.
sidebar_label: Merge gates and verdicts
---

# Merge gates and gate verdicts

A merge gate judges one commit. It reads the findings of the six security
checks, applies your policy to each, and posts the result on the commit as a
commit status that the code host's merge rules can require. This page is for
developers and Team Admins. Setting up the hosts and switching the features on
is in [Running merge gates](../admin-guide/merge-gate-operations.md).

:::note Switched by settings
Verdicts and commit statuses are off by default. Per-gate policies, per-gate
results and change requests are on by default since 0.32.0. All of them are
server settings (environment variables, or Helm values), changed by whoever
operates the server, not in a screen. The CI job that fails on the build gate
keeps working without any of them.

| What | Setting (Helm value) | What you see while it is off |
|---|---|---|
| Per-gate policies | `CHECK_POLICIES_WRITE_ENABLED` (`env.checkPoliciesWrite`) | The **Policies** screen has no **Gate policy by check** section |
| Per-gate results | `GATE_CHECKS_ENABLED` (`env.gateChecks`) | `gate-result` has no per-gate `checks` |
| Verdicts | `GATE_VERDICTS_ENABLED` (`env.gateVerdicts`) | The **DevSecOps** tab has no **Verdicts** view |
| Commit statuses | `VCS_CONNECTIONS_ENABLED` (`env.vcsConnections`), with the verdict setting | Verdicts are stored, but no status is posted on the commit |
| Change requests | `CHANGE_REQUESTS_ENABLED` (`env.changeRequests`) | The **Approvals** page has no **Change requests** tab. If the organization requires approval of policy changes, a change that needs it is refused; if not, changes apply at once |

The order to turn them on in is in
[Running merge gates](../admin-guide/merge-gate-operations.md).
:::

## Two ways a build is stopped {#two-ways}

| CI job mode | What it reads | Which gates can stop a merge | Exceptions |
|---|---|---|---|
| Exit code (default) | `GET gate-result`, field `gate` | The SCA build gate (critical vulnerabilities, forbidden licenses and its other conditions) | `gate` reads them in an organization created on 0.32.0 or later. In an older one it does not until a super admin turns it on (see [Exceptions in gate](../reference/gate-result-checks.md#exceptions-in-gate)) |
| Commit status | The portal's verdict, posted on the commit | SCA only, in this release | An approved exception takes that finding out of the count; other blocking reasons, such as a forbidden license, still fail the status |

In commit status mode the other five gates (secret detection, SAST, IaC,
container, DAST) are judged and shown, but their status effect stays at
observe whatever their policy says: their results are reported by the CI job,
or are not tied to one commit. A policy of block on those gates changes the
`overall` answer of [per-gate checks](../reference/gate-result-checks.md), for a
CI job that reads it, and nothing on the commit status.

## What the build gate counts {#gate-conditions}

This is the full description of the conditions the build gate evaluates. Other pages summarise it in a sentence and link here.

A build fails the gate on any of these three conditions, which are on by default:

1. At least one open Critical vulnerability. The exit code gate counts Critical only; the severity is not configurable there.
2. At least one component whose license resolves to the `forbidden` tier.
3. At least one known-malicious package without an active exception. An operator can turn this off with `GATE_MALICIOUS_ENABLED=false`.

An operator can add conditions, all off by default: an EPSS threshold (`GATE_EPSS_THRESHOLD`), a CISA KEV listing (`GATE_KEV_ENABLED`), end-of-life components (`GATE_EOL_ENABLED`) and an incomplete scan (`GATE_INCOMPLETE_SCAN_ENABLED`). `GATE_REACHABLE_CRITICAL_ONLY` narrows condition 1 to findings not proven unreachable. An organization or group build gate policy can also set the EPSS threshold, the reachable-only option and malicious-package blocking. A value set there takes precedence over the environment variable; see [check policies API](../reference/check-policies-api.md#other-writes). See [Environment variables](../reference/env-variables.md#build--policy-gate). To block High or lower severities, use the EPSS condition, or use commit status mode and set the blocking severity of the gate under [Policy of each gate](#policies).

A finding stops counting when its status is `Not affected`, `False positive` or `Fixed`. `Suppressed` does not: a suppressed Critical vulnerability keeps failing the gate. A decision on a finding applies without a new scan. The gate reads the latest successful scan with the decisions as they stand when the gate is evaluated. In exit code mode, run the CI gate check again. In commit status mode, the portal judges the commit again about a minute after the decision. Scan again only when the components changed. One case differs: a `Fixed` decision, wherever it was made, closes the finding only on scans of the default branch. On a scan of another branch, a pull request or a release, the finding keeps counting for as long as that scan reports it.

Component approvals do not feed any of these conditions; see [Component approval does not gate the build](./triage.md#approval-does-not-gate).

### Blocked by an earlier source match {#source-match}

Libraries found by [source matching](./components-and-licenses.md#source-match) count for
conditions 1 to 3 like any other, although the vulnerabilities of most of them are
[not checked](../admin-guide/source-matching.md#limits). When a scan's match could not be confirmed, or matching
was turned off, the gate judges it on what the last confirmed match found. The gate card,
the CI output and the pull request comment name those libraries, the reason and what to do:

| Situation | Without a new scan | With a new scan |
|---|---|---|
| The match could not be confirmed | Add an exception on the gate card: a forbidden license for at most 90 days (`LICENSE_WAIVE_MAX_DAYS`), a malicious package for at most 30 (`MALICIOUS_WAIVE_MAX_DAYS`), unless your installation sets other limits | Scan again once the service answers and matching is not [paused](../admin-guide/source-matching.md#unavailable), which can take up to a day |
| A declared package has the name of a library that was found before | The same exceptions | Remove the copy and scan again |
| A decision put the library in, and the scan could not use the decision | The same exceptions | Preview the decisions again and confirm them, or take that decision back, and scan again |
| Matching is off | The same exceptions, or a group administrator releases the evidence in the project's settings | Not needed |

- The **Identification** tab lists these libraries under **Libraries of earlier matches**. For
  one that a decision took out, the gate judges only the licenses and vulnerabilities that the
  decision did not take out.
- An exception covers one version. It has to be added again when the match gives another.
- A verdict on a Critical CVE works only if the project's vulnerabilities list that CVE.
  EPSS, KEV and vulnerability exceptions are not applied to the CVEs of an earlier match.
- Turning matching off and scanning again does not resolve the block. Only the release does.
- When the library is not what was copied, for example because the files are your own,
  [decide about the match](./components-and-licenses.md#source-match-decide) and scan again once
  the decision is confirmed. An exception is for a library that is allowed.

## Policy of each gate {#policies}

The **Policies** screen lists, for your group and for the organization, how
each gate is enforced, and where each value comes from (this group, a group
above, the organization, or the built-in default).

| Field | Values | Built-in default |
|---|---|---|
| Blocking severity | `critical`, `high`, `medium`, `low` | `critical` |
| Enforcement | `observe` (record only), `warn` (succeed with a warning), `block` | SCA `block`, other gates `observe` |
| Missing run | `failed` (block) or `pending` (wait) | `failed` |

The organization's value is a floor: a group can be stricter, not weaker. Where
the organization set nothing, the built-in default is the floor. Team
Admins edit group rows, super admins edit organization rows. The API is the
[check policies API](../reference/check-policies-api.md). The build gate
conditions such as EPSS or approval statuses are a separate
[build gate policy](../reference/check-policies-api.md#other-writes).

A **missing run** is not a pass. A gate with no completed run for the commit
takes its missing run value. This differs from `GET gate-result`'s `gate` field,
which passes when a project has never been scanned.

### Changes that need a second person {#change-requests}

When the organization asks for approval (`policy_change_approval` is
`loosening_only` or `all`), a change that would let more through does not take
effect. It becomes a change request that another admin approves under
**Approvals > Change requests**; see
[Change requests](approvals.md#change-requests). An organization created on
0.32.0 or later starts at `loosening_only`. An older one keeps its value,
usually `off`, where changes apply at once.

## Gate verdicts {#verdicts}

The **DevSecOps** tab of a project lists, under **Verdicts**, the verdict in
force for each commit. Open one for:

- one plain line saying why the commit is blocked, waiting or passed,
- the overall result and each gate's result, enforcement and counts,
- how many findings an exception released,
- links to the findings of a failing gate,
- the earlier verdicts of the same commit (the history).

The commit status on the code host links to this page. Its name is
`bomlens-portal/<project-slug>`, and the description starts with the result:

| Status | Meaning |
|---|---|
| `success` | No blocking gate failed. A description with `Warning:` names a gate in warn mode that failed. |
| `failed` | A blocking gate failed, or a run it needs is missing (the description starts with `Blocked:`). |
| `pending` | A blocking gate is still waiting for a run, the commit has [no finished scan or upload](../reference/gate-verdicts-api.md#status) to judge, or the pipeline started and no verdict is in yet. |

The description names each blocking gate's reasons first, then a warned gate,
then how many gates in observe mode would block, labelled as not enforced. For
example:

```text
Blocked: sca 2 at or above critical, forbidden license, 1 released by exception. Observe mode, not enforced: 1 gate(s) would block
```

Here the SCA gate blocks on two critical findings still counted and on a
forbidden license, one finding is released by an exception, and one gate in
observe mode fails too, which blocks nothing. That last number counts gates, not
findings: a gate can fail on a forbidden license or a missing run with no
finding to count. When the description is too long for the host (140 characters
on GitHub, 255 on GitLab), what the observe gates would block is left out first,
then the details of warn gates; the blocking gate's reasons go last.

The API and GitHub name the failed state `failure`. With
`HOST_TEXT_LANGUAGE=ko` the description words `Warning:` and `Blocked:` read
`경고:` and `차단:`.

When a commit was scanned for more than one branch or tag, the page lists them with the result
for each, and the worst one is the result of the commit. **Clear the list** is there for a group
administrator. It judges the commit again at once without a branch or tag. Decisions about source
matches are approved for one branch or tag, so none of them counts then, and a commit that passed
can fail. Run the pipelines whose branches and tags should count again. See
[Clearing the list](../reference/gate-verdicts-api.md#clear-refs).

The newest verdict of a commit is the one in force. The portal judges it again
when something it rests on changes (an exception approved, revoked or expired, a
policy change, a decision on a finding, a new vulnerability found by rematching)
and posts again only if the result differs. This takes about a minute after the
change, or a few minutes where the change sends no signal; see
[Re-evaluation](../reference/gate-verdicts-api.md#reevaluation). With pending
statuses on, a commit that runs again in a newer GitLab pipeline gets its
verdict posted on that pipeline too.

The findings links filter the project's **current** findings, so their count can
differ from the count stored with the verdict.

When the last re-evaluation could not judge a verdict again, the verdict page
says why under the plain line, for example when a scan of the commit appeared
after a verdict judged without one. If the scan a verdict was judged on no
longer records the commit, a verdict that does not pass keeps its result. One
that passes changes to `failed` where the SCA gate blocks, because the pass can
no longer be checked. Run the pipeline again for a new verdict.

## What "released by exception" means {#released}

A released finding is still there. An approved exception removes it from the
count of the gate that would block on it, for as long as the exception applies.
The verdict page and the status description show how many findings each gate
released. An exception releases that finding only, not the whole verdict: when
another reason still blocks, the status stays `failed` and the description and
the verdict page name the reason that is left.

- An exception that reaches its last day, or is revoked, stops releasing. The
  next judgement counts the finding again and the status can turn `failed`.
- An exception does not release the other blockers of the SCA build gate:
  forbidden licenses, EPSS, KEV, end of life, incomplete scans and malicious
  packages. License and malicious package exceptions are part of the
  [license policies](../reference/license-policies.md).
- The exit code mode's `gate` field reads these exceptions only where the
  organization's setting is on: from the start in one created on 0.32.0 or
  later, and in an older one once a super admin turns it on. Where it is off, a
  job that fails the build on `gate` keeps failing (see
  [Exceptions in gate](../reference/gate-result-checks.md#exceptions-in-gate)).

## Asking for an exception {#request-exception}

There is no request button on the verdict page yet. Go from the failing gate to
the findings:

1. On the verdict page, follow the link of the failing gate. It opens the
   **Findings** view of the DevSecOps tab, filtered to that gate and severity
   (for SCA it opens the Vulnerabilities tab).
2. Open the finding, or for SCA the vulnerability, and choose **Ask for an
   exception**. In the Vulnerabilities drawer and on the CVE page the button is
   in the **Exception** section, under the status actions. A developer asks for
   that finding; a Team Admin can also choose its rule in the project or a path
   pattern. A rule for a whole group is requested on the group's page
   (**Exceptions** tab), not from a finding. Set the last day and say why the
   risk is accepted
   ([Ask for an exception](devsecops-findings.md#exceptions-request)). Once a
   request waits for a decision, the finding says so and links to it instead of
   offering a second request. If that request's last day has passed it can no
   longer be approved but still blocks a new one, so a Team Admin has to reject
   it first. A vulnerability with no finding to ask about (not paired yet, or
   seen only by the portal's own scan while uploads are the baseline) says so in
   the same section; open it again after the scan has finished or an upload
   has reported it. An archived project takes no request.
3. A Team Admin of the group other than you decides it under
   [Approvals](approvals.md#findings-requests).
4. Once approved, the portal judges the commit again and posts the new status.
   Nothing has to be re-run in CI.

SCA findings show in the Findings view once the project's SCA verdicts are in the
findings layer ([SCA findings](devsecops-findings.md#sca)). A finding that only
pull request runs reported is listed in its own section there, and an exception
can be requested from it as well ([pull request runs](devsecops-findings.md#pr-only)). If the finding does
not affect you at all (for example the vulnerable function is never called),
set its status on the Vulnerabilities tab to `not_affected` or `false_positive`
with the reason instead. That closes it for both CI modes.

## See also

- [Running merge gates](../admin-guide/merge-gate-operations.md)
- [Commit status mode](../ci-integration/gate-mode.md)
- [Gate verdicts API](../reference/gate-verdicts-api.md)
- [Approvals](approvals.md)
