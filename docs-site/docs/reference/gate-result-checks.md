---
id: gate-result-checks
title: Per-gate checks on the build gate
description: Read every gate's result for a commit from GET gate-result, and how overall is decided.
sidebar_label: Per-gate checks
---

# Per-gate checks on the build gate

:::note Switched by a setting
Per-gate checks are on by default since 0.32.0
([what changes on an upgrade](../installation/upgrade.md#gate-checks-default)).
`GATE_CHECKS_ENABLED=false` (`env.gateChecks=false` for Helm) turns them off.
While the setting is off, `GET /v1/projects/{project_id}/gate-result` has none
of the fields below that it adds, `commit_sha` is ignored as any unknown
parameter is, a pinned `scan_id` or `release` may name any succeeded scan of
the project, and the OpenAPI document (`/openapi.json`) leaves the parameter
and the fields out.
:::

`GET /v1/projects/{project_id}/gate-result` returns the build gate's
verdict. With the setting on it also returns one result per gate (`checks`),
the build's answer from those results (`overall`), and how many findings an
exception released (`excepted_count`). The fields it returned before keep
their meaning: this setting does not change `gate`, `critical_cve_count` or
the rest, so a build that relies on `gate` behaves as it did.

## Fields {#fields}

These fields are returned whether or not `GATE_CHECKS_ENABLED` is on:

| Field | Meaning |
|---|---|
| `gate` | `pass` or `fail` |
| `reason` | Why the gate failed; `null` on a pass |
| `critical_cve_count` | Open Critical findings (status not `not_affected`, `false_positive` or `fixed`) |
| `forbidden_license_count` | Component versions with a forbidden license |
| `epss_gate_count`, `epss_threshold` | Findings at or above the EPSS threshold, and the threshold; the threshold is `null` when the condition is off |
| `kev_gate_count`, `eol_gate_count` | Open findings listed in CISA KEV; components past end of life |
| `kev_gate_enabled`, `eol_gate_enabled`, `malicious_gate_enforced` | `false` means the condition is off, so its count of 0 says nothing |
| `epss_outcome`, `kev_outcome`, `eol_outcome` | `not_configured`, `evaluated`, `partial` or `no_data`. Only `evaluated` means a count of 0 is complete |
| `epss_on_missing_data`, `kev_on_missing_data`, `eol_on_missing_data` | `allow` or `block`: what the gate does when the outcome is `no_data` |
| `incomplete_scan_outcome`, `incomplete_scan_basis` | `not_configured`, `complete`, `incomplete` or `unknown`, and the reason |
| `malicious_component_count` | Known-malicious packages |
| `malicious_scan_assessed` | `false` means nothing was checked, not that nothing was found |
| `component_outcome` | `components_found`, `empty_no_manifests` or `empty_with_manifests`; `null` when the scan did not record it |

## Request {#request}

The endpoint takes an API key or a user's access token, as before, and
these query parameters:

- `commit_sha` (new): the full commit id the build is for, 40 or 64
  hexadecimal characters. Upper case and surrounding spaces are accepted.
  The SCA gate is then judged on the scan that checked out exactly this
  commit, and the upload gates on the SARIF runs reported for it. Without
  it, the SCA gate reads the current result (of `ref`, when given) and the
  upload gates read the commit that scan recorded.
- `ref`, `scan_id` and `release`: as before, with one restriction on the
  last two (see [Pinning a scan](#pinning)). Give `ref` its full name
  (`refs/heads/main`, `refs/tags/v1.2.0`): a branch and a tag can share a bare
  one.

<!-- docs-uat: id=gate-checks-request kind=manual tier=manual -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${TRUSTEDOSS_API_KEY}" |
  curl -q -K - -fsS --get \
    "${TRUSTEDOSS_API_URL}/v1/projects/${TRUSTEDOSS_PROJECT_ID}/gate-result" \
    --data-urlencode "ref=refs/heads/main" --data-urlencode "commit_sha=${CI_COMMIT_SHA}"
```

## Response {#response}

The new fields come after the existing ones:

```json
{
  "gate": "fail",
  "critical_cve_count": 1,
  "scan_id": "6f1c…",
  "checks": [
    {
      "check_type": "sca",
      "state": "pass",
      "verdict": "pass",
      "decides_overall": true,
      "counts": {"critical": 0, "high": 3, "medium": 5, "low": 2, "info": 0, "unknown": 0},
      "excepted_counts": {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0},
      "excepted_count": 1,
      "blocking_count": 0,
      "policy": {
        "block_severity": "critical",
        "enforcement_mode": "block",
        "missing_run_mode": "failed",
        "commit_status_enforcement_mode": "block",
        "commit_status_observe_reason": null,
        "sources": {"enforcement_mode": {"origin": "default", "group_id": null, "floored_group_id": null}}
      },
      "scan_id": "6f1c…",
      "run_ids": [],
      "commit_sha": "4f2c9a1b7d3e5081ac6420f9e8b1d7c3a5920e64",
      "sha_source": "ref_head",
      "reason_codes": []
    }
  ],
  "overall": "pass",
  "excepted_count": 1
}
```

`checks` holds one entry per gate in this order: `secret_detection`, `sast`,
`sca`, `container`, `iac`, `dast`. In each entry:

- `state`: `pass`, `violation`, `no_run`, `processing`, `not_applicable` or
  `baseline_sha_mismatch` (a pinned scan that checked out another commit
  than `commit_sha`, or has no commit recorded).
- `verdict`: what the state means for a gate that blocks: `pass`, `fail` or
  `pending`. `no_run` follows the policy's `missing_run_mode`.
- `decides_overall`: `true` when the gate's `enforcement_mode` is `block`.
- `counts`: open findings by severity after closed and excepted ones;
  `excepted_counts` and `excepted_count`: the findings an exception
  released; `blocking_count`: `counts` at or above `block_severity`. While
  `BLOCK_PRIORITY_ENABLED` is on, `blocking_count` also includes
  `priority_blocking_count`: findings below `block_severity` whose stored
  priority is at or above the policy's
  [`block_priority`](check-policies-api.md#block-priority), and `policy`
  carries `block_priority`. `priority_unjudged_count` is the number of
  findings below `block_severity` whose priority could not be read. While the
  setting is off none of the three is in the answer.
- `policy`: the gate's effective policy, and in `sources` where each value
  came from (`group`, `organization` or `default`).
- `scan_id` (SCA) or `run_ids` (upload gates): the evidence that was read.
  `commit_sha` and `sha_source` say which commit and how it was established
  (`caller` for upload gates: the commit the CI reported).
- `reason_codes`: `commit_unknown`, `runs_failed`, `evidence_truncated`, and
  for SCA the other blockers of the legacy gate (`forbidden_license`, `epss`,
  `kev`, `eol`, `incomplete_scan`, `malicious`). `scope_excluded` (SCA) comes
  with `excluded_component_count`: components with a finding or forbidden
  license that would have counted, left out as
  [excluded](../user-guide/components-and-licenses.md#excluded-scope). A gate in
  violation carries them too. Both are
  absent when there is none. With a `block_priority` and
  `priority_unjudged_count` above 0, a gate nothing else blocks does not pass:
  `priority_pending` comes with `processing` (the priority is still to be
  computed, or computed [again after a change](check-policies-api.md#priority-wait)) and `priority_unavailable` with `no_run` (stored priorities are
  off). Ignore codes you do not know.

<!-- docs-uat: id=gate-checks-fields kind=manual tier=manual -->
- With the setting on, the response carries `checks` with six entries,
  `overall` and `excepted_count`, and `gate` is the same as with it off.

## How overall is decided {#overall}

Only gates whose `enforcement_mode` is `block` decide `overall`:

1. If one of them has verdict `fail`, `overall` is `fail`.
2. Otherwise, if one of them has verdict `pending`, `overall` is `pending`.
3. Otherwise `overall` is `pass`.

A `warn` or `observe` gate never changes `overall`, whatever its verdict. A
project with no blocking gate is `pass`. `overall` does not apply the commit
status cap (`commit_status_observe_reason`); that cap concerns the status the
portal posts on a commit, not this answer.

:::warning An SCA gate set to observe
If a group or the organization sets the SCA gate's `enforcement_mode` to
`observe` (or `warn`), `overall` is `pass` even when the scan has open
critical findings. `gate` still fails in that case. Check
`checks[].decides_overall` for `sca` if you rely on `overall`.
:::

## Using overall in CI {#ci}

Let a build through only when `overall` is exactly `pass`. Treat `pending`
as "not decided yet": ask again after a while, and fail the build if it is
still `pending` when your time limit is reached. Any other value, a missing
field (the setting is off) or an error answer fails the build.

<!-- docs-uat: id=gate-checks-ci-poll kind=manual tier=manual -->
```bash
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  OVERALL=$(printf 'header = "Authorization: Bearer %s"\n' "${TRUSTEDOSS_API_KEY}" |
    curl -q -K - -fsS --get \
      "${TRUSTEDOSS_API_URL}/v1/projects/${TRUSTEDOSS_PROJECT_ID}/gate-result" \
      --data-urlencode "commit_sha=${CI_COMMIT_SHA}" | jq -r '.overall')
  [ "${OVERALL}" = "pending" ] || break
  sleep 30
done
test "${OVERALL}" = "pass"
```

The last line is the whole decision: only `pass` lets the build through, and
`pending`, `fail` or a missing field (`null`) stop it.

<!-- docs-uat: id=gate-checks-ci-decision kind=shell ctx=host expect=exit:0 tier=nightly -->
```bash
passes() { test "$1" = "pass"; }
passes pass && ! passes pending && ! passes fail && ! passes null
```

## When gate and overall disagree {#disagree}

This setting does not change what `gate` means, so the two answers
can differ. The cases are:

- An exception released a finding: `checks` leaves it out, `gate` still
  counts it (unless the organization's gate reads exceptions, see
  [below](#exceptions-in-gate)). `gate` is `fail`, `overall` can be `pass`.
- The SCA gate is set to `warn` or `observe`: `gate` fails on an open
  critical, `overall` is `pass`.
- The SCA gate blocks at a lower severity (`block_severity` `high`, for
  example): open high findings make `overall` `fail` while `gate` is `pass`.
- An upload gate (secret detection, SAST, container, IaC, DAST) set to
  `block` fails, has no run for the commit, or is still processing: `gate`
  does not look at uploads, so it can be `pass` while `overall` is `fail` or
  `pending`.
- No scan for the commit: `gate` gives its no-signal `pass`, while the SCA
  check is `no_run`, which is `fail` (or `pending`, as `missing_run_mode`
  says).
- `commit_sha` names another commit than the ref's current scan: `gate`
  reads the current scan of `ref` (or of the project), `checks` reads the
  scan of that commit. Compare `scan_id` with `checks[].scan_id` for `sca`.

The other blockers of the legacy gate (forbidden licenses, EPSS, KEV, end of
life, incomplete scans, malicious packages) fail both, and an exception does
not release them. Whether `gate` reads exceptions too is a setting of the organization (see below).

## Exceptions in gate {#exceptions-in-gate}

:::note On for new organizations since 0.32.0
Each organization has the setting `gate_reflects_exceptions`. It is on for an
organization created on 0.32.0 or later. An organization from before keeps it
off until a super admin turns it on through the
[change settings](check-policies-api.md#settings).
`GATE_FIELD_REFLECTS_EXCEPTIONS=true` or `=false`
(`env.gateFieldReflectsExceptions` for Helm) decides for every organization of
the deployment instead. The setting changes what `gate` counts and adds the
field `released_by_exception`.
:::

With the setting on, the critical clause of `gate` counts what the SCA check
counts: an open critical finding that an approved exception in force
releases is left out. The other fields follow:

- `critical_cve_count` drops by the critical findings released, and
  `reachable_critical_cve_count` by those of them proven reachable.
- `released_by_exception` is the number of critical findings released, `0` when
  there is none. With the setting off the field is absent.
- `gate` is `fail` only while a critical finding is left or another blocker
  holds (forbidden licenses, EPSS, KEV, end of life, incomplete scans,
  malicious packages). No exception releases those.
- `reason` drops the critical clause or gives the new count, and ends with
  `N critical CVE(s) released by an exception`, so a pass that an exception
  made says so.
- A critical finding that has an exception but that the EPSS or KEV rule still
  blocks on is not released. Each rule blocks only where it is on (a
  threshold for EPSS, `GATE_KEV_ENABLED` for KEV). It stays in `critical_cve_count`, and `reason`
  ends with `1 critical CVE has an exception but EPSS or KEV still blocks it`
  (`N critical CVEs have an exception but EPSS or KEV still blocks them`).

The exception rule is the SCA check's: a revoked exception, or one past its
last day, releases nothing, and a `path_pattern` exception releases findings
only on the project's current scan. An exception for a group releases findings
only while the project is in that group or, with nested groups on, below it. An
exception holds through its last day even when the severity of the finding goes
up meanwhile, so choose the last day with that in mind, and revoke the exception
if the finding should count again. Compare `critical_cve_count` with the SCA
check's `counts.critical` when `GATE_CHECKS_ENABLED` is on: with the default
policy they are the same, except that the check leaves out an excepted finding
the EPSS or KEV rule still blocks on and names the rule in `reason_codes`.

The CI templates and the scan action read `gate`, so in exit code mode the
job passes where only released findings blocked it. In status mode nothing
changes: the commit status already follows `overall`.

The [PR comment](../ci-integration/gate-mode.md#exceptions) and the
[SARIF document](../ci-integration/github-actions.md#sarif-exceptions)
(`GET /v1/projects/{id}/gate-result/sarif`) state the same verdict as `gate`.
Both leave out the critical findings `gate` does not count because of an
exception, and both give that number. A finding the EPSS or KEV rule still
blocks on stays in both. With the setting off, they are what they were.

### Where the verdict is shown {#same-verdict}

With the setting on, these places state the same verdict and the number of
critical findings an exception released:

| Place | Verdict | Released |
|---|---|---|
| `GET /v1/projects/{id}/gate-result` | `gate` | `released_by_exception` |
| Project header, `GET .../governance` | `gate.status` | `gate.released_by_exception` |
| Releases tab, `GET .../releases` | `gate_status` | `gate_released_by_exception` |
| Release comparison, `GET .../diff` | `summary.gate.base`, `.target` | `summary.gate.base_released_by_exception`, `.target_released_by_exception` |
| SARIF document | `properties.gate` | `properties.releasedByException` |
| PR comment | the **Gate** line | a line of its own |

The dashboard's list of blocked builds and the project list filtered by
`gate=blocked` hold the projects whose gate result, asked without a scan or a
branch, is `fail`. They read the same scan, gate policy, license policy and
settings, so a project whose only blocker was released is no longer listed.
`GET /v1/dashboard/action-queue` gives the same counts and `reason` for each
listed project, and `blocked_by` names what fails it. `gate_released_count` is
the number of projects that pass because of an exception. Where the setting is
off, the fields for the released number are absent and every place counts
excepted findings. A list over several organizations follows each project's own.

The verdicts in this table are never stored (a verdict recorded for a commit
with [`POST gate-verdicts`](gate-verdicts-api.md) is). The verdict of an older
release is computed when you open it, with the policies, triage and exceptions
of that moment, and not with those of the release date. It can therefore change
without a new scan: a release that shows as passing because of an exception
shows as blocked again after the exception ends.

## Pinning a scan {#pinning}

With the setting on, a `scan_id` (or the scan a `release` label names) is
accepted only when it is one of these:

- the project's current result,
- the current result of the `ref` given in the same request,
- the newest succeeded scan of the `commit_sha` given in the same request,
  which is the scan the SCA gate judges that commit on.

Any other succeeded scan, an older scan of the same commit included, is an
older result. Such a request is refused with 422 and the problem type
`https://docs.trustedoss.io/errors/gate-scan-not-selectable`. The current
result pinned together with another commit is answered, with the SCA gate in
state `baseline_sha_mismatch`. The pin check, the legacy fields and `checks`
read one consistent snapshot, so a scan finishing during the request cannot
change one answer without the others.

This limit prevents mistakes, such as a pipeline judging today's build on a
scan it pinned weeks ago. It is not a security boundary: a caller who may read
the project can read every scan of it through the other endpoints.

<!-- docs-uat: id=gate-checks-older-scan-422 kind=manual tier=manual -->
- With the setting on, `?scan_id=<an older scan>` alone answers 422 with
  type `gate-scan-not-selectable`, and the newest scan of a commit with
  `&commit_sha=<that commit>` answers 200.

### Looking at an older scan {#view-snapshot}

`view=snapshot` lifts the limit for a person who looks at an older release, as
the project's **Overview** tab does for a release you open. Any succeeded scan
of the project can then be given as `scan_id` or `release`, and the answer has
two more fields:

- `view` is `snapshot`. Such an answer is for reading: do not decide a build
  with an answer that has `view`.
- `current` is `true` when the scan is the project's current result or that of
  the `ref` in the request, otherwise `false`.

Use an API key in CI. The parameter has no effect for an API key, whatever the
key's scope: an older scan stays a 422, and the two fields are absent, so a
build cannot pass on an older scan by sending it. The project's 404 comes
before every 422, as in the table below. A value other than `snapshot` is a
422. With `GATE_CHECKS_ENABLED` off the parameter is ignored.

The [SARIF document](../ci-integration/github-actions.md#sarif-exceptions) of an
older scan is answered with 200, with or without `view`, because uploading a
document does not judge a build. With the organization's setting on, it
names its scan and says whether that is the current result. Its
`properties.gate` is there to read, not to decide a build with.

## Errors {#errors}

Errors are `application/problem+json`, judged in this order:

| Case | Status | `type` |
|---|---|---|
| No token, or an invalid one | `401` | `about:blank` |
| Project that does not exist, that the caller may not read, or another project's API key | `404` (`Project Not Found`) | `about:blank` |
| Malformed `scan_id`, `ref` over 255 or `release` over 100 characters, for a caller who may read the project | `422` (`Validation Error`) | `about:blank` |
| `view` other than `snapshot` | `422` (`Invalid View`) | `about:blank` |
| `commit_sha` that is not a full hex commit id | `422` | `https://docs.trustedoss.io/errors/invalid-commit-sha` |
| `scan_id` that is not a succeeded scan of the project | `404` (`Scan Snapshot Not Found`) | `about:blank` |
| `scan_id` or `release` that may not be pinned | `422` | `https://docs.trustedoss.io/errors/gate-scan-not-selectable` |

The project's 404 always comes first, so a caller outside the project
learns nothing from a malformed commit, a malformed or pinned scan, or an
overlong `ref` or `release`. With the setting off, a malformed `scan_id` or an
overlong `ref` or `release` is refused with 422 before the project check, as
in earlier releases.

<!-- docs-uat: id=gate-checks-401 kind=api url=/v1/projects/00000000-0000-0000-0000-000000000000/gate-result?commit_sha=zz expect=status:401 tier=nightly -->
- Without a token the request answers 401, whatever the parameters.

<!-- docs-uat: id=gate-checks-404-first kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/gate-result?commit_sha=zz&scan_id=00000000-0000-0000-0000-000000000000 expect=status:404 tier=nightly -->
- A project that does not exist answers 404 before the malformed commit and
  the pinned scan are looked at.

## Observation counts {#observation-counts}

Before you switch a gate to `block`, you can read how many commits it would
have stopped while it only observed or warned. The **Policies** screen shows the
30-day count beside the enforcement of each gate that does not block, and the
same numbers come from the API:

```
GET /v1/gate-verdicts/observation-counts?days=30&group_id={group_id}
```

The endpoint exists only while `GATE_CHECKS_ENABLED` is on. With the setting
off it answers 404 like a path that does not exist, and the OpenAPI document
leaves it out. It reads stored commit verdicts and evaluates nothing again, so
every count is zero until verdicts are stored.

| Parameter | Meaning |
|---|---|
| `days` | Window in days, 1 to 90. Default 30. |
| `group_id` | Only the projects this group's policy reaches: the group's own and, unless `GROUP_CASCADE_ENABLED=false`, those of its subgroups. A group you cannot read answers 404. |
| `organization_id` | Only the projects of this organization. |

`totals` lists all six gates. `groups` breaks the same numbers down by the
group each project is in now, and leaves out groups with nothing observed. You
see only projects you can read; a key scoped to one project sees that project.

| Field | Meaning |
|---|---|
| `observed_commits` | Commits whose latest verdict ran the gate in `observe` or `warn`. |
| `would_block_commits` | Of those, the commits whose gate verdict was `fail`, so `block` would have stopped them. `pending` is not counted. |
| `observed_projects`, `would_block_projects` | The projects those commits belong to. |

A commit counts once, by its newest verdict. Verdicts of a gate that already
blocks, and archived projects, are not counted. The counts follow the policy's
mode. A gate whose commit status stays at `observe` whatever its policy says
(`commit_status_observe_reason`, see [Response](#response)) is counted the same
way, although switching it to `block` does not change the commit status.

<!-- docs-uat: id=gate-observation-auth kind=manual tier=manual -->
- With the setting on, a request without a token answers 401.
