---
id: gate-result-checks
title: Per-gate checks on the build gate
description: Read every gate's result for a commit from GET gate-result, and how overall is decided.
sidebar_label: Per-gate checks
---

# Per-gate checks on the build gate

:::note Switched by a setting
Per-gate checks are off by default. `GATE_CHECKS_ENABLED=true`
(`env.gateChecks=true` for Helm) turns them on. While the setting is off,
`GET /v1/projects/{project_id}/gate-result` answers exactly as before:
`commit_sha` is ignored as any unknown parameter is, a pinned `scan_id` or
`release` may name any succeeded scan of the project, and the OpenAPI
document (`/openapi.json`) leaves the new parameter and fields out.
:::

`GET /v1/projects/{project_id}/gate-result` returns the build gate's
verdict. With the setting on it also returns one result per gate (`checks`),
the build's answer from those results (`overall`), and how many findings an
exception released (`excepted_count`). The fields it returned before keep
their meaning: `gate`, `critical_cve_count` and the rest do not read
exceptions during the 0.31 patch releases, so a build that relies on `gate`
behaves as it did.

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
  last two (see [Pinning a scan](#pinning)).

<!-- docs-uat: id=gate-checks-request kind=manual tier=manual -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${TRUSTEDOSS_API_KEY}" |
  curl -q -K - -fsS --get \
    "${TRUSTEDOSS_API_URL}/v1/projects/${TRUSTEDOSS_PROJECT_ID}/gate-result" \
    --data-urlencode "ref=main" --data-urlencode "commit_sha=${CI_COMMIT_SHA}"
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
  than `commit_sha`).
- `verdict`: what the state means for a gate that blocks: `pass`, `fail` or
  `pending`. `no_run` follows the policy's `missing_run_mode`.
- `decides_overall`: `true` when the gate's `enforcement_mode` is `block`.
- `counts`: open findings by severity after closed and excepted ones;
  `excepted_counts` and `excepted_count`: the findings an exception
  released; `blocking_count`: `counts` at or above `block_severity`.
- `policy`: the gate's effective policy, and in `sources` where each value
  came from (`group`, `organization` or `default`).
- `scan_id` (SCA) or `run_ids` (upload gates): the evidence that was read.
  `commit_sha` and `sha_source` say which commit and how it was established
  (`caller` for upload gates: the commit the CI reported).
- `reason_codes`: `commit_unknown`, `runs_failed`, `evidence_truncated`, and
  for SCA the other blockers of the legacy gate (`forbidden_license`, `epss`,
  `kev`, `eol`, `incomplete_scan`, `malicious`). Ignore codes you do not
  know.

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

An exception releases findings in `checks` and so can turn `overall` to
`pass` while `gate` still says `fail`. From the next minor release `gate`
reads exceptions too.

## Pinning a scan {#pinning}

With the setting on, a `scan_id` (or the scan a `release` label names) is
accepted only when it is one of these:

- the project's current result,
- the current result of the `ref` given in the same request,
- a scan whose checked-out commit is the `commit_sha` given in the same
  request.

Any other succeeded scan is an older result, and judging it would let a
caller pick a past passing result for today's build. Such a request is
refused with 422 and the problem type
`https://docs.trustedoss.io/errors/gate-scan-not-selectable`. The current
result pinned together with another commit is answered, with the SCA gate in
state `baseline_sha_mismatch`.

<!-- docs-uat: id=gate-checks-older-scan-422 kind=manual tier=manual -->
- With the setting on, `?scan_id=<an older scan>` alone answers 422 with
  type `gate-scan-not-selectable`, and the same scan with
  `&commit_sha=<the commit it scanned>` answers 200.

## Errors {#errors}

Errors are `application/problem+json`, judged in this order:

| Case | Status | `type` |
|---|---|---|
| No token, or an invalid one | `401` | `about:blank` |
| Project that does not exist, that the caller may not read, or another project's API key | `404` (`Project Not Found`) | `about:blank` |
| `commit_sha` that is not a full hex commit id | `422` | `https://docs.trustedoss.io/errors/invalid-commit-sha` |
| `scan_id` that is not a succeeded scan of the project | `404` (`Scan Snapshot Not Found`) | `about:blank` |
| `scan_id` or `release` that may not be pinned | `422` | `https://docs.trustedoss.io/errors/gate-scan-not-selectable` |

The project's 404 always comes first, so a caller outside the project
learns nothing from a malformed commit or a pinned scan.

<!-- docs-uat: id=gate-checks-401 kind=api url=/v1/projects/00000000-0000-0000-0000-000000000000/gate-result?commit_sha=zz expect=status:401 tier=nightly -->
- Without a token the request answers 401, whatever the parameters.

<!-- docs-uat: id=gate-checks-404-first kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/gate-result?commit_sha=zz&scan_id=00000000-0000-0000-0000-000000000000 expect=status:404 tier=nightly -->
- A project that does not exist answers 404 before the malformed commit and
  the pinned scan are looked at.
