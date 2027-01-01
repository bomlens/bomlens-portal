---
id: jenkins
title: Jenkins
description: Wire BomLens Portal into a Jenkins declarative pipeline using the bundled Jenkinsfile snippet.
sidebar_label: Jenkins
---

# Jenkins

The portal does not ship a Jenkins plugin. Instead, a small declarative-pipeline snippet calls the portal's REST API directly. This keeps the integration auditable and avoids tying you to a specific Jenkins version.

:::note Audience
Engineers maintaining a Jenkins controller / agent. Familiarity with declarative pipelines and the Credentials plugin.
:::

## Quick start

Replace `<your-host>` with the address of your portal.

<!-- docs-uat: id=jenkins-quickstart-pipeline kind=manual tier=manual -->
```groovy
// Jenkinsfile
pipeline {
  agent any

  environment {
    TRUSTEDOSS_API_URL    = 'https://<your-host>'
    TRUSTEDOSS_PROJECT_ID = '<project UUID>'
  }

  stages {
    stage('BomLens Portal SCA') {
      steps {
        script {
          // Resolve the ref once. Multibranch PR builds set CHANGE_ID (their
          // BRANCH_NAME is "PR-12", which is not a ref the repository has),
          // tag builds set TAG_NAME, and pipeline-from-SCM jobs only have
          // GIT_BRANCH ("origin/main"). A ref the portal cannot fetch makes
          // it scan the default branch instead, so the gate would grade the
          // wrong code. For GitLab merge requests use
          // "refs/merge-requests/${env.CHANGE_ID}/head".
          if (env.CHANGE_ID) {
            env.SCAN_REF = "refs/pull/${env.CHANGE_ID}/head"
          } else if (env.TAG_NAME) {
            env.SCAN_REF = "refs/tags/${env.TAG_NAME}"
          } else if (env.BRANCH_NAME) {
            env.SCAN_REF = "refs/heads/${env.BRANCH_NAME}"
          } else {
            env.SCAN_REF = (env.GIT_BRANCH ?: '').replaceFirst(/^origin\//, 'refs/heads/')
          }
        }
        withCredentials([string(credentialsId: 'trustedoss-api-key',
                                variable: 'TRUSTEDOSS_API_KEY')]) {
          sh '''
            set +x
            set -eu
            curl --version >/dev/null
            jq --version  >/dev/null

            # The ref was resolved in the script block above and arrives as
            # SCAN_REF. An empty ref is omitted from the request.
            SCAN_REF="${SCAN_REF:-}"
            BODY=$(jq -nc --arg ref "${SCAN_REF}" \
              '{kind: "source", metadata: ({source: "jenkins"} + (if $ref == "" then {} else {ref: $ref} end))}')
            SCAN_ID=$(printf 'header = "Authorization: Bearer %s"\\n' "${TRUSTEDOSS_API_KEY}" |
              curl -q -K - -fsS -X POST \
              -H "Content-Type: application/json" \
              -d "${BODY}" \
              "${TRUSTEDOSS_API_URL}/v1/projects/${TRUSTEDOSS_PROJECT_ID}/scans" \
              | jq -r .id)
            # Without pipefail the pipeline's status is jq's, so a refused
            # request leaves SCAN_ID empty instead of stopping the shell.
            if [ -z "${SCAN_ID}" ] || [ "${SCAN_ID}" = "null" ]; then
              echo "the portal did not start a scan; see the curl error above" >&2
              echo "(403: key is read-only or role below developer, 409: a scan for this ref is running, 429: rate limit)" >&2
              exit 1
            fi
            echo "scan_id=${SCAN_ID}"

            # Poll until terminal (timeout 30 min, every 30 s). A scan that
            # fails or never finishes must fail the build here: the gate reads
            # the last SUCCEEDED scan, so falling through would grade this
            # build against an older one and report a pass nobody earned.
            FINISHED=""
            for _ in $(seq 1 60); do
              STATUS=$(printf 'header = "Authorization: Bearer %s"\\n' "${TRUSTEDOSS_API_KEY}" |
                curl -q -K - -fsS \
                "${TRUSTEDOSS_API_URL}/v1/scans/${SCAN_ID}" | jq -r .status)
              echo "status=${STATUS}"
              case "${STATUS}" in
                succeeded) FINISHED=yes; break ;;
                failed|cancelled)
                  echo "scan ended ${STATUS}; refusing to grade a stale scan" >&2
                  exit 1 ;;
              esac
              sleep 30
            done
            if [ -z "${FINISHED}" ]; then
              echo "scan did not finish within 30 min (it keeps running in the portal)" >&2
              exit 1
            fi

            # Evaluate the gate for the ref we just scanned. Without ref= the
            # portal answers with its main line's newest succeeded scan.
            set -- -q -K - -fsS \
              --get "${TRUSTEDOSS_API_URL}/v1/projects/${TRUSTEDOSS_PROJECT_ID}/gate-result"
            if [ -n "${SCAN_REF}" ]; then
              set -- "$@" --data-urlencode "ref=${SCAN_REF}"
            fi
            GATE=$(printf 'header = "Authorization: Bearer %s"\\n' "${TRUSTEDOSS_API_KEY}" |
              curl "$@" | jq -r .gate)
            echo "gate=${GATE}"
            test "${GATE}" = "pass"
          '''
        }
      }
    }
  }
}
```

Save as `Jenkinsfile` at the repo root. Make sure the agent has `sh`, `curl`, and `jq` installed. The script uses no `bash`-only syntax.

## Setup

### 1. Generate an API key

In the portal: **/integrations → API keys → Create API key**. Pick scope `project` and bind it to the project this job scans (or `team` to cover every project a team owns). Set "What this key may do" to Read and write; this job triggers a scan, which a read-only key (the default) is refused. API keys otherwise inherit the issuing user's role. See [API keys](../admin-guide/api-keys.md).

### 2. Add the key as a Jenkins credential

1. **Jenkins → Manage Jenkins → Credentials**.
2. Choose a domain (typically Global) → **Add Credentials**.
3. Kind: **Secret text**.
4. Secret: the API key.
5. ID: `trustedoss-api-key` (matches the `withCredentials` block).

The credential's value is masked in console output.

### 3. Create the pipeline job

- New item → **Pipeline** (or **Multibranch Pipeline** for repos with feature branches).
- Pipeline definition: **Pipeline script from SCM**.
- SCM: Git → your repo URL → branches to build.

The pipeline runs the SCA stage on every build.

## Recipes

### Use a shared library

If you maintain a Jenkins shared library, wrap the SCA call into a step:

```groovy
// vars/trustedossSCA.groovy in your shared library
def call(Map config = [:]) {
  withCredentials([string(credentialsId: config.credentialsId ?: 'trustedoss-api-key',
                          variable: 'TRUSTEDOSS_API_KEY')]) {
    sh '''
      set -eu
      # …same body as the quick-start…
    '''
  }
}
```

Use `'''`, as the quick start does. In a `"""` string Groovy expands `${...}` before the shell runs, so shell variables such as `SCAN_ID` are undefined there and the API key would be written into the script text.

Then in `Jenkinsfile`:

```groovy
@Library('shared') _

pipeline {
  agent any
  stages {
    stage('SCA') { steps { trustedossSCA() } }
  }
}
```

### PR (multibranch) decoration

For Multibranch Pipelines, the change request status (`CHANGE_ID`, `CHANGE_BRANCH`) lets you skip non-PR builds:

```groovy
when {
  anyOf {
    branch 'main'
    expression { env.CHANGE_ID != null }
  }
}
```

### Advisory mode (don't fail the build)

Replace the final `test "${GATE}" = "pass"` line with:

<!-- docs-uat: id=jenkins-warn-gate-snippet kind=shell ctx=host tier=manual waiver=jenkins-pipeline-snippet-not-standalone -->
```bash
echo "WARNING: BomLens Portal gate=${GATE}"
```

The build stays green; the gate verdict is recorded in the console log only.

The full [`templates/Jenkinsfile.example`](https://github.com/bomlens/bomlens-portal/blob/main/templates/Jenkinsfile.example) has a setting for this, `TRUSTEDOSS_FAIL_ON_GATE`. Only `false`, in any letter case, is advisory, and the log then says the build continues with a failed gate. A verdict other than `pass` or `fail` always fails the build.

### Pin the scan to the built commit

The quick start above has no such setting. In [`templates/Jenkinsfile.example`](https://github.com/bomlens/bomlens-portal/blob/main/templates/Jenkinsfile.example), set `TRUSTEDOSS_PIN_COMMIT = 'true'` in the `environment` block to scan exactly `GIT_COMMIT` instead of the branch's latest state. The portal needs `COMMIT_PINNED_SCANS_ENABLED`. Build the pull request's own revision when you turn this on: a build that merges the target branch locally has a commit the code host never saw. The Jenkins example keeps gating on the exit code; [commit status mode](gate-mode.md) is in the GitLab template and the GitHub Action.

### Scan a pull request as its branch {#pr-as-branch}

[`templates/Jenkinsfile.example`](https://github.com/bomlens/bomlens-portal/blob/main/templates/Jenkinsfile.example) scans a pull request as `refs/pull/<number>/head`. With `TRUSTEDOSS_PR_AS_BRANCH = 'true'` in the `environment` block, a pull request of the repository itself is scanned as `refs/heads/<branch>` instead. It then shares the scan, the retention key and the approved decisions of a push to that branch.

The setting relies on `CHANGE_FORK`, which some branch source plugins set for a pull request from a fork. Check yours before you turn it on:

1. Leave the setting `'false'` and open a pull request from a fork.
2. In its build log, find the line `Pull request <number>: CHANGE_FORK=...`. It must name the fork.
3. Open one from a branch of the repository. Its line must say `CHANGE_FORK=(not set)`.

If the first line says `(not set)`, keep the setting `'false'`.

### Label a release

From 0.32.0, [`templates/Jenkinsfile.example`](https://github.com/bomlens/bomlens-portal/blob/main/templates/Jenkinsfile.example) sends `TRUSTEDOSS_RELEASE` as the scan's [release label](../admin-guide/scan-retention.md#release-label-from-ci). In its `environment` block, a tag build of a multibranch pipeline can use the tag:

<!-- docs-uat: id=jenkins-release-label-snippet kind=manual tier=manual -->
```groovy
TRUSTEDOSS_RELEASE = "${env.TAG_NAME ?: ''}"
```

The label takes letters, digits and `.`, `_`, `/`, `-`, at most 100 characters; anything else is refused with `422` and fails the build. Retention cleanup does not remove a labelled scan (a team admin can still delete it), so leave it empty for branch and pull request builds.

### Post the SBOM as a build artifact

The SBOM export endpoint does **not** accept API keys in this release — it
requires a user access token (any role that can see the project, `viewer` or
higher), so an API key gets 401. A CI job can only archive the SBOM if you give it a JWT, which means
handling a user credential in the pipeline. Weigh that before adopting this
recipe; downloading the SBOM from the portal UI avoids the problem entirely.

If you do have a token available as `TRUSTEDOSS_JWT`:

```groovy
sh '''
  curl -fsS -L -OJ \
    -H "Authorization: Bearer ${TRUSTEDOSS_JWT}" \
    "${TRUSTEDOSS_API_URL}/v1/projects/${TRUSTEDOSS_PROJECT_ID}/sbom?format=cyclonedx-json"
'''
archiveArtifacts artifacts: 'sbom-*.cdx.json', fingerprint: true
```

`-OJ` takes the filename from the response, which the portal sends as
`sbom-<project-slug>.cdx.json` — match that pattern when archiving, not
`*.cyclonedx.json`.

## When the scan found no components {#empty-scan}

The gate result carries `component_outcome`, and the `Evaluate gate` stage prints it on the verdict line as `components=<value>` and keeps it in `env.TRUSTEDOSS_COMPONENT_OUTCOME`. Two values mean the scan produced no components, so every count is 0 for that reason and a `pass` means nothing was judged:

- `empty_with_manifests`: the source declares dependencies (dependency manifests are present), but the scan produced no components. Something failed during the scan, for example dependency resolution. Check the scan log.
- `empty_no_manifests`: the source has no dependency manifest BomLens Portal reads. Check that BomLens Portal supports the build system.

For either value the stage prints a `WARNING:` line and leaves the build result alone, so the build still passes. To fail the build on `empty_with_manifests` instead, an administrator sets `GATE_INCOMPLETE_SCAN_ENABLED=true` on the portal (see [the optional gate axes](./github-actions.md#gate-axes)). The gate then returns `fail` with `incomplete_scan_basis` set to `empty_with_manifests`, and `Apply gate verdict` fails the build as it does for any failed gate. See [When a scan finds nothing](../user-guide/scans.md#empty-scan) for what each case means.

## Branch protection (without GitHub / GitLab)

Native Jenkins does not enforce check status on a Git host's PR / MR — that is the host's job. If you use:

- **GitHub PRs** with Jenkins via the Multibranch plugin: status is reported via the GitHub Checks API. Branch-protect on GitHub by requiring the Jenkins check.
- **GitLab MRs** with Jenkins: install the GitLab plugin to publish the build status. Branch-protect on GitLab by requiring the pipeline to pass.
- **Bitbucket / Gitea**: install the equivalent status-publisher plugin.

The BomLens Portal gate does not change the wiring; it only changes the build's exit status.

## Idempotency

Re-running a Jenkins build re-issues a new scan, and the portal keeps both in the project history. The gate reads only the newest succeeded scan for the ref the build sent, so older scans stay visible without moving the verdict.

The ref matters for a second reason. The portal allows one *active* scan per `(project, ref)`, so a build whose previous scan is still queued or running gets a 409 rather than a second scan on the same target. The bundled `Jenkinsfile.example` derives the ref from `CHANGE_ID` (multibranch PR builds), `TAG_NAME`, `BRANCH_NAME`, or `GIT_BRANCH` in that order. A job that sends no ref puts every build in one ad-hoc cohort, where two branches building concurrently collide — `disableConcurrentBuilds()` does not help, because it is scoped per branch job.

On a 409, `Jenkinsfile.example` attaches to the running scan when that scan reads the commit the build checked out (`GIT_COMMIT`). Otherwise it waits up to `TRUSTEDOSS_POLL_TIMEOUT` seconds for the ref to be free and starts its own scan. The build fails when the time is over. A build that merges the pull request into its target branch has another commit than the scan, so it does not share a running scan: it waits and starts its own. A pull request build fails, too, when its ref could not be fetched and the scan read the default branch instead.

## Troubleshooting

### `curl: command not found` on the agent

The agent image is too minimal. Either add `curl` and `jq` to the image, or use a `docker` agent:

```groovy
pipeline {
  agent { docker { image 'alpine:3.20'; args '-u root' } }
  stages {
    stage('Tools') { steps { sh 'apk add --no-cache curl jq' } }
    // then the BomLens Portal SCA stage from the quick start
  }
}
```

The `alpine:3.20` image has neither `curl` nor `jq`, so the first stage installs them.

### Pipeline silently passes despite a `fail` gate

The `set -eu` at the top of the shell block is essential, because without it, a non-zero `test` does not propagate to Jenkins. Confirm that `set -eu` is present in the `sh` block.

### Credential is leaked in the log

Confirm the credential is wrapped in `withCredentials` and that the shell expands `${TRUSTEDOSS_API_KEY}` only inside the wrapped block. Jenkins masks the value in stdout/stderr only when sourced from `withCredentials`.

### Network timeouts on long scans

Scans of large repositories can take 30–60 minutes. Bump the polling loop bound:

<!-- docs-uat: id=jenkins-poll-loop-snippet kind=shell ctx=host tier=manual waiver=illustrative-loop-with-ellipsis-not-runnable -->
```bash
for _ in $(seq 1 120); do … sleep 30; done   # 60 minutes
```

The Jenkins build timeout itself is a separate setting — set the job's "Abort the build if it's stuck" to a value larger than your worst-case scan.

## See also

- [GitHub Actions](./github-actions.md)
- [GitLab CI](./gitlab-ci.md)
- [Webhooks](./webhooks.md)
- [API overview](../reference/api-overview.md)
