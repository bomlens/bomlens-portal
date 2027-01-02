# Changelog

All notable changes to BomLens Portal are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.33.0] - 2027-01-02

### Upgrade notes

- Migrations `0156` to `0164` run in one transaction, and `0161` replaces a constraint on
  security findings and their history inside it. Until the whole upgrade commits, reads
  and writes wait on `security_findings`, `security_finding_episodes`, `change_requests`,
  `operator_alert_notices` and `gate_verdicts`, and writes wait on `scans`, `projects`,
  `groups` and `users`. On Kubernetes, where the previous release keeps serving during a
  rolling upgrade, its vulnerability screens, `gate-result`, CI verdict requests and
  changes to scans, projects and users wait: upgrade when no scan is running and CI is not
  asking for verdicts. Docker Compose upgrades with `scripts/upgrade.sh` are not affected,
  because it stops the stack before migrating.
- Source matching is off, and nothing is sent, until a super admin registers a match
  service.
- Pull requests are now scanned as their branch. Scans of a pull request or merge request
  from the same repository were kept under `pr-<number>` or `mr-<number>` and are now kept
  under the branch name, so the first scan after the upgrade does not replace the old one.
  The last scan of each old `pr-<number>` or `mr-<number>` ref stays as that ref's live
  snapshot until you delete it; retention does not remove it. In `exit_code` mode the GitHub action
  now checks the code of the pull request's branch, not the result of merging it. Problems
  that only appear after the merge are found by the scan of the target branch, so keep
  running the action on pushes to it. Where package registry logins are set up, builds of
  pull requests from the same repository now receive them too.
- If you copied the Jenkins example or the GitLab CI template, update it. The new ones
  send the full ref name, which approved source match decisions need, and the Jenkins
  example scans a pull request as `refs/pull/<number>/head` unless
  `TRUSTEDOSS_PR_AS_BRANCH` is `'true'`
  ([pull requests as their branch](https://bomlens.github.io/bomlens-portal/docs/ci-integration/jenkins#pr-as-branch)).
- If `SCAN_BOMLENS_IMAGE` or `SCAN_BOMLENS_DEEP_LICENSE_IMAGE` is set, as on a
  mirror or an air-gapped install, copy the 1.19.2 images and the
  [stage 1 images](https://bomlens.github.io/bomlens-portal/docs/admin-guide/offline-install#bomlens-stage1-images),
  now tagged `13.9.0`, and change both values with the upgrade; otherwise the
  old engine keeps running. If only `SCAN_BOMLENS_STAGE1_IMAGE_PREFIX` is set,
  copy the `13.9.0` stage 1 images before the upgrade: source scans fail when
  the mirror does not hold them.
- Look for proxy, CA, `strict-ssl` or `prefix` values in the `.npmrc` of projects
  that commit no lock file. For yarn and pnpm, the next scan is incomplete or
  fails (see Changed). For npm, a project that reaches the registry only through
  those values is no longer resolved: its direct dependencies are listed without
  versions, so no vulnerability is found in them, and the scan is incomplete. An
  incomplete scan passes the build gate unless
  `GATE_INCOMPLETE_SCAN_ENABLED=true`. Before the upgrade, commit the lock file,
  or set a proxy on `worker-engine` (`HTTPS_PROXY`, `HTTP_PROXY`) and, for yarn
  and pnpm, remove the setting from `.npmrc`.
- `worker-engine` keeps its `/tmp` in memory, up to 256 MB, which counts towards the
  memory limit of the container. Check this if you run it with less than the
  default limit of 1 GB. Remove a volume of your own that you mounted on this
  service's `/tmp`.
- Components whose license name lists several licenses, with a slash (`MIT/GPL`) too,
  can move to a stricter tier at their next scan (see Changed), and a forbidden one
  fails the build gate. Where the recorded licenses of a component change, an approval
  that was already decided is asked for once more. Stored scans keep their licenses
  and verdicts until the project is scanned again; no background job changes them.
- The package registry's answer no longer replaces an expression that names several
  licenses, such as `GPL-3.0-only AND MIT`, so such a component can move to a stricter
  tier at its next scan (see Changed).

### Added

- [Source matching](https://bomlens.github.io/bomlens-portal/docs/admin-guide/source-matching)
  for source scans on the BomLens engine: a match service that a super admin
  registers recognizes open-source files copied into a repository, and the
  libraries it finds join the SBOM with their licenses. It is off, and nothing is
  sent, until a service is registered and a project is matched. It sends the
  paths, names and hashes of a project's files, not their contents.
  - **Administration > Source matching** holds the service, its key, a connection
    test and the projects to match; a project's **Settings** turn it on or off.
    On Kubernetes the address and the key come from a Secret you name.
  - When the service does not answer, the scan finishes and the build gate judges
    it on what the last confirmed match found, which `gate-result` reports in
    `source_match`. A block that is left after matching
    is turned off is released in the project's settings, with a second person when
    the organization asks for one.
  - Licenses that only the match gives are marked as not reviewed on the Compliance
    tab and in the NOTICE file. Most libraries found by source matching are not
    checked for vulnerabilities, and the Vulnerabilities tab says so.
  - Developers decide on the **Identification** tab which matches are not the
    library, for example because the files are their own, that a matched library is
    there, that it is there in another version, or which library a shared file came
    from. A preview says what the decisions change and lists the added or changed
    libraries whose vulnerabilities cannot be looked up; once confirmed, with a
    second person when the organization asks for one, they apply from the next scan
    of the branch. A confirmed decision whose evidence changed says to decide again.
    Another branch takes a decision that brings in such a library only after an
    approval. Whoever asked for a request that a newer one replaces is told.
  - Super admins get an alert when matching is paused because the service kept
    failing.
- `POST /v1/projects/{project_id}/gate-verdicts` takes an optional full `ref`
  (`refs/heads/main`). A commit asked for as several refs is judged for each of them and
  the worst result is posted; the answer gains `asked_refs`. At most 64 refs are kept,
  and a commit asked for as more does not pass. Group admins can clear the list with
  `POST .../gate-verdicts/{verdict_id}/clear-refs`. See
  [Gate verdicts](https://bomlens.github.io/bomlens-portal/docs/reference/gate-verdicts-api).
- Scan responses carry `commit_sha`, the commit a source scan reads.
- `GET /v1/components/{id}` takes an optional `project_id` and `scan_id` and reads the
  component as that project or that scan has it. The project must be one you can open.
  Without them it answers as before. The answer gains `project_name`, `scan_id`,
  `is_current_scan`, `scan_created_at` and `scan_release`.
- `GET /v1/license-policies/teams/{team_id}/exceptions` lists the license exceptions
  on a team: its own, those of the groups above it and those of the policy in effect.

### Changed

- Pull request and merge request webhooks from the same repository or project scan and
  judge the source branch (`refs/heads/<branch>`) instead of the merge ref, and the
  GitHub action sends the branch too. A pull request from a fork on GitHub is scanned as
  `refs/pull/<n>/head`.
- When a scan of the same ref is already running, the GitHub action and the CI templates
  attach to it only if it is for the same commit; otherwise they wait and try again
  until their timeout. A pull request job fails when its ref could not be fetched and
  the default branch was scanned instead.
- A gate verdict requested with a full `ref` counts the source match decisions approved
  for that ref. Without one, no approved decision counts, and a `scan_id` without a full
  `ref` has to be the newest scan of the commit. The GitLab CI template, the GitHub
  action and the Jenkins example send the full ref name.
- The worker image has Gradle 8.14.9, cosign 3.1.7 and, for npm and cdxgen, tar 7.5.24.
- The malicious package list and the end-of-life dates are from 2027-01-02. The list
  has 123 more packages than the one of 2026-12-29. A listed version is flagged at the
  next scan or weekly refresh, and the build gate blocks it unless you turned that
  condition off.
- A license exception added to a team without a license policy of its own is kept with
  the team. The policy of the parent group or the organization stays in effect for
  everything else, the exception applies in addition to it, and removing it restores
  the earlier result. If that policy forbids the license, or no policy applies and the
  license is stored as forbidden, the exception needs an expiry within
  `LICENSE_WAIVE_MAX_DAYS`. Policies and exceptions that exist already are not
  changed. See
  [License exceptions of a group](https://bomlens.github.io/bomlens-portal/docs/reference/license-policies#group-exceptions).
- The team `GET` of a license policy and the `POST` and `DELETE` of an exception answer
  with the policy the team is under and gain `applied_exceptions` (which group each
  exception belongs to, whether it is in force and why not) and `policy_in_effect`.
  The `DELETE` for a team without a policy answers `200` with them; it was `404`.
  Adding an exception while the team's own policy is disabled answers `409`.
- Saving a license policy without `malicious_exceptions`, as the policy editor does, keeps
  the entries the policy has. An empty list removes them. The editor shows how many have
  not expired and when the last one does, also for a disabled policy.
- A license exception names one license. A new one for an expression such as
  `GPL-2.0-only AND MIT` answers `422` with the licenses in it. Stored ones stay and are
  shown as not in effect. On the **Compliance** tab, the exception dialog of an expression
  offers its forbidden licenses and marks those for which one exception is enough.
- The BomLens scan engine is updated from 1.19.0 to 1.19.2, and its cdxgen
  images from 13.8.0 to 13.9.0. Results can differ from earlier scans of the
  same target:
  - The proxy and TLS settings in a project's own `.npmrc` are no longer used to
    resolve a project without a lock file. An npm project is resolved with the
    engine's settings. For yarn and pnpm, or a setting made for one registry or
    scope, dependency resolution stops for the whole repository: the engine
    reads the manifests only and the Overview shows SBOM generation as degraded
    with `npmrc-refused`, or the scan fails when the manifests give no
    component. Findings of the packages that are missing then disappear.
  - A Poetry project without a `poetry.lock` can be locked during the scan. The
    preserved source then shows the generated `poetry.lock`, which is not in the
    repository.
  - Rust, npm, PyPI, Go and other language packages that share a name with a C
    project, such as the `openssl` crate, no longer carry that project's CPE or
    license.

  See the
  [BomLens changelog](https://github.com/sktelecom/bomlens/blob/v1.19.2/CHANGELOG.md).
- A free-text license name that lists several licenses, such as
  `GPL-2.0-only, MIT` or `LGPL/MIT`, is recorded as each of them, and the
  strictest decides the tier. When one cannot be recognized and none of the others is
  conditional or forbidden, the component is `unknown`, and the package registry's
  answer is used only when it is conditional or forbidden. `MPL 1.1/GPL 2.0/LGPL 2.1`
  is read as a choice. Names of one license, such as `Apache License, Version 2.0`,
  are read as before, except for the two below. A source scan with the BomLens engine
  takes these names from the SBOM of the engine's first stage. The SBOM file of the
  engine is kept as the engine wrote it.
- The names `GNU Library General Public License v2` and `GNU Lesser General Public
  License v2` are recorded as `LGPL-2.0` and `LGPL-2.1`, as the BomLens engine does. They
  were recorded as `GPL-2.0`, so a component with one of them moves from the forbidden to
  the conditional tier at its next scan and can ask for an approval. A name that holds a
  forbidden license too, or a word that is not known, is read as before.
- A name that is only the GPL with the Classpath exception, such as `GPLv2 with classpath
  exception`, is recorded as `GPL-2.0-only WITH Classpath-exception-2.0`. It was `unknown`
  and is now forbidden, so the next scan of a project with such a component can fail the
  build gate. In a list of licenses the name is read as before.
- A CycloneDX export writes the licenses of a component that all apply as one `AND`
  expression instead of separate entries, which can be read as a choice. A tool that
  reads only `license.id` or `license.name` needs to read `expression` too.
- An `AND` expression longer than 64 characters, from a scan or an uploaded SBOM, is
  recorded license by license. It was left out before, so a component can move to a
  stricter tier at its next scan.
- The package registry is no longer asked about a component whose expression names
  several licenses, whatever its length. Before, a permissive answer could replace the
  expression.

### Fixed

- The component drawer and the full component page show the values of the project and the
  snapshot you opened them from. They could show the vulnerabilities, license and
  dependency depth of a newer scan of another project you can open that uses the same version.
- The component detail (`GET /v1/components/{id}`) shows the newest scan among the
  projects you can open. A component in your project no longer answers 404 when another
  group scanned the same version later.
- The static demo's system health page no longer shows the scan workers as down:
  the demo has none, so the two rows are left out with a note. Its "updated"
  times no longer lie in the future.
- Two first sign-ins of the same provider account at once both open the one new account.

## [0.32.0] - 2026-12-30

### Upgrade notes

**Defaults that change**

- These settings are on by default. A `false` or an empty value in `.env` keeps
  each one off. On Helm, upgrade with `--reset-then-reuse-values`:
  `--reuse-values` keeps the `false` of the 0.31.2 chart for these, and for
  `gateFieldReflectsExceptions`, which then holds for new organizations too.
  - `GATE_CHECKS_ENABLED`: `GET gate-result` gains `checks`, `overall` and
    `excepted_count`. `gate` and the other fields keep their values, so a build that
    reads `gate` passes and fails as before. A pipeline of your own that pins a scan with
    `scan_id` or `release` gets a 422 unless that scan is the project's current
    result, the current result of the `ref` sent with it, or the newest scan of the
    `commit_sha` sent with it. For a branch scan, send the branch's `ref` too. A
    `commit_sha` that is not a full commit id also gets a 422.
  - `CHANGE_REQUESTS_ENABLED` and `CHECK_POLICIES_WRITE_ENABLED`: the **Gate policy
    by check** table and the **Change requests** tab appear. No gate verdict
    changes until somebody writes a policy. Team Admins can write their group's
    per-gate policy, and organization members can read the organization's own
    policy rows and change settings. Set `CHECK_POLICIES_WRITE_ENABLED=false`
    before the upgrade to keep both as they were.
  - `VCS_CONNECTIONS_ENABLED`: super admins get the **Code connections** screen and
    its API. Commit statuses are posted only with a registered connection or a GitHub
    App allowed to post them, and with `GATE_VERDICTS_ENABLED`, which stays off. An
    install that turned connections on once and off again uses its stored connections
    and allowed GitHub Apps again.
- **New organizations** start with approval of loosening policy changes
  (`policy_change_approval` at `loosening_only`) and with a build gate that leaves
  out critical findings an approved exception released
  (`gate_reflects_exceptions`). Organizations you already have keep `off` for both,
  unless you set another value, so their builds pass and fail as before. An organization
  made for a person who signs up after the upgrade is a new one. A value of
  `true` or `false` in `GATE_FIELD_REFLECTS_EXCEPTIONS` decides the second one for
  every organization.

**Numbers and verdicts that can change**

- Right after the upgrade, without a new scan: the dashboard's severity and license
  counts, its **Builds blocked** and **KEV deadlines** rows, the project list's
  severity and license columns, and the *Open critical* and *Open KEV* lines of
  **Risk over time**, past days included. They read the scan the build gate calls
  current: the latest succeeded one of the default branch, or of any branch when
  that one has none. **Builds blocked** also follows the gate policies and every
  gate condition you switched on. There is no setting for this.
- When the next scan that names no ref finishes (the **Scan** button, a schedule, an
  API call without `metadata.ref`): in a project where CI has sent source scans of
  the default branch, it becomes the current scan if it received that branch, and
  the build gate reads it.
- After the next source scan of a Go project: findings can move between
  "Reachable", "Not reachable" and "Not analyzed". "Not reachable" is stored only
  when all of the module's own code was analyzed and neither it nor a dependency has
  code that needs cgo. With `reachable_critical_only`, a
  build that passed can then be blocked.

**Before you upgrade**

- Migrations 0146 to 0152, 0154 and 0155 run. They add tables, columns, indexes
  and a notification kind, widen one check constraint, replace the function the
  anonymisation command calls, and change two defaults for new organizations. No
  existing row is rewritten. Report downloads wait while 0148 builds two indexes on
  `report_downloads`. A migration that waits more than 10 seconds for a lock stops;
  run the upgrade again.
- Run or cancel the anonymisation requests that are approved and waiting. One
  approved before the upgrade is refused afterwards, with nothing changed: cancel
  it, open a new one and have it approved. For a user you have already anonymised,
  the audit rows about them that name no actor are cleared once a new request is
  opened and approved and the command is run again.
- A script that reads every row of `GET /v1/transition-approvals` has to read
  pages: without parameters the call returns the oldest 50, and `total` counts the
  whole queue. `page_size` goes up to 200.
- The backend container gets 55 seconds to stop instead of 45. Raise a
  `stop_grace_period` or `backend.terminationGracePeriodSeconds` of your own that
  is below 55.
- **Helm hook Jobs** take `env.extraEnv`, `env.extraEnvFrom`, `env.extraVolumes` and
  `env.extraVolumeMounts` like the other pods, and run with their security context.
  A Secret or ConfigMap these name must exist before `helm upgrade`, and a
  ReadWriteOnce volume held by a running pod can keep a Job from starting. If your
  cluster admits the fixed user ID only for particular service accounts, admit it
  for the hook Jobs' service accounts too.
- The portal sends **operator alerts** (disk, automatic backup, audit export,
  scheduled tasks) to every active super admin, in the app and by email as their
  preferences allow, and to Slack and Teams where those are set up. No setting turns
  them off for the whole installation. The ticket webhook gets a new event,
  `operator_alert`, that belongs to no project: check an automation that expects one.
- `TASK_RUN_RETENTION_DAYS=0` deletes the task history every day, and the new
  **Scheduled tasks** and **Notification delivery** screens read it. Set a number of
  days to use them.
- Copy the example alert rules again after the upgrade. They need 0.32.0 or later,
  and `bomlens_portal_task_runs_24h{outcome="failed"}` no longer counts attempts
  that are retried.

See [Upgrade](docs-site/docs/installation/upgrade.md#upgrade-0-32-0).

### Added

Build gate and policies:

- `gate_reflects_exceptions` decides per organization whether the build gate leaves
  out critical findings that an approved exception released. Turning it on follows
  the organization's approval rule, and the request shows how many projects would go
  from blocked to pass. Where it is on, the gate result, the pull request comment,
  SARIF, the project header, the Releases tab, the release comparison and the list
  of blocked builds state the same verdict and say how many findings were released.
  A group's exception releases a finding only while the project is in or below that
  group.
- `GET /v1/projects/{id}/gate-result?view=snapshot` shows an older release and says
  with `current` whether the scan is the current result. It has no effect for an
  API key.
- The dashboard and `GET /v1/dashboard/action-queue` give the causes of blocked
  builds (`gate_blocked_by`, and `blocked_by`, `reason`, `kev_gate_count` and
  `eol_gate_count` per project).
- The **Policies** screen shows how many commits a gate that does not block would
  have stopped.
- `RISK_V2_ENABLED` (off by default) is supported from this release: the project
  overview and governance answers carry `risk_v2`, the risk of a project per axis.
- `GET /v1/change-requests` takes `page` and `page_size`, and a change request
  carries the names of its target and requester where the reader can already see
  them. The approvals queue carries `change_requests_total`.

Administration, for super admins:

- **Usage** (`/admin/usage`): scans per month with failure rate, waiting and running
  time, stage durations and the projects with the largest scan artifacts. Scans
  deleted before the upgrade are shown as unverifiable where their outcome is
  unknown.
- **Scheduled tasks**: whether each background schedule ran, how it ended, why it did
  nothing and what is late now.
- **Notification delivery**: what each notification did on email, Slack, Teams and
  the ticket webhook.
- **Download history**: who downloaded which SBOM, NOTICE file, vulnerability report
  or VEX export, across every project.
- **Sign-in failures**: failed sign-ins of the last 24 hours up to 90 days by period,
  client address and account. An email that belongs to no account is counted and
  not stored.
- **Incoming webhooks** (`/admin/webhooks`): the deliveries from GitHub and GitLab
  with their outcome, project and scan, and whether redelivering runs them again. A
  delivery refused before it is recorded is not listed.
- **System health** reports the scheduler, the automatic backup, the audit export,
  the database revision, the task queues and the engine queue. Problems are listed
  first. **Download diagnostics** makes one JSON file about the state of the
  installation, without names, addresses, paths or error messages;
  `python -m scripts.diagnostics` makes it on the server, also while the database is
  down.
- **Database diagnostics** (`/admin/health/database`): connections, long
  transactions, lock waits and the 20 largest tables, read-only.
- Operator alerts: super admins are told when a disk fills up or cannot be read, when
  the automatic backup or the audit export stops, when a scheduled task does not
  start, and when it is over. An installation that already uses Slack, Teams or the
  ticket webhook gets them there as well.
- A user's live sign-ins on **Users**, and **Sign out all sessions** to end them. API
  keys keep working.
- Accounts and API keys that nobody has used for a long time: an activity filter on
  **Users** and `GET /v1/admin/users`, and `unused_days` on **Integrations** and
  `GET /v1/api-keys`.
- The audit log takes `request_id` and `target_id` filters (the latter with
  `target_table`), with links between related rows.

Operation and CI:

- `/metrics` publishes when beat last published, when the last automatic backup
  finished, where the audit export got to, whether the schema is current, lost
  uploads, the gate verdict repost, the scans waiting for the BomLens engine, the
  failed sign-ins of the last full hour and, with `SCAN_ENGINE=inprocess`, how many
  `worker-build` containers answer. Example alert rules and runbook scenarios go
  with them.
- The Helm migration and check Jobs take the TLS settings of an external PostgreSQL.
  See [TLS to an external
  PostgreSQL](docs-site/docs/admin-guide/postgres-tuning.md#database-tls).
- A backup's `manifest.json` records the release that made it. A restore is refused
  before anything changes when the backup has a newer database schema than the
  running release knows.
- The GitHub Action takes a `release` input, and the GitLab template and the
  Jenkinsfile read `TRUSTEDOSS_RELEASE`, to label a scan as a release.

### Changed

- In a new organization, a change that weakens one of these waits until a second
  person approves it: the per-gate check policies, the build gate policy, not
  applicable declarations and baseline keys of a blocking gate, a service's
  exposure, environment and project links, and the organization's change settings.
  License policies with their exceptions, and moving a group, apply at once. A new
  installation has one super admin, who cannot approve their own request; add a
  second one before loosening a policy.
- Saving a build gate or per-gate check policy without changing anything keeps the
  approvals that are waiting valid.
- A scan that named no ref records the branch it received (`fetched_branch`). The
  scan page and the **Releases** tab show the branch, and the **Build gate** card
  links to the scan it judged.
- The daily `vuln_sla_breach` alert and the overdue counts logged at startup read
  each project's current scan. With the default settings deadline alerts come from
  another task, so their number changes only where `SECURITY_FINDING_STATES_ENABLED`
  is off.
- `GET /v1/projects` with `gate`, `kev_due` or `stale` is limited per user by
  `API_READ_RATE_LIMIT` (60 a minute by default) and answers `429` with
  `Retry-After` beyond it.
- Go reachability analysis runs without cgo and covers modules that use the standard
  library's `net` package. An analysis that failed, or left a finding of the scan
  open, is listed among the scan steps that did not complete.
- A scan waits for a `worker-build` that takes a connection and does not answer yet,
  and its log says what it waits for. A scan cancelled while it waits stops waiting.
- An npm lockfile over the size limit is listed among the scan steps that did not
  complete. Large SBOMs and npm lockfiles take less memory on `worker-scan`. An SBOM
  nested more than 64 levels deep is refused, as an uploaded one is.
- Anonymising a user also clears the client address and browser on audit rows that
  name no actor and are about that person's own sign-up, sessions, provider links
  and password resets. Copy the rows an open investigation needs before you run the
  command.
- An open scan progress connection closes within 30 seconds once the account is
  signed out everywhere or deactivated, its password changes, or an administrator
  clears its second factor. The page goes on by itself when the browser has signed
  in again. A sign-in that is not finished starts again in the same cases, and
  **Start sign-in over** on the code step goes back to the first one.
- `/metrics` answers within its own time limits while the database, Redis or the
  workspace cannot be read. A series that could not be read has no sample, and
  `bomlens_portal_metrics_source_up` and `bomlens_portal_metrics_optional_read_up`
  say which read failed.
- `bomlens_portal_task_runs_24h` has two more outcomes, `retrying` and
  `interrupted`. The background task history says why a run failed and which schedule
  sent it, and marks a scheduled task that is switched off as `skipped`. See
  [How a run ended](docs-site/docs/admin-guide/disk-and-health.md#task-run-outcomes).
- **System health** answers within its own time limits when PostgreSQL or Redis goes
  silent. The `celery` row is `degraded` when a queue has no consumer or no worker
  answers, and `down` only when messages wait or beat publishes meanwhile. The
  failed scans of the last 24 hours include scans that could not be put on the queue.
- The example alert rules keep their `for:` count through one missed scrape, and
  `TrustedOSSAutoBackupNotSucceeding` judges the last automatic backup.
- A disk or active-scan threshold or `TASK_RUN_RETENTION_DAYS` that is not a number
  falls back to its default, and the log names the setting. The daily clean-up then
  deletes task runs older than 90 days.
- `scripts/restore.sh` records the restore in the audit log.
- Writing or deleting the scan schedule of an archived project answers `409`.
- The API document names the `ProblemDetail` body on every error answer that has one,
  so a client generated from `openapi.json` gets the type for about 240 more
  answers.
- The warning about `GITHUB_TOKEN` and `GITLAB_TOKEN` at startup appears while
  `VCS_CONNECTIONS_ENABLED` is on and a connection for that host is stored.
- The status changes and the change requests on **Approvals** show 25 to a page, and
  their counts cover every page.
- The Postman collection lists each admin request once, and its default base URL is
  `https://portal.example.com`.
- The malicious package list and the end-of-life dates are from 2026-12-29. The list
  has 55 more packages than the one of 2026-12-27. A listed version is flagged at the
  next scan or weekly refresh, and the build gate blocks it unless you turned that
  condition off.
- A release is revealed only after an offline install from a bundle of its own images
  succeeds.

### Deprecated

- The deployment tokens `GITHUB_TOKEN` and `GITLAB_TOKEN`. Register a [code host
  connection](docs-site/docs/admin-guide/vcs-connections.md#deployment-default)
  for commit statuses. In this release pull request and merge request comments
  still use the tokens, so keep them while you want comments. A later minor release
  removes them.

### Fixed

- The scan retention sweep keeps each project's current scan, whatever its age.
- A gate verdict for a commit with no finished scan or upload is `pending` when no
  gate blocks, with a description that says what ends the wait.
- The audit log filter `target_table` accepts every name the portal writes, and
  `groups` and `teams` return the same rows. The audit page reports an unknown
  `target_table` in its URL.
- Deleting one scan twice at the same time writes one `delete` audit event. The second
  request answers 404.
- A request that takes a database connection at the moment the server closes it gets a
  new connection.
- The **Scan** button stays available while a scan of a named branch runs, and
  `recent_scans[].ref` gives the branch of each recent scan.
- A setting saved while its screen is still loading shows the saved value.
- Paging a list with the keyboard keeps the focus on **Previous** or **Next** on the
  first and last page.
- **Policies** scrolls as one area, and its title and description cover the gate
  policies on it.
- **System health** shows the malicious package row as Skipped when a refresh fetched
  its list and could not finish.
- `scripts/backup.sh` records the schema version while the backend is stopped, and
  `scripts/restore.sh` exits with 0 after restoring a backup that records none.
- A `worker-build` that is stopped during a build cleans up once and exits with 0.

## [0.31.2] - 2026-12-29

### Upgrade notes

- **Pull request and merge request comments need a list of repositories.** Set
  `PR_COMMENT_REPOSITORIES` before the upgrade if `GITHUB_TOKEN` or `GITLAB_TOKEN`
  is set. No comment is posted until it is.
- **A team or project API key issued by a super admin** works inside its scope. A
  pipeline that uses one for several teams needs a key per team, or an `org` key.
- **A new service, `worker-build`,** needs up to 6 GB of memory for a build
  (`WORKER_BUILD_MEMORY_LIMIT`), disk for copies of the source and one more Docker
  network. Use the compose files of this release together with its
  images. An override file that changes `worker-scan` may need the same entries for
  `worker-build`.
- **Helm:** upgrade with your values file or `--reset-then-reuse-values`, set
  `networkPolicy.enabled=true`, and repeat the settings builds need under
  `worker.build`.
- There is no database migration. See
  [Upgrade](docs-site/docs/installation/upgrade.md#upgrade-0-31-2).

### Added

- System health shows whether `worker-build` answers. `WORKER_BUILD_MEMORY_LIMIT`
  sets its memory limit, and `WORKER_BUILD_PUBLIC_KEY` lets several run at once.
- Helm: the notes after an install or upgrade name the settings that builds may need
  and `worker-build` does not get.
- The configuration check and the startup log name entries of
  `PR_COMMENT_REPOSITORIES` that cannot be used, and a token that has no entry for
  its host.

### Changed

- The in-process engine runs a source scan's build tools (build preparation and
  cdxgen) in `worker-build`, a container that has none of the portal's settings. Go
  reachability analysis runs there with either engine. Dependencies are downloaded
  again for every scan.
- Pull request and merge request comments are posted only to repositories that
  `PR_COMMENT_REPOSITORIES` allows for the project's group. The list is empty by
  default.
- A team- or project-scoped API key issued by a super admin acts as a Team Admin
  (read-only: a viewer) inside its scope and has no rights outside it. Deployments
  of a service that a parent group owns are reported with a team key of that group
  or an org-scoped key.
- The release diff judges project access before it looks up the scans.
- Members of a project are notified when the weekly refresh newly flags a package in
  its current scan as malicious.
- Helm: `networkPolicy.enabled` is required while `worker.build.enabled` is on, the
  default.
- `SCAN_EXECUTOR=local_docker` needs Docker Engine 26 or later and
  `SCAN_SIDECAR_NETWORK`, a network the portal's containers do not use. Without them
  the build runs in `worker-build`.
  `SCAN_VOLUMES_FROM_ACK` and `SCAN_WORKER_CONTAINER` are not read.
- The home volumes of the workers have new names. The earlier volumes are kept and
  not used.
- The snippet scan does not apply a `scanoss.json` file of the scanned source.
- An SBOM from `worker-build` of more than 128 MiB, 12 million JSON separators or
  250,000 components fails the scan, with the number found.
- The development compose file publishes PostgreSQL and Redis on 127.0.0.1.

### Security

- Build tools of an in-process scan no longer run in the scan worker, where they
  could read its secrets (GHSA-pq2c-xqhx-pxqv).
- A `team` API key issued by a super admin is limited to its team
  (GHSA-h37j-rrrv-m9px).
- Pull request comments go only to repositories allowed for the project's group
  (GHSA-586j-mpch-jg36).

## [0.31.1] - 2026-12-28

### Upgrade notes

- A project whose latest scan is not one of its default branch keeps a second
  preserved archive from the next default branch scan on. An archive was 13.8 MB
  on average where we measured, and 512 MiB is the most one can take. To use less
  disk, set `SCAN_SOURCE_RETENTION=sbom-only`: the archive then holds the SBOM
  without the source tree, and the file view is not available.
- **SBOMs signed with `COSIGN_KEY_PATH` are no longer written to the public
  Rekor log.** Set `COSIGN_KEY_REKOR_UPLOAD_ENABLED=true` before the upgrade to
  keep that. Verifying a signature made after the upgrade needs
  `--insecure-ignore-tlog=true`, and such a signature does not prove when it
  was made. Entries that are already in the log cannot be deleted. See
  [Upgrade](docs-site/docs/installation/upgrade.md#signing-public-log).

### Changed

- Password reset mails and sign-ins through a provider use the portal's public
  address. With `PASSWORD_RESET_BASE_URL`, `OAUTH_LOGIN_REDIRECT_DEFAULT` and
  `OAUTH_LOGIN_REDIRECT_FAILURE` empty, both use `PORTAL_PUBLIC_URL`, else
  `DOMAIN` (Helm `ingress.host`). `scripts.check_config` and the startup log
  warn when neither is set, and when `PORTAL_PUBLIC_URL` is not https.
- The callback address sent to a sign-in provider is built from the same public
  address. If the provider has an `http://` callback registered, or one on another
  host name, register `<portal address>/auth/oauth/<provider>/callback` before
  upgrading. A sign-in opened on another host name moves to that address first.
  It needs https. A portal served under a path returns to the page asked for there.
  With neither `DOMAIN` nor `PORTAL_PUBLIC_URL` set, signing in through a
  provider answers 503 outside development.
- The malicious package list is dated 2026-12-27 (before: 2026-08-03),
  and scoped npm names are compared in one form, however they are written. A component
  that was clear can be flagged at its next scan or at the weekly check, and the
  build gate then blocks it unless it has an exception or `GATE_MALICIOUS_ENABLED`
  is `false`.
- `docker-compose.yml` passes about 30 more documented settings from `.env`: outgoing
  mail (`SMTP_FROM`, `SMTP_USE_STARTTLS`), sign-in and webhook rate limits,
  end-of-life flagging, the scope filter, the disk guard and others. A value
  already in `.env` takes effect on the next `docker-compose up -d`; the upgrade
  guide has a command that lists yours. `SMTP_USE_STARTTLS=false` sends mail and
  the SMTP password unencrypted.
- A mistyped number in the mail, sign-in, WebSocket and row size settings falls
  back to the default with a warning, and a value out of range is moved to the
  nearest allowed one.
- A rate limit setting that cannot be parsed (`5`, `5/min`, `off`) keeps the
  default, with a warning in the log. The configuration check run by
  `install.sh`, `upgrade.sh` and the Helm hook stops on such a value.
- `TRIVY_TIMEOUT_SECONDS` limits a `trivy sbom` run, 30 minutes by default. On
  Helm it is `env.trivy.sbomTimeoutSeconds`; `env.trivy.timeoutSeconds` is not
  read. On Docker Compose, remove a value below 1800 from `.env` unless you want
  that shorter limit.
- The re-match of a scan allows for `TRIVY_TIMEOUT_SECONDS`, so a run that
  exceeds it is recorded as a Trivy timeout. A scanner process ends with its
  task when the task reaches its time limit.
- A push that deletes a branch or tag starts no scan. Its delivery is recorded
  as `ignored`.
- Every schedule route of a project answers 404 when the caller cannot see it.
  Writing needs `team_admin` by the nearest membership on the group path.
- Reading a project's webhook status needs `team_admin` in the project's own
  group.
- The bulk status change of SCA findings takes a justification, with the rule of
  a single change: at least 10 characters for `exploitable`, `not_affected` and
  `false_positive`. The bulk bar has a field for it, and rows the server refuses
  stay selected with the text kept. **Before upgrading**, make automation that
  calls `POST /v1/projects/{id}/vulnerabilities:bulk-transition` for these three
  statuses send `justification`, and check `failed` in the answer: a row without
  one is a per-row 422 with the code `justification_required` inside a 200.
- A pull request or merge request comment goes to the repository in the project's
  `git_url`. Another repository, or a project without a `git_url`, answers 422 (a
  dry run excepted). **Before upgrading**, check that the Git URL in the project
  settings names the repository whose requests get comments. A GitLab with
  several host names lists the others in the new `GITLAB_HOST_ALIASES`.
- Trivy gets the time limit the portal applies: 30 minutes for a container image
  scan or SBOM matching, `TRIVY_DB_BOOTSTRAP_TIMEOUT_SECONDS` for the first
  download of the vulnerability database and `TRIVY_DB_REFRESH_TIMEOUT_SECONDS`
  for the weekly one. The worker ends Trivy 30 seconds after that limit when it
  has not stopped by itself.
- Signing in through GitHub, Google or OIDC uses a short-lived cookie, and PKCE
  where the provider supports it. Start again a sign-in that was under way during
  the upgrade.
- Unlinking the last connected account is refused while no password is set,
  unless another connected provider is on. The user guide says how to set a first
  password.
- Starting an OIDC sign-in while the issuer's discovery document cannot be read
  answers 503 with `oauth_provider_unreachable`.
- Recording that an obligation was met, or removing the record, uses the role
  from the project's group path, as the other project writes do, so a
  `developer` or higher in a group above can record. The records of an archived
  project are read-only: a change answers 409 until the project is restored.
- The portal, the database migration, `python -m scripts.anonymise_user` and
  `python -m scripts.reencrypt_secrets` read a database address that is in
  quotes. When the value is not a valid URL, they name the variable and stop.
- `python -m scripts.sca_identity_backfill --check` skips an audit row that
  holds an invalid finding id, with a warning.
- The obligation catalog's patent entries follow the license texts. GPL-2.0
  lists no express patent grant; LGPL-3.0, SSPL-1.0 and Artistic-2.0 do. The
  entries of MPL, CDDL and AFL-3.0 state what ends the grant, and those of
  UPL-1.0 and BlueOak-1.0.0 state that no clause ends it when a patent claim is
  made. Stored rows are updated when a Compliance tab or a NOTICE is next opened;
  fulfilment records and text you wrote are kept. NOTICE files downloaded earlier
  do not change; download them again. The entry is called **Patent terms**.
- New CVEs reach the default branch also when another branch, or an older commit,
  was scanned last. The re-match reads the stored SBOM of a scan, and a project
  keeps the archive of its newest default branch scan as well as that of its
  latest scan, so it can hold two, within `SCAN_SOURCE_PROJECT_QUOTA_BYTES`.
- Stored finding priorities (`PRIORITY_STORAGE_ENABLED`, off by default) read
  reachability and the fixed version from the newest default branch scan that
  saw the finding, and a gate's priority threshold follows them. An SBOM uploaded
  without a ref counts as a default branch scan and carries no reachability, so
  a finding it holds can change to `reachability_unknown`.
- A source scan can be pinned to the commit of a GitLab merged results pipeline
  or merge train, in commit status mode and with `TRUSTEDOSS_PIN_COMMIT: "true"`.
  The commit is on no branch. It is accepted while it is the merge request's
  current merge or train ref and the request's head is on the source branch, for a
  repository the portal knows is on GitLab (gitlab.com, a registered connection
  for the host, or the project's GitLab webhook). Copy the GitLab template again
  to get this: the request has to say that the commit is a merged result. With an
  older copy the scan fails and the message says so. A pipeline whose merge ref
  has moved on needs a new pipeline.
- With `TRUSTEDOSS_PIN_COMMIT: "true"`, the exit code mode of the GitLab template
  asks for the gate of the scan it started, not of the branch's latest result.
  Copy the template again to get this. Without the pin the request is unchanged.
- With a pinned commit, the exit code mode of the Jenkins example and the GitHub
  Action asks for the gate of the scan it started, not of the ref's latest
  result. The Action's SARIF file describes that scan too. Copy the Jenkins
  example again to get this. Without the pin the requests are unchanged.
- The API reference names every status the result upload answers with (408, 409,
  413, 415, 429 and 503 were missing), the 202 of a sign-in that still needs
  its second factor, and the body of the 404 of a project's effective scan
  schedule.
- `info.version` of the API document is the version of the running image, and of
  the latest release in the published file. It was a fixed `2.2.0`.
- A notification routing rule can name `new_critical_cve`, the kind sent for a
  new Critical or High CVE, and a rule that names `cve_detected` now covers the
  same event.
- Creating a service account and setting a new password from a reset link no
  longer hold up other requests while the password hash is computed.
- The webhook section of the integrations screen says how the secret is issued.
  It pointed to a settings screen that does not exist.
- The closing notes of `install.sh` and `upgrade.sh` name only screens and
  buttons that exist.
- A project can keep an SSH repository address: the Settings tab saves it, the
  registration and Settings screens say that source scans need the HTTPS clone
  URL, and a source scan of such a project fails with that reason. The screens
  take no password in an SSH or `git://` address, and project responses and the
  audit log show one as `***`.
- A repository or ticket address with a tab, a line break or another control
  character in it is refused, and a new repository address with a space.
- A repository address sent back with `***` in it is taken only when it is the one
  the project shows. With another path or server the API answers 422 with
  `git_url_masked`.
- The published OpenAPI document and Postman collection match the code: CI
  fails when either committed file is out of date.
- Project search returns the repository address in the form the project page
  shows, and compares against that form.
- The log line of a database error names the constraint and the error code.
- A project's stored Git token goes with the server of its repository URL.
  Changing the URL to another scheme, host or port, or emptying it, takes a new
  token or the removal of the stored one in the same save; the API answers 422
  with `git_credential_required` otherwise. A script that changes `git_url`
  alone on such a project has to send one of the two.
- The BomLens scan engine is updated from 1.15.7 to 1.19.0. Results can
  differ from earlier scans of the same target: the engine marks Go
  modules that only a macOS or Windows build uses as `scope: excluded` (still
  counted by default) and leaves out those no build uses, leaves some Maven,
  Android and Ruby build-only packages out, lists production dependencies of
  yarn, pnpm and bun projects that it used to drop, adds OS package
  vulnerabilities on Oracle Linux, AlmaLinux and Amazon Linux, and names open
  source copied into a C/C++ source tree after its project with an upstream repository purl (`pkg:github/madler/zlib@v1.2.13`
  instead of `pkg:generic` and the folder name). Triage, approval and
  exception decisions recorded on the old C/C++ purls do not carry over to
  the new ones. Container scans of Debian and Ubuntu images no longer list
  distribution kernel modules as separate `pkg:generic` components, so
  component counts can drop. A Maven project whose root `pom.xml` asks for a
  newer Java than 21 is now built with that release's image, `cdxgen-temurin-java24`
  or `cdxgen-temurin-java25`, which a registry mirror has to carry. A failure of the engine step that identifies
  that copied code now shows on the Overview as a vendored code
  identification gap instead of passing silently. See the
  [BomLens changelog](https://github.com/sktelecom/bomlens/blob/v1.19.0/CHANGELOG.md).
- Findings and the build gate move with those packages at the next scan. The
  vulnerabilities of a package that is left out go, so a gate can turn from fail
  to pass (`bundler` in a Ruby project, for example), and the ones listed for the
  first time can block a build that passed.
- If `SCAN_BOMLENS_IMAGE` or `SCAN_BOMLENS_DEEP_LICENSE_IMAGE` is set, as on a
  mirror or an air-gapped install, copy the 1.19.0 images and change both values
  with the upgrade; otherwise the old engine keeps running. Set them back when
  you go back to an earlier release: 0.31.0 refuses the 1.19.0 image's plan with
  `mount role is not known`.
- The engine's stage 1 log masks the login in a proxy address and a credential
  that a build tool prints.
- The scanned image, binary or firmware, which the engine now lists among the
  components of its SBOM, is not counted as a dependency.
- The engine now names the Go standard library `pkg:github/golang/go@go<version>`.
  BomLens Portal keeps `pkg:golang/stdlib@<version>` in its inventory and
  findings, so triage decisions carry over. A downloaded SBOM is the engine's
  own file and has the new name.
- The first page downloads about 16 KB (gzip) less: the admin translations
  now load with the admin screens.
- `BOMLENS_FORMAT_COMPAT_ENABLED` is on by default (Helm
  `env.bomlensFormatCompat`). An uploaded BomLens SBOM now stores the Go
  standard library as `pkg:golang/stdlib` and leaves the scanned image out of
  the components, as the engine's own scans do, and a VEX statement naming
  `pkg:github/golang/go` matches it. Only `false`, `0`, `no` or `off` turn it
  off. A `BOMLENS_FORMAT_COMPAT_ENABLED=false` that you wrote in `.env`, or the
  `false` that a Helm release installed from the 0.31.0 chart keeps under
  `--reuse-values`, stays off until you remove it or set `true`.
- Signing with a key works without internet access. `VERIFY.md` in the
  signature bundle gives the command for the way that scan was signed. If
  signing is configured and fails, the scan's Overview now lists it, and a
  value of the new setting that is neither true nor false counts as a failure.
  Keyless signing still uses the log.
- The BomLens engine takes package registry addresses for stage 1 from the
  engine worker's environment (`PIP_INDEX_URL`, `NPM_CONFIG_REGISTRY`,
  `GOPRIVATE` and others; see the scan engine guide). A value in the wrong
  form, or with a user name or password in it, fails the source scan before a
  container starts. Before upgrading, check whether `worker-engine` already
  has one of these variables: the engine ignored them until now, and a wrong
  value, or a login in `GOPROXY` or `GOSUMDB`, now fails every source scan.
  Do not put a secret in an address or its path: where a mirror writes its own
  address into package data, the address stays in the stored SBOM, the
  signature bundle and a component's `raw_data`. The four SBOM downloads leave
  those fields out, but the PURL of a Cargo crate from another registry than
  crates.io holds the index address, there and in the VEX files and the Excel
  report. `docker-compose.yml` now gives `MVN_ARGS`, `NPM_CONFIG_USERCONFIG`
  and `PIP_CONFIG_FILE` to `worker-scan` only.
- The BomLens engine takes Maven and Gradle logins from settings files
  (`settings.xml`, `settings-security.xml`, `gradle.properties`) in a folder
  only the engine worker mounts: `ENGINE_REGISTRY_CONFIG_HOST_PATH` in compose,
  `worker.engine.extraVolumes` in Helm. A file that is there goes to
  source scans of the registered repository's branches and tags, and of pull
  and merge requests a webhook confirms to come from the same repository. The
  build of those projects can read it before anyone reviews the code, so use a
  read-only account made for scans. Other scans, such as a fork's pull request,
  a pull request scanned from CI or the API, or an uploaded archive, run
  without it, and a Maven or Gradle project is then marked as incomplete, with
  the reason. Read the scan engine guide before adding a file. The folder of
  the in-process pipeline is not used, so an upgrade changes nothing by itself.
  Backups leave the scans' copies out.
- A scan's workspace is removed when a build left read-only folders in it, as Go
  does with its module cache. Such folders stayed on the disk until now.
- `FINDING_HISTORY_ENABLED` and `POSTURE_SNAPSHOTS_ENABLED` are on by default
  (Helm `env.findingHistory` and `env.postureSnapshots`). A portal that
  upgrades now records an episode for each finding that opens or closes, with
  its deadline outcome, and one posture snapshot per live project and UTC day.
  The first hourly pass opens an episode for each finding that is open at that
  time, and history starts there; nothing reads the rows yet, so no screen or
  API answer changes. Set either to `false` to record nothing. On Helm,
  `helm upgrade --reuse-values` keeps the previous release's values, so `env.findingHistory` and `env.postureSnapshots` stay
  off (a 0.30.1 chart has no such keys, a 0.31.0 chart has `false`); set them
  to `true` or upgrade with `--reset-then-reuse-values`.
- Changing a password ends the account's remaining reset links.
- `restore.sh` with separate database roles gives the runtime role only what the
  backup names.

### Fixed

- The last line of `scripts/install.sh` printed `\033[1m` around the portal address.
- The development compose stack shows the scan workspace on the admin disk page
  instead of `Unavailable`.
- The Email switch in notification preferences said it sends a digest. It now says
  that your own notifications are not sent by email yet.
- The response and the banner after a restore from the UI no longer say the
  application restarts or becomes unavailable. Sign in again when it has finished.
- The affected-component links in the license and obligation drawers open the
  component on the Components tab. The drawer only closed before.
- **Reset password** on `/admin/users` emails the user a reset link, valid for
  one hour, at the address on their account. A link they already had stops
  working once the new email is queued. When no email is sent (the account is
  deactivated, it signs in through an external provider and has no password, a
  link was issued in the last few minutes, email is not configured, or the
  queue is unreachable), the screen says why and the existing link keeps
  working. `POST /v1/admin/users/{id}/password-reset` still answers `204` and
  adds `409`, `429` and `503` with a `reason`.
- `POST /auth/forgot-password` answers `204` before the request is handled and
  does not wait for the queue. If the email cannot be queued, which is known
  within 10 seconds, an earlier link keeps working and the next request is sent
  right away.
- Reset links have a new format. A link emailed before the upgrade no longer
  works; request a new one.
- The backend container gets 45 seconds to stop (`stop_grace_period`, Helm
  `backend.terminationGracePeriodSeconds`): requests still open have 30 seconds
  to finish, then password reset requests 10.
- A backup taken by the portal and a restore from it read the database address
  the way the application does, so a password with `/`, `#` or `?` in it works,
  and so does a socket given as `?host=`.
- A backup that fails because the database is down is tried again and leaves no
  folder behind.
- `scripts.check_config` and the startup log warn when `PASSWORD_RESET_BASE_URL`
  is not an address, or has a user name, query or fragment.
- The download history on a project's **Reports** tab failed to load once
  somebody had downloaded the vulnerability report as Excel.
- An account with two-factor sign-in can finish signing in through a provider:
  the sign-in page takes its code, then opens the page the person was going to.
  A wrong password or code keeps that page too.
- Menus that open over a table, such as the filter and view menus on the
  Vulnerabilities tab, are drawn over the table's fixed header. The header
  covered one entry of the menu, which could not be clicked.
- `install.sh` checks that the containers can read the files mounted from the
  clone, and stops with the command that corrects them. With a clone made under
  a restrictive `umask`, PostgreSQL skipped the rest of its first setup, and an
  installation with separate database roles had no runtime role. `install.sh`
  also no longer ends as a success when that first setup did not finish, and
  `upgrade.sh` names a missing runtime role before it stops anything.
- PostgreSQL's first start finishes when `scripts/postgres-init.sh` lost its
  executable bit and the installation has one database role.
- A restore commits only after the whole dump has been applied, both from the
  portal and with `restore.sh`. One that is stopped before that is rolled back.
- Anonymising a user also clears the client address and browser recorded with
  their downloads, their second factor and recovery codes, and their own in-app
  notifications. After upgrading, run `python -m scripts.anonymise_user` once
  with `CLEAN_ALREADY_ANONYMISED=yes` to clear the same from accounts that are
  already anonymised; see
  [User anonymisation](docs-site/docs/admin-guide/user-anonymisation.md#already-anonymised).
- Audit rows written while signing up, signing in through a provider, renewing or
  ending a session, or finishing a password reset name that account as the
  actor.
- Restoring an archived project, and approving or revoking an exception, no
  longer answer 503 because the calculation takes more than 10 seconds. They
  still do when a lock is not free within 10 seconds. Uploads and changes of the
  projects an exception reaches wait until its calculation ends. An approval
  that has held its locks for 90 seconds with projects left is taken back, and
  its answer says to ask for a narrower exception.
- `restore.sh` does not start while another restore of the installation is
  restoring the database.
- A restore from the portal that reaches its time limit is recorded in the audit
  log as `backup.restore_failed`, with the stage it was in.

### Security

- Fixes GHSA-99c6-24c4-f966, GHSA-wf2g-52rg-vc7q and GHSA-744q-cw76-gj68.

## [0.31.0] - 2026-12-26

### Upgrade notes

- **Finish the verdict move on 0.30.1 or 0.30.2 first.** This release drops the
  verdict columns of the scan findings (migration 0117). `upgrade.sh`, the Helm
  upgrade and the migration each stop before they change anything while
  `python -m scripts.sca_verdict_cutover --check` exits 1. An installation older
  than 0.30.1 upgrades to 0.30.2 first. See
  [v0.31.0](docs-site/docs/release-notes/v0.31.0.md#upgrade-action).
- 28 database migrations, `0117` and `0119` to `0145` (there is no `0118`).
- Every feature that has a new setting is off by default. Expect more findings,
  notifications and gate failures from the matching fixes below.

### Removed

- The verdict, assignee, ticket and first detection columns of the scan
  findings, and the tools that moved them: the cutover beat, `--dry-run`,
  `--arm` and `--finalize` of `scripts.sca_verdict_cutover` (`--check` stays),
  `scripts.sca_verdict_reverse_sync`, and the settings
  `SCA_VERDICT_CUTOVER_ENABLED` and `SCA_VERDICT_FINALIZE_AFTER_DAYS` (Helm
  `env.scaVerdictCutover`, `env.scaVerdictFinalizeAfterDays`), which are now
  ignored. The old values are kept in `vulnerability_finding_verdict_archive`.
- `GET /v1/admin/sca-verdict-cutover` no longer returns `armed`, `arming`,
  `time_budget_pairs`, `time_budget_streak_limit` and `old_kind_approvals`, and
  approval requests no longer have the subject kind `sca_finding`. A request may
  still name a scan finding in `finding_id`; it is stored on the finding it
  links to, and in answers `finding_id` is always null: read
  `security_finding_id`.

### Added

- **Finding priority** (`PRIORITY_STORAGE_ENABLED`, off by default): each
  finding keeps a tier and the reasons for it, and the findings list can be
  sorted and filtered by them. Migrations 0120 and 0123.
- **Services** (`SERVICES_ENABLED`, off by default): group the projects you run,
  with their exposure and environment, in the screens and `/v1/services`.
  Migration 0119. With `SECURITY_CHECK_REPORTED_SERVICE_ENABLED` a CI upload can
  also report a service and environment, which are only suggested as links
  (0128), and with `DEPLOYMENT_RECORDS_ENABLED` a person or CI can report which
  scan a service runs in production, which raises its findings by one tier
  (0133).
- **Risk model v2** (`RISK_V2_ENABLED`, off by default and not supported before
  0.32.0): one score per check on the overview and governance responses. The
  release, comparison and report responses now name the model they use
  (`risk_model: v1`) whatever the setting says.
- **Per-gate policies** (`CHECK_POLICIES_WRITE_ENABLED`, off by default): how
  each of the six security check gates is enforced, per group and organization,
  on the **Policies** screen and `/v1/check-policies`. `BLOCK_PRIORITY_ENABLED`
  adds a priority threshold. Migrations 0121, 0124 and 0139.
- **Change requests** (`CHANGE_REQUESTS_ENABLED`, off by default): when an
  organization sets `policy_change_approval`, a change that weakens enforcement
  waits for a second administrator. It covers per-gate and build gate policies,
  not applicable declarations, baseline keys, and the exposure, environment and
  links of a service. Migrations 0122, 0125 and 0129.
- `GET /v1/admin/teams/{id}/reparent-preview` and `delete-preview` list the
  projects whose policy a group move or delete would loosen.
- **Per-gate checks** (`GATE_CHECKS_ENABLED`, off by default): `GET gate-result`
  adds `checks`, `overall` and `excepted_count` and takes `commit_sha`, and the
  **Policies** screen shows how many commits a gate that does not block would
  have blocked. `gate` keeps its meaning.
- **Gate verdicts and commit statuses** (`GATE_VERDICTS_ENABLED`, off by
  default): `POST /v1/projects/{id}/gate-verdicts` judges a commit, keeps the
  verdict and posts it as a commit status on GitHub or GitLab. A verdict is
  posted again after a failed post and judged again when an exception, policy
  or rematch changes it. The **DevSecOps** tab shows verdicts and their history.
  `HOST_TEXT_LANGUAGE` (`en` or `ko`) sets the language of the text on the code
  host. Migrations 0131, 0132, 0134, 0135, 0137 and 0138.
- **Code host connections** (`VCS_CONNECTIONS_ENABLED`, off by default): a super
  admin registers a GitHub or GitLab token, binds it to groups and limits it to
  namespaces, on `/admin/connections`. Migration 0130.
- **Commit-pinned scans** (`COMMIT_PINNED_SCANS_ENABLED`, off by default): a scan
  request or webhook names a full commit, and the scan fails rather than scan
  another one. Every source scan now records the commit it checked out, whatever
  the setting says. Migrations 0126 and 0127. The result of a commit that was not
  the ref's tip when it was scanned does not change the status of the default
  branch's findings.
- `GATE_FIELD_REFLECTS_EXCEPTIONS` (off by default): `gate` on `GET gate-result`,
  and so the CI exit code, leaves out critical findings that an approved
  exception releases.
- Exceptions can be requested from a vulnerability's drawer and CVE page.
  Exception rows and the approval queue name the check, advisory and package.
  While gate verdicts are on, the people who decide a request and the person who
  asked are notified.
- **Records for later metrics**, both off by default and not shown on any screen
  yet: daily posture snapshots (`POSTURE_SNAPSHOTS_ENABLED`, migration 0140) and
  the finding history with deadline outcomes (`FINDING_HISTORY_ENABLED`,
  migrations 0141 and 0142).
- `TRUSTEDOSS_UPLOAD_BUILT_COMMIT` (GitLab, off by default) makes the SARIF
  upload of an exit code mode pipeline record `CI_COMMIT_SHA`.
- Pending statuses and forgery alerts for commit status mode, both off by
  default. `COMMIT_STATUS_PENDING_ENABLED` (Helm `env.commitStatusPending`)
  adds `POST /v1/webhooks/gitlab/projects/{id}/pipeline` (GitLab Pipeline
  Hook) and `POST /v1/webhooks/github-app` (GitHub App `pull_request`); each
  puts a `pending` status under the gate's name on the pipeline's commit until
  the verdict replaces it, so a pipeline whose verdict job was removed stays
  blocked. `COMMIT_STATUS_FORGERY_CHECK_ENABLED` (Helm
  `env.commitStatusForgeryCheck`) reposts the gate's status every 5 minutes
  where another account wrote one under its name, with the audit action
  `commit_status.forged` and a notification to the group admins. Both need
  `GATE_VERDICTS_ENABLED`. Migration 0136 adds a table and a nullable column.
- With `DEPENDENCY_SCOPE_EXCLUDED_ENABLED` on, the per-gate SCA result says
  what it left out: reason code `scope_excluded` with
  `excluded_component_count`, kept on the stored gate verdict and named in the
  commit status of a passing SCA gate. The component drawer shows the Go build
  platforms BomLens names for an excluded module. Verdicts are unchanged.
- Commit status mode for the GitLab CI template (`TRUSTEDOSS_GATE_MODE: status`)
  and the scan action (`gate-mode: status`). The job scans exactly the commit
  it built, sends it to `POST gate-verdicts`, asks again while the verdict is
  pending (`TRUSTEDOSS_VERDICT_TIMEOUT` / `verdict-timeout-seconds`, default
  600 seconds), and exits 0 when the commit status is posted, whatever the
  verdict. In this mode the GitLab SARIF upload job records `CI_COMMIT_SHA`,
  the merge result commit in a merged results pipeline. Needs
  `GATE_VERDICTS_ENABLED` and `COMMIT_PINNED_SCANS_ENABLED`. The default mode
  is unchanged: the same requests, output and exit codes as before.
- `TRUSTEDOSS_PIN_COMMIT` (GitLab, Jenkins) and `pin-commit` (action), off by
  default, pin an exit code mode scan to the built commit.
- Known limit: in a GitLab merged results pipeline or merge train, a source scan
  in commit status mode or with `TRUSTEDOSS_PIN_COMMIT` fails, because the merge
  result commit is not on the source branch. Use exit code mode without the pin,
  which scans the source branch, or merge request pipelines without merged
  results. Container scans are not affected.
- `BOMLENS_FORMAT_COMPAT_ENABLED` (off by default) reads the SBOM shape of
  BomLens 1.15.13+ outside the engine's own scans. An uploaded BomLens SBOM
  leaves the scanned image out of the components and stores the Go standard
  library as `pkg:golang/stdlib`, so its findings attach, and a VEX statement
  naming `pkg:github/golang/go` also matches that purl.
- **`DEPENDENCY_SCOPE_EXCLUDED_ENABLED`** (Helm
  `env.dependencyScopeExcluded`, off by default). On, components an SBOM marks
  `scope: excluded` show as `Excluded` in the component list, filter, drawer
  and export. The build gate stops counting the vulnerabilities and forbidden
  licenses only of Go modules that a BomLens engine scan marks so; uploaded
  SBOMs and built-in cdxgen scans are judged as before. The gate result and PR
  comment say how many components were left out. Counts, risk score, NOTICE
  and the malicious and end-of-life conditions do not change. Scans stored
  before this version are not affected until they are scanned again.
- API contract change while that setting is on: the gate result's `reason`
  (and the scan action's `reason` output) can be set on a pass, saying how many
  components were left out. Read `gate`, not the presence of `reason`.

### Changed

- The bundled end-of-life data is from 2026-12-26. Support for Rails 8.0 now
  ends on 2027-01-31 instead of 2026-11-07, so it is no longer shown as end of
  life, and a gate with `GATE_EOL_ENABLED=true` stops counting it until then.
- A date a person sets for a finding applies at once instead of at the next
  hourly refresh, and is also shown on a finding that has no SLA, where it is
  not counted as a deadline.
- `backup.sh` archives the workspace volume the containers use; before, a
  default Compose install got a database-only backup. Its files are readable by
  the owner only. `.git` directories are left out.
- `restore.sh` checks the checksums, the archives, the end of the database dump
  and the database password before it stops anything, and restores the database
  in one transaction. A backup that fails a check is refused and nothing is
  changed.
- `backup.sh`, `restore.sh`, `install.sh` and `upgrade.sh` read `COMPOSE_FILE`
  and `docker-compose.override.yml`. `upgrade.sh` keeps the `WORKER_CPU_LIMIT` in
  `.env` and prints how to go back to the release you came from.
- The CI templates and the scan action print only the title and detail of an
  error answer, on one line with the API key masked, and wait 60 seconds on a
  429 without `Retry-After`. Copy the templates again to get this.
- An SCP-style Git URL (`user@host:path`) is refused when its user part or host
  holds anything but plain name characters, for example a colon in the user
  part. Use an `https://` or `ssh://` URL.
- The audit log's action filter offers an action only while the feature that
  writes it is on.

### Fixed

- Password reset messages go only to the account's email address.
- Outgoing request addresses are no longer written to the logs.
- A restore from `/admin/backup` whose database part fails is recorded as
  failed, and the database and the workspace stay as they were. `psql` ran
  without `ON_ERROR_STOP`, so a dump with an error in it was reported as
  restored and the workspace was replaced after it. A dump that was cut short
  is refused, as `scripts/restore.sh` does.
- The workspace archive leaves out `.git`, as `scripts/backup.sh` does.
- `scripts/upgrade.sh` completes on an installation with separate database
  roles. It ran the migration as the runtime role, which cannot change the
  schema, and waited for a backend that is healthy only after the migration.
  It now runs it as the owner role before the rest of the stack starts, and
  neither script puts the owner's DSN, nor `install.sh` the first admin's
  password, on a command line.
  Before it stops a container it checks the owner's sign-in and `AUTO_MIGRATE`.
- Daily backups and backups from `/admin/backup` work on an installation with
  separate database roles. `pg_dump` runs as the runtime role, which could not
  read `vulnerability_finding_verdict_archive`; migration 0145 lets it read,
  not change, that table.
- `/admin/backup` refuses a restore on such an installation before it starts and
  names `scripts/restore.sh`. That script gives the runtime role its privileges
  back when the backup holds none, as those two kinds do not.
- `scripts/upgrade.sh`, run again after a failure, names the release and the
  backup from before the first run in its rollback steps.
- `scripts/bundle-offline.sh` packs every image `docker-compose.yml` names. It
  left out `docker-socket-proxy`, so `install.sh --offline` stopped when the
  stack started. That image is saved by tag, and the install sets the new
  `DOCKER_SOCKET_PROXY_IMAGE` to it, because Docker's classic image store cannot
  find a loaded image by digest. `install.sh --offline` names an image missing
  from the bundle before it starts anything.
- **Unarchive project** in the project settings always failed with 422, and
  nothing else could restore a project. `PATCH /v1/projects/{id}` now accepts
  `{"archived": false}` from a team admin. Approved exceptions, deadlines,
  priorities and open gate verdicts are brought up to date; scans and webhook
  deliveries missed meanwhile are not made up. `"archived": true` stays 422.
- The declarations of archived projects also count when a policy change is
  judged for approval, in the group move preview, and in the service tier check
  of a group or service move, since a project can be restored. The change
  request names the exempt projects and marks the archived ones.
- A group or service move refused because it lowers a service tier now says so
  on the screen, and the answer names the projects (`lowered_projects`).
- The empty SLA cell's help text no longer says the severity has no SLA when the
  deadline has not been calculated yet. A newly seeded demo gives its findings SLA
  deadlines; an already seeded one is not updated.
- `scripts/restore.sh` and the key rotation guide ran the encryption key check
  in a form that does not start in the shipped image, and the restore reported
  that as values left on an older key. Both now run
  `python -m scripts.reencrypt_secrets`. An installation with no
  `GITHUB_APP_ENCRYPTION_KEY` and no encrypted value passes the check, one with
  values and no key is told so, and a check that could not run says that.
- `scripts/install.sh` refuses an `http://` public URL in production before it
  starts anything, and its default is `https://localhost`. The configuration
  check in `install.sh`, `upgrade.sh` and the Helm hook now applies the
  backend's rule for `CORS_ALLOWED_ORIGINS`; the backend used to pass the check
  and then restart forever.
- The log of a failed SBOM signing keeps the end of the cosign output, where the
  error is, instead of the start.
- XML password elements are hidden in scan logs.
- Archiving or creating a project, starting, cancelling or deleting a scan,
  uploading an SBOM or a source archive, issuing a project API key, asking for
  a component approval and posting a pull request comment (a dry run excepted)
  need `developer` or higher in the project's own group (403 otherwise). An API
  key acts with its issuer's role. Issuing a webhook secret needs `group_admin`
  in that group.
- A webhook delivery for a repository registered by several projects now goes
  to the project whose secret signed it. Before, one of them was picked in no
  fixed order, so deliveries could be refused. Each project now checks for
  duplicates on its own, since GitHub sends one event to every webhook of a
  repository under the same delivery id, so all of them are scanned. Migration
  0144 replaces the unique index of `webhook_deliveries`; see the upgrade guide.
- A capacity retry or follow-up scan no longer scans a project archived while it
  was waiting. A capacity retry records the delivery as
  `skipped_project_archived`. A dropped follow-up leaves its delivery at
  `skipped_active_scan`, so sending it again answers `duplicate`.
- The release comparison (`GET /v1/projects/{id}/diff`) kept one version per
  package, so a scan with two versions of a package lost one of them, and an
  unchanged package could show as downgraded. Versions and artifacts (Maven
  classifier, RPM arch) are now compared as sets: a change is one left on each
  side with the same purl qualifiers, or one left on each side overall;
  anything else is listed as added and removed.
- Sign-in and other writes no longer fail, and report downloads are no longer
  missing from the history, when a proxy sends an `X-Forwarded-For` entry with a
  port. Rate limits, the audit log and the history read it as its IP address.
- The audit log no longer records connection account names, sign-in picture
  links and ids, or a credential in an evidence link in plain text. Rows
  already written do not change; see
  [Audit log](docs-site/docs/admin-guide/audit-log.md#account-names).
- A write no longer fails on an over-long `X-Request-ID` or `User-Agent`. An
  `X-Request-ID` that is not 1 to 64 printable ASCII characters is replaced.
- The example Prometheus rule `TrustedOSSAutoBackupNotSucceeding` could never
  fire: it matched an outcome that is not published. Copy
  `bomlens-portal-alerts.rules.yml` again if you use it.
- SBOMs whose subject is typed `firmware` or `device` (or another type the
  vulnerability scanner does not read) no longer fail the scan, and components
  of those types are now matched. Only the scanner's copy is changed. An
  upload that failed for this reason has to be uploaded again. Other current
  results, uploads included, can gain findings at their next rematch (with the
  BomLens engine, new scans too), which can change the gate result and send
  notifications. See [Upgrade](docs-site/docs/installation/upgrade.md#component-types-rematch).
- Components nested inside another component are now matched against
  vulnerabilities; they were listed with none. Current results, uploads
  included, can gain findings at their next rematch. See
  [Upgrade](docs-site/docs/installation/upgrade.md#component-types-rematch).
- SBOMs that name a distribution `almalinux`, `amzn`, `rhel`, `ol`, `mariner`
  or `sles` (and a few like them) had no vulnerability for any OS package. The
  names are now translated in the scanner's copy, SPDX JSON and Tag-Value
  included. Current results, uploads included, gain findings at their next
  rematch, which can change the gate result and send notifications.
- A scan failed as a whole on an SBOM of Red Hat or CentOS 10 (or with no
  version), and of Amazon Linux with no version, in CycloneDX and SPDX. Those
  OS packages are now left out and counted, and the rest is scanned. SPDX
  uploads are now counted like CycloneDX ones, so an incomplete-scan gate can
  see packages in them that were silently unmatched before.
- Distribution packages the scanner does not match are now left out of its
  copy, counted by kind on the overview and in the scan log, and read by the
  incomplete-scan gate: another distribution's purl namespace, another kind,
  a release under a different nested operating system, or a document whose
  operating system is missing or not supported by the scanner. Mixed documents
  no longer fail where the portal matches them.
  With `GATE_INCOMPLETE_SCAN_ENABLED=true` this can
  block uploads too. A rematch removes the findings of packages it leaves out.
- An upload over the component limit says so instead of calling the SBOM
  invalid. The `422` body carries `sbom_component_limit`.
- The deadline refresh after a large upload no longer takes minutes. For a
  project's first upload, 15,645 findings took over six minutes in it.
- The automatic vulnerability re-match reaches every scan it can match. Fifty
  scans without a stored SBOM, container scans included, used to fill every
  run, and so did scans whose re-match kept failing. Each scan now takes its
  turn. Uploaded SBOMs are matched again too, from the uploaded file, which is
  now removed with its scan. Archived projects are left out. `/admin/health`
  has a **CVE re-matching** row, which also reports scans whose SBOM file is
  gone, and `/metrics` a
  `bomlens_portal_rematch_scans` gauge. Expect more findings and notifications
  after the upgrade: see the upgrade guide. Migration 0143 adds two nullable
  columns to `scans`.
- The guides no longer say that container scans are re-matched. Scan an image
  again to find new CVEs.
- `GET /v1/projects/{id}/vex` ignored `release` and `scan_id` and returned the
  latest scan's document. It now exports that snapshot, as the SBOM export does,
  an unknown label is 404, and the VEX menu exports the release being viewed.
- A scan's SBOM signature, attestation and signature bundle can be downloaded
  after the scan. The files were removed when the scan finished, so the
  endpoints answered 404 for every signed scan. The portal now keeps them,
  with the public key, for each project's latest signed scan that has them,
  default branch first. The `X-Signed-Scan-*` headers, `VERIFY.md` and the SBOM downloads name that
  scan. Scans signed before the upgrade need a new scan.
- The attestation file is now the signed envelope, which
  `cosign verify-blob-attestation` accepts. It held the unsigned statement.
- A re-run that fails before its vulnerability stage no longer leaves its
  earlier findings counted in the open-findings metric, or in the package
  details of a finding row. A VEX import now resolves its scan with the latest
  succeeded scan, which also prefers the main-line scan and skips pinned
  older-commit scans, so a project that scanned main and then `feature/x`
  matches against main, as the VEX export does.
- `restore.sh` could not restore a backup taken on **/admin/backup**, and reported
  success after a restore that had failed part way.
- An anonymisation request approved while it was being cancelled was applied over
  the cancellation. Busy requests now answer 503 with `Retry-After`.
- A source scan that fell back to the default branch now records
  `metadata.ref_fallback`, as the guides said it did.
- The list of groups a policy change loosens is in a fixed order.

## [0.30.2] - 2026-12-25

### Upgrade notes

- **Replace some repository tokens after the upgrade.** The upgrade does not
  take back a token that was already exposed, including one written in the
  Git URL. See
  [v0.30.2](docs-site/docs/release-notes/v0.30.2.md#replace-tokens) for which
  projects are affected and how to find them.
- No database migration and no new setting. Upgrading from 0.30.1 needs only
  the new images. 0.30.2 contains everything in 0.30.1, so it also counts as
  the required stop before the next release.

### Security

- A project's build can no longer read the repository token from the source
  checkout. The checkout's remote is set to the plain repository URL before
  the scan's tools run, and a scan whose remote cannot be reset fails.
- A git fetch that times out no longer writes the repository token to the
  scan's error message, the worker log and the failure notification.
- The worker image takes the fixed `libexpat1` (CVE-2026-113351) and
  `http-cache-semantics` 4.3.0 (CVE-2026-93750).

### Changed

- A build that runs `git fetch` against its own private repository during a
  scan now fails, because the checkout no longer holds a login.

## [0.30.1] - 2026-12-18

### Upgrade notes

- **0.30.1 replaces 0.30.0 as the required stop.** The next release removes
  the verdict columns of the scan findings and is designed to stop while any
  project and package gate is neither moved nor finalized, or while a
  two-person request still names a scan finding. Upgrade to 0.30.1 and
  continue only when `python -m scripts.sca_verdict_cutover --check` prints
  `pairs_left: 0` and `approvals_left_finding_id: 0` and exits 0. See
  [Upgrade](docs-site/docs/installation/upgrade.md#sca-verdict-cutover-required).
- **One database migration, no data migration.** `0116` adds the finalize
  record per pair and the convergence time on the arming marker. It waits
  at most 10 seconds for its table lock; if it fails, run the upgrade again
  at a quieter moment.

### Added

- Finalize: `python -m scripts.sca_verdict_cutover --finalize` (with
  `--dry-run` for counts per reason, and `--project`) moves the verdicts,
  assignees, tickets and two-person requests of a pair the cutover refuses
  (uploads only, no or a stale default branch scan, no scan target, every
  target held, the findings workflow off, archived projects included)
  without a first resolution or a deadline. The next default branch scan
  judges it as usual. The armed beat finalizes a pair left in the same state
  for `SCA_VERDICT_FINALIZE_AFTER_DAYS` (Helm
  `env.scaVerdictFinalizeAfterDays`, 30 by default, `0` turns it off). Once
  every pair has moved, a new pair starts finalized while the beat is on and
  armed with the current findings workflow setting.
- Decided two-person requests on the old finding kind move to the finding
  with their decision, decider and note. `--check` reports
  `approvals_left_finding_id` and exits 1 while any is left.
- **/admin/health** counts finalized pairs by reason and warns while
  requests are left on scan findings.
- The approvals panel lists SCA and security check finding requests as one
  kind, with the check name, severity and target on each row.
- The DevSecOps findings view lists SCA and container findings with a
  source column and filter; a package row expands to installed and fixed
  versions, status and person's verdict, resolution and recurrence, the
  deadline label and a link to the Vulnerabilities tab.

### Fixed

- The first resolution's empty-scan and sudden-drop holds compare against
  the default branch scans within `SECURITY_CHECK_TARGET_RETIRE_DAYS`, so a
  project that fixed every vulnerability is no longer held forever, while a
  large scan followed by empty ones inside that window is still held.
- The status form in the findings drawer starts from the person's verdict on
  a moved package finding, which could otherwise be refused with 409.
- The commit-pinned scan action example names the 0.30.0 release commit.

## [0.30.0] - 2026-12-18

### Upgrade notes

- **0.30.0 is a required stop.** The next release removes the verdict
  columns of the scan findings and is designed to stop while any project
  and package gate (archived projects included) has not moved. Upgrade to
  0.30.0, let the move finish, and continue only when
  `python -m scripts.sca_verdict_cutover --check` prints `pairs_left: 0` and
  exits 0. Air-gapped installations bring the 0.30.0 bundle across first.
  See [Upgrade](docs-site/docs/installation/upgrade.md#sca-verdict-cutover).
- **Three database migrations, no data migration.** `0113` adds who started
  a scan (`scans.started_by_system`, `scan_schedules.last_edited_by_user_id`,
  and the requester pinned on portal scan records), `0114` attaches the
  trigger that refuses writes of moved columns on the scan findings of a
  moved pair, and `0115` adds the refusal record per pair and the arming
  marker. Each waits at most 10 seconds for its table lock; if one fails,
  run the upgrade again at a quieter moment.
- **The cutover beat is on by default, and waits for an operator.**
  `SCA_VERDICT_CUTOVER_ENABLED` (Helm `env.scaVerdictCutover`) defaults to
  `true`. The beat moves nothing until an operator arms it. Run the full
  preview, `docker-compose exec backend python -m scripts.sca_verdict_cutover --dry-run`,
  and read its counts (`verdicts_transferred`, `conflicts`,
  `first_resolution_fixed`, `fixed_reopened`, `gate_read_changes`,
  `gate_fixed_read_new`, and the per-unit lines); it arms nothing. Then
  arm with `--dry-run --arm --operator <name>`; the move starts at the next
  beat run, within 15 minutes. Set the variable to `false` and create the
  containers again to stop the beat, before or after arming.

### Added

- The beat `trustedoss.sca_verdict_cutover` (every 15 minutes at :07, :22,
  :37 and :52 on `worker-security-check`, 240 seconds per run and 60 per
  pair) moves the SCA and container verdicts of every pair that can move.
  A pair that runs out of its time four runs in a row fails the run and is
  listed under `time_budget_pairs`; move it with the script and
  `--pair-seconds 0`.
- Arming: a full `--dry-run --arm` with no failed, busy or overlong pair,
  run while the findings workflow is on, records when, who (`--operator`)
  and what it counted, with an audit entry. A preview without `--arm` arms
  nothing, and `--arm` with `--project` or without `--dry-run` is a usage
  error. The beat skips with `not_armed` until then.
- The daily consistency check `trustedoss.sca_verdict_consistency` (03:25
  UTC) notifies every active super admin when it finds a defect.
- **/admin/health** shows the cutover: pairs by state, whether the beat is
  armed, projects that need a default branch, pairs that keep running out of
  time and the last consistency check. A project's Overview and Settings ask
  for the default branch when a package gate cannot move. The metric
  `bomlens_portal_sca_verdict_time_budget_pairs{repeated}`.
- The Vulnerabilities tab shows a finding's lifecycle beside the person's
  verdict on a moved gate: resolution time, recurrence count and person's
  verdict in the list and the drawer, the status pinned to a past scan, and
  a label on a deadline a person set. The list and detail APIs add
  `verdict_status`, `resolved_at`, `reopened_count`, `verdict_cut_over` and,
  on the detail, `pinned_status`.
- On a moved pair whose baseline source is the portal's own scan, the
  findings list includes the portal's findings, and the detail lists the
  scans that saw each one.
- `upgrade-uat` arms and runs the cutover after upgrading a populated
  installation and reads a person's verdict back from the finding layer.

### Changed

- A pair moves only when its default branch scans are current, at least
  one names what it scanned, and not every unit is held for a sudden drop.
  Otherwise it stays with its own state: `stale_baseline_scan`,
  `upload_only`, `no_unit_target` or `units_held`. A refusal is recorded and
  the beat does not try the pair again until a scan of it finishes or the
  project changes.
- The reverse sync restores the persons' `fixed` verdicts the first
  resolution reopened, from its audit entries, and leaves past scan
  findings nobody changed since as they were.
- On a moved gate, the vulnerability list, drawer, CSV export and overdue
  census read the finding's deadline. The current list shows the automatic
  resolution only when the current scan is a default branch scan.
- Only rows that SARIF alone reported are secondary on a moved pair whose
  source is the portal's own scan, so transitions, exceptions, SLA pauses
  and hold release work on the portal's findings.
- A portal run pins who requested its scan. That person may not release or
  approve the release of its holds; a webhook scan's holds are a Team
  Admin's, a scheduled scan counts as requested by the schedule's last
  editor, and a run with nothing pinned stays a super admin's.
- The commit-pinned scan action example in the GitHub Actions guide and the
  action README names the 0.29.3 release commit.
- The weights of the backend integration test shards in CI follow measured
  run times.

### Fixed

- The findings list no longer answers `500` for a project with settings for
  both package gates.
- The account menu keeps keyboard focus when the shell renders again.
- The pull request gate counts criticals, EPSS and KEV findings in one
  statement, so a rematch, cutover or verdict write that commits during the
  gate can no longer pass a scan that fails before and after it. The pull
  request comment reads the gate and its tables from one snapshot, so the
  posted counts match the verdict.

## [0.29.3] - 2026-12-17

### Upgrade notes

- **Two database migrations.** Set `IMAGE_TAG=0.29.3` (or upgrade to chart
  0.29.3), pull the new images and let the migrations run.
  - `0111` adds the partial index `ix_vuln_findings_unlinked` on
    `vulnerability_findings (scan_id) WHERE security_finding_id IS NULL`. It
    is built inside the migration transaction, not concurrently, so writes
    to `vulnerability_findings` wait while it builds. The index holds only
    unlinked rows, so the wait is short; scans that finish during it save
    when it ends.
  - `0112` adds `security_findings.verdict_changed_at` (`TIMESTAMPTZ NOT NULL
    DEFAULT now()`). A column with a constant default does not rewrite the
    table.
- **Nothing moves on its own.** No project's SCA or container verdicts move
  to the findings layer during the upgrade, and no scheduled task moves
  them. The changes below that apply to "cut-over" pairs take effect only
  for a project and package gate an operator moves with
  `python -m scripts.sca_verdict_cutover`. Until then the portal reads and
  writes the same data as in 0.29.2.

### Added

- The `python -m scripts.sca_verdict_cutover` script, which moves the SCA and
  container verdicts of each project and package gate (a "pair") that has a
  scan of its default branch to the findings layer. Under the pair's
  judgment lock it moves a person's verdict, the assignment, the ticket and
  the first detection from the scan rows to the finding they belong to,
  writes an audit row per changed finding and a summary row, and moves every
  waiting two-person request to the finding (the most recent open request
  per finding is kept, the rest are rejected with a note and an audit row).
  It then gives the pair its first resolution from the current scan of each
  default branch verdict unit: what that scan shows is open (a person's
  `fixed` it still shows is reopened), what it no longer shows is resolved
  as `initial_calc` and left out of mean time to remediate. A unit whose
  current scan links nothing or would resolve past the drop thresholds is
  left alone and named in the summary. `--dry-run` runs the whole move and
  rolls it back, printing what a run would write per pair and per unit;
  `--check` changes nothing, lists the pairs not moved yet and why, and
  exits 1 while any is left; `--project` (repeatable) narrows either.
  Running it again leaves a moved pair as it is.
- The `python -m scripts.sca_verdict_reverse_sync` script, the way back. For
  the named projects (`--project`, repeatable, or `--all`, optionally
  `--check-type`) it writes each finding's verdict, assignment, ticket and
  committed date back to its scan rows, moves waiting requests back, undoes
  the default branch judgment and the first resolution, and marks the pair
  as not cut over, so a later cutover starts fresh. `--dry-run` previews,
  `--check` reports the pairs still cut over and the consistency counts, and
  `--operator NAME` records who ran it in the summary audit row.
- The `trustedoss.sca_verdict_consistency` task, a read-only check that
  counts consistency defects between the two verdict layers per pair
  (`unlinked_rows`, `identity_verdict_not_cut_over`, `open_conflicts`,
  `old_kind_pending_approvals`, `unjudged_scans`, `untargeted_rows`). It is
  meant to run daily; its schedule arrives with the automatic cutover in a
  later release, so run it by hand for now with
  `celery -A tasks.celery_app call trustedoss.sca_verdict_consistency`.
- `GET /v1/admin/sca-verdict-cutover` (super admin) shows the pairs by
  state, the projects that need their default branch set before they can
  move, and the last consistency check. `GET /v1/projects/{id}` gains
  `verdict_cutover`, per package gate the state and `needs_default_branch`.
- The metrics `bomlens_portal_sca_verdict_pairs{state}`,
  `bomlens_portal_sca_verdict_consistency_defects{check_type,kind}` and
  `bomlens_portal_sca_verdict_consistency_checked_timestamp_seconds`. See
  [Disk and system health](docs-site/docs/admin-guide/disk-and-health.md).

### Changed

- On a cut-over pair, a succeeded portal scan of the default branch resolves and reopens the pair's findings per verdict unit
  (gate, BomLens Portal, scan kind, target). A rematch that drops a finding
  records `advisory_withdrawn`; a rematch only resolves and opens, never
  reopens, keeps a person's `fixed` and holds a sharp drop. Scan saves of a
  cut-over pair no longer carry verdicts, and a person's `fixed` reads as
  open on scans other than the baseline.
- On a cut-over pair, a finding has one SLA: its due date comes from the SCA
  or container window counted in UTC days from `sla_started_at`, with
  exception pauses, and never later than its committed date. At the cutover
  the SCA overdue sweep keeps the findings whose old deadline had already
  passed and the finding sweep takes the rest, so each finding's alerts come
  from one sweep.
  The SCA sweep reads through the verdict accessor.
- The SCA `If-Match` token of a cut-over pair is `verdict_changed_at`, which
  only a person's verdict or ownership change, the cutover and the stage 2a
  assignment move. An open drawer's save no longer fails with `409` after an
  unrelated scan save or ticket check. Pairs not cut over keep their token.
- A scan whose save finds the pair's judgment lock busy runs its save step
  again, and after three attempts retries the scan task later instead of
  failing it.
- The SBOM ingest records the ref as sent, and its task restarts only a
  queued or running scan, so a scan cancelled while its save waits stays
  cancelled.
- The commit-pinned scan action example in the GitHub Actions guide and the
  action README names the 0.29.2 release commit.
- Backend integration tests in CI run in five shards instead of four.

### Security

- The worker image moves to Go 1.26.12 and the docker CLI 29.10.2 and picks
  up the `shadow` update from bookworm-security (CVE-2026-97044, 97047,
  97048, 97049, 97053 and CVE-2026-150246). The Go standard library CVEs on
  `cosign` are accepted in `.trivyignore` with a reach analysis and a
  180-day expiry until a cosign release built with a fixed Go exists.

### Fixed

- The account menu tests wait for the projects page before opening the
  menu, so they no longer hold rows that a re-render replaced.

## [0.29.2] - 2026-12-16

### Upgrade notes

- **No database migration.** Set `IMAGE_TAG=0.29.2` (or upgrade to chart
  0.29.2) and pull the new images.
- **Package identities are moved in the background.** The new beat task
  `trustedoss.sca_identity_backfill` runs every 15 minutes on the
  `security_check` queue (`worker-security-check`). After the upgrade it
  moves stored `sca` and `container` package findings to the new purl rule
  and links scan findings a save left unlinked. On a project and check with
  many package findings the first pass takes longer, once; later passes are
  two short reads. No step is needed; `python -m scripts.sca_identity_backfill
  --check` reports whether anything is left.
- **`VEX_IMPORT_MAX_STATEMENTS` defaults to 10000** (was 100000). A larger
  document answers `413`; raise the setting or split the document.

### Added

- The `trustedoss.sca_identity_backfill` task and the
  `python -m scripts.sca_identity_backfill [--check]` script, which runs the
  same work at once or, with `--check`, reports what is left and exits 1
  while anything is. See
  [Package identities after the upgrade](docs-site/docs/admin-guide/security-check-uploads.md#package-identity-backfill).

### Changed

- SARIF uploads and the portal's own scans read package purls with one rule:
  an rpm epoch stays in the version, and `/`, `@` and `%` inside a part are
  percent-encoded, so two different packages never share an identity. A
  package that an upload and a scan both report is one finding; when both
  findings already exist they are merged, keeping the upload's status,
  assignment, exceptions, approvals and history, and the change is recorded
  in the audit log with the reason `fingerprint_recompute`.
- The build gate, PR comments, SARIF output, SBOM and VEX exports, the
  release diff, trends, the action queue, metrics, ISO evidence, inventory
  impact, finding search, the remediation dry run and upgrade clusters read
  the SCA verdict through one accessor. There is no change in behaviour until
  a later release moves the verdicts to the findings layer.
- A VEX import shares the per-user finding change budget
  (`SECURITY_FINDING_MUTATION_RATE_LIMIT`) and answers `429` over it. It
  answers `503` with `Retry-After` while a scan of the project is being saved
  or when it holds the project's findings for more than 30 seconds, and `409`
  when the findings changed during the import; nothing is kept in either
  case. A statement whose status needs a two-person approval is skipped with
  `approval_required`. The audit entries of an import store each email
  address of the VEX author as a SHA-256 hash, and an `http(s)` document id
  loses its user name, token, query string and fragment.
- Changing an SCA or container finding's status (single or bulk) or its
  assignment, and refreshing its ticket status, waits for a scan of the same
  project and kind that is being saved, up to 10 seconds, and answers `503`
  with `Retry-After` if the save takes longer. The status and assignment
  changes share the per-user budget of the security finding changes
  (`SECURITY_FINDING_MUTATION_RATE_LIMIT`). A ticket changed while its status
  is being checked answers `409` and the answer is not recorded.
- Asking for and deciding a two-person approval of an SCA or container
  finding wait for a scan of the same project and kind that is being saved,
  as a status change does, and answer `503` with `Retry-After` if the save
  takes longer.
- The commit-pinned scan action example in the GitHub Actions guide and the
  action README names the 0.29.1 release commit.

### Fixed

- Changing an SCA finding's status, assignment or ticket, a bulk status
  change and a ticket status refresh now require the developer role on the
  finding's own project group. A viewer of that group who holds a higher
  role in another group is refused with `403`.
- Deciding a two-person approval now requires the team administrator role on
  the subject's own project group (or a group above it), read from the
  group's memberships rather than from the caller's sign-in claims.
- On the Vulnerabilities tab, the bulk bar, row selection, the assignment
  editor and the ticket refresh button are disabled, with an explanation,
  for a viewer of the project's group, as the status buttons already were.
- Posting a PR comment for a scan in a project the caller cannot use answers
  the same `404` as an unknown scan, and no longer names the project.
- A purl that holds a URL with a user name or token is stored without them,
  and the purls written to the audit log by the identity move are cleaned
  the same way.

## [0.29.1] - 2026-12-15

### Upgrade notes

- **Database migration 0110 is applied.** It is forward-only and prepares the
  security findings layer to hold the SCA and container verdicts:
  new nullable columns on `security_findings`, a nullable link from
  `vulnerability_findings` to `security_findings`, a cutover time on
  `security_check_judgment_states`, and constraint triggers that keep a link
  inside one project. The verdict columns and the cutover time are not
  written yet. The migration
  takes table locks on `security_findings`, `vulnerability_findings` and
  `scans` for its whole run, so writes to them (scans finishing, SARIF
  uploads) wait until it ends. It gives up after waiting 10 seconds for a
  lock; if that happens, stop the workers and run the upgrade again.
- **The SCA verdict layer is dormant.** From this release each scan save and
  each rematch also writes one `security_findings` row per package finding
  (check `sca` for source and SBOM scans, `container` for container scans)
  and links the snapshot row to it, so `security_findings` grows with the
  number of distinct package findings. Nothing reads these rows or links for
  a verdict yet: the Vulnerabilities tab, the build gate, the approvals and
  the APIs work as in 0.29.0, and rows only the portal's own scan has seen
  stay out of the DevSecOps Findings view, deadlines, holds and alerts. The
  verdicts move to this layer in a later release (the cutover), whose notes
  will say what changes. When a scan save cannot take a project's judgment
  lock in time, the new `tasks.sca_identity_link` task on the default queue
  links the rows afterwards and retries on its own.

### Added

- `GET /v1/projects` filters `gate=blocked`, `kev_due` and `stale`, applied on the server before paging, so the dashboard's attention counts open exactly the projects they count.
- `GET /v1/projects/{project_id}/vulnerabilities` and its CSV export take
  `segment` (`fix_available`, `no_fix`, `kev`, `critical_high`) and
  `kev_due`, applied on the server before paging, and the list returns
  `segment_counts`, the rows each segment keeps with the other filters as
  given. The Overview KEV deadline count and the dashboard KEV trend open the
  rows they count.
- Groundwork for moving SCA and container verdicts into the findings layer,
  unused until the cutover: an accessor that reads and writes a package
  finding's verdict in one place under the project's judgment lock, and a
  guard test that lists every place that reads or writes a verdict column.

### Changed

- `GET /v1/dashboard/action-queue` returns exact counts next to its ten-row previews (`gate_blocked_count`, `stale_project_count`), and `kev_sla` now counts projects (`project_count`, `overdue`, `due_soon`) instead of findings. Clients that read `kev_sla` as finding counts need updating.
- The screens no longer use number cards. The dashboard is a grid of summary
  boxes whose count rows open the exact filtered list; the project page shows
  the build gate, risk score and approvals waiting on one header line and
  moves the governance figures to the Overview tab; the DevSecOps, evidence,
  admin health, group activity, release compare, build gate and VEX import
  counts sit on filter chips, box heads and labelled counters. Severity and
  licence distributions are drawn as one segmented bar with a legend, and
  every summary box names the source of its numbers and any known limit.
- Severity and licence class labels carry a shape next to the word and colour
  (Critical a diamond, High a triangle, Medium a circle, Low a square, Info an
  open circle), so colour is never the only signal.
- The list screens (Projects, Scans, Users, Approvals, and the
  Vulnerabilities, Components and Compliance tabs) share one filter bar:
  labelled dropdowns, a View menu for row density and columns, the filters in
  force as removable chips, a fixed header row and paging under the table.
- Notices are drawn as one banner pattern, and notices of one kind (scan gaps,
  maintenance, CI setup warnings) are merged into one banner. Settings and
  Remediation tabs use the full width with one section layout.
- The UI wording is settled: approve and reject for second-person approvals,
  exception for a per-component licence waiver, buttons named after their
  action, errors starting with "Could not", and filtered empty states that
  say to change the filters. The DevSecOps screens, notifications, backend
  messages and API descriptions call the team role Team Admin (KO 팀 관리자),
  as the rest of the product does; the role value `group_admin` is unchanged.
- The active sidebar item uses a neutral fill instead of a navy bar, SLA
  states and the Components table's severity and policy labels are quieter,
  and a part-done Getting started checklist starts folded so the dashboard
  summary stays at the top.
- The commit-pinned scan action example in the GitHub Actions guide and the
  action README names the 0.29.0 release commit.

### Fixed

- Counts of one no longer read as plurals ("1 release labels").
- Wide tables scroll sideways inside their frame on narrow screens instead of
  cutting off their right-hand columns.
- A button leaving the disabled state no longer shows a low-contrast label
  for a moment.
- The level 1 colour of the project maturity line drew nothing.
- The in-app notification channel said the inbox was below; it is above.

## [0.29.0] - 2026-12-15

### Upgrade notes

- **Database migration 0109 is applied.** It is forward-only and adds two
  columns to `security_findings`, the day an exception paused a finding's
  remediation clock (`sla_paused_on`, nullable) and the days earlier pauses
  took (`sla_paused_days`, default 0, not negative). Adding them does not
  rewrite the table, and nothing writes them until
  `SECURITY_FINDING_STATES_ENABLED` is supported.
- **Database migration 0108 is applied.** It is forward-only and adds a check
  constraint (a finding exception ends after the UTC day it was asked for)
  and a partial unique index (one requested or approved exception per
  finding) to `finding_exceptions`, which nothing writes until
  `SECURITY_FINDING_STATES_ENABLED` is supported.
- **Database migration 0107 is applied.** It is forward-only and only adds
  nullable columns and check constraints: the baseline source setting of the
  `sca` and `container` checks on `project_security_check_settings` (the
  source, who decided it, and the reason), and `source_switched_at` on
  `security_findings`. The `reason` column of
  `project_security_check_settings` becomes nullable; a not applicable
  declaration still needs one.
- **Database migration 0106 is applied.** It is forward-only and adds one
  check constraint to `transition_approvals`: what a request may ask for
  depends on what it names (a finding status for a finding, `fixed` for a
  hold, `approved` for an exception). Existing rows all name SCA findings and
  pass.
- **Database migration 0105 is applied.** It is forward-only. It adds state
  columns to `security_findings`, five empty tables for the upcoming findings
  workflow (verdict units, judgment states, per-unit observations, holds and
  exceptions), and lets a two-person approval name a security finding, a hold
  or an exception instead of an SCA finding. Existing rows keep their values
  and nothing writes the new columns yet. While it checks the new
  constraints, the migration holds an exclusive lock on `security_findings`
  for a time proportional to the table's size, so scans that write findings
  wait until it finishes. To go back, restore
  the backup taken before the upgrade.
- **`SECURITY_FINDING_STATES_ENABLED` is now on by default**, and the
  findings workflow is supported. After the upgrade, a task every fifteen
  minutes gives the findings already recorded their first state, one project
  and check at a time (`python -m scripts.security_finding_initial_calc` does
  it at once); from then on each upload updates finding states, holds and
  exceptions, the daily tasks retire idle scan targets, end expired
  exceptions and send hold alerts, and the DevSecOps tab offers the Findings
  view. To keep uploads and coverage only, set
  `SECURITY_FINDING_STATES_ENABLED=false` in `.env` for Docker Compose (an
  empty value also counts as off) or `env.securityFindingStates=false` for
  Helm before upgrading; any value other than `true`, `1`, `yes` or `on`
  turns it off. On the first start: findings the portal cannot prove gone
  wait in `initial_calc` holds; the daily retire task (02:50 UTC) may retire
  on day one every scan target without a baseline run for 90 days and hold
  its findings; the 03:10 UTC alerts name the open holds per project and
  check; Group Admins get a notice where the portal's own scan becomes the
  baseline of `sca` or `container`; and a project and check with very many
  findings delays the uploads of that check during its first calculation.
  Run `python -m scripts.security_finding_initial_calc` in a maintenance
  window to finish early. Turning it off and on again later is not supported
  cleanly: uploads received while off are not judged, and the first baseline
  run after re-enabling compares with the old current run and may resolve
  many findings at once or open drop holds. See the security check uploads
  admin guide.

### Added

- Remediation deadlines for security check findings, behind
  `SECURITY_FINDING_STATES_ENABLED`. Each finding with a status gets `due_on`
  from its SLA start and a window per check and severity,
  `SECURITY_FINDING_SLA_DAYS_<CHECK>_<SEVERITY>`, falling back to 7, 7, 14
  and 30 days for secret detection and to `VULN_SLA_DAYS_<SEVERITY>` for the
  other checks. An approved exception with `pauses_sla` stops the clock and
  the deadline moves by the days it was paused. The findings list takes
  `sla=overdue|due_soon|paused|none` (with `due_within_days`) and every
  finding carries `overdue` and `sla_paused_days`. An hourly task keeps the
  deadlines current, and a daily sweep at 03:05 UTC sends one in-app
  notification per project when open findings cross their deadline. A
  finding whose line-number fingerprint changed because code moved keeps the
  SLA start of the finding it replaces, which is recorded as superseded.
- A baseline source setting for the `sca` and `container` checks, where the
  portal's own scan and SARIF uploads can report the same CVE.
  `GET`/`PUT /v1/projects/{project_id}/security-checks/{check_type}/baseline-source`
  reads it (Viewer) and pins `sarif_upload` or `self_scan`, or goes back to
  the default rule with `null` (Group Admin, reason required, audited).
  Behind `SECURITY_FINDING_STATES_ENABLED`, a switch to SARIF brings its
  findings into the workflow with the SLA starting at the switch, and the
  findings list leaves out the secondary source unless `include_secondary` is
  `true`; each finding says whether it is secondary. Once a check is judged,
  the source in effect is recorded and only a Group Admin changes it; later
  scans, SBOM uploads or deleted scans no longer move it. `self_scan` needs a
  portal scan of the check (422 otherwise). The Group Admins get an in-app
  notification of each change, and also when the first judgment records the
  portal's own scan and so makes the uploads secondary. Changes are limited per person by the new
  `SECURITY_FINDING_MUTATION_RATE_LIMIT` (default `30/minute`).
- A read API for security check findings, behind
  `SECURITY_FINDING_STATES_ENABLED` (404 while it is off):
  `GET /v1/projects/{project_id}/findings` lists a project's findings with
  filters for check, status, severity, assignee, fingerprint basis, PR-only,
  ref and holds, in keyset pages; `GET .../findings/{finding_id}` adds the
  runs that reported a finding and its state in each scan target; and
  `GET .../security-checks/runs/{run_id}/finding-changes` compares a run with
  the previous run of its scan target and ref. The list names the checks that
  have uploads but no baseline upload key. A secret finding shows its rule,
  location and commit only. Viewer role or higher; the project is hidden
  (404) before any other answer.
- Changing security check findings, behind the same setting:
  `PATCH .../findings/{finding_id}/status`, `POST .../findings:bulk-transition`
  (up to 200 findings, or every secret finding of one rule and location on a
  ref), `PATCH .../findings/{finding_id}/assignment` and
  `POST .../findings/{finding_id}/ticket-status/refresh`. The status workflow
  is the SCA one, except that no check allows `suppressed` and a secret is
  `fixed` only with a confirmed revocation. A status the gate policy lists for
  two-person approval opens a request (202), and approving it applies the
  change. Every change writes one audit entry per finding. Developer role or
  higher; `SECURITY_FINDING_MUTATION_RATE_LIMIT` (default `30/minute`) limits
  each user.
- Deciding held resolutions and retiring scan targets, behind the same
  setting: `GET .../security-checks/{check_type}/holds` lists a check's holds
  (Viewer), and `POST .../holds:release`, `POST .../holds:dismiss` and
  `POST .../targets/retire` (Group Admin) release holds (the resolutions are
  recorded at the time of the run that made the hold), dismiss them (the
  findings stay open), or retire scan targets without resolving anything. The
  person who designated or made the baseline upload key behind a hold may not
  release it; when the designator is no longer known, only a super admin who
  did not make the key may. A finding with its own waiting status request
  stays in the hold. With `fixed` in the gate policy's two-person statuses,
  a release is asked for and approved on `/v1/transition-approvals`, and
  approving it now applies it instead of answering 501.
- Findings of an SCA or container check whose baseline source is the
  portal's own scan are the secondary source and keep their state: changing
  their status, asking for or approving a two-person change, and releasing
  their holds answer 409 (`security-finding-secondary-source`); a batch
  reports it per finding.
- Exceptions for security check findings, behind the same setting: one
  finding, a rule in a project, a path pattern in a project, or a rule in a
  group and the groups below it, each with a reason, a decision kind, an
  expiry date and an optional SLA pause
  (`/v1/projects/{project_id}/finding-exceptions`,
  `/v1/groups/{group_id}/finding-exceptions`). Asking opens a two-person
  approval request; approving records the exception on every finding it
  covers, and uploads record it on findings that appear later. The finding's
  own status is not changed: it reads as `suppressed` in `effective_status`
  while covered. A scope wider than one finding is asked for by a Group
  Admin. The expiry date is at most `SECURITY_FINDING_EXCEPTION_MAX_DAYS`
  (new, default 180) days ahead; a daily task ends exceptions past their
  date and notifies the requester, the approver and the Group Admins. Either
  a Group Admin or the requester can revoke one. Finding lists gain an
  `excepted` filter and `effective_status`, `exception_expires_on` and
  `sla_paused` fields. An exception of one finding of an SCA or container check whose
  uploads are the secondary source is refused (409); wider exceptions record
  nothing on those findings.

- Screens for finding exceptions: a developer asks for an exception of one
  finding from its drawer, a Group Admin also for its rule or a path pattern
  (checked as it is typed) and for a group rule on the group page, optionally
  naming a Group Admin to decide and choosing whether the SLA pauses. An
  exceptions panel and drawer show the status, the last day, the SLA pause,
  inherited group rules and the findings covered, and revoke with a reason;
  the findings list gains an excepted filter and badge. Approvals lists and
  decides security finding, hold and exception requests with a note
  (required to reject an exception) and names each refusal.
  `GateSummary.baseline_units` gains `unit_id` and `unit_retired_at`, and the
  status view retires a scan target that has neither findings nor holds.

### Changed

- A release request on a hold that closes without a decision (a baseline run
  reports its findings again, retention, or a direct release or dismissal) is
  now closed as rejected with a note, instead of staying pending with no way
  to approve it. Retention also closes open holds that have nothing left to
  hold.

- Asking for a two-person approval of an SCA finding now needs the Developer
  role in the finding's group; the Developer role in another group no longer
  lets a viewer of this one ask (403). `POST /v1/transition-approvals` and
  its decisions are limited per user by `SECURITY_FINDING_MUTATION_RATE_LIMIT`,
  and the SCA ticket check shares its `TICKET_STATUS_REFRESH_RATE_LIMIT` budget
  with the security finding one. The tracker call no longer blocks the
  server's event loop.
- Two-person approvals: a request now follows its finding's project. When a
  project moves to another group, its waiting requests move to that group's
  queue and its administrators decide them, and the group the API reports on
  a request is the project's current one. Each request in
  `/v1/transition-approvals` carries `subject_kind` (`sca_finding` today) and
  the ids of the other subjects (null), and the requester hears that they may
  not decide their own request before anything about its state. A
  justification or decision note longer than 4000 characters is refused with
  422, and two decisions sent at once leave exactly one answer. Requests on
  security findings, holds and exceptions are accepted only once
  `SECURITY_FINDING_STATES_ENABLED` is supported; until then they answer 404
  and the queue lists SCA requests only.
- Finding statuses now carry one Korean label on every screen and in the
  Korean guides: `not_affected` is 영향 없음 (no longer 해당 없음, which the
  DevSecOps screens use for a check that does not apply), `fixed` is 수정됨
  and `suppressed` is 억제됨 in the policy editor too. The approval queue
  shows the requested status by its translated name instead of the stored
  value, and a contract test holds every namespace that labels finding
  statuses to the stored enum and to the same wording.
- Security check retention keeps what the upcoming findings workflow will
  rely on. A finding with a status is removed only once it is closed and has
  been resolved for `SECURITY_FINDING_RESOLVED_RETENTION_DAYS` (new, default
  730, 365 to 3650); a finding that an exception or a two-person approval
  names, that an exception covers or that waits in a hold is kept whatever its
  age. The record of a run a hold was made from, or that a verdict unit names
  as its current or previous current run, is kept as well; its results and
  cleaned copy follow the result retention unless the hold is still open. A
  stored retirement of a unit decides whether its runs are still protected.
- With `SECURITY_FINDING_STATES_ENABLED` on (still unsupported), processing a
  security check run now keeps the findings workflow up to date in the same
  transaction: verdict units and per-unit observations, finding states
  (opened, fixed, reopened, a person's closed status kept), holds for a
  rule missing from the listing, a changed tool version and a sharp drop,
  and one audit row per change with the scan target redacted. Secrets open in
  any completed run and are never resolved automatically, and SCA or
  container uploads to a gate the portal scans itself get no state. Only a
  run that becomes its scan target's current baseline run moves the baseline
  observation columns. The drop hold limits are
  `SECURITY_CHECK_DROP_HOLD_MIN` (new, default 20) and
  `SECURITY_CHECK_DROP_HOLD_RATIO` (new, default 0.5); both defaults are
  estimates. A daily task retires a scan target without a baseline run for
  `SECURITY_CHECK_TARGET_RETIRE_DAYS` and holds the findings only it still
  showed, and the daily security check alerts tell Group Admins about the
  open holds of each project and gate in one alert, again every seven days
  while any stays open. With the
  flag off, processing is unchanged and both do nothing.
- With `SECURITY_FINDING_STATES_ENABLED` on (still unsupported), a task every
  fifteen minutes gives findings recorded before the flag their first state,
  one project and gate at a time, and then hands the pair to processing. A
  pass starts no new pair after four minutes; the rest wait for the next. A
  finding the current baseline run still shows opens, with its SLA starting
  no earlier than this calculation. One no current run shows is fixed only
  when the run that last showed it still exists, its scan target is still
  active and the next run's rule listing confirms the absence; otherwise it
  stays open and waits in a hold for a person. Secrets open, and the baseline
  observation columns are recomputed from the runs that became current. Each
  change gets one audit row, and running it again changes nothing.
  `python -m scripts.security_finding_initial_calc` runs the same calculation
  at once.
- The commit-pinned scan action example in the GitHub Actions guide and the
  action README names the 0.28.0 release commit.

## [0.28.0] - 2026-12-12

### Added

- Three read endpoints for the company-wide DevSecOps view, for the screens
  that follow. `GET /v1/dashboard/devsecops` returns the six check states of
  every visible project grouped by team, the maturity distribution with level
  3 split by whether a required check was declared not applicable, recent
  failures and an ISO/IEC 18974 summary, and reports what its matrix leaves
  out. `GET /v1/dashboard/evidence/iso-18974` and
  `GET /v1/projects/{project_id}/evidence/iso-18974` show, for each 18974
  item, whether the portal keeps records for it, from a catalog that follows
  the Trusted OSS requirements matrix. Every evidence response says it is not
  a certification.
- The **DevSecOps** page (`/devsecops`, in the sidebar under Projects) shows
  the six check states of every visible project by team, with an icon and a
  label in each cell, the maturity distribution, recent failures over 7 or 30
  days and the ISO/IEC 18974 summary, and says when the matrix is cut short.
  `/devsecops/evidence` lists each 18974 item across the organization, and a
  project's DevSecOps tab gains an Evidence view. Both say they are not a
  certification, and list secret detection apart from the checks beyond the
  standard.
- The demo seed (`seed_demo`) gives the five demo projects security check
  history made from recorded tool output, sent through the upload and
  processing code and dated back so the static demo's DevSecOps tab, matrix
  and evidence view show every state: maturity levels 1 to 3, a level 3
  project with checks declared not applicable, a stale check, a failed run,
  checks that never ran and runs from a designated evidence key. The seed
  skips this part, and says so, when the upload storage is not writable.
  `seed_e2e_user --with-security-checks` does the same for the UI gates'
  projects, and `/devsecops` and `/devsecops/evidence` join the visual
  baseline set.

### Changed

- The tagline is now "Open-source SCA and security posture: dependencies,
  pipeline results, and evidence in one place", and the README and the docs
  introduction describe BomLens Portal as the self-hosted SCA and DevSecOps
  posture portal of the BomLens project. The Korean docs homepage takes its
  description from a translation instead of the English tagline.
- The commit-pinned scan action example in the GitHub Actions guide and the
  action README names the 0.27.1 release commit.

## [0.27.1] - 2026-12-12

### Added

- Korean text is set in Pretendard 1.3.9 instead of the operating system's
  face, so Korean screens look the same on every platform. The font is served
  from the portal's own origin as a dynamic subset, so the browser fetches only
  the character ranges a screen shows and air-gapped installs need nothing
  extra. Its OFL-1.1 notice is in `THIRD_PARTY_NOTICES.md`, and the CSS budget
  is raised to 76 KB.

### Changed

- The neutral colours in both themes now match BomLens: a white page in light
  (`#fafafa` before) and a neutral near-black in dark (canvas and card
  `#0d1117`, popover and global bar `#151b23`). The accent, the primary
  button, control outlines, the destructive red and the severity colours are
  unchanged. The shared values are checked against a pinned copy of BomLens's
  token file.
- The commit-pinned scan action example in the GitHub Actions guide and the
  action README names the 0.27.0 release commit.

## [0.27.0] - 2026-12-12

### Upgrade notes

- **The project is now BomLens Portal, at `bomlens/bomlens-portal`.** Images
  are published as `ghcr.io/bomlens/bomlens-portal-{backend,backend-worker,frontend}`.
  `scripts/upgrade.sh` rewrites `IMAGE_REGISTRY=ghcr.io/trustedoss` in `.env`
  to `ghcr.io/bomlens`. Any other registry is kept, and the script stops before
  the backup and the pull when the three new image names are not there. The
  rename guide lists every address and name that changed.
- **Database migrations 0103 and 0104 are applied.** They are forward-only. To
  go back, restore the backup taken before the upgrade.
- **Prometheus series are renamed** from `trusca_*` to `bomlens_portal_*`.
  Replace alert rules and dashboards before you rely on them again; rules that
  name the old series stop firing without an error.

### Changed

- The repository moved from `trustedoss/trusca` to `bomlens/bomlens-portal`
  (GitHub redirects the old address) and the documentation site to
  <https://bomlens.github.io/bomlens-portal/>. Images are published as
  `ghcr.io/bomlens/bomlens-portal-{backend,backend-worker,frontend}`, and the
  compose file, `.env.example` and the chart default to them. The GitHub
  Action is `uses: bomlens/bomlens-portal/actions/scan@<tag>` and the GitLab
  template is included from `raw.githubusercontent.com/bomlens/bomlens-portal`.
  Images of 0.26.0 and earlier stay at the old path and are verified against
  the old repository; the release verification guide shows how.
- `scripts/upgrade.sh` rewrites the old default `IMAGE_REGISTRY=ghcr.io/trustedoss`
  in `.env` to `ghcr.io/bomlens` before the backup. Any other value, such as a
  private mirror, is kept, and the script checks that the three new image names
  exist there under the target tag; if they do not, it stops before the backup
  and the pull. `UPGRADE_SKIP_REGISTRY_CHECK=true` skips that check.
- What the product produces names it BomLens Portal. Check any rule or script
  that compares these values:
  - SBOMs and VEX documents name the tool `BomLens Portal` (vendor `BomLens`),
    SPDX creators and annotators read `Tool: bomlens-portal-<version>`, and our
    CycloneDX properties move from `trusca:*` to `bomlens-portal:*` (for
    example `bomlens-portal:policy:category`, `bomlens-portal:scope_filter`).
    The conformance checks read both namespaces, so SBOMs from earlier releases
    keep their results.
  - The gate SARIF names the tool `BomLens Portal` and the fingerprint key
    `bomlensPortalFindingId` (was `TRUSCA` and `truscaFindingId`). GitHub code
    scanning shows it as a new tool and leaves the old alerts open. After the
    first upload from the new release, delete the old analysis: on the code
    scanning Tool status page select `TRUSCA` and delete its configuration, or
    list the analyses with `GET /repos/{owner}/{repo}/code-scanning/analyses?tool_name=TRUSCA`
    and remove each with `DELETE /repos/{owner}/{repo}/code-scanning/analyses/{analysis_id}`
    (the last one needs `confirm_delete`).
  - The ticket webhook payload and the audit log export send
    `"source": "bomlens-portal"` (was `"trusca"`). Outbound requests use the
    User-Agent `BomLens-Portal/<component>`; allow-lists keyed on the old
    `TRUSCA/epss-sync` or `TrustedOSS-Portal/0.1` value need the new one.
  - Notification subjects, the PR comment heading, remediation pull request
    titles and commit messages, the PDF report's default brand text, the Excel
    report author and the MFA issuer shown by new authenticator entries say
    BomLens Portal. Mail filters on the old subject prefix need updating;
    existing authenticator entries keep working.
  - File names: the personal data export is
    `bomlens-portal-export-<user id>.json`, the release SBOM
    `bomlens-portal-<version>.cdx.json`, the offline bundle
    `bomlens-portal-offline-bundle-<tag>.tar`, and the Postman collection
    `bomlens-portal.postman_collection.json`.
  - The Python SDK package is `bomlens_portal_client`. The wheel keeps a
    `trusca_client` alias that warns on import; it will be removed in a later
    release.
- The README, the documentation site and the bug report form link to the static
  demo at <https://bomlens.github.io/bomlens-portal/demo/> instead of the hosted live
  demo, and no longer list its sign-in accounts. The read-only demo guide now
  covers both the static demo and running a read-only instance yourself.
- The hosted demo was shut down. Its deploy, host maintenance and health canary
  workflows, the cloud-init file and the deploy scripts are removed; the demo
  reset systemd units moved to `deploy/systemd/`. The weekly DAST baseline now
  scans a production compose stack it starts on the runner from the latest
  release images instead of a hosted target.
- Operational names drop the old project name. Prometheus series are now
  `bomlens_portal_*` (was `trusca_*`). Alert rules copied from the old
  `trusca-alerts.rules.yml` stop firing without any error, because the series
  they name no longer exist: replace them with `bomlens-portal-alerts.rules.yml`
  and update dashboards. The new file adds `TrustedOSSMetricsAbsent`, which
  fires when `bomlens_portal_build_info` has been missing for 10 minutes.
  Engine and scan sidecar containers are labelled `bomlens_portal.*`, the audit
  scrub setting is `bomlens_portal.audit_scrub` (migration 0103), service
  accounts move to `svc.bomlens-portal.internal` (migration 0104), and the
  private registry directory is mounted at `/etc/bomlens-portal/registry`.

### Deprecated

- `TRUSCA_INSTANCE_ID` is read when `BOMLENS_PORTAL_INSTANCE_ID` is unset, with a
  warning, for this release only. The same holds for the `/etc/trusca/registry`
  path in `MVN_ARGS`, `NPM_CONFIG_USERCONFIG` and `PIP_CONFIG_FILE`, and the
  reaper still removes engine containers labelled `trusca.instance`.
- The default SLSA provenance `builder.id` is now
  `https://github.com/bomlens/bomlens-portal/worker` and the `buildType`
  `https://github.com/bomlens/bomlens-portal/buildtypes/source-scan@v1`. SBOMs
  signed earlier keep the `trustedoss/trusca` values, and an `.env` that already
  sets `SLSA_BUILDER_ID` keeps its value. Verifier policies that pin either value
  should accept both until older SBOMs are no longer needed; the SBOM signature
  verification guide has an example.
- Browser tabs post sign-in and sign-out on both the new and the 0.26 channel
  names for this release, so tabs still on the old bundle sign out too.

### Fixed

- Vulnerability CVSS scores and vectors are now stored from the scanner's CVSS v3
  ratings, so the CVSS column, `sort=cvss`, exports and reports show them; rows
  stored earlier fill in on the next scan or rematch, and a stored score is not
  replaced by later scans.
- Downloading the log of a finished scan answered 404, because the scan removed
  its workspace and the log with it. The log now stays until the workspace
  cleaner removes the scan's directory: with the defaults, at least 15 and at
  most about 45 minutes after the scan ends (`WORKSPACE_ORPHAN_MAX_AGE_SECONDS`,
  default `900`, with a cleaner run every 30 minutes). A scan that fails before
  any tool writes a line records the failure reason in its log.

## [0.26.0] - 2026-12-11

### Upgrade notes

- **No database migration and no new setting.** Check out `v0.26.0`, set
  `IMAGE_TAG=0.26.0` and run `scripts/upgrade.sh` as usual.
- **To scope the GitLab API keys to the upload jobs, move the template include
  to `v0.26.0` first.** Templates from 0.25.0 or earlier declare no
  environment, so a scoped key never reaches their jobs. Unscoped variables
  keep working with either template.

### Added

- A static demo: a read-only tour of the web app with screens captured from a
  seeded instance and real scan data from three open source projects. It is
  built with each release and published at
  <https://trustedoss.github.io/trusca/demo/>.

### Changed

- The GitLab CI template jobs declare the `trusca-upload` and `trusca-baseline`
  environments (`action: access`), so the API key variables can be limited to
  these jobs with an environment scope. Unscoped variables work as before. See
  the SARIF upload and GitLab CI guides.
- Releases no longer deploy the hosted live demo.

### Fixed

- Opening an obligation from a project's obligation list could return 404.
- Downloading the log on the scan detail page failed.
- With the app served under a sub-path, the project link on the approvals
  page, the dashboard chart links and the link to the SBOM signature
  verification guide led to the wrong address.
- Accessibility: the scan log and the NOTICE text can be scrolled with the
  keyboard, and the tabs on the scan queue and search pages, the gate result
  card and the SBOM conformance panel have valid structure for screen readers.
  The license conflict note has enough contrast.

### Security

- Worker image OS packages updated for published advisories (`util-linux`,
  `glibc`).

## [0.25.0] - 2026-12-09

### Upgrade notes

- **Do not upgrade while a backup or restore is running.** The containers are
  stopped and created again, which cuts the task off.
- **Database migrations 0098 to 0102 are applied.** They are forward-only. To go
  back, restore the backup taken before the upgrade; see the upgrade guide.
- **A new service, `worker-security-check`, and a new volume
  (`security-checks-data`) are created.** The worker uses up to 3 GiB of memory
  (`WORKER_SECURITY_CHECK_MEMORY_LIMIT`) and now runs backup and restore. No new
  `.env` setting is required.
- **Helm adds a Deployment and a 10 GiB claim** mounted by the backend and the
  new worker, with the access mode and storage class of the workspace volume
  unless you set `securityChecks.persistence`. With
  `workspace.persistence.existingClaim`, set
  `securityChecks.persistence.storageClassName` yourself. Do not upgrade with
  `--reuse-values`, which leaves out the new values; use
  `--reset-then-reuse-values` or pass your values file.
- **Helm on ingress-nginx gets four more Ingresses**, one per large upload path,
  with limits under `ingress.uploads`. If you raised `proxy-body-size` for one of
  those uploads, set the matching `bodySize`. ingress-nginx then matches every
  path of the host as a regular expression. With the F5 NGINX Ingress
  Controller, set `ingress.uploads.enabled=false` (not tested with it).
- **Copy the CI templates again.** If you include the GitLab template by URL or
  use the GitHub Action, move the ref to `v0.25.0`. For an advisory
  (non-blocking) gate, set `TRUSTEDOSS_FAIL_ON_GATE=false` (`fail-on-gate:
  false` for the Action). The GitLab CI and Jenkins steps no longer read
  `.curlrc`.
- **Beat and the engine worker now use a database pool of 1 + 1**, whatever
  `DB_SYNC_POOL_SIZE` / `env.dbPool.syncSize` is set to. The connection budget
  had left out the engine worker, and the Helm defaults reached 101 of
  PostgreSQL's 100 connections; they now reach 93. PostgreSQL settings are
  unchanged.
- **Without `scripts/upgrade.sh` (Helm, or `docker-compose` by hand), run
  `python -m scripts.backfill_self_scan_runs` in the backend once** to record
  the latest earlier scans on the DevSecOps tab.

### Added

- SARIF 2.1.0 upload API for the results of six security checks (secret
  detection, SAST, SCA, container, IaC and DAST). See the guides "Security check
  uploads" and "SARIF upload API".
- DevSecOps tab on each project: the state of each check, a maturity level, run
  history, CI setup, baseline upload keys and "not applicable" declarations.
- Read API for security check runs, rule counts, cleaned documents and upload
  keys.
- Successful source, SBOM and container scans are recorded as security check
  runs.
- CI templates with an optional step that uploads SARIF results (GitHub Actions,
  GitLab CI, Jenkins), and a guide, "Upload security check results".
- Retention of security check data (`SECURITY_CHECK_*_RETENTION_DAYS`) and
  in-app warnings to Group Admins about baseline upload keys and scan targets.
- Guide steps for creating the first administrator on a Helm install.

### Changed

- Backup and restore run on `worker-security-check`. Backups, including
  `scripts/backup.sh`, contain the cleaned copies of uploaded documents, not
  uploads still waiting to be processed.
- The GitLab CI and Jenkins scan steps give `curl` the API key on stdin and run
  it with `-q`, so they no longer read `.curlrc`. Set a proxy or CA with
  environment variables such as `HTTPS_PROXY` and `CURL_CA_BUNDLE`.
- `TRUSTEDOSS_FAIL_ON_GATE` (GitLab CI, Jenkins) and `fail-on-gate` (GitHub
  Action): only `false`, in any letter case, is advisory. Any other value,
  including an empty one, enforces the gate. An advisory run says that it
  continues with a failed gate.
- Jenkins template and GitHub Action: a `gate` value other than `pass` or
  `fail` fails the run, as in the GitLab CI template.

### Fixed

- Restoring a backup from the administrator screen always failed with 422.
- With Helm on ingress-nginx, large uploads (backup, SBOM, source archive)
  failed with 413 at the controller's default limit.
- With Helm, the engine worker tried to download the Trivy database on start and
  logged a failure after several minutes.
- Jenkins template: the `sh` steps run on agents whose `sh` is dash.
- GitLab CI template: the job reads the verdict and the reason from its own
  shell variables and writes a new `trustedoss.env` on each run.

### Security

- The upload APIs (backup restore, SBOM ingest, source archive, VEX import) check
  permission before they read the request body.

## [0.24.0] - 2026-12-08

### Upgrade notes

- **Check out the new release before you run `scripts/upgrade.sh`.** The wrapper
  in 0.23.1 and earlier stops at `docker-compose up -d` with
  `KeyError: 'ContainerConfig'` under docker-compose 1.29 and Docker Engine 26
  or later, leaving part of the stack on the old version. The new one removes the
  containers and creates them again, so PostgreSQL and Redis restart too. Named
  volumes are kept. A single-role `.env` also gets `DATABASE_URL_APP`: under
  docker-compose 1.29 the containers otherwise received the text
  `$DATABASE_URL`, and a fresh install never became healthy. Rolling back needs
  an emptied schema; see the upgrade guide.
- **The BomLens engine under Docker Compose needs Docker Engine 26 (Docker API
  1.45) or newer.** The engine refuses to run on an older daemon. Upgrade
  Docker first, or keep the in-process engine as described below.
- **The Helm chart adds a backup volume.** `helm upgrade` creates a 50Gi PVC
  mounted at `BACKUPS_ROOT`; its access mode and storage class follow
  `workspace.persistence` unless you set `backups.persistence`. With
  `workspace.persistence.existingClaim`, set
  `backups.persistence.storageClassName` yourself.
- **Upgrade workers with or before the API.** Notifications now carry new task
  arguments (migration 0094 adds the matching columns), and an older worker
  drops tasks it does not understand. `scripts/upgrade.sh` moves every service
  together; on Kubernetes, roll the workers first or in the same release.
- **The engine worker has the reach of the Docker daemon under Compose.** Its
  Docker API proxy does not inspect container-create requests. On a shared
  host, use a dedicated host or a rootless daemon, or keep the in-process
  engine.
- **The BomLens engine is now the default scan engine under Docker Compose.**
  `docker-compose.yml` sets `SCAN_ENGINE` and `SCAN_CONTAINER_ENGINE` to
  `bomlens`, and `worker-engine` and `docker-socket-proxy` start with the stack
  instead of behind the `bomlens-engine` profile. The code and the demo
  keep `inprocess`; the Helm chart changes too (see the next note). `scripts/install.sh` and `scripts/upgrade.sh` write
  `SCAN_WORKSPACE_VOLUME` and `SCAN_TRIVY_CACHE_VOLUME` into `.env` when they are
  empty and create the `trustedoss-scan-egress` network; if you run
  `docker-compose` without them, set the two volumes (`<project>_workspace`,
  `<project>_trivy-cache`) and create the network yourself (see the
  administrator guide). Scans now pull the BomLens and cdxgen images from
  ghcr.io the first time they need them, take longer than the in-process engine
  (stage 1 starts a container; a source scan is typically 1 to 6 times slower),
  and a container image scan refuses an image whose registry has a stored
  credential. To keep the previous behaviour set `SCAN_ENGINE=inprocess` and
  `SCAN_CONTAINER_ENGINE=inprocess` in `.env`; this return path stays for at
  least one release. An air-gapped install (`install.sh --offline`, or an older
  one with `TRIVY_DB_BOOTSTRAP_ON_START=false`) is kept on `inprocess` by the
  scripts. Scans queued before the upgrade finish on the engine they were queued
  for, so upgrade while no scan is running.
- **The BomLens engine is now the default scan engine in the Helm chart.**
  `env.scan.engine` and `env.scan.containerEngine` are `bomlens` and
  `worker.engine.enabled` is `true`. `helm upgrade` on an existing release (also
  with `--reuse-values`) fails until you supply what the engine needs, in one
  message that lists everything missing: `networkPolicy.enabled=true` on a CNI that
  enforces it, `networkPolicy.workerEngine.apiServerEgress` (from
  `kubectl get endpoints kubernetes`), workspace and Trivy cache persistence on
  `ReadWriteMany` storage, and with an external PostgreSQL or Redis both
  `networkPolicy.workerScan.externalDatastoreEgress` and
  `networkPolicy.workerEngine.externalDatastoreEgress`. To keep the in-process
  engine, set `env.scan.engine=inprocess`, `env.scan.containerEngine=inprocess` and
  `worker.engine.enabled=false`; air-gapped installs must do this, because the
  engine images come from ghcr.io. The namespace needs Pod Security `baseline` or
  looser (stage 1 runs as root with `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID` and
  `SETUID`). The chart cannot check that the CNI enforces NetworkPolicy; without
  enforcement the engine's no-network Jobs are not isolated. Turning on
  `networkPolicy.enabled` also enables the worker-scan NetworkPolicy, so SMTP,
  webhook, internal Git and internal mirror traffic is blocked until you add it to
  `networkPolicy.workerScan.extraEgress`. To go back, change the engine values and
  upgrade; `helm rollback` removes the engine worker and leaves queued engine scans
  with no consumer. See the administrator guide, "The engine on Helm".
- **The BomLens engine runs through the `bomlens-runner` package.**
  TRUSCA's own runner and plan reader are gone; the engine's containers are
  run, checked and removed by the package BomLens publishes. What changes for
  an operator who uses `SCAN_ENGINE=bomlens` or `SCAN_CONTAINER_ENGINE=bomlens`:
  `SCAN_BOMLENS_NETWORK` may no longer be `bridge` or `default` (create a
  network of your own, as `docker-compose.yml` does with
  `trustedoss-scan-egress`); engine containers are named `bomlens-<scan>-<n>-<step>`
  and labelled `app.kubernetes.io/part-of=bomlens-engine` instead of
  `trusca.role=bomlens-engine` (the reaper removes this installation's
  containers of the old kind once after the upgrade; `trusca.instance` is
  unchanged); images are run by digest, so the engine image in a scan's
  metadata has no tag; a scan can now be cancelled while a container is
  running, not only between stages; and the `cdxgen` time of a source scan is
  the time stage 1 ran. Upgrade while no BomLens scan is running.

- **25 `.env` keys now reach the containers under Docker Compose (#583).**
  `docker-compose.yml` did not pass them, so a value set in `.env` had no
  effect: `CLIENT_ERROR_REPORT_RATE_LIMIT`, `GROUP_SEARCH_RATE_LIMIT`,
  `TICKET_STATUS_REFRESH_RATE_LIMIT`, `LOGIN_THROTTLE_ENABLED`,
  `LOGIN_THROTTLE_FAILURES`, `LOGIN_THROTTLE_WINDOWS`,
  `REQUIRE_DB_ROLE_SEPARATION`, `GROUP_CASCADE_ENABLED`,
  `CONTAINER_SCAN_ALLOWED_REGISTRIES`, `DEFAULT_TASK_SOFT_TIME_LIMIT_SECONDS`,
  `DEFAULT_TASK_TIME_LIMIT_SECONDS`, `STALE_QUEUED_SCAN_GRACE_SECONDS`,
  `EPSS_FEED_URL`, `EPSS_REFRESH_ENABLED`, `EPSS_REFRESH_TIMEOUT_SECONDS`,
  `GATE_EPSS_ON_MISSING_DATA`, `GATE_KEV_ENABLED`, `GATE_KEV_ON_MISSING_DATA`,
  `GATE_EOL_ENABLED`, `GATE_EOL_ON_MISSING_DATA`,
  `GATE_INCOMPLETE_SCAN_ENABLED`, `GATE_INCOMPLETE_SCAN_ON_UNKNOWN`,
  `GITLAB_API_BASE`, `GITLAB_TOKEN` and `TRUSTEDOSS_GITLAB_TOKEN`. Left unset,
  each keeps the default it had. If you set any of them in `.env` while
  following the hardening or CI integration guides, review the values before
  upgrading, because they start to apply:
  - `REQUIRE_DB_ROLE_SEPARATION=true` makes the backend refuse to start unless
    it connects as a role limited to reading and writing rows.
  - The `GATE_*` keys turn on build gate axes, so builds that passed may start
    failing.
  - `CONTAINER_SCAN_ALLOWED_REGISTRIES` refuses container scans of images from
    registries outside the list.
  - `DEFAULT_TASK_SOFT_TIME_LIMIT_SECONDS` and `DEFAULT_TASK_TIME_LIMIT_SECONDS`
    change when long background tasks are stopped.
- **`TOOLCHAIN_CACHE_ROOTS` now takes effect (#583).** Compose passed it as an
  empty value, which the worker read as "no cache directories", so the
  toolchain cache cleaner never removed anything. It now removes caches once
  their total exceeds `TOOLCHAIN_CACHE_MAX_BYTES` (8 GiB by default). An
  air-gapped install that relies on pre-seeded caches should raise that limit,
  set it to `0` to turn the cleaner off, or set `TOOLCHAIN_CACHE_ROOTS` to the
  directories the cleaner may remove.

### Added

- Gate policy reads and writes return an `ETag`, and `PUT` honours `If-Match`
  and `If-None-Match: *`, so one editor does not silently overwrite another.
  Requests without either header behave as before (#588).
- The audit search, CSV export and team-scoped read accept
  `action_match=exact`; the default is still a substring match (#652).
- Optional `worker-scan` NetworkPolicy, ServiceMonitor and image digests in the
  Helm chart (#580).

### Changed

- **New look across the whole web interface.** Every screen now uses the same
  component set, with a navy accent in place of teal and cyan for severity
  Low, so Low no longer shares a colour with the accent. Light and dark themes
  both follow the new colours; status tints that stayed light in dark mode now
  follow the theme. Dialogs and drawers share one component, selects and menus
  look the same on every screen, and an icon and its label sit on one row in
  every button. Test ids and the screen structure are unchanged.
- **Documentation screenshots recaptured** in the new look, and the Teams
  notification card uses the portal accent colour.
- **Frontend dependencies.** The interface components, design tokens and icons
  come from `@primer/react`, `@primer/primitives` and `@primer/octicons-react`
  (pinned versions). The shadcn components, `lucide-react` and four unused
  Radix packages are removed.
- **Names instead of IDs.** The intake form, the API key dialog and the audit
  actor filter let you pick by name, the approval drawer shows names, and
  restoring a backup asks for confirmation in a dialog.
- **Notification switches save on change**, and new notifications are shown in
  the reader's language.
- **Layout.** The project list has real columns, Overview notices are grouped
  behind one summary line, VEX export and import share one menu, and the
  sidebar starts as an icon rail below 1280 px.
- **BomLens engine images and `bomlens-runner` updated from 1.13.5 to 1.15.7.**

### Fixed

- Helm installs had nowhere to write backups; the chart now mounts a backup
  volume (#572).
- A re-scan reopened a component approval that was already decided although its
  license set had not changed (#584).
- The audit export sent one batch every five minutes; a run now clears the
  backlog (#585). It also no longer skips rows written by transactions that
  stayed open longer than the export lag (#595).
- The SLA sweep catches up on a missed run, up to seven days back (#586).
- The private CA guide now sets the certificate variables in
  `docker-compose.override.yml`; values placed only in `.env` do not reach the
  containers (#589).
- Documented `docker-compose` commands named the removed `worker` service
  (#593).
- The audit page's Action filter also returned other actions containing the
  chosen name (#652).

### Security

- `python-jose` (an advisory with no fixed release) and the unmaintained
  `passlib` are replaced by PyJWT and `bcrypt`. Existing password hashes and
  sessions keep working. A token without an `exp` claim is now refused; every
  token the portal issues has one (#590).
- Worker image packages updated for published advisories, including the .NET
  SDK, `dnspython`, PHP, `libpam` and `zlib1g`.

## [0.23.1] - 2026-10-24

### Security

- **Super-admin and project-scoped API key checks are enforced on every
  route.** Several services decided super-admin access on their own, and one
  SBOM read accepted a project-scoped key for another project. Every check now
  goes through one helper, and a test matrix covers each project route that
  accepts an API key (GHSA-qvqp-qm3x-cwr3).
- **Signing out clears what the previous user loaded.** Cached query results
  and per-user UI state are dropped on sign-out, on a forced sign-out after a
  401 and when another tab signs out, so the next user in the same browser
  never sees the previous user's data (GHSA-m4pg-7vpm-5j33).

### Fixed

- Rematching and rescans keep findings by key instead of deleting and
  reinserting them, so finding ids, triage and two-person approvals survive a
  rematch. Findings are no longer deleted when an entry was skipped or the
  scanner output was malformed (#560).
- Notification retries resend only the deliveries that failed, and a
  permanent SMTP rejection is not retried (#559).
- The gate policy editor stays closed until the policy has loaded, so saving
  can no longer overwrite it with an empty draft (#552).
- A failed lazy chunk load after a deploy reloads the page once, and a route
  crash is contained to that route (#553).
- Load failures show as errors instead of empty states, and error toasts stay
  until they are dismissed (#555, #556).
- The remediation pull request endpoint returns an empty 204 (#562).
- Fresh installs point at the current release, and the release workflow fails
  when an install default is stale (#561).
- Worker image dependencies refreshed to clear known vulnerabilities (#554, #577).
- Dead repository links and stale gate documentation corrected (#564).

## [0.23.0] - 2026-10-16

### Highlights

- **BomLens can run as the scan engine (preview).** With
  `SCAN_ENGINE=bomlens` source scans, and with `SCAN_CONTAINER_ENGINE=bomlens`
  container scans, run the pinned upstream BomLens 1.13.4 images through its
  execution plan instead of the in-process pipeline. The default engine is
  unchanged. See the administrator guide, "Dynamic scan executor".

### Added

- **Creative Commons ShareAlike licenses are now classified as weak copyleft.**
  `CC-BY-SA-*` and `CC-BY-NC-SA-*` previously showed as "uncategorized". They
  now read as `weak-copyleft`, the same class as OFL and MPL, and a dependency
  under one gets a `conditional` license-compatibility verdict instead of
  `unknown`. `CC-BY`, `CC-BY-NC` and `CC-BY-ND` are unchanged.

- **Components found only under test, example or benchmark directories are
  no longer counted as shipped dependencies.** A component is dropped when
  every manifest it was read from sits under a directory such as `tests/`,
  `examples/` or `__fixtures__/`, matched as whole path segments regardless of
  case. The dropped package URLs are recorded on the scan and the Components
  summary shows them in its excluded count. Set
  `SCAN_SCOPE_FILTER_NON_DEPLOYABLE_ENABLED=false` to turn it off.

- An opt-in gate axis fails builds on incomplete scans (#506), and a scan that
  finds no components despite declared dependencies now warns (#530).
- CycloneDX exports carry the dependency graph and state its completeness
  (#505).
- Scans record which optional stages degraded and when each stage ran; the
  project overview shows skipped license lookups and a skipped scancode stage
  (#495, #503).
- Container scans store the full package inventory (#501).
- Maven components inherit licenses from parent POMs, and more Maven license
  spellings map to SPDX ids (#493, #494).

### Changed

- **The public demo's shared account `explore@` is now a super admin.** In
  demo mode (`DEMO_READ_ONLY`) the admin API answers only an allow-list of
  read screens, scoped to the demo organization; backups, exports,
  credentials and anonymisation are refused, and a super admin's access is
  bounded to the demo organization.

### Fixed

- **The worker image detects first-party licenses again.** An unpinned
  dependency of scancode made every scancode call fail while the scan still
  reported success, so file-header licenses never reached the gate (#489).
- **`helm install` works on a fresh cluster.** The pre-install Jobs ran
  before the ServiceAccounts, Secret and ConfigMap they need, and the chart
  never passed `GITHUB_APP_ENCRYPTION_KEY`, so stored-credential writes failed
  on chart installs (#509, #513).
- A package-manager match and a fingerprint match for the same library are
  merged into one component (#499).
- The license enrichment step is bounded per scan by a time budget and a
  circuit breaker (#491).

### Security

- The worker image is rebuilt on upgraded bundled tools (Gradle, Go, Docker
  CLI, WeasyPrint, npm overrides) to clear newly reported fixable CVEs (#497,
  #515).

## [0.22.7] - 2026-09-16

This tag was cut from `main` without a release commit, so these entries were
first listed under 0.23.0.

### Highlights

- **Teams are now an unlimited-depth group hierarchy.** Existing flat teams
  become top-level groups; access, visibility and administration follow the
  tree (#464).
- **Offline install bundle for air-gapped deployments** (#477).

### Added

- **A vulnerability finding's ticket link can now be read back on demand.** A
  finding whose `ticket_url` points at a Jira Cloud issue previously showed
  whatever status it was given at assignment time forever, even after the
  ticket closed. The drawer now has a "Refresh ticket status" button that
  makes one on-demand call to the tracker and records the answer
  (`ticket_status`, `ticket_resolved`, `ticket_checked_at`); a failed check
  (no credential configured, the tracker rejected the token, the issue does
  not exist) is recorded as `ticket_check_error` rather than clearing a
  previously-known status. A super-admin configures one Jira Cloud login per
  tracker host per organization via
  `PUT /v1/admin/organizations/{id}/ticket-credentials`, shared by every team
  the way container-registry credentials already are (#385).
- **The About screen and `/metrics` now show which image is actually
  running.** Nothing published a build's commit or build timestamp
  before, so an operator had no way to tell how old a running image's
  security patches were beyond the release tag alone. Release images now
  carry `TRUSTEDOSS_COMMIT` and `TRUSTEDOSS_BUILT_AT` alongside the
  existing `TRUSTEDOSS_VERSION`, surfaced on the About screen and as a
  `trusca_build_info` / `trusca_build_time_seconds` metric pair for
  deployments that scrape `/metrics` (#441).
- Example Prometheus alerting rules, a backend HPA, measured backup RPO/RTO,
  and hardening and PostgreSQL tuning guides (#453, #459, #455, #469).
- Frontend crash reports from the error boundary reach a backend capture
  path (#473).
- The install script warns when RWX persistence has no `storageClassName`
  (#470).
- A configuration preflight, reproducible dependency locks, and two audit-log
  PII fixes (#448).

### Changed

- Every non-critical route is split with `React.lazy()` (#474).
- The SBOM persist path batches its catalog lookups and its component,
  license-finding and dependency-edge inserts (#460, #467).
- The three CSV exports that reach real depth use keyset pagination instead
  of `OFFSET` (#468).
- Every default-queue Celery task has a time limit (#451).

### Fixed

- **A compose deployment stored its backups inside the containers, so
  upgrading deleted them.** `BACKUPS_ROOT` was set nowhere in
  `docker-compose.yml`, and with no value `backups_root()` resolves the
  relative default `"backups"` against the working directory, which in the
  published images is `/app`. Every nightly artifact therefore went to the
  writable layer of whichever container ran the task: invisible to `docker
  system df`, unreachable from the backend that lists them, and destroyed by
  the `docker compose up -d` that deploys a new tag, which is the moment a
  backup is worth the most. It also filled the host disk, since the artifact
  tars the scan workspace and is sized like it rather than like the database
  (7.6 GB in one night on a 2,089-project corpus, on a 26 GB root partition).
  The file now sets the path and mounts a shared `backups-data` volume there
  on the backend, both workers and beat, which is what `docker-compose.dev.yml`
  has done since the non-root switch. `.env.example` claimed the production
  file already mounted it; that is corrected too (#450).

- **`SCAN_SOURCE_RETENTION` can now drop the preserved source tree while
  keeping the SBOM.** A succeeded scan archives the scanned tree, the scancode
  result and the cdxgen SBOM, one archive per project. The tree is essentially
  all of the bytes: 13.8 MB per project measured across 559 of them, against
  tens of KB for the SBOM, which puts a 60,000-project corpus at roughly 830 GB
  of retained source. The setting existed but nothing read it, and only
  `latest` was ever implemented. It now takes `latest` (unchanged default),
  `sbom-only` and `none`.

  `sbom-only` is the one to reach for. The file tree is what the source buys,
  and it is not yet rendered anywhere; the SBOM is what the vulnerability
  rematch beat reads to re-check an already-scanned project against newly
  published advisories without re-running cdxgen. `none` drops that too, so a
  new advisory then reaches an old scan only by scanning it again from source,
  which on a large corpus is the difference between minutes and days. The
  retention beat reclaims what an earlier setting wrote when the policy is
  `none`, while still protecting a queued or running scan's archive.

  An unrecognised value falls back to `latest` rather than raising: this is
  read on the scan path, so a typo costs disk, never data. `all`, which
  `.env.example` offered and no code implemented, is one such value (#454).
- The deploy crash-recovery restart respects `COMPOSE_FILE` (#452).
- A Redis outage no longer breaks the WebSocket connection registry, and the
  fail-open warning is logged once and reported on `/health/ready` (#449,
  #465).
- `RESEED` no longer does nothing on a stdin-piped demo deploy (#445).
- Preserved scan-source archives and the source viewer exclude `.git`
  metadata (#446).

### Security

- `scanoss-py` runs with `--skip-snippets`, so snippet fingerprints are not
  sent out (#478).

## [0.22.6] - 2026-09-08

### Fixed

- **The demo dataset's CVE findings had no fix version.** `VulnerabilityFinding.fixed_version` is populated by the scan pipeline (Trivy) and the demo seed's findings never went through a scan, so the vulnerability detail drawer's "Fix version" / "Recommended upgrade" UI had nothing to show for any of the seeded demo projects. Seeded findings now carry a fix version.

## [0.22.5] - 2026-09-07

### Fixed

- **Scans left a pip download cache behind on every run.** The worker image
  sets `PIP_NO_CACHE_DIR=1` so that resolving a Python project caches
  nothing, but the subprocess env scrubber never forwarded that key: the
  setting stopped at the worker process, and each scan's pip run cached
  again under the worker's `HOME`. Measured on a 2,080-repository corpus,
  3.1 GB accumulated within hours and took a 26 GB root partition to 100%
  three times in one day. `PIP_NO_CACHE_DIR` and `PIP_CACHE_DIR` now reach
  the cdxgen and prep subprocesses, so a deployment can either suppress the
  cache or point it somewhere with room (#302).

### Added

- **`GET /health/ready` now reports Redis reachability alongside schema
  readiness.** The response gains a `redis: "ok" | "degraded"` field,
  computed with a 1-second-bounded `PING` against `REDIS_URL`. The field is
  observational only: a Redis outage never turns the 200 into a 503, since
  the two request-path controls that touch Redis, `core/ratelimit.py`'s
  limiter and `core/login_throttle.py`'s per-address slowdown, are already
  designed to fail open through one (#418), and flipping readiness on top of
  that would pull the backend out of an orchestrator's rotation for a
  dependency the request path is built to survive without. Added an
  on-call runbook scenario for a persistent `degraded` reading (#399).

- **A mount convention and env passthrough for private-registry auth during
  source-scan dependency resolution** (#400). A source scan's `cdxgen` step
  shells into `mvn`/`npm`/`pip` the same way a build would, and until now
  there was no way to hand it a credential for a private Maven/npm/pip
  registry, only container-image registry pulls (ER3) had one. An operator
  now drops `settings.xml`/`.npmrc`/`pip.conf`/`.netrc` under a directory
  (`REGISTRY_CONFIG_HOST_PATH`, default `./secrets/registry`) that
  `docker-compose.yml`/`docker-compose.dev.yml` mount read-only at a fixed
  path (`/etc/trusca/registry`, never derived from project or scan input) on
  the scan-pipeline worker, and the Helm chart's new `worker.scan.extraEnv` /
  `extraVolumes` / `extraVolumeMounts` do the same scoped to that Deployment
  alone. Maven's mechanism turned out not to be the `MAVEN_SETTINGS`
  variable the tracking issue assumed, that variable does not exist. Maven
  itself only reads `~/.m2/settings.xml` or a `-s`/`--settings` flag, and
  `cdxgen`'s actual passthrough is `MVN_ARGS` (confirmed in
  `@cyclonedx/cdxgen`'s own source and console guidance). See the new
  [Private registries for dependency resolution](docs-site/docs/admin-guide/private-registries.md)
  guide. The offline install bundle tracked in the same issue is not part of
  this change.

- **A network guard in the frontend unit test setup.** The suite flaked twice
  under CI load with a different test failing each time and no repro locally:
  once with `AggregateError`/`emitErrorEvent` noise that looked like a real
  socket call escaping a mock, once with a `data-testid` the test could not
  find. `tests/setup.ts` never touched `fetch` or `XMLHttpRequest`, so a
  request that slipped past a mock went to the real network (or hung waiting
  on a host that is not there in CI) instead of failing the test that made the
  call, and whatever landed late surfaced as noise in whichever test happened
  to be running at the time.

  Both are now replaced with a stub that throws immediately, naming the
  current test and the request URL, so a leak fails the test that caused it
  instead of a random neighbor. A test that intentionally needs the real
  implementation opts in with `allowNetworkInThisTest()`, which is re-armed
  every `afterEach` so the opt-out cannot leak into the next test.

  Running the full 235-file suite with the guard in place found no leaks;
  every test was already mocking its network calls correctly. The `fetch`
  symptom from the original report is explained by the guard's absence. The
  `data-testid` symptom is left open, since it looks like Radix portal or
  focus-trap timing, or worker-level resource contention, rather than a stray
  request.

- **A ratchet on full-module `vi.mock` calls in the frontend test suite**
  (`npm run mock:lint`, wired into `npm run lint`). `vi.mock("@/lib/api", ()
  => ({ ... }))` hand-writes the entire module's shape, so when the real
  module gains an export, every test that already mocks it that way keeps
  compiling and silently hands the new export `undefined`, and the test that
  breaks is rarely the one whose PR added it. That is exactly what happened
  when `postLogin`'s MFA union return type shipped: unrelated tests failed
  for a reason nobody could see from their own diff.

  The gate does not migrate the 51 mocks already written this way (30
  `@/lib/api`, 21 `@/lib/projectsApi`); the sanctioned fix,
  `importOriginal`/`vi.importActual`, already covers 63 call sites and is
  documented at `tests/unit/features/exportClients.test.ts:40`, but rewriting
  the rest means checking each one against what its component actually
  renders. What ships now is the same frozen-baseline ratchet
  `token-lint.mjs` and `problem-detail-lint.mjs` already use: the current
  count of full-module mocks per file is recorded in
  `apps/frontend/scripts/mock-audit-baseline.json` and can only go down; a
  new full mock, or a file's count rising, fails the gate. Every full mock
  the audit finds is also checked against the real module's declared exports
  and reported with the missing names when they exist, which today is most
  of them, so the next person reaching for this pattern sees the actual
  bug shape before they add another one.

- **A filter for work that looks owned and cannot move.** `?assignee=inactive`
  returns findings assigned to somebody whose account has been deactivated.
  Closing an account does not remove its assignments, because dropping them
  would hide that somebody had picked the work up, so what is left is a row
  with a name on it that nobody is acting on. There was no way to find those,
  which made the sweep after somebody leaves a team impossible to run.

  The value that reports this used to be a correlated subquery, which the
  planner evaluates above the LIMIT, so filtering on it would have moved the
  evaluation below and run it once per table row. Measured on 5,000 findings in
  one scan before changing anything: output-only at `loops=50`, and with a
  filter the same subplan appeared twice, `loops=50` for the projection and
  `loops=5000` for the filter. It is an outer join now, `loops=1` either way,
  so the output-only path did not regress and the filter costs nothing.

  Outer and not inner: an unassigned finding has no user row, and an inner join
  would have removed every one of them from every list in the product.
- **The SCA report can be posted to a GitLab merge request.** It was
  GitHub-only, and the GitLab CI template already staged the request, so a
  GitLab shop got the build gate and a 404 where the comment should have been.
  `POST /v1/scans/{id}/post-pr-comment` now takes `provider`, and the shipped
  template sends it.

  `provider` defaults to `github` so an integration written before this keeps
  working, and the response says when the default was used. An assumption is
  fine; one that is not stated leaves a GitLab pipeline reading a GitHub error
  about a project it never named.

  `GITLAB_API_BASE` is configurable where GitHub's base URL is a constant. That
  asymmetry is deliberate: a self-hosted GitLab is the ordinary case, and
  GitHub Enterprise Server needs more than a base URL to support, so opening
  one and not the other says what is true rather than what is symmetrical. An
  instance behind an internal certificate authority is configured like every
  other outbound call; the GitLab CI page points at that page.

  Two implementations rather than an interface over both. They differ in the
  auth header, in the verb an update uses, and in whether a comment is
  addressed on its own or under the request it belongs to, which are the three
  places an abstraction would leak. `repo_full_name` is validated per provider
  for the same reason: GitHub is `owner/repo` and nothing longer, GitLab is a
  full path through however many groups it nests under, and one pattern loose
  enough for both would accept `a/b/c` as a GitHub repository.

  The mocked responses carry every field GitLab's documentation lists rather
  than the three this code reads, and the tests say so: they were written from
  that documentation and have not been run against a live instance.


- **An endpoint that says who a project's work may be assigned to.** `GET
  /v1/projects/{project_id}/assignable-members` returns the people the
  assignment save accepts: members of the team that owns the project, active,
  and not service accounts. Until now nothing below super admin listed users at
  all, so a screen could only offer the signed-in person to themselves.

  It returns an id and a display name, and nothing else. Not the email, which
  the admin team view carries because an administrator auditing who can reach a
  team needs one, and which would make every project page somewhere addresses
  can be collected from. Not the role, which does not decide who may be named.
  Service accounts are absent rather than labelled, because they cannot be
  assigned, so what comes back is the set the write accepts rather than a
  superset the caller has to filter.

  Addressed by project rather than by team, so a caller never needs a team id
  to look work up by, and gated at `developer` to match the assignment it
  feeds: a caller who may perform an assignment has to be able to compose one.
  A caller outside the owning team is refused by the project's own rule.

  The list and the write are computed from one query. Two copies of three
  conditions drift in a way that shows only from opposite ends: offering
  somebody the save refuses is met immediately, and failing to offer somebody
  it would accept is invisible, because the work goes to whoever is on the
  list instead. A query rather than a shared condition, because a condition
  leaves the join to the caller and a caller who forgets it gets a cross join
  that returns every active person in the deployment, with no error and no
  warning.


- **The Helm chart can mount a file, so a private certificate authority works
  on Kubernetes too.** `env.extraVolumes` and `env.extraVolumeMounts` are raw
  lists appended to the backend, the scheduler and both workers, the same four
  workloads `extraEnv` already reached. The frontend and Redis are deliberately
  left out: they make no outbound calls, so a certificate there would be a
  mount nothing reads.

  The certificate variables could already be set through `extraEnv` and had
  nothing to point at, and the chart's default `readOnlyRootFilesystem: true`
  rules out writing one in at container start, so a mount was the only way. The
  admin guide now carries the Helm recipe beside the Compose one, and the limit
  it recorded a release ago is gone.

  Beat is the one workload that mounts nothing when the root filesystem is left
  writable, so its `volumes:` key was inside that condition and an extra volume
  now brings the key with it.


- **Erasing a user's personal data, behind two people and an operator.** A
  super admin opens a request against a user; a different super admin approves
  it; an operator then runs `python -m scripts.anonymise_user` with the owner
  database credential. The command clears the account's email and name,
  removes its OAuth links, sessions and saved searches, renames a personal team
  named after the person, and clears `ip` and `user_agent` from the subject's
  audit rows. The account row survives, because audit entries reference it and
  that reference is what keeps the trail saying who rather than somebody, but
  no route authenticates it afterwards.

  Reaching inside `audit_logs` needs an exception to the append-only trigger,
  and it is the narrowest shape that does the job: the caller must be a member
  of the table's owner role, the two columns may only move toward NULL, every
  other column must be unchanged, and the function refuses unless an approved
  request exists. `diff` is deliberately outside the exception, so an address
  written into a diff before this version stays there. What the operation does
  not erase is written down rather than glossed: see the admin guide.

  Approval and execution are separated on purpose, which leaves a state where
  two people have agreed and nothing has happened yet. **Administration →
  Health** lists those requests with how long each has waited, because an
  erasure request usually carries a deadline and a backlog nobody can see is
  the way that deadline passes.

- **`GET /v1/users/me/export`.** Any signed-in user can download the personal
  data held about them: account, notification preferences, sign-in methods,
  team memberships, saved searches, and their own activity record. Work
  product is not included, and change contents are stripped from the activity
  record because an entry describing a change to another user carries that
  user's data. The activity record is capped, and when it is capped the
  payload says so and gives the true total.

- **Three indexes the hot read paths were missing.** Opening a vulnerability
  ran its history panel through `ix_audit_logs_target_table` alone, which
  matches `target_table` and leaves `target_id` to a heap filter over the
  largest bucket that column has, because the scan pipeline writes one create
  row per finding. Measured on 200,000 audit rows, reading five: 3,309 buffers
  and 28,566 rows discarded, 116 ms, now 52 buffers and 2.7 ms. The
  actor-filtered admin audit search sorted its results, and under a `LIMIT`
  the planner preferred walking the time index backwards and discarding every
  other actor's rows: 4,734 buffers, now 44. The active-project list, which
  the dashboard also reads, sorted every project a team owns because the index
  covering its two predicates carried no `updated_at`: 802 buffers over a
  3,000-row sort on 60,000 projects, now 37 with a partial index on the
  unarchived half.

  **Upgrade note.** Migration `0078` builds all three in a transaction, which
  takes a write lock on `audit_logs` and `projects` for the duration.
  `CREATE INDEX CONCURRENTLY` cannot run inside one, so this matches every
  other index revision in the tree. On a small deployment the build is
  imperceptible; on one with a large `audit_logs`, either upgrade inside a
  maintenance window or pre-build the three indexes online beforehand, after
  which the migration finds them already present. The statements are in the
  migration's own docstring.

- **A configured EPSS threshold that decides nothing now says so.** The gate
  reported `epss_gate_count: 0` both when nothing scored above the threshold
  and when nothing was scored at all, and passed the build either way. On a
  deployment with no EPSS data, which is every deployment that has not turned
  the daily sync on, an operator who set a threshold had their intent
  discarded in silence and the pass looked like a verdict. The gate result now
  carries `epss_outcome`: `not_configured`, `evaluated`, `partial` (some open
  findings carry no score, so the count is not a complete answer) or `no_data`
  (none do, so the axis judged nothing). The CI action exposes it as
  `epss-outcome` and writes a job-summary row and a warning annotation, the
  project's gate card says the axis was not evaluated instead of drawing a
  zero, and the team policy editor says when the deployment has nothing behind
  a threshold it is showing, distinguishing a sync that was never switched on
  from one that has stopped landing.

  `GATE_EPSS_ON_MISSING_DATA` decides the verdict. It defaults to `allow`,
  which is what every deployment did before, so upgrading changes no build's
  result; `block` fails the build instead, so a configured threshold cannot be
  ignored. `block` applies to `no_data` only and deliberately not to
  `partial`: EPSS does not score every CVE and gaps are normal even with a
  healthy sync, so an option that fired on them would be switched off in the
  first week and protect nothing after that.

- **EPSS scores are now actually collected, so the features built on them
  work.** `vulnerabilities.epss_score` and `epss_percentile` have existed
  since v2.4 and nothing ever wrote them: the scanner emits no EPSS on either
  the SBOM or the image path, measured across 88 and 107 live findings with
  zero EPSS keys, and every row the scanner had created was NULL. So the EPSS
  column and the `min_epss` filter on the Vulnerabilities tab showed nothing,
  the EPSS term in `sort=priority` never moved a ranking, the reports carried
  a blank column, and `GATE_EPSS_THRESHOLD` passed every build no matter how
  low it was set, which is worse than an absent gate because the pass looks
  like a verdict. A daily beat now syncs the scores from FIRST's published CSV
  onto the CVEs this deployment has actually seen.

  Off by default (`EPSS_REFRESH_ENABLED`), following the EOL and
  malicious-package feeds rather than KEV: installing the product should not
  reach the public internet on its own, and an air-gapped deployment can point
  `EPSS_FEED_URL` at an internal mirror. While it is off those surfaces stay
  empty, which the data-sources reference now says plainly instead of implying
  the scores are always there.

  The bulk CSV is the only ingest path and the API is deliberately not used:
  FIRST's own guidance is that their lookup API must not be used for bulk
  downloads or to keep a local copy in sync. Attribution and terms are
  recorded in `THIRD_PARTY_NOTICES.md`, in the data-sources page and in the
  feed client. Nothing is redistributed: each installation downloads the file
  itself.

  A sync reads the whole feed but keeps only the CVEs already in the catalog,
  so peak memory tracks the deployment rather than the 367,000-row document,
  and it writes only the rows whose score actually moved. A document that
  parses to implausibly few rows is refused before any write, so a truncated
  publish upstream cannot blank good scores.


- **A scan that finds nothing now says so, instead of looking like a clean
  project.** Nothing on the scan path counted components, so a tree cdxgen
  could not parse produced an empty SBOM, exited 0, and finished `succeeded`:
  the project then showed no components, no licences and no CVEs, the build
  gate passed because every count it reads was 0, and the Components tab
  showed the never-scanned empty state to somebody who had just scanned. Such
  scans still succeed, because for a build system the scanner does not read an
  empty result is the correct answer and failing there would break working
  pipelines. What is new is that the scan records which kind of empty it was:
  `empty_no_manifests` when the source declared no dependency manifest either,
  and `empty_with_manifests` when it did, which points at a scan failure
  rather than an empty project. Surfaced on the project overview, on the
  Components tab, as `component_outcome` on the gate result, and as a warning
  next to the verdict in the GitHub Action's job summary. Under-reporting (a
  manifest without its lockfile, which yields the direct dependencies and
  drops the transitive ones) is deliberately not folded in: it is a populated
  SBOM with a different cause and a different fix.

### Removed

- **BREAKING (API): `vuln_data_available` is gone from
  `GET /v1/projects/{id}/overview`.** The field reported whether the
  vulnerability database held any data when the anchored scan ran, and it was
  derived from a `scan_metadata` key that nothing has written since
  Dependency-Track was replaced at v0.10.0. It has therefore been `null` on
  every response since, and the UI caveat it drove rendered only on `false`,
  so it has never appeared. Reviving it has no target: Trivy fails the scan
  outright when its database is unusable, so the failure mode the caveat
  warned about no longer exists. A field that is always `null` looks like a
  guarantee that is not being made, so it is removed rather than left. A
  consumer that reads the key defensively is unaffected; one that requires it
  to be present will break. The caveat it was meant to carry is now served by
  `component_outcome` below.

### Fixed

- **Two workers scanning at once could abort each other's scan over a shared
  component or license.** `persist_sbom_components` upserts every
  component, component version, and declared license inside one transaction
  per scan, committed once at the end. When two scans hit the same purl or
  SPDX id at the same time, both miss it in the initial lookup and both
  insert it; the loser's flush trips the unique constraint on
  `components.purl`, `component_versions.purl_with_version`, or
  `licenses.spdx_id`. Nothing caught that, so the whole transaction aborted
  and every component the loop had already staged for that scan was lost
  with it, not just the one that collided. The three get-or-create helpers
  now run their insert in a SAVEPOINT, the same shape #290 gave the
  vulnerability catalog: on a unique violation, only the losing insert is
  rolled back and the caller re-fetches the winner's row, so the rest of the
  scan's transaction survives intact (#398-A).

- **A Redis outage could turn every rate-limited endpoint into a 500.**
  `core/ratelimit.py` built slowapi's `Limiter` against plain `redis://`, and
  left to its defaults slowapi re-raises whatever its storage raises;
  `swallow_errors=True` does not save it either, since the header-injection
  code that runs after a swallowed exception reads
  `request.state.view_rate_limit` unconditionally, and that attribute is
  only set once evaluation finishes without raising. Confirmed against a
  real unreachable Redis rather than assumed from reading slowapi's source.
  A new `FailOpenRedisStorage` answers "zero hits, resets now" instead of
  raising when Redis cannot answer, which reads as "not limited" to the
  strategy above it and lets the request through with a warning logged
  instead of a 500. This makes the login rate limit and every other
  `@limiter.limit(...)` endpoint fail open on a Redis outage, matching the
  policy `login_throttle.py`'s per-address slowdown already documented and
  followed. Both mechanisms are now proven independently, each with the
  other's Redis path left healthy, so neither test's pass depends on the
  other control also being down.

- **A failed private-registry resolution could leak its credential into
  `scan.error_message`.** cdxgen shells into `pip`/`npm`/`mvn` for dependency
  resolution, and a rejected request against a `scheme://user:pass@host`
  private-registry URL (a typo, an expired token, a transient 401/403) can
  echo that URL, credential included, into the tool's stderr. `run_cdxgen`
  copied that stderr verbatim into `CdxgenFailed`'s message, which the scan
  pipeline's generic failure handler stores as-is in `scan.error_message`, a
  field any team member can read via `GET /api/v1/scans/{id}`. The
  credential-shaped-substring scrubber already used for the live scan-log
  stream now also runs on this path (and on the equivalent `scancode` and
  lockfile-prep failure paths), and moved to a shared module so both the
  live-log publisher and the adapters use the same patterns.

- **The vulnerability drawer's response builder could drop a field silently.**
  `_detail_response` named all 41 fields of `VulnerabilityDetailResponse` as
  keyword arguments by hand, so a field the service already computed but
  nobody added to that call was simply missing from the response: the model
  field has a default, so it serialized as `null` and read as "the server has
  no value" while the database had one. This happened twice (`kev` /
  `kev_due_date`, then the ownership fields added for ticket tracking), and
  each time the fix was to add the missing keyword rather than remove the
  possibility of forgetting one.

  The builder now calls `VulnerabilityDetailResponse.model_validate(payload)`
  against the service's payload dict instead, so there is no per-field call
  site left to fall behind. The response model also declares
  `extra="forbid"`, so a payload key the schema does not know about now raises
  instead of being dropped, and a required field the payload fails to supply
  raises too.

  The same hand-listed-keyword-argument shape appears at roughly forty other
  call sites across the API layer, a dozen of them building comprehensive
  detail responses with ten or more fields the same way this one did. Only
  the vulnerability drawer is changed here; the rest are unaffected and
  tracked separately.

- **The duplicate-role-map guard only recognised dictionary literals.** The
  test protecting `core.security._ROLE_PRIORITY` from growing a second copy
  walked the AST for `ast.Dict` nodes, so a copy written as a list of
  `(role, grade)` pairs, a dict comprehension, `dict(zip(...))`, an
  `enum.IntEnum`, or a dict assembled by a helper function at runtime was
  invisible to it: none of those produce an `ast.Dict` node, only the value a
  reader would call the same shape once the module finished importing. A
  second guard now imports every module under `api`, `core`, `services`,
  `tasks`, `integrations`, `notifications`, and `schemas`, and judges the
  value each module-level name resolves to rather than the statement that
  built it. The two guards are kept side by side rather than one replacing
  the other, and each is verified independently: five synthetic copies, one
  per evasion shape above, are confirmed to slip past the AST guard and be
  caught by the runtime one, and a plain dict literal is confirmed to still
  be caught by the AST guard on its own.

- **An expired anonymisation request notified nobody.** A `pending`
  two-person erasure request expires past its seven-day window, but the only
  code that ever applied that expiry ran lazily, from inside opening a new
  request or approving one, and only for the one subject that call was
  already touching. A subject nobody revisited stayed `pending` forever, past
  its window, with no queue empty and no alert to say a decision was needed.
  A daily sweep now expires every stale `pending` request regardless of
  subject and notifies the requester, the approver if one is on the row, and
  every active super-admin, reusing the same query the lazy path uses so the
  two never drift apart. The sweep owns and commits its own transaction
  before enqueuing anything, so a broker hiccup can cost a notification but
  never the state transition.

- **The nightly vendored-spec run failed on a column the product had
  intentionally dropped.** The plaintext-to-ciphertext migration for webhook
  secrets (0084-0086) removed `projects.webhook_secret` once its encrypted
  replacement was in place, but a vendored spec's precondition check still
  read that column with raw SQL, so it started failing every night with
  `column "webhook_secret" does not exist`. The product was correct; the spec
  predates the migration and cannot be edited from this side. The check is now
  excluded with a reason pending re-keying upstream, and a new integration
  test decrypts both seeded fixtures' webhook secrets through the same code
  path the gateway uses, so a regression here is caught here rather than only
  as a dangling exclusion nobody is watching.

- **The documented way to turn a webhook on did not turn it on.** Activation is
  operator-only in this release, so the guide's `UPDATE` is the procedure. It
  set `webhook_secret` and left `webhook_provider` NULL, and the gateway
  matches a project on its git URL, its secret being set, and its provider
  agreeing with the delivery that arrived. A row with a secret and no provider
  matched nothing, for GitHub and GitLab alike.

  Nothing said so. The operator had followed the page, the deliveries were
  refused, and the only symptom was that scans never started. Nothing in
  product code writes that column, so every deployment that followed the page
  is in this state.

  The statement now sets both, and a test reads it out of the page, runs it,
  and asks the gateway's own lookup whether the project is found. Restoring the
  old statement fails that test for both providers.


- **A worker that registered none of the portal's tasks used to start anyway,
  and then destroy the work it could not do.** Measured: such a worker logs
  `ready.` like a healthy one, and when a scan arrives it answers `Received
  unregistered task`, rejects the message, and does not requeue it. The queue
  went from one message to none. So the misconfigured worker was not leaving
  the work waiting for somebody to notice, it was consuming and discarding it,
  and a healthy worker started later found nothing to do.

  It now stops instead, which leaves the message in the queue, and it says why
  on the way down. The exit code is 78 rather than 1, because every step of the
  refusal is written to survive an output failure and the code is then the only
  channel left: a plain 1 is what the process reports for almost any reason it
  dies, and 78 says which one with no message needed. Stopping is visible in the shapes an operator already reads:
  a restart loop under Compose, CrashLoopBackOff under Kubernetes. The on-call
  runbook has the scenario, including the one command that separates an
  incomplete image from a module that fails to import.

  The count is of tasks named `trustedoss.*`. Celery registers builtins of its
  own on every app, so a guard written as "no tasks at all" would never fire.


- **A private certificate authority could not be configured for `git clone`.**
  The worker forwards `SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE` and
  `NODE_EXTRA_CA_CERTS` to every tool it runs, and git reads none of them.
  Measured in the worker image: pointed at a path that does not exist,
  `GIT_SSL_CAINFO` and `GIT_SSL_CAPATH` make `git ls-remote` exit 128 while the
  other three leave it at 0. On a network with an internal authority, a source
  scan therefore stopped at its first step no matter how the rest was
  configured. Both are now forwarded. `CURL_CA_BUNDLE` deliberately is not:
  nothing we run reads it, and an operator who saw it arrive would conclude the
  certificate was configured.

- **The same variable adds a certificate for some tools and replaces the trust
  set for others, silently.** The Go tools keep reading the system certificate
  directory when only `SSL_CERT_FILE` is set, so there a private authority is
  added to the public roots. The portal's own outbound calls build their trust
  from that file alone. Point it at a bundle holding only a corporate authority
  and scans keep working while the vulnerability feeds, Slack, GitHub and the
  ticket webhook quietly become unverifiable, which reads as a feed outage
  rather than a certificate setting.

  The API, the worker and the scheduler each state their own trust set at
  boot, naming themselves: how many certificate authorities that process's
  calls will accept, how many it ships with, and which setting decided. All
  three, because Compose gives every service its own environment and the
  scanners reach the network from the worker, so one line read as covering the
  deployment is how a half-configured install looks correct. Unconditional rather than only on suspicion, because
  trusting a private authority alone is a legitimate configuration and a
  warning that fires on a correct setup is one somebody turns off. The warning
  is layered on top for the case that is almost certainly a mistake, and says
  what to do about it. Where a certificate directory is configured the count
  reads as unknown rather than zero: such a store loads certificates on demand
  and reports none until it does.

  A new admin-guide page covers the whole setup for Docker Compose, including
  the two limits this release does not lift: the Helm chart takes extra
  environment variables but not extra volumes, and image pulls made by the
  Docker daemon are outside the portal's environment entirely.

- **A finding's assignee, deadline and ticket lasted about six hours.** The
  four columns were written and read correctly everywhere, but nothing carried
  them onto the row that replaced the one they were on. Findings are per-scan
  rows: a rescan inserts new ones, and the rematch beat deletes and re-inserts
  every succeeded scan's findings on a six-hour default cadence that nobody
  triggers. So an assignment made in the morning was gone by the afternoon,
  while the user guide promised without qualification that a finding carries
  who is fixing it and by when. The SLA clock and the analyst's verdict were
  already carried forward; these were not, which is what made it read as an
  oversight rather than a decision.

  They are now carried the same way, keyed on the same (component version, CVE)
  pair, so upgrading a package still starts its findings unowned. The one
  difference from the verdict is deliberate: the verdict lookup skips
  undecided rows so a scan that ran before the carry-forward existed is stepped
  over, and doing that here would mean skipping rows with nobody on them. A row
  has nobody on it both when the feature was missing and when somebody removed
  the person on purpose, and restoring an assignment that was deliberately
  removed would be a worse defect than the one being fixed, so the most recent
  row wins whatever it holds.

  A guard now compares the finding PATCH request models against the
  carry-forward set, so opening a new column for editing and forgetting it
  fails a test rather than losing data later. The same shape had already cost
  the analyst's verdict once before this.

- **The last super admin could be demoted from behind a table the caller
  made.** The database trigger that refuses to leave a deployment with zero
  active super admins counted the survivors with an unqualified `FROM users`,
  and its function pinned no search path. PostgreSQL looks in the temporary
  schema first when it resolves a relation, and TEMP is granted to everyone,
  so a caller could create a temp table called `users`, fill it with rows that
  look like other super admins, and demote the real last one: the count came
  from their own table and the guard saw company. The result is an instance
  nobody can administer, undoable only with the owner database credential.

  This needed no extra privilege. The application role already holds UPDATE
  and DELETE on `users`, which is how it manages accounts. The function now
  pins `search_path` to `pg_catalog, public, pg_temp` and names the table with
  its schema; either half stops it alone, and listing `pg_temp` is the part
  that is easy to omit because omitting it does not demote the temporary
  schema, it just fails to mention it.


- **The workspace archive is now bounded by the backup timeout, like the dump
  already was.** `BACKUP_SUBPROCESS_TIMEOUT` reached the `pg_dump` subprocess
  and not the workspace tar, because that step is Python `tarfile` and nothing
  was checking a clock. The Helm chart sizes this worker's
  `terminationGracePeriodSeconds` on the premise that both long steps are
  bounded by that setting, so a workspace large enough or a filesystem slow
  enough ran past the grace period and was killed, on exactly the deployments
  that can least afford it. The deadline is checked once per file, so a single
  file larger than the remaining budget still overshoots by one file rather
  than by the whole tree. The chart comment, which described the tar as a
  subprocess, now says what it is.

- **A half-written backup artifact no longer carries the name a restore reads.**
  The dump and the workspace archive were written straight to
  `postgres.sql.gz` and `workspace.tar.gz`. A process killed partway leaves no
  Python running to tidy up, so a truncated file sat in the backup directory
  under a name that means "this is the dump". They are now written under a
  temporary name and moved into place once complete, which is a rename inside
  one directory and therefore atomic: the name either does not exist or names a
  finished file. This does not replace the manifest being written last, since a
  run that fails for reasons unrelated to a partial file leaves the same state.

- **A backup that did not finish now says so in the listing.** The manifest is
  written last, after both artifacts and their checksums, so a run killed
  partway leaves a directory without one. The restore already refused such a
  backup; the listing showed it as an ordinary row, so an operator counting
  restore points counted one that would not restore and found out on the day
  it mattered. The listing carries a `complete` flag and the admin page marks
  the row, and the listing and the restore now read one list of required
  artifacts rather than two copies of it.

  The checksum re-verify also skipped any artifact the manifest did not
  mention, in the same branch that skipped an artifact that was not there. Only
  the pre-flight's insistence on a manifest kept an unaccounted-for file out,
  so two defences were really one, and relaxing the pre-flight later would have
  taken the checksum check with it unnoticed. A file that is present and
  unlisted is now refused, while a manifest with no checksums at all is still
  accepted, because `scripts/backup.sh` wrote that shape and those backups are
  real restore points. That script now records checksums too, so the path we
  ship stops producing backups that skip verification, and a contract test runs
  both producers' manifest code and compares them.

- **A personal team carried its owner's name or email address in its own
  name.** Signing in through OAuth for the first time creates a personal team,
  and it was named `{full_name}'s Team`, falling back to the email's local
  part when the provider sent no name. Its description read `Personal team for
  <address>`. Both are personal data and both are on screen rather than in a
  log: the team list, the team switcher, every membership row. The name now
  carries an identifier, `Personal team (<id prefix>)`, matching the
  `Personal org (<suffix>)` built beside it from the same user id, and the
  description is left empty because its only content was the address.

  **Teams created before this version keep their existing names.** Renaming
  them in a migration would change a label people recognise, on data whose
  owner has not asked for anything, so it is left to the operator: an admin
  can rename a team from the teams screen. Anonymising a user clears their own
  personal team's name and description as part of the erasure.

- **The backup timeout now bounds the backup.** `BACKUP_SUBPROCESS_TIMEOUT` is
  documented, settable, read at run time and passed to `proc.wait()`, and it
  bounded nothing: the two calls ahead of that wait read the child's pipes to
  EOF, and EOF only arrives once the child has exited. A `pg_dump` stalled on
  storage or on a lock never reached the wait, so the `kill()` in its timeout
  handler was unreachable and the task never raised, which also means nothing
  was recorded as failed while a worker slot stayed occupied. The nightly beat
  would go quiet rather than report. Both pipes are now drained on their own
  threads and the bounded wait is the only thing the main thread does.

  The same two calls could deadlock outright. With stdout being copied and
  stderr unread, a dump emitting more warnings than a pipe buffer holds (about
  64 KiB) stops writing and never finishes the output the copy is waiting on.
  The restore path had it worse: it opened `psql`'s stdout as a pipe and read
  it nowhere, staying under the buffer only because `psql` runs with `--quiet`.
  Neither showed up in testing, because the existing round-trip test exercises
  the path where nothing goes wrong, and on that path the old code was fine.

- **Changing a password now ends the sessions that were already open.** A
  reset revoked the user's refresh tokens, which stopped renewal, and left the
  access token an attacker was already holding to run out its own thirty
  minutes. Access tokens minted before the change are now refused, using a
  `users.password_changed_at` stamp compared against the token's issue time,
  so there is no revocation list to keep and no extra query to make. Existing
  rows are left unstamped rather than backfilled, because backfilling would
  have logged out every user of a running deployment at upgrade.

  Revoking "every active refresh token" also only covered the rows that
  existed when the sweep ran. A login, a token renewal or an OAuth callback
  that read its inputs just before the reset and inserted its row just after
  left a live session the reset had never seen, and its holder could renew
  from there into an access token new enough to pass the check above. All
  three now take the same per-user lock before writing, and on the far side of
  it a path whose credential has since been replaced is refused instead of
  opening a session. `/auth/refresh` also gained a rate limit
  (`REFRESH_RATE_LIMIT`, 30/minute by default), because minting tokens on
  demand was how the boundary was reached.

- **A session scope that writes and never commits now says so.** Two sweep
  tasks fixed rows in memory, counted the fixes into their summaries, and
  returned success while the database kept its old values, because
  `sync_session_scope` leaves the commit to the caller and neither caller made
  one. Those two are fixed; this closes the class. A static check cannot find
  it, because the write may sit in the task and the commit in a service the
  task calls, so reading files flags eight tasks that correctly delegate their
  writes and catches nothing real. The scope now asks the session at close
  whether it emitted DML that was never committed and logs a warning when it
  did; a deliberate rollback answers the question, so the dry-run paths stay
  quiet. The test suite turns that warning into a failure, so a task written
  without its commit fails in CI instead of shipping and doing nothing.




- **The dashboard stopped counting at 100 projects, and undercounted risk in
  the dangerous direction.** Every KPI and both distribution charts were
  computed in the browser from one page of `GET /v1/projects`, whose `size`
  caps at 100. Past that the numbers were not merely incomplete: the list is
  ordered `updated_at DESC`, so what fell off the end was whatever nobody had
  touched lately, which is where risk accumulates. Measured on a 105-project
  seed with every critical finding on the 5 least recently updated projects,
  the dashboard showed `critical: 0` against a real 5. The page now reads
  `GET /v1/dashboard/summary`, which has always aggregated the whole
  portfolio; the endpoint gains project-shaped severity and licence counts,
  because the charts count projects while the KPI beside them counts
  components. The "no projects yet" state also moves to the server count, so a
  failed project-list request no longer renders as an empty portfolio.

- **Two workers scanning at once could drop a scan's vulnerability findings
  without failing the scan.** Both workers miss the same CVE in the
  vulnerability catalog and both insert it; the loser's flush hits the unique
  constraint on `vulnerabilities.external_id`. Recovering from that rolled the
  whole session transaction back, which discarded every finding already staged
  in it. Nothing raised, so the scan still reported success while the count it
  logged disagreed with the rows a user could see, and the create audit rows
  for the discarded findings stayed behind, naming detections that no finding
  row backed. The catalog insert now runs in a SAVEPOINT, so only the losing
  insert is undone; the audit writer now asks the session whether a row backs
  a finding before recording it, because a rolled-back INSERT leaves the
  object transient with its assigned key still readable; and the per-scan
  summary log carries `catalog_races` and `audits_emitted` counts. On the rematch
  path, where the same transaction had already deleted the scan's prior
  findings, the session-wide rollback also restored them and the re-insert then
  failed the finding uniqueness constraint, taking the whole rematch down
  (#290). The container persister carried the same unguarded insert and
  failed the whole scan on it; it now goes through the same shared upsert,
  which also gets it the reference sanitisation and the stale-row refresh
  the source path already had.

- **The Vulnerabilities table's header rendered one fewer cell than a row.**
  The Owner column was added to the row and to the column-visibility catalog
  so a user could show or hide it, but the header itself was never given a
  matching cell, so the header and the row disagreed on how many columns
  existed. Every column after the gap sat under the wrong heading. The only
  check that caught it runs on a nightly schedule, not on pull requests, so
  it stood on `main` for as long as it took the schedule to run once. The
  header now carries the Owner column in the same position as the row, the
  table's declared minimum width is recalculated for it, and a unit test
  renders the table with every column visible and asserts the header and row
  report the same cell count, so a future column that lands in the catalog
  and the row without a matching header cell fails in the pull request that
  adds it.

## [0.22.4] - 2026-09-02

### Fixed

- **A full disk could take the whole stack down while the dashboard
  reported room to spare.** The scan disk guard and the admin disk panel
  both read `WORKSPACE_HOST_PATH` and nothing else. That is only the right
  filesystem while the workspace shares one with everything else a scan
  writes; move the workspace to network storage, which is how a corpus
  larger than one host's disk gets scanned, and both report the network
  volume while the toolchain caches fill the container's own. Observed: a
  26 GB root partition at 100% with the guard reporting 12%, no scan ever
  refused, and the container runtime down with the disk. The guard now
  checks the workspace plus `DISK_GUARD_EXTRA_PATHS` (default `/`) and
  names the offending path in its 503; the panel gains a `root_fs` card
  (#273).
- **The worker toolchain caches were unbounded and, on Compose, invisible.**
  `Dockerfile.worker` pins every tool's cache under the worker's `HOME` so
  one mount covers them all, and the Helm chart mounts an `emptyDir` there,
  but `docker-compose.yml` mounted nothing: the caches went to the
  container's writable layer, absent from `docker system df` and
  unclearable without recreating the container. Nothing anywhere ever
  deleted a byte of them, and they grow with the number of distinct
  dependencies a deployment has ever scanned. Adds a named cache volume per
  worker and `trustedoss.toolchain_cache_cleaner`, a 6-hourly beat holding
  them under `TOOLCHAIN_CACHE_MAX_BYTES` (default 8 GiB) that never touches
  a cache written to within `TOOLCHAIN_CACHE_IDLE_SECONDS` (#274).
- **A scan whose worker died stayed `running` forever.** Scan tasks mark
  their own row terminal on every in-process exit path, which does not
  cover a hard-time-limit SIGKILL, an OOM kill, or a container runtime
  restart. The abandoned row holds the project's active-scan index slot, so
  every retry of that project 409s, and one of the team's concurrency
  slots, both silently. Adds `trustedoss.stale_scan_reaper`, a half-hourly
  beat that fails scans older than the hard time limit plus
  `STALE_RUNNING_SCAN_GRACE_SECONDS`, since no live task can outlive that
  limit. Queued scans are never reaped: queue wait is unbounded under
  backlog (#275).

### Added

- Project list rows show a GitLab-style `{team} / {project}` breadcrumb and
  the toolbar gains a team filter, both whenever the loaded page spans more
  than one team. A cross-team list (a super admin's, which no active-team
  filter narrows) otherwise renders identically-named projects with nothing
  telling them apart (#272).

## [0.22.3] - 2026-08-31

### Security

- **A team or an OAuth signup could end up attached to a stranger's
  organization.** Organization is documented as a deployment-level
  singleton, but self-signup and OAuth signup each create a personal
  organization for tenant isolation of org-scoped data. Two admin-facing
  paths still assumed the singleton model and silently picked or reused
  "the" organization regardless of how many existed - once a member joined
  such a team, they could read that stranger's organization-scoped
  verdicts. Admin team creation now refuses to guess whenever more than one
  organization exists, and OAuth signup creates its own personal
  organization instead of reusing one. A new `Organization.is_personal`
  column (backfilled for existing deployments) closes two further gaps a
  security review surfaced in the initial fix: a demo deployment sitting at
  exactly one, personal, organization right after its first self-registration,
  and an explicit organization override with no awareness of which
  organizations are personal (#257).

### Fixed

- **The first team an operator created after `create_super_admin` always
  failed with a 422.** Bootstrap only inserted a super-admin `User` row and
  never an `Organization`, so the single-org deployment model had nothing
  for the first team to attach to. `create_super_admin` now provisions the
  organization it needs, reusing an existing one if the command runs again
  (#246).
- **A scan's build tooling could survive its own timeout as an unreaped
  zombie process.** The streaming subprocess helper called `kill()` on
  timeout but never followed up with `wait()`, leaving the killed child for
  the kernel to hold onto indefinitely once its parent moved on. It now
  waits for the child after killing it, the same pattern already used
  elsewhere in the codebase (#245).
- **A fully offline Trivy DB cache (`TRIVY_DB_BOOTSTRAP_ON_START=false`)
  still made every scan try to phone home for a database update check**,
  stalling instead of using the pre-populated cache the offline-install
  guide promises. Scan-time Trivy calls now pass `--skip-db-update` in that
  mode (#248).
- **The admin panel could report a Trivy database as "fresh" that the
  Trivy CLI itself would refuse to use.** Freshness only checked the
  metadata's update timestamp and version, ignoring a zero-value
  `DownloadedAt` - the CLI's own signal that a download never actually
  completed. The panel now treats that shape as if the metadata were
  missing (#247).
- **In a role-separated deployment, 21 tables added since the runtime
  role's original grant could not be updated or deleted by the runtime
  at all**, surfacing as unhandled 500s on ordinary writes - most
  seriously, a leaked GitHub App key could not be revoked. Every
  affected table's actual read/write needs were verified against the
  service and task code and granted explicitly (#249).

### Added

- **`SCAN_LOCAL_DOCKER_ENVS=all` routes every detected build environment
  through the sandboxed sidecar**, not just Android, without requiring an
  operator to enumerate every language by hand. Recommended when scanning
  source with unknown or untrusted build scripts (#255).

## [0.22.2] - 2026-08-29

### Fixed

- **The scan detail page's download button could stay disabled for the
  rest of a scan.** It gated on a REST snapshot of the scan's status,
  fetched once and never refreshed; a scan that finished emitting its
  early log lines before the page's own WebSocket connected left nothing
  to unstick it short of reloading the page. The live connection's own
  step now counts too (#227).
- **A super-admin's dashboard and project list failed outright past
  32,767 projects** - the point where a predicate built with one bind
  parameter per project id hits asyncpg's own ceiling. Mirrors the fix
  already shipped for the inventory view: ids go in as before below the
  ceiling, as a single array parameter above it (#228).
- **Two scans created at the same instant could have either one picked
  as "latest" at random.** Two succeeded scans of the same project can
  share an identical `created_at` (it is transaction time, not a
  per-row clock reading), and the tie-break behind it was a scan's
  random id. The scan's actual completion time now breaks the tie
  first (#228).
- **A component approval could reach a decided state without recording
  when.** A rejected component could then read as approved to a query
  that orders by decision time. A database constraint now requires the
  timestamp on every approved or rejected row; a migration backfills
  the rare existing gap before enforcing it (#228).
- **A failed write that a caller recovered from and retried on the same
  session could carry a stray audit-log entry into the next write**,
  recording it against whatever succeeded next rather than the change
  that was actually rolled back (#228).

### Added

- **The published OpenAPI spec now documents how to authenticate.**
  Every route reads its bearer token straight off the request rather
  than through a class FastAPI can introspect, so the served spec never
  had anything to base a security requirement on, despite nearly every
  operation needing one (#229).
- **A Postman collection and an official Python SDK**, both generated
  from the same OpenAPI spec as the Swagger UI and Redoc reference. The
  Postman collection ships from the docs site; four of its requests
  (login, create a project, trigger a scan, export the SBOM) carry real
  example values and pass their results to each other, so the
  walkthrough is runnable rather than only readable. The Python SDK
  ships as a wheel attached to this and future GitHub Releases (#230).

## [0.22.1] - 2026-08-24

### Fixed

- **The Hetzner demo overlay still defined the pre-split `worker` service**,
  so v0.22.0's worker-scan/worker-default split (S3) broke the merged
  compose file for that deployment (`invalid compose project`) and the
  deploy's failure-recovery path brought the stack back up without the
  overlay, dropping `DEMO_READ_ONLY` and the worker memory/CPU caps.
  `docker-compose.demo.yml` now defines both services, split from the same
  combined budget the single `worker` service used before v0.22.0.

## [0.22.0] - 2026-08-24

153 commits landed since v0.21.0. Most of this release is two tracks that ran
in parallel: a configurability track that turns things the portal used to
decide unilaterally (build-gate thresholds, who can accept a risk, who gets
notified, whether a component needs sign-off before it ships) into settings an
organization writes, and a concurrency and scaling track that makes the worker
fleet, the database and the search paths behave under real load rather than
under a demo seed. A security review alongside both found and closed an open
redirect on the OAuth callback and moved API-key hashing off bcrypt.

### Added

- **A deployment's own identity provider can sign people in.** A third OAuth
  provider, `oidc`, configured by issuer rather than pinned like GitHub and
  Google: an operator supplies an issuer, a client id and a secret, and the
  portal reads the rest from the issuer's discovery document. Discovery is
  checked against the issuer and requires HTTPS, and an address is only
  trusted to match an existing account once the provider has vouched for it
  as verified - a security review found and closed both gaps before this
  shipped. `OIDC_EMAIL_CLAIM` was proposed and removed in the same review:
  once the verified-address rule was in place, a deployment that used it to
  read the address from a non-`email` claim could no longer connect any of
  its own existing users, which made the setting unsafe rather than merely
  unused (#163).
- **Groups from the identity provider can decide the grade a new member
  gets**, through a map an operator writes. Sign-in used to make every
  arriving person the administrator of a personal team, which is right for a
  demo and wrong for a deployment where a whole company signs in. Left unset,
  nothing changes; `super_admin` cannot be granted through the map even if an
  operator writes it there, since an external directory should not be able to
  mint one (#164).
- **A read-only `viewer` grade.** Every account below `developer` used to be
  unable to look at anything; `developer` itself carries scan execution,
  every write and the source tree along with ordinary reads. `viewer` opens
  47 read routes (projects, components, vulnerabilities, licences,
  obligations, SBOMs, reports, search, the approval queue, licence policy)
  while leaving the source tree, credentials, the audit log and every write
  where they were. A membership can hold it, the admin UI can assign it, and
  every screen that offers a write action now checks rank instead of asking
  "is this exactly developer", so a viewer sees the same buttons a viewer
  should (#157, #158, #161, #162).
- **The build gate can answer to a policy row instead of only the
  environment.** `gate_policies` scopes the way licence policy already does -
  an organization default with optional per-team overrides, every column
  nullable and NULL meaning "not decided here" - with a read/write API and an
  effective view naming which scope a value came from. The policy screen
  gained the controls to edit it, with an explicit override switch per field
  so an empty threshold ("follow the organization") and a threshold of zero
  ("block on any score") stay distinguishable. A deployment with no rows
  evaluates exactly as before (#165, #166, #167).
- **A risk acceptance can require a second person.** An organization can name
  which vulnerability statuses (suppressed, not-affected) need one: the first
  analyst's transition opens a request instead of applying it, a different
  team admin has to agree, and the requester cannot approve their own
  request. Covers the single-finding transition, the bulk transition and VEX
  import alike (#168).
- **An organization can rule on a component once instead of per project.**
  A package thirty projects depend on used to be reviewed thirty times with
  usually the same answer, because the question is about the component. The
  new organization-wide ruling fills the gap only where a project has not
  decided; a project's own approval still wins (#171).
- **A team can ask about a package before it is pulled into a build.** Off by
  default. Approvals used to exist only after a scan found something; this
  lets a team record an intake decision on a bare purl ahead of the scan, and
  a later scan's approval picks up the earlier answer instead of asking again
  (#175).
- **Projects can record who owns them and how they ship** - an owning unit, a
  contact, and a distribution model that decides which licence obligations
  bind - with a portfolio filter for both (#172).
- **API keys can be issued read-only.** New keys default to read-only; keys
  issued before this release keep their existing read-write scope so nothing
  already integrated stops working. A read-write key can be narrowed to
  read-only from the keys table; narrowing is one-way (#173).
- **A key can belong to a service account that outlives the person who issued
  it.** A personal key stops working the day its owner is deactivated, which
  is wrong for a year-old nightly build. A service account is a flagged row
  in the same user table (kept off every people-facing surface: login,
  password reset, OAuth matching, the user and team-member lists) so the auth
  path's "is the issuer active" question needs no branch for it (#174).
- **Obligation fulfilment can be recorded** - status, owner, due date and an
  evidence link per project per obligation - so "did anyone actually publish
  the notice" has an answer inside the portal instead of a spreadsheet beside
  it. Recording it never narrows the obligation list and never changes the
  generated NOTICE file (#176).
- **An administrator can add and remove people in batches**, from a CSV in the
  same shape the roster exports in. Every row runs through the same service
  the single-user API uses, so a batch cannot admit an account the one-at-a-
  time path would refuse. A deployment using its own identity provider can
  also close the door on unknown people entirely: `AUTH_SELF_REGISTRATION`
  and the auto-provisioning switch both have to be off to close it, since the
  hosted sign-up form is a second way in (#178).
- **A deployment can reuse a resolved principal for a short, configurable
  time** instead of rebuilding it from the database on every request. Off by
  default, clamped to five minutes, and the number a deployment sets is the
  contract: the longest a demotion or deactivation can go unfelt (#179).
- **An organization can say who else hears about a notification** - by kind,
  minimum severity and project - on top of whoever a notification was
  produced for. With no rules written, delivery is unchanged (#182).
- **Operational metrics are published at `/metrics`** in Prometheus text
  format, off by default, and off answers 404 rather than 403 so an outsider
  cannot tell the endpoint exists. Seven series ship, each held to a
  fixture so a new one cannot be added without a deliberate decision that
  it is safe to expose; nothing identifies a project, package or person
  (#183). Two more arrived later behind their own toggle: live broker
  queue-backlog length and the age of the oldest still-queued scan, which
  tell a growing backlog apart from a busy-but-circulating one (#204).
- **A generic outbound webhook posts events worth a ticket to a URL an
  organization owns.** Replaces Jira settings that were placeholders nothing
  read. Off by default; an organization's own adapter turns the structured
  event into a ticket in whatever tracker it runs (#184).
- **The audit trail can be handed to a log collector.** A beat task posts
  batches to a configured URL every five minutes and only advances past a
  batch once the collector accepts it, so a failed delivery stalls visibly
  instead of leaving a silent gap (#186).
- **A project can scan itself on a schedule** - its own cadence, or an
  organization-wide default - through the same capacity and concurrency
  guards a webhook-triggered scan goes through. A schedule-triggered scan
  notifies the owning team on completion, since nobody else is watching for
  it (#188).
- **The project portfolio and per-project licences can be exported in bulk**
  as CSV, reusing the same list service and filters the screens use so the
  file and the page cannot disagree (#189).
- **An organization can add its own preface and footer to the generated
  NOTICE file**, per format (text/markdown/html). With nothing written, the
  document renders exactly as it always has (#190).
- **The vulnerability report can carry an organization's own header and
  column selection** instead of the built-in defaults, with the columns also
  overridable per request (#191).
- **`UVICORN_WORKERS` is a real runtime knob** rather than baked into the
  backend image's start command, so every deployment shape (Compose, dev,
  demo, Helm) sets its own worker count without rebuilding anything (#193).
- **The Helm chart's backend gets a PodDisruptionBudget and
  topologySpreadConstraints**, closing a standing gap where draining one node
  could take every backend replica down at once (#194).
- **The Helm chart can autoscale workers on queue depth instead of only
  CPU**, through an optional KEDA-backed mode: cdxgen/Trivy pipelines are
  network- and disk-wait heavy, so CPU usage can read idle while the scan
  queue backs up. CPU-based autoscaling stays the default (#214).
- **The Celery worker fleet can subscribe separately to scan work and
  everything else**, in both the Helm chart and Compose, so an hour-long scan
  and a one-second alert no longer sit behind each other in the same queue.
  Both worker kinds subscribe to both queues by default until an operator
  narrows them, so a rolling upgrade drains whatever is left on the
  pre-split queue name first (#215).
- **Compose deployments get an install-time capacity formula and a
  queue-backlog alert.** Compose has no autoscaler, so the installation guide
  now derives a slot count from the box's resources, and a beat sweep pages
  Slack or Teams once either queue's backlog stays over threshold for a
  sustained window, with a cooldown against repeat pages (#216).
- **Six previously unbounded tables now age out on their own schedule** -
  expired refresh and password-reset tokens, and old notifications, webhook
  deliveries and report downloads - each on a daily Celery beat, reusing
  indexes the tables already had. The audit log is deliberately excluded and
  stays a manual, two-operator procedure; a new daily report says when that
  session is due (#217).
- **AI model and dataset licences are judged against how the model is
  actually used** - internal experimentation, shipped inside a product, or
  redistributed - rather than against one blanket rule, with the terms
  vendored as data so a scenario change changes the verdict without a
  re-upload. Advisory only: no build gate, no approval workflow (#92).
- **A 429 from the concurrency cap can estimate how long the wait is**, and a
  webhook delivery turned away for capacity or a full disk now retries
  automatically with backoff instead of waiting for an operator to redeliver
  it by hand (#223).
- **A source scan skips cdxgen entirely when nothing it depends on has
  changed** - same manifests and lockfiles, same scanner version, same
  scan-time configuration as the project's prior succeeded scan on the same
  ref - and reuses that scan's preserved SBOM instead of spending 5 to 30
  minutes regenerating an identical one. Vulnerability matching and licence
  classification always re-run against current data regardless (#225).
- **A scan now records what it actually looked at, and a new scan-detail
  section shows it.** A source scan records the manifests and lockfiles its
  fetched tree carried (`scans.input_manifests`); an ingested SBOM records
  what its generator claimed about itself (`scans.input_document`), read
  from the original uploaded bytes rather than TRUSCA's conversion of them.
  A new `GET /v1/scans/{scan_id}/provenance` route and scan-detail panel
  make both readable, so a scan that reports fewer components than expected
  can be answered - did it not find the package, or did it never see the
  file that declares it (#45, #46, #47).
- **A vendored-code match now reports how many files backed it.** Files
  matching one purl used to collapse into a component keyed on purl and
  version alone, which listed the same library more than once when its
  files disagreed about the version; the match now carries the file count
  instead (#59).
- **Every CVE id, purl and CVSS vector has a copy button that names what it
  copies**, and a CVE id links out to NVD and OSV. Two of those strings are
  monospace and truncate, so dragging to select used to hand you half a
  string with no sign it was half (#124).
- **The browser tab is named after the screen**, and the record on it, so two
  projects open side by side (or two entries in history) are distinguishable
  again (#105).
- **The approvals queue is addressable and names the requester.** Opening a
  row is a URL now instead of component state, so it survives a reload and
  can be shared; `?project=` scopes the queue to one project; the requester
  column resolves a name instead of eight characters of a user id (#119).
- **A new organization's dashboard says what to do next**, as a four-step
  checklist read from the server rather than a single static instruction,
  so "register a project" is no longer the entire onboarding experience
  (#135).
- **Vulnerabilities, components and the cross-project inventory can leave as
  a filtered CSV file**, matching exactly what the toolbar is showing, the
  way the audit log already could (#133).
- **The application shell gained a skip link, a keyboard-shortcut sheet, a
  combined profile menu, and sidebar count badges** on Scans and Approvals,
  so destinations carrying work waiting on a person no longer look identical
  to the ones that do not (#134).
- **Web fonts are served from this origin instead of a third-party CDN.**
  Every page load used to fetch Inter and JetBrains Mono from a font CDN,
  which fails outright on an air-gapped install and announces every user's
  browser to a third party on every load. The bundled files are the upstream
  OFL-1.1 releases, satisfying the licence's per-copy attribution requirement
  on their own (#122).
- **A webhook delivery records why it went unscanned**, replacing a single
  NULL that collapsed four different outcomes into one unanswerable question
  (#98).
- **The first-scan journey's empty states now say what is actually true and
  offer a way forward** - the recent-scans table, the scan list, the
  components table, the source viewer, the policy list and the integrations
  card all used to state a generic absence or blame a filter nobody had set
  (#140).
- **A scan's WebSocket streams say when they have stopped**, instead of
  showing a reconnect counter forever: the progress panel and the log panel
  each report their own state now, with a reason drawn from what the server
  actually sent rather than four largely incorrect close-code labels (#139,
  #143).
- **An unmatched route lands on a 404 inside the application shell** that
  names the address, instead of silently redirecting to `/login` as though
  the session had expired (#115).
- Helm chart: `env.extraEnv` and `env.extraEnvFrom` set any runtime variable
  the chart does not name, injected into backend, worker and beat. This is
  how a Helm install reaches OAuth sign-in, SMTP / Slack / Teams
  notifications, the vendored-code identification service and the Jira link,
  none of which were configurable there before (#81, #101).

### Changed

- **Minimum search query length raised from 2 to 3 characters.** A 2-character
  query bypasses the trigram indexes search relies on and falls back to a
  sequential scan; a 2-character partial match also hits the result cap
  without a useful answer (#212).
- **Component search (palette and full results page) narrowed to each
  project's latest scan**, matching how vulnerability and licence search
  already worked. Search cost used to grow with retained scan history - up
  to 30x - rather than with catalogue size. A component that only ever
  appeared in an older, superseded scan no longer surfaces in search (#218).
- **The search results page caps its total and facet counts** at 1,000
  matches instead of scanning the full match set on every keystroke. Below
  the cap counts stay exact; at or past it, the UI shows "N+" rather than a
  number it cannot vouch for (#219).
- **`api_keys.last_used_at` is now written at most once every 15 minutes**
  per key instead of on every authenticated request. The column's meaning
  changes accordingly, from "used at this exact instant" to "used within
  this interval," and the interval is documented in both guides (#209).
- **Postgres connection pool defaults lowered across every deployment
  shape** (prod and dev Compose, the demo overlay, Helm) so process count
  times pool size fits under Postgres' default `max_connections`. The old
  Helm defaults alone put the backend tier at 240 connections against a
  default ceiling of 100; a boot-time warning now fires when a deployment's
  declared shape still exceeds it (#192).
- Helm chart version and `appVersion` realigned with the portal at 0.21.0.
  They had drifted nine minor versions, so a default `helm install` ran an
  old portal unless the operator overrode `image.tag`. Bumping the chart is
  now a step in the release procedure (#81, #101).

### Fixed
- **The vulnerabilities table stopped at 100 findings, with no way to reach
  the rest.** A project with more than a hundred findings hid them silently.
  The list now pages the way the components table already did, and the
  licences and obligations grids, which had the identical defect, page the
  same way (#109, #111).
- **An organization with more than roughly 32,000 in-scope projects got a
  500 instead of a page.** The dashboard's scan-inventory query bound one
  parameter per project id, and the database driver refuses a statement past
  32,767 bound parameters. Past a configurable threshold the predicate now
  goes in as a single array parameter instead (#152).
- **The project detail header overflowed at 390px** on the Overview and
  Vulnerabilities tabs; the title block and the scan controls now stack
  instead of sharing a row below the small breakpoint (#222).
- **Five list screens lost their filters on reload**, and Back left the page
  instead of undoing the last change, because filter state lived in the
  component rather than the URL. A shared hook now keeps all five in the
  address bar (#125).
- **The API key create button was hidden from developers who could already
  issue a project-scoped key.** The button checked for team-admin-or-above;
  the backend has always allowed any team member to issue a key at that
  scope (#141).
- **OFL-1.1 (the SIL Open Font License) classified as `uncategorized`**
  instead of the weak-copyleft licence it is, so a component under it read
  as unknown everywhere in the UI. A licence-conflict rule for it exists now
  too (#150).
- **A Creative Commons NonCommercial licence normalised to plain CC-BY and
  passed the build gate.** The licence-name pattern let a wildcard swallow
  the `NonCommercial` and `NoDerivatives` clauses, so "Attribution-
  NonCommercial 4.0 International" stored, gated and displayed as an
  ordinary permissive licence. NC now classifies as forbidden and ND as
  conditional, and an unrecognised restricted variant fails closed instead
  of falling through to plain CC-BY (#50).
- **The conformance panel scored a dataset's governance as missing when the
  SBOM declared it correctly.** Registry v3 looks for the dataset cluster
  under CycloneDX's `data` field; the reader was still looking under
  `.componentData`, a name that only ever existed in the schema's type
  system, not in the JSON itself (#51).
- **The public webhook receiver could answer 500 instead of refusing
  cleanly.** `DISK_HARD_LIMIT_PCT` parsed through a bare `float()`, so a
  typo in that setting raised out of the disk guard on every delivery
  before a signature could even be checked; a value of `0` refused every
  scan with nothing in the log. The receiver also had no request body-size
  cap and no IP-keyed rate limit, the two bounds any surface that runs
  ahead of authentication needs. All three are fixed together, since they
  sit on the same unauthenticated code path (#64).
- **The OpenAPI schema did not describe the errors the API actually
  returns.** Every error leaves this API as an RFC 7807
  `application/problem+json` response, and the generated schema still
  declared only FastAPI's default 422 shape, with no 401, 403 or 404 on
  routes that return them - so a generated client trusted a shape the
  server never sent. The schema now states the real content type and the
  status codes each route can answer with (#77).
- **Every authenticated request loaded the current user in two statements
  instead of one**, a separate query per request for something a single
  join already answers. Folding it into one `LEFT JOIN` lowers the
  authenticated-read query budget by one statement on every request in the
  product (#208).
- **A single forbidden licence on a tri-licensed component was not
  re-checked against the licence registry.** cdxgen recorded only the first
  matching classifier where the registry knows all of them (e.g. a
  GPL/LGPL/MPL package, which should read conditional, not forbidden); the
  scan now re-checks the one case that matters instead of every component
  (#95).
- **The password-reset cooldown was compared against the application's
  clock instead of the database's**, which measured up to 2.8 seconds behind
  it on the same machine - enough to leave a configured cooldown window
  running longer than configured (#97).
- **AI-model license conformance missed a model that is an SBOM's own
  subject** rather than a dependency it names - an ML-BOM published about a
  model, not about the job that built it, read as containing no models at
  all, silently dropping the entire 51-check baseline (#93).
- **Plural translation keys were never resolved.** The build gate's
  known-malicious-package message used the old i18next v3 `_plural` suffix,
  which v4 does not read, so a build blocked on five packages reported one.
  `i18n:check` now rejects the old suffix, and a runtime contract test
  resolves every plural key in both locales (#102).
- **The five severity tiers had more than one Korean name.** Critical read
  as 치명 in five places and 심각 in one, and the portfolio legend was left
  in English in one more; a contract test now holds every place that names
  the whole scale to one vocabulary (#103).
- **Backend error messages reached Korean sessions in English** on 47 call
  sites that read the API's (always-English) RFC 7807 detail text directly
  instead of the translation keys sitting unused beside them. A shared
  `problemMessage()` helper now classifies the failure and translates the
  class, falling back to the backend's text only where nothing on the
  frontend knows better (#104, #106).
- **Counts rendered as raw digit strings with no thousands separator**, and
  a quiet trend window printed "+0 −0" as though two changes had cancelled
  out rather than nothing having happened (#130).
- **The audit log printed a raw UTC instant with no timezone**, while every
  other timestamp on the page rendered in the browser's own zone - the same
  moment could read as two different times with nothing to explain the gap.
  One shared formatter now names its zone everywhere (#126).
- **`?release=` on the releases list and detail endpoints answered whether a
  version label existed even for a team that could not read it** (403 for an
  existing label, 404 for a nonexistent one - a status-code oracle). The
  lookup is now team-scoped before it answers either way (#146).
- **A very large `page` query parameter caused a 500 instead of a 422.**
  Every listing endpoint bounded `page` below but not above, so an
  unbounded value reached Postgres as an out-of-range integer. All 19
  affected endpoints now share one ceiling (#74).
- **A NUL byte in a text field caused a 500 instead of a 422** on any
  endpoint that stores a caller-supplied string, since Postgres rejects
  `U+0000` in `text` and `jsonb` after validation has already passed (#79).
- **The Flagged-only component filter did nothing.** The toggle wrote a
  query parameter the fetch hook never declared, so the list never
  narrowed; a table width regression from the same period is also fixed
  (#70).
- **Backups failed with a permission error on the non-root worker.** Moving
  the worker to a fixed uid left the backups directory unclaimed by it on
  bind-mounted dev deployments; it now uses a named volume owned by that
  uid (#70).
- **A scan running past the Celery broker's visibility timeout could be
  redelivered to a second worker while the first was still running it**,
  letting one scan occupy two slots. The timeout is now derived from the
  scan hard time limit plus a margin instead of using Redis's 3600-second
  default (#195). Operators may see scan failures that this had previously
  been masking as a silent retry.
- **The reachability follow-up task had no time limit at all** and could pin
  a worker slot indefinitely on a hang outside its already-bounded
  `govulncheck` subprocess call (#196).
- **bcrypt password verification ran on the request event loop**, blocking
  every other request on that worker for its full ~213ms during every login
  and API-key check. Verification now offloads to a thread (#197).
- **SBOM export blocked the event loop while building and serializing large
  documents**, serializing every other request behind it; all four export
  formats now offload the same way the PDF/XLSX reports already did (#199).
- **The dashboard's action-queue recount issued one query per project**
  instead of batching every affected scan into one, and `/summary` carried
  no rate limit while the other dashboard routes did (#200).
- **The per-user WebSocket connection cap lived in a process-local dict**, so
  whether a second tab evicted the first depended on which worker process or
  pod the sockets happened to land on. It is now Redis-backed and exact
  across the deployment, and a new global cap refuses connections outright
  once the whole system is saturated instead of evicting an unrelated user
  (#202).
- **A worker pod's termination grace period (30s Kubernetes default, 10s
  Compose default) was far shorter than a scan can legitimately run**, so
  scaling the worker pool down under a growing queue could restart in-flight
  scans from zero and make the queue longer instead of shorter. Both now
  match the scan hard time limit with a margin, and a `preStop` hook
  triggers Celery's warm shutdown (#211).
- **A Helm-rendered Secret silently derived `API_KEY_HMAC_SECRET` from
  `secretKey` when left blank**, so the fail-closed check meant to catch a
  missing HMAC secret never fired, reopening the exact exposure the HMAC
  migration (#221) closed: a leaked `SECRET_KEY` would also expose API-key
  hashing. The chart now requires the value explicitly, the same as
  `secretKey` (#226).
- Container images stopped publishing a movable `latest` tag alongside the
  versioned one; `docker/metadata-action`'s `flavor: latest=auto` appended it
  automatically regardless of the workflow's own tag list (#72).

### Security
- **New API keys are hashed with HMAC-SHA256 instead of bcrypt.** An API-key
  secret is a 192-bit random value, not a human-chosen password, so bcrypt's
  deliberate slowness defends nothing while still costing roughly 213ms of
  CPU per verification. Keys issued before this release keep authenticating
  against their existing bcrypt hash; a new admin endpoint reports how many
  are still on the legacy format. The change reopened a timing oracle where
  response time alone could reveal whether a guessed key prefix existed on
  the legacy format, which is closed by padding every verification branch to
  a shared wall-clock floor until the fleet has migrated (#221). A related
  Helm gap that could silently reuse `SECRET_KEY` for this secret is fixed
  in the same release (#226, see Fixed).
- **The `redirect_after` parameter on the public OAuth authorize endpoint was
  never validated**, so a link could carry an absolute URL that travelled
  into the signed OAuth state and out of the callback as a redirect in the
  same response that sets the refresh cookie - an open redirect at the exact
  moment a lookalike page is most convincing. It is now checked when the
  state is minted and again when it is read, resolved only against the
  frontend's own origin. A related, lower-severity gap on the frontend's own
  post-login redirect is fixed in the same change (#120).
- **`/auth/reset-password` had no rate limit and verified every candidate
  reset token with a synchronous bcrypt loop** (up to 256 candidates) inside
  the request handler, letting an unauthenticated caller stall the whole
  worker for tens of seconds. It now shares login's 5/minute/IP default and
  runs the verify loop as one offloaded unit of work (#198).
- **Every production container now runs as its own unprivileged user
  instead of root.** The frontend image runs as `nginx`, the worker image
  (the last one still running as root, because its bundled SCA toolchain
  caches under whoever's `HOME` runs it) now runs as `trustedoss` with every
  cache path pinned under its home directory, and the Helm chart gives
  backend, frontend, worker, beat and redis a real pod and container
  security context: a pinned non-root uid, every capability dropped, no
  privilege escalation, and a sealed root filesystem where the image allows
  it (#62, #63, #65).
- **Worker image: patched several CVEs surfaced by scheduled image
  scanning** - cosign bumped past a `golang.org/x/net` denial-of-service
  (#91); two Go stdlib waves patched across the bundled toolchain, with a
  documented reach analysis for the two prebuilt binaries (cosign, the
  Docker CLI) that ship their own Go runtime ahead of upstream fixing it
  (#116, #127); and cdxgen's bundled `jsonata` (arbitrary code execution via
  crafted expressions) and `tar` (path-length denial-of-service) patched via
  the existing npm-pack-swap pattern (#201).

## [0.21.0] — 2026-08-10

### Added
- **Every CycloneDX SBOM is measured against the 2026 minimum elements.** The
  2026 Minimum Elements for a Software Bill of Materials (v2.1, 2026-07-29,
  CISA/NSA/FBI with fifteen international partners) replace the NTIA elements of
  2021 and apply to all software, so the baseline carries no condition — 17 data
  fields and 6 practices, 23 checks. Every one is advisory: the guidance accepts
  an explicit statement that a value is unknown in place of the value, so
  promoting a check would fail an SBOM for a value it may legitimately not have.
  Four practices describe how an organisation operates and carry a review note
  rather than a score. The regulatory crosswalk's US framework moves onto these
  elements, and its rollup now states `failed` instead of leaving it as the
  remainder — the four counters partition the total.
- **A project can declare the licence it ships under, and every dependency is
  judged against it.** A conflict exists only relative to an outbound licence, so
  the policy axis could not express one. Declaring it turns on a verdict column,
  filter and summary on the Compliance grid, with the reasoning shown in the
  drawer. No declaration means no verdicts — an empty column is not a clean
  result. Migration 0050.
- **Exports state their generation context, author and tool.** The lifecycle
  phase follows from the scan kind (source manifests pre-build, a built image
  post-build); an ingested supplier document is re-exported with no phase, since
  converting someone else's document does not make us its author. `SBOM_AUTHOR`
  declares the author and the field is omitted when unset rather than filled with
  a placeholder. The document also states once whether an empty field is unknown
  or withheld.
- **The conformance panel shows the CycloneDX fragment that would satisfy a
  missing element**, for both baselines, in a fold-away block. Guidance is no
  longer attached to rows that already pass.

### Fixed
- **A pull request's scan described the base branch.** Every source scan ran
  `git clone --depth 1`, which takes the remote's default branch; the ref
  travelled alongside as a retention key only. A PR that added a vulnerable
  dependency passed, and a critical CVE on `main` blocked PRs that had nothing to
  do with it. The worker now fetches and checks out the ref. A ref that has since
  vanished falls back to the default branch and records `metadata.ref_fallback`,
  because a verdict from a substituted target must be distinguishable.
- **A supplier SBOM of distro packages reported zero vulnerabilities.** Trivy
  picks a distro advisory database from an `operating-system` component, not from
  package PURLs, so an SBOM listing every rpm on an image — each PURL well formed
  — matched nothing. Measured on Trivy 0.71.2: 0 findings without the component,
  306 with it; SPDX behaves the same way. The distro is now inferred from the
  packages and an enriched copy is scanned; the upload itself is never edited,
  since it backs the conformance verdict and the signature bundle. An
  unrecognised distro contributes nothing and the document is scanned as it
  arrived.
- **Distro findings were dropped between the scanner and the database.** Trivy
  labels an OS-package result with the distro (`centos`, `alpine`), which no PURL
  reconstruction maps, so findings it had matched were discarded as "no purl".
  The PURL Trivy attaches to each finding is now used as a fallback;
  reconstruction stays first, so every ecosystem that already matched is
  unaffected.
- **Container scans recorded every package as an Alpine package.** Persistence
  hardcoded `pkg:apk/{name}@{version}` and package type `apk` for every image, so
  a Rocky image's rpms, a Debian image's debs and `pip` inside a Python image were
  all inventoried under the wrong ecosystem. No finding was lost, so the counts
  were right and only the identity was wrong. The ecosystem the scanner reports
  is now recorded. **Existing rows are not rewritten**: re-scan an rpm or deb
  image to correct its inventory, and see the upgrade guide — a re-scan resets
  that project's vulnerability triage, because verdicts are keyed on the
  component and the corrected package is a different component. Deployments that
  only scanned Alpine images are unaffected.
- **A CI container scan could never succeed.** Neither CI client could send
  `image_ref`, which the worker requires, so every container scan they triggered
  queued, waited for a worker and died there. The action and the GitLab template
  now take the image, and the request is rejected at trigger time instead.
- **A second CI run against the same ref failed the build.** The portal allows
  one active scan per (project, ref) and answered a second trigger with 409,
  which all three CI clients treated as fatal — so GitHub's own recommended
  `cancel-in-progress` workflow broke itself. The 409 now names the scan holding
  the ref and the clients wait on it. Polling survives a blip rather than
  discarding a nearly-finished scan, and 429 honours `Retry-After`.
- **A push could go unscanned while the delivery log said otherwise.** A delivery
  skipped because the ref already had a running scan was reported as
  `duplicate` — this API's word for a replayed delivery — so an operator saw a
  commit as handled when nothing had scanned it. It now says
  `skipped_active_scan`. That path also answered 500, which the Git host retried.
  Pull-request events carry no top-level ref, so webhook-triggered PR scans were
  stored ref-less; they are now keyed `pr-N` / `mr-N` like the CI clients' scans.
- **The webhook receiver ignored the capacity guards.** It built scan rows
  directly, counting against neither the team concurrency cap nor the disk limit.
  It now asks before recording the delivery, so a redelivery recovers once
  capacity frees up.
- **Nested components were invisible.** CycloneDX lets a component declare its
  own `components` array — a bundled dependency, an image layer's packages — and
  only the top level was read. Persistence dropped the nested entries,
  conformance scored a denominator without them, and a Trivy finding against one
  was resolved by PURL to a row that was never written, so the finding vanished
  with nothing logged.
- **File entries were counted against the package fields.** A file carries no
  package version and no PURL type, so counting file entries against those fields
  reported a document as short on what its entries cannot hold. Files are now
  asked for the identifier they can carry, and the coverage detail names how many
  components were measured against how many were left out.
- **The signed document said less than the exported one.** The 2026
  minimum-element statements landed on the export route first, leaving the SBOM a
  consumer actually receives as the silent one. Both routes now apply them, and
  on the scan route the stamp runs before the artifact is persisted, so the bytes
  that are signed are the bytes that carry the statements.
- **Every SBOM asserted a release that does not exist.** The builder version
  defaulted to `2.3.0-dev` and no deployment set `TRUSTEDOSS_VERSION`, so SLSA
  provenance, the About screen and every SBOM stated a placeholder. Release images
  inject the tag at build time and the default is now `unknown`.
- **The regulatory crosswalk's disclaimer named the wrong product.** The
  conformance panel's legal notice began "BomLens does not certify or determine
  compliance…" — the name of the sibling project the crosswalk data was
  vendored from, not the product showing it. It now reads TRUSCA, in both
  languages. Installations on 0.20.x still show the old wording until they
  upgrade. Attribution to the upstream project is unaffected and stays where
  Apache-2.0 §4(d) puts it, in `THIRD_PARTY_NOTICES.md`; the changes made to
  the vendored files are now stated there per §4(b). A guard test walks every
  vendored data file so a re-copy cannot quietly bring the name back, and the
  disclaimer the API serves is now pinned to the copy quoted in the SBOM upload
  guide — the two had drifted while the guide promised they matched.
- **The CI guides promised things that were not there.** The webhook secret
  recipe imported a function that does not exist, the Jenkins quickstart graded a
  failed scan against an older one, and three guides pointed at a portal page and
  API key scopes that do not exist. The action now emits the `epss-gate-count`
  output its guide documented, with a contract test so the two cannot drift
  again.

### Changed
- **The conformance panel leads with what blocks the SBOM** — mandatory
  failures, advisory shortfalls, rows needing a person — and gives each baseline
  its own section, so 23 advisory rows cannot push the mandatory checks down the
  page.

## [0.20.1] — 2026-08-05

### Added
- **Known-malicious packages now fail the build — this axis is on by default.**
  A build that passed on 0.20.0 can fail on 0.20.1 if it carries a package named
  by an OSV `MAL-` advisory. Severity is not weighed: the published artifact is
  the attack, so there is no version to upgrade to. An upstream false positive
  would otherwise stop every build until the advisory is retracted, so a licence
  policy can carry `malicious_exceptions` — package, reason, and a **required**
  expiry capped at `MALICIOUS_WAIVE_MAX_DAYS` (30). Set
  `GATE_MALICIOUS_ENABLED=false` to keep the verdicts visible without blocking.
- **A weekly re-check catches packages flagged after they shipped.** Verdicts
  previously came only from a scan, and nothing re-scans an old release, so a
  package named by an advisory published after the last scan stayed unflagged.
  The beat runs Sundays 02:40 UTC and alerts the teams whose latest scan carries
  it. Rebuilding the snapshot from OSV is a separate switch
  (`MALICIOUS_REFRESH_ENABLED`, off by default); the re-check itself needs no
  network, so an air-gapped install still picks up a newer snapshot from an
  upgrade. `admin/health` gains a status panel.
- **A version label is a permanent address for a snapshot.** Two succeeded scans
  could carry the same `metadata.release`, so "which snapshot is 4.0?" had no
  answer; a labelled scan now supersedes earlier ones with the same label, and
  the displaced scan is exempt from the reclaim sweep. `?release=4.0` works on
  the releases list and on fourteen detail endpoints, so `/notice?release=4.0`
  no longer requires knowing a scan UUID. Migration 0046.

### Changed
- **Scans serialize per branch, not per project.** Pushing to `main` and
  `release/1.x` at once made one CI job wait on the other or take a 409 it could
  do nothing about, though the branches write disjoint snapshots. Migration 0047
  rebuilds the index on `(project_id, ref)`.
- **The gate reads current state from the project's main line**, not from
  whichever scan finished last, so a feature-branch scan no longer decides
  whether `main` is passing.

### Removed
- **The documentation comparison page**, along with its sidebar entry and the
  thirteen links that pointed at it. Each link now goes to the page that holds
  the detail it was reaching for: the roadmap, the introduction, `data-sources`,
  or the licence classification table in `components-and-licenses`.

### Fixed
- **The malicious verdict is decided from the PURL**, not a sibling field an SBOM
  upload could set — that let an upload clear the shared catalogue's flags for
  every project.
- **NOTICE downloads honour the `?scan_id=` release pin** instead of always
  serving the newest scan.
- **The notification inbox showed a raw translation key for `vuln_sla_breach`.**
  The kind shipped without a frontend label; the shared vocabulary fixture that
  exists to catch that was wired to only one side, and now guards both.
- **The demo deploy path.** `upgrade.sh` hardcoded `-f docker-compose.yml` and
  dropped the demo overlay, the required backup did not run with the stack down,
  and a failed deploy left the service stopped.
- Korean term spellings and one mistranslation; the release list is now called
  "releases", with "version" reserved for the label.

### Security
- **`cryptography` bumped for CVE-2026-69247.**
- **`brace-expansion` and `ip-address` pinned to fixed versions in the worker
  image**, sweeping npm's own dependency tree rather than only cdxgen's.

## [0.20.0] — 2026-08-03

No itemised entry was written when this release was tagged, and the notable
change below is the only one recovered. Later releases are itemised in full.

### Security
- **Worker image: replace npm's bundled brace-expansion 5.0.7 (CVE-2026-14257,
  HIGH ReDoS) with 5.0.8.** npm is a build-time tool in the worker image and is
  never invoked at runtime, so the flaw was not runtime-reachable, but 5.0.8 is
  a drop-in patch — the Dockerfile now npm-pack-swaps the vulnerable copy (same
  pattern as the cdxgen tar override) rather than blanket-ignoring the CVE ID.
  Clears the `image-scan (worker)` gate that was blocking all PRs.

## [0.19.2] — 2026-07-25

### Fixed
- **Maven / Java scans now report their vulnerabilities (they previously showed
  zero).** Trivy names Maven packages `groupId:artifactId` (a colon), but the
  finding→component matcher percent-encoded that colon (`group%3Aartifact`)
  instead of splitting it onto the PURL namespace path (`group/artifact`), and
  it compared PURLs by exact string — so a stored
  `pkg:maven/g/a@v?type=jar` never matched a Trivy finding. Every Maven/Java
  component was skipped as "unknown component", so a Java SBOM (uploaded or
  source-scanned) reported **0 CVEs even when Trivy found many** (e.g. a Spring
  Boot SBOM: Trivy found 65, TRUSCA persisted 0). `_build_purl` now splits the
  Maven colon, and the component lookup ignores PURL qualifiers (`?type=jar`
  etc. — Trivy omits them, cdxgen/BomLens include them, and they are not part of
  the package identity). The `_build_purl` unit fixtures now use the real
  `groupId:artifactId` form (hardening rule **H-1**: a synthetic slash fixture
  had masked this). Follow-up: a Maven persist-boundary integration test with a
  real Trivy fixture + `?type=jar` component.

## [0.19.1] — 2026-07-25

### Fixed
- **SBOM ingest no longer 500s on a fresh deployment.** The backend runs as a
  non-root user while the worker runs as root, and they share the `/workspace`
  volume; on a fresh named volume the mount root is `root:root 0755`, so the
  backend could not create the `sbom-ingest/…` subtree and `POST
  /v1/projects/{id}/sbom-ingest` failed with `PermissionError` (HTTP 500). A new
  worker-boot hook (`tasks.workspace_prep`, a `worker_ready` handler) makes the
  shared workspace writable (mode 1777) once at boot. Source scans were
  unaffected (the root worker did that writing); SBOM upload — the
  BomLens → TRUSCA path — now works out of the box.
- **`install.sh` succeeds on a host with fewer than 4 CPUs.** The base compose
  capped the worker at `cpus: "4.0"`; under Compose V2 a limit greater than the
  host's online CPU count is a HARD error at `up`, so the bring-up failed on a
  2-vCPU box (the CAX11 / CX23 runbook default). The cap is now
  `${WORKER_CPU_LIMIT:-4.0}` and `install.sh` clamps it to the host CPU count
  (hosts with ≥ 4 CPUs keep 4.0).

### Changed
- **Login demo hint points sandbox users to the right account.** The public-demo
  login helper now notes that running a live scan or uploading a BomLens SBOM
  requires signing in as `dev@demo.trustedoss.dev` — the Demo Sandbox project is
  team-scoped and not visible to the browse-oriented `frontend-admin` account the
  hint advertises.

## [0.19.0] — 2026-07-25

### Added
- **Public demo sandbox scans (opt-in).** The read-only demo can now let
  visitors run a bounded live scan or upload a BomLens-produced SBOM, without
  giving up the read-only safety boundary. Enabled only when both
  `DEMO_READ_ONLY` and the new `DEMO_ALLOW_SANDBOX_SCANS` are set — off by
  default, so a normal read-only demo stays fully locked. When on, exactly two
  write paths open (`POST /v1/projects/{id}/scans`, `POST
  /v1/projects/{id}/sbom-ingest`) and only against the seeded "Demo Sandbox"
  project; every other write, other project, and non-source scan kind is
  refused (403 / 422). Container scans are blocked in the sandbox (no
  unguarded image-ref pull). The deployment ships tight bounds — 10 MiB source
  input, 10 MiB / 3000-component SBOM ingest, one scan at a time, scancode off,
  a 2 GiB worker memory cap so a runaway scan is OOM-killed inside its
  container rather than taking down the host — and boot fails fast if the
  carve-out is on without those bounds applied. The SPA re-enables the scan /
  upload affordances on the sandbox project only, with guidance to run larger
  projects in BomLens and upload the SBOM, and a shared-public-sandbox warning.
  Runs comfortably on a small (~4 GB) box; see the Hetzner CAX11 path in the
  operator runbook. Producer-Reviewer: security review sign-off after two
  rounds (SSRF, sandbox confinement, resource bounds).

### Changed
- **First-time visitors default to English.** The language detector no longer
  falls back to the browser locale for a fresh visitor — with no stored choice
  it uses the app's English default (English is the product's primary language
  and the public demo serves a global audience). A visitor's explicit language
  pick is still remembered via `localStorage` and restored on return.

### Fixed
- **Demo read-only lock is now actually enforced in the deployed stack.**
  `DEMO_READ_ONLY` / `DEMO_ALLOW_SANDBOX_SCANS` were set in `.env` but never
  passed into the backend container, so the backend read them as unset and the
  public read-only boundary silently stayed OFF (writes were accepted). The
  demo overlay now plumbs both flags into backend/worker/beat; verified via
  `/health` (`demo_read_only:true`) and a write probe (`POST` → 403).
- **Traefik works on Docker Engine 29+.** Docker 29 raised its minimum
  negotiable API to 1.44 and rejects Traefik v3.2.1's legacy 1.24 client, so
  the docker provider discovered no routers and served its self-signed default
  cert (no Let's Encrypt, no routing). Bumped Traefik to v3.6.1, which
  negotiates the API version with the daemon.
- **`security-headers` middleware is now defined.** The backend and frontend
  routers referenced `security-headers@file`, but no file provider or dynamic
  config ever defined it — so once the docker provider worked (Traefik ≥ v3.6.1
  on Docker 29) both routers became invalid. It is now defined via
  docker-provider labels and referenced as `@docker` (HSTS, nosniff,
  frame-deny, referrer-policy).

## [0.18.0] — 2026-07-25

### Added
- **Vulnerability SLA / aging tracking.** Findings now carry a project-level
  first-detection timestamp (`first_detected_at`) that survives re-scans,
  re-matches and container re-scans — the remediation clock no longer resets
  every scan. Severity-based SLA due dates ride on top
  (`VULN_SLA_DAYS_CRITICAL/HIGH/MEDIUM/LOW`, defaults 7/30/90/180; info and
  unknown severities carry no SLA), served on the vulnerability list and
  detail APIs as `first_detected_at` / `sla_due_date` / `sla_status`
  (overdue · imminent · ok) with an `sla=` filter and `sort=sla_due`. The
  Vulnerabilities tab gains an "SLA due" column, an inline SLA filter and a
  drawer chip with the first-detected line. A daily sweep
  (`trustedoss.vuln_sla_sweep`, toggle `VULN_SLA_ALERTS_ENABLED`, default on)
  notifies the owning team once per project when open findings cross their
  due date (notification kind `vuln_sla_breach`, per-user preferences
  respected). Closes completeness-master-plan §9 X1 — the aging /
  "remediate without undue delay" gap the CRA compliance mapping had to
  flag as a limitation.
- **SBOM conformance: regulatory field checks + crosswalk.** Uploaded-SBOM
  conformance scoring gains five advisory per-component field checks named by
  the regulatory baselines (BSI TR-03183-2 for the EU CRA, the NTIA minimum
  elements): SHA-512 checksum, component creator, component filename, source /
  distribution URI, and delivered-file properties coverage. They are
  verdict-neutral — they describe how well the SBOM would answer a regulator
  and never move the pass / warn / fail badge (`SBOM_CONFORMANCE_FIELD_MIN_PCT`,
  default 80, tunes the coverage bar). The conformance response and panel gain
  a regulatory crosswalk: per-framework rollups (BSI TR-03183-2, NTIA, EU AI
  Act Annex IV, the Korean AI Framework Act) showing which mapped requirements
  are present, a gap, or human-review-only — explicitly a
  documentation-preparation aid with the vendored disclaimer, not a compliance
  determination. Coverage checks also stop failing zero-package SBOMs
  ("no packages to measure" instead of "0%"), and dataset (`type: "data"`)
  components no longer count against package-only fields such as PURL
  coverage. Vendored from and parity with BomLens (sktelecom/sbom-tools #454,
  #457, #462).
- **Version currency: "behind latest patch" component signal.** A sibling of
  the EOL flag, answering a different question — not "is this release line
  dead?" but "is this version behind the newest patch of its (still-supported)
  release line?". It reuses the vendored endoflife.date snapshot (each cycle
  carries its newest patch), so it is fully offline — no new network at scan
  time. Components in the Components tab and drawer gain an "Outdated" badge
  (a lower-urgency amber-below tone than EOL) with the latest patch version, an
  "Outdated only" filter (`?outdated=true`), and a project-Overview "N
  outdated" chip. The deps.dev "absolute-newest across the ecosystem / N
  releases behind" enrichment is a separate opt-in egress path, not included
  here.
- **Vulnerabilities "Group by upgrade" view.** The project Vulnerabilities tab
  gains a Flat ⇄ By upgrade toggle. "By upgrade" replaces the flat finding list
  with the whole-project set of remediation clusters — each the *minimum safe
  upgrade* for one component (the semver-maximum of its open findings' fix
  versions), showing "Upgrade {component} {from} → {to}" and how many findings
  it resolves, expandable to the findings themselves (which still open the same
  drawer). Components whose open findings have no published fix are grouped
  under "No upgrade available" rather than given a misleading partial bump.
  Served by `GET /v1/projects/{id}/vulnerabilities/upgrade-clusters`, which
  reuses the existing upgrade-recommendation engine and the build gate's own
  open-status set, so the cluster counts stay in lock-step with the gate.

### Documentation
- **Wave 7 documentation parity.** New pages, EN + KO: a **Triage** guide
  (`user-guide/triage.md`) that consolidates how a finding flows across VEX
  vulnerability triage, component approval, and the build gate — and makes
  explicit that a rejected component approval does not gate the build; an
  **Analysis types** reference (`reference/analysis-types.md`) matrix of source
  SBOM scan / container scan / policy gate / (planned) reachability; a
  **Best practices** category (scan frequency, policy design, team structure,
  upgrade cadence); and an **FAQ** (`reference/faq.md`) link hub. Also wired the
  previously-unlisted v0.13.1 and v0.14.0 release notes into the sidebar.

### Added
- **Container scans surface base-image OS end-of-life (EOSL).** Trivy reports
  whether a scanned image's base OS release is past its end-of-service-life —
  it no longer receives upstream security fixes, so newly disclosed CVEs will
  never be patched on it, a risk that no individual package CVE captures. We
  now persist that OS family/release + EOSL flag (into `scan_metadata`, no
  migration) and show an "OS end-of-life" panel on the scan detail page when
  the release is EOL. The verdict comes from Trivy's bundled database (no extra
  network), so a stale database may not yet flag a recently retired release.

### Fixed
- **Dynamic-scan sidecar now targets the git-clone root.** With
  `SCAN_EXECUTOR=local_docker`, an Android scan of a **git** repository routed
  to the sidecar but read the compileSdk and ran the build from the outer
  workspace directory instead of the clone root a level below — so it picked
  the default SDK image and scanned an empty directory. (Language detection is
  non-recursive and the sidecar targets a single directory, unlike the default
  in-process cdxgen which recurses.) The scan executor now carries the resolved
  project root and the sidecar uses it. Only affects the opt-in `local_docker`
  executor; the default in-process path was unaffected.

### Added
- **License enrichment now covers RubyGems and NuGet, and is air-gap gated
  (`LICENSE_FETCH_ENABLED`).** When cdxgen emits a component with no SPDX
  license — the common case for a bare `requirements.txt`, `Gemfile`, or
  `.csproj` — the pipeline looks the license up in the component's public
  registry and records it as a *concluded* finding, pulling the "unknown"
  license ratio down. Gem (`rubygems.org`) and NuGet (`api.nuget.org`)
  fetchers join the existing PyPI / Maven / crates.io / pkg.go.dev set, so
  Ruby and .NET dependencies are no longer 100% unknown. The lookup was
  previously unconditional scan-time egress; it now respects an
  `LICENSE_FETCH_ENABLED` flag (default **on** — only a package name+version
  leaves the network) so an air-gapped deployment sets it `false` to skip the
  fetch cleanly instead of paying a per-component network timeout.
- **Korean license content (summaries + obligations).** When the interface
  language is Korean, each classification-catalog license's plain-language
  summary and its obligation text now render in Korean, with the authoritative
  English original one click away (the canonical license text stays English).
  Covers the finite 52-license catalog; licenses outside it fall back to
  English. No schema change — the translations live in a code catalog and are
  attached to the API responses, with an EN↔KO drift contract test.
- **Policy-aware SBOM export profiles.** `GET /v1/projects/{id}/sbom` accepts
  an optional `profile`: `policy-annotated` flags each component that violates
  the project's effective license policy in place (CycloneDX `properties` /
  SPDX annotations, for forbidden and conditional licenses); `policy-filtered`
  drops forbidden components (and the vulnerability entries referencing them),
  recording the excluded count on the document. The default export is
  unchanged and byte-stable. Profile exports are **not** cosign-signed — the
  signature covers only the canonical default SBOM.

## [0.14.0] — 2026-07-16

### Added
- **Audit trail for external side effects.** Posting/updating a gate PR
  comment (`sca_pr_comment.posted` / `.updated`) and uploading a source
  archive (`source_archive.uploaded`) now write explicit audit rows with
  full request context — both actions previously left no trail because the
  automatic audit listener only sees DB rows. Explicit rows also run their
  diff through the sensitive-column masker.
- **Global mutation error toast (frontend).** A cache-level error handler
  guarantees no failed write stays silent: any mutation that does not
  surface its own error now raises an error toast with the RFC 7807
  `detail`. Existing call sites keep their local error UX via an explicit
  opt-out; 422 validation problems stay inline per the design system. The
  ErrorBoundary fallback is now translated (EN/KO) and announced via
  `role="alert"`.
- **EOL operations: weekly refresh beat + admin health panel.** A weekly
  Celery beat re-stamps the component catalog against the newest
  endoflife.date snapshot (so release upgrades reach existing rows without
  a re-scan, and stamps are cleared when the whitelist shrinks) and — only
  when `EOL_REFRESH_ENABLED=true`, off by default — fetches fresh lifecycle
  data with a sanity floor that stops a gutted sweep from displacing a good
  dataset. The admin/health page gains an endoflife.date snapshot panel
  (dataset age with a 180-day stale warning, flagged totals, last tick,
  next fire) at `GET /v1/admin/eol/health`.
- **End-of-life (EOL) component flagging.** Components matching a curated
  endoflife.date product whitelist (Spring Boot, Express, Django, Rails,
  Angular, Vue, Next.js, Symfony, Laravel, Spring Framework) are stamped
  with their lifecycle verdict on the shared catalog. The Components tab
  gains an EOL column/badge and an "EOL only" filter (`?eol=true`), the
  drawer an End-of-life row, and the project Overview an EOL count that
  deep-links to the filtered list. Verdicts come from a snapshot vendored
  with the release — zero network at scan time, air-gap safe
  (`EOL_SNAPSHOT_PATH` mounts a fresher snapshot; `EOL_ENABLED=false`
  disables).
- **iOS CocoaPods/SPM lockfile scanning.** A `Podfile` used to crash the
  whole source scan (cdxgen's cocoapods cataloger throws without the `pod`
  CLI). The scanner now excludes that cataloger and reconstructs pods —
  components AND dependency graph, subspecs included — offline from the
  committed `Podfile.lock`. Repos with only a committed `Package.resolved`
  now route to the swift environment, and the sidecar executors no longer
  re-run `swift package resolve` over a committed lockfile.
- **Runtime-scope SBOM filtering (default ON).** Source scans now drop
  non-deployable dependencies from the cdxgen SBOM before persist, signing and
  vulnerability matching: Maven `test`/`provided` nodes (cdxgen scope tags
  `optional`/`excluded`) and npm `devDependencies` (lockfile-classified `dev`).
  CVE counts and license obligations now describe the artifact that actually
  ships. **Component and CVE counts drop on the first re-scan of affected
  Maven/npm projects** — the scan summary records how many components were
  excluded, and `SCAN_SCOPE_FILTER_ENABLED=false` (or the per-ecosystem
  `SCAN_SCOPE_FILTER_MAVEN_ENABLED` / `SCAN_SCOPE_FILTER_NODE_ENABLED`)
  restores the full graph. SBOMs uploaded via the ingest API are never
  filtered — an uploaded SBOM is the supplier's declared truth.

### Fixed
- **Source-archive zip-ratio guard no longer rejects real OSS trees.** The
  flat 200x per-member compression-ratio ceiling blocked archives carrying
  tiny sparse fixtures (Juice Shop 17.0.0 ships two test PDFs at 918x/940x
  that inflate to ~150–225 KB). The ceiling now applies only to members
  declaring more than `SOURCE_ARCHIVE_RATIO_GUARD_MIN_BYTES` uncompressed
  (default 10 MiB); the streamed total-extracted cap remains the
  authoritative bomb guard and 42.zip-class members are still rejected. The
  rejection message now names the member and the resolving env knobs.
- **`seed_demo --demo-only` restores the documented 5-project quickstart.**
  The verify-baseline fixtures the default seed creates (per the
  seed-baseline agreement) had pushed the visible project list to 8, and
  the docs-uat quickstart-gate had failed nightly since 2026-06-10. The
  quickstart guide's seed command now uses the flag; the default seed is
  unchanged for the verify-specs nightly and Tier-3 runs.

### Security
- **Worker Go toolchain 1.25.11 → 1.25.12** — clears Go stdlib
  CVE-2026-39822 (`os.Root` symlink-following directory traversal, HIGH)
  on the bundled Go binaries and govulncheck. cosign/docker CLI carry the
  same stdlib finding with no upstream rebuild available yet — suppressed
  as UNREACHED with a re-evaluate deadline (`.trivyignore`).

## [0.13.1] — 2026-07-07

A fixes-only patch release: repairs fresh role-separated (L1) installs and
deployments, and picks up a security bump. No feature or schema changes.

### Fixed
- **L1 role provisioning: `trustedoss_app` was never created.**
  `scripts/postgres-init.sh` interpolated the role name / password inside a
  dollar-quoted `DO $$ … $$` block, where psql performs no variable
  substitution, so the literal `:'app_user'` reached the server and aborted the
  init script (`syntax error at or near ":"`). Every L1 backend then failed
  password auth as `trustedoss_app`. Role creation now uses `SELECT format(…)
  … \gexec` with `WHERE NOT EXISTS` — SQL-quoted and idempotent. (#466)
- **`AUTO_MIGRATE` was never plumbed into the container.** `install.sh` writes
  `AUTO_MIGRATE=false` on L1 stacks (migrations run once as the owner role), but
  the compose file never referenced `${AUTO_MIGRATE}`, so the backend entrypoint
  defaulted back to `true` and attempted DDL as the unprivileged app role. (#466)
- **install.sh L1 path: owner-password consistency + staged boot.** The secret
  block is now idempotent — `POSTGRES_PASSWORD` is the single source of truth for
  the owner password and is never rotated on re-run — and boot is staged
  (postgres+redis+backend → wait `/health` → owner-role `alembic upgrade head` →
  wait `/health/ready` → full fleet) so the worker's `depends_on backend:
  service_healthy` no longer deadlocks under `AUTO_MIGRATE=false`. A fresh
  install now also generates a strong random owner password instead of the
  shipped default. (#470)
- **Dev backend image now auto-migrates.** `apps/backend/Dockerfile` had a `CMD`
  but no `ENTRYPOINT`, so the dev container skipped `docker-entrypoint.sh` and
  never ran its migration — `/health/ready` stayed 503 and the backend was
  permanently unhealthy. It now carries the entrypoint like the production
  image. (#469)

### Security
- **`python-multipart` 0.0.30 → 0.0.31** — picks up the fix for CVE-2026-53540.
  Ships in the backend image. (#472)

### Internal
- Release notes are now stripped of Docusaurus front matter before being
  published to GitHub Releases (the closing `---` was rendering the metadata
  block as a giant heading). (#473)
- Release-gate CI hardening: cold-boot postgres readiness race, dev-runtime
  boot mode, docker-compose V1 nested-DSN interpolation, and health-gated
  (not `up`-exit-gated) patience. (#462, #463, #464, #465)
- Added L1 role-separated `install-uat` coverage and a `postgres-init` role
  contract gate. (#467, #468)

## [0.13.0] — 2026-07-04

A broad parity release closing the BomLens capability gap — additive throughout;
the one external-egress capability (SCANOSS) is off by default.

### Added
- **SCANOSS vendored-OSS identification (opt-in, off by default)** — an optional
  scan stage that fingerprints the source tree and matches copied-in
  ("vendored") open source against the SCANOSS knowledge base, recording
  full-file matches as components with detected licenses. This closes the gap
  for C/C++ / embedded trees that have no package manifest, where cdxgen alone
  finds almost nothing. It is **disabled by default** and gated on
  `SCANOSS_ENABLED=true`: unlike a local dev tool, a self-hosted portal must not
  send file fingerprints to an external API without explicit operator consent.
  When enabled, only file **fingerprints** (never source) are sent to
  `SCANOSS_API_URL` (default `api.osskb.org`, overridable for a self-hosted
  SCANOSS); snippet matches are skipped to keep results clean, and the stage
  degrades to a no-op on any error so a scan never fails because of it.
- **Global search (⌘K)** — the command palette (⌘K / Ctrl+K) gains cross-project
  **Components** and **CVEs** groups alongside Projects and Pages, backed by the
  new `GET /v1/search` endpoint. Results are scoped server-side to the caller's
  teams through a single `team_scope_filter` chokepoint — another team's
  components or vulnerabilities never appear. Component hits deep-link to the
  project's Components tab filtered to the term; CVE hits to its Vulnerabilities
  tab. Queries run from two characters, debounced, capped at 20 per group.
- **Dependency graph view** — the Components tab gains a **Table / Graph** toggle.
  The graph view renders the scan's resolved dependency graph (every parent →
  child edge the scanner recorded) as an interactive cytoscape node-link diagram
  with a severity-coloured node per component, a search highlight, and a
  click-to-detail panel — backed by the new
  `GET /v1/projects/{id}/dependency-graph` endpoint (serialised from the existing
  `component_dependency_edges` table; no migration). The choice mirrors into
  `?view=graph`. Graphs past the server node cap
  (`DEPENDENCY_GRAPH_MAX_NODES`, default 5000) or with no recorded edges fall
  back to a banner / collapsible tree so the view stays usable at scale.
- **Excel (`.xlsx`) vulnerability report** — the project vulnerability report can
  now be downloaded as an Excel workbook in addition to PDF, from the **Excel**
  button on the Reports tab's Vulnerability-report card (or
  `GET /v1/projects/{id}/vulnerability-report.xlsx`). The workbook has three
  sheets — Overview (risk score, severity + license distribution), Components,
  and Vulnerabilities (CVE, CVSS, EPSS, KEV state + due date, affected
  component) — and each download is recorded in the export history as
  `vuln_xlsx`. Cell values sourced from scanned third-party metadata are
  neutralised against spreadsheet formula injection (a value starting with
  `= + - @` is written as literal text — CWE-1236). This closes the CLAUDE.md
  "Excel / PDF reports" commitment, which previously shipped PDF only.
- **License classification catalog expansion (32 → 52 licenses)** — the license
  categoriser, obligation catalog, and bundled full-text set grew by 20 common
  SPDX licenses so fewer components land as `unknown`. New allowed (permissive)
  entries: BSL-1.0, Artistic-2.0, PostgreSQL, X11, NTP, Ruby, PHP-3.01, UPL-1.0,
  MIT-0, BlueOak-1.0.0, AFL-3.0, MS-PL, Libpng, CC-BY-4.0, curl, OpenSSL,
  BSD-4-Clause; new conditional (share-alike / reciprocal) entries: OFL-1.1,
  CC-BY-SA-4.0, MS-RL. Each ships its structured obligations and its verbatim
  SPDX full text for the NOTICE. A component that declares a license by
  **free-text name** with no SPDX id (e.g. `"Apache License, Version 2.0"`) is
  now run through an alias normaliser (ported from BomLens `spdx-normalize.jq`)
  and recovered as its canonical id when the name is a recognised alias;
  unfamiliar names stay `unknown` rather than being guessed. The three-way
  set (categoriser ↔ catalog ↔ bundled texts) is locked by a contract test.
- **AI license review flags** — the license catalog now carries two advisory
  "review needed" flags for AI-relevant restrictions that standard open-source
  compliance tooling misses: `behavioral_use` (RAIL / OpenRAIL and the Llama,
  Gemma, and Falcon community model licenses — behavioral-use restrictions) and
  `non_commercial` (CC-BY-NC and similar non-commercial terms). Flagged licenses
  show an amber "Review needed" badge and filter on the Compliance tab, and the
  generated NOTICE document gains a "License review needed" section. The flags
  report only the *existence* of a restriction class — whether it applies to a
  given use is a human / legal judgment (BomLens `license-flags.jq` /
  OpenChain AI SBOM principle). Ordinary licenses (MIT, Apache-2.0, GPL) are not
  flagged.
- **NOTICE license texts + per-component copyright** — the NOTICE document
  (text / markdown / html) now closes with a "License Texts" section embedding
  the full SPDX text of every license observed in the project (50+ license
  texts bundled — see the catalog-expansion entry above; a license without a
  bundled text falls back to its reference-URL link), and each component line carries the copyright statement
  recorded in the scan's SBOM — or, when the SBOM recorded none, an explicit
  fallback pointing at the component's registry URL (the line is never blank).
  The NOTICE artifact thereby satisfies the obligation catalog's
  `license_text_inclusion_required` obligation.
- **G7 AI SBOM minimum-elements conformance (advisory)** — SBOM ingest now
  accepts CycloneDX `specVersion` 1.7 (the ML-BOM model-card fields), and when
  an uploaded document carries a `machine-learning-model` component the
  conformance verdict appends the 51 G7 "SBOM for AI" minimum-element checks
  (7 clusters: metadata, system level properties, models, datasets properties,
  infrastructure, security properties, key performance indicators). Each
  element reports pass (present), advisory warn (absent), or "requires human
  review" (no automated source); G7 entries carry `cluster` / `source` /
  `role` / `evidence` fields in the `checks[]` array. All 51 are advisory —
  the overall pass / warn / fail verdict and its counters are unchanged.
  Registry and check semantics are vendored from BomLens
  (sktelecom/sbom-tools, Apache-2.0). No new env keys.
- **CISA KEV surfacing + Priority sort** — findings whose CVE is listed in the
  CISA KEV (Known Exploited Vulnerabilities) catalog carry a **KEV** badge and
  the catalog's remediation due date (`kev_due_date`) in the findings table and
  drawer. A new **Priority** sort — KEV first, then severity, then EPSS — is the
  default ordering. A daily Celery beat task (`trustedoss.kev_catalog_refresh`)
  syncs the CISA feed (~1,600 entries) into the vulnerability catalog,
  delistings included. New env keys: `KEV_FEED_URL`, `KEV_REFRESH_ENABLED`
  (set `false` on air-gapped deployments — KEV badges are then not shown), and
  `KEV_REFRESH_TIMEOUT_SECONDS`.
- **KEV operations closeout — admin feed panel + due-date status** —
  `/admin/health` gains a **KEV feed** panel: last successful sync time, live
  KEV-listed CVE count, listed / delisted counts from the last run, the next
  daily sync (01:45 UTC beat), and an OK / skipped (+reason) / disabled /
  never-run status backed by a new single-row `kev_sync_state` table the beat
  task upserts on every tick. A parsed feed below the 500-entry sanity floor
  is skipped like an outage (`skipped_reason: feed_below_sanity_floor`),
  preserving existing KEV flags so a gutted or truncated feed document can
  never mass-delist the catalog. The KEV badge in the findings table and
  drawer now grades the CISA remediation due date into three states — overdue
  (red) / due within 7 days (amber) / on track (neutral) — with a `D-n` /
  `D+n` day count.

### Fixed
- **Source scans no longer misclassify transitive dependencies as direct** when
  cdxgen emits the SBOM root's `dependencies` entry with an empty `dependsOn`
  (observed on Maven / Gradle source scans). The depth computation now trusts
  the metadata root only when it declares children and otherwise falls back to
  in-degree-0 root detection, so the Components TYPE column shows the real
  direct set. (#435)

## [0.12.0] — 2026-06-15

Two feature themes: **received-SBOM ingest with conformance scoring** (a customer
hands TRUSCA an SBOM their own tooling produced) and an **on-prem dynamic
per-environment scan executor** (the worker can launch a per-environment cdxgen
sidecar for a toolchain it does not carry, closing the Android gap). Both are
additive and opt-in — existing scans are unchanged.

Model 3 — **received-SBOM ingest with conformance scoring**. A customer can hand
TRUSCA an SBOM their own tooling already produced (rather than having TRUSCA
clone and build the source), and TRUSCA validates its quality, matches CVEs,
classifies licenses, and runs the build gate on it.

### Added
- **Received-SBOM ingest endpoint** — `POST /v1/projects/{project_id}/sbom-ingest`
  accepts an uploaded SBOM and queues an `sbom`-kind scan that persists the
  SBOM's components, matches CVEs with Trivy, and classifies declared licenses —
  no source clone or build. API-key or JWT auth, one in-flight scan per project,
  and the usual size / structure guards. (#404, #406)
- **SPDX input support** — both CycloneDX-JSON and SPDX (JSON and Tag-Value) are
  accepted. Trivy auto-detects the format for CVE matching; SPDX is mapped to
  CycloneDX internally for the component graph (no `spdx-tools` dependency).
  SPDX RDF/XML is not accepted. (#411)
- **SBOM conformance scoring** — every uploaded SBOM is scored for quality on its
  original bytes and gets a **pass / warn / fail** verdict. Mandatory checks:
  timestamp, tool info, a top-level component, 100% component name+version, PURL
  coverage ≥ `SBOM_CONFORMANCE_PURL_MIN_PCT` (default 90), no `pkg:generic`
  placeholders, and a transitive dependency graph; license and hash coverage are
  recommended (warn-only). The verdict is **advisory** — a `fail` is recorded and
  surfaced but does not block matching. Stored per scan, exposed at
  `GET /v1/projects/{project_id}/scans/{scan_id}/conformance`, and rendered as a
  badge + per-check table on the scan detail page. (#409, #410, #412)
- **`sbom` scan kind** in the UI — badge and admin queue filter label the new
  scan kind (EN / KO). (#408)

### Changed
- The `scan_kind` enum gained the `sbom` value, and the shared back-half of the
  source pipeline (component persistence → Trivy matching → finalize) was
  extracted to `tasks/_scan_pipeline` so the ingest task reuses it. (#404, #405)

### Documentation
- New CI-integration guide **Upload an SBOM** (endpoint, formats, conformance
  verdict; EN / KO), and the user-guide **Scans** / **SBOM** pages now document
  the `sbom` scan kind, received-SBOM upload, and the conformance verdict. (#413)

---

**Dynamic per-environment scan executor** (BomLens-style, on-prem). The
SBOM-generation stage is now pluggable: instead of always running cdxgen in the
worker, the worker can launch a per-environment **sidecar** container for a
toolchain it does not carry. Opt-in and on-prem single-tenant only; the default
is unchanged.

### Added
- **`SCAN_EXECUTOR=local_docker`** — an opt-in executor that launches a
  per-environment cdxgen sidecar over the host Docker socket, runs build-prep +
  cdxgen there, and collects the SBOM. The default `inprocess` executor is
  byte-for-byte unchanged. Behind a `ScanExecutor` abstraction with environment
  detection ported from BomLens `source-detect.sh`. (#417, #418, #419)
- **Android dependency-graph scanning** — the worker has no Android SDK, so the
  Android Gradle Plugin cannot resolve dependencies (0 components). Routing
  Android to the `sbom-scanner-android-sdk<API>` sidecar resolves the full graph
  (verified 0 → 67 components on a sample). Android is the default routed
  environment; the routed set is configurable via `SCAN_LOCAL_DOCKER_ENVS`. (#419, #422)
- **cdxgen output toggles** — `CDXGEN_SPEC_VERSION` (1.5 default, set 1.6) and
  `CDXGEN_FETCH_LICENSE` (off by default) tune the SBOM spec version and
  component-license resolution, applied by both the in-process and sidecar paths. (#420)
- **Sidecar security hardening** — `named` workspace-only volume mounting by
  default (never the cosign key), `--cap-drop=ALL` + the minimal build set,
  `no-new-privileges`, default memory / CPU / pids bounds, a curated env
  allow-list (no worker secrets), refusal of unpinned `:latest` images, an
  isolated egress network, an opt-in Docker socket proxy, and PEM-key redaction
  on sidecar output. Passed a Producer-Reviewer security review. (#421)

### Changed
- Generalized the sidecar executor from Android-only to any detected
  environment. Verification on Colima showed our all-in-one worker resolves
  transitive dependencies for node / go / rust / ruby / java / python / php /
  dotnet **identically** to the dedicated cdxgen language images, so those route
  only for per-build isolation (opt-in), not detection — Android is the one
  genuine gap and the only default-routed environment. (#422)

### Documentation
- New admin-guide page **Dynamic scan executor** (security model, in-code
  containment defaults, opt-in setup; EN / KO). A deferred implementation plan
  for the SaaS Kubernetes Job executor is recorded in
  the internal executor plan. (#421, #423)

## [0.11.1] — 2026-06-13

A UI / branding patch release. No backend or API changes — only the frontend
image, docs, and Helm chart metadata change versus `0.11.0`.

### Changed
- **Theme reverted to the W11 light theme.** The W13 "Google AI Studio"
  re-skin shipped in `0.11.0` (white canvas, blue primary, pill buttons) is
  rolled back to the W11 Vercel + Linear look (off-white canvas, warm
  near-black primary, square corners, blue Low badge). The TRUSCA brand and
  rename are unaffected.
- **New logo.** The mark is now a dark-slate tile (`#0f172a`) with a teal
  check accent (`#2dd4bf`) and an ink "TRUSCA" wordmark; the full lockup adds
  the tagline "TrustedOSS SCA" on the login gateway. Replaces the earlier
  flat-black and teal-gradient marks.
- **Complete favicon set.** Added `favicon.ico` (16 / 32 / 48) and an
  `apple-touch-icon.png` (iOS home screen) alongside the existing SVG, wired
  into `index.html` with a `theme-color`. Previously SVG-only.

### Fixed
- **Helm chart icon URL.** `Chart.yaml`'s `icon:` pointed at a non-existent
  path; it now resolves to
  `docs-site/static/img/logo.png` (a new 256×256 raster of the mark).

### Docs
- Regenerated the docs Open Graph social card with the new logo; added a
  README header logo; refreshed the design-system and brand reference pages.

## [0.11.0] — 2026-06-12

The first post-GA feature release. Headlines: the product is **renamed to
TRUSCA**, a public **read-only demo SaaS** deployable to a single Hetzner
server, a UI **craft pass** (W11–W12), and a hardening sweep from an external
verification campaign.

### Renamed — TrustedOSS Portal is now TRUSCA

**TRUSCA** (Trust + SCA) is the new product name — *the SCA tool of the
TrustedOSS initiative*. The umbrella initiative keeps the TrustedOSS name; the
tool gets its own. What changes for you:

- **Repository**: `github.com/trustedoss/trustedoss-portal` →
  `github.com/trustedoss/trusca`. Git remotes and old web links redirect
  automatically.
- **Docs site path**: `trustedoss.github.io/trustedoss-portal/` →
  `trustedoss.github.io/trusca/` (GitHub Pages does **not** redirect the old
  path — update bookmarks).
- **Container images** (BREAKING for upgrades): from 0.11.0 images publish as
  `ghcr.io/trustedoss/trusca-backend`, `trusca-backend-worker`, and
  `trusca-frontend`. Releases ≤ 0.10.0 keep their old image names, and an
  upgrade via `git checkout v0.11.0 && bash scripts/upgrade.sh` switches
  automatically (the new compose file pins the new names). Only custom
  overlays that hardcode the old image names need a manual edit.
- **Unchanged on purpose**: database user/roles, the Celery app name, the
  compose network, demo account e-mails, and `urn:trustedoss:*` problem URNs
  are internal identifiers that match the umbrella name and stay as-is.
- New brand: the "Hex Check" mark (package hexagon + verification check) and
  the first frontend favicon.

### Added
- **Public read-only demo mode** — `DEMO_READ_ONLY` makes the backend serve all
  reads but reject every write (allow-listing only the auth login/refresh/logout
  flow) with an RFC 7807 403. The SPA surfaces it as a banner, a login-page
  credentials hint, and a dedicated "read-only demo" toast on blocked writes.
- **Hetzner demo provisioning** — cloud-init, an operator runbook (EN/KO), an
  idempotent `seed_demo` dataset, a daily `reset_demo` wipe-and-reseed timer, and
  a daily backup timer.
- **Optional SSH-based CD** (`deploy-hetzner.yml`) — one-click / on-release deploy
  to the demo host via the existing `upgrade.sh`, with strict tag validation and
  host-key pinning.
- **Day-2 operations** — opt-in offsite backup (`backup-offsite.sh`, rclone), a
  backstop uptime canary workflow, and a Korean translation-style linter for the
  docs site.

### Changed
- **Visual & craft pass (W11–W12)** — modern-enterprise theme (warm near-black
  primary, off-white canvas), Inter/JetBrains-Mono typography system, an
  in-house global toast, CSS-only route/motion transitions with a reduced-motion
  guard, and richer empty/loading states.

### Fixed
- Drawer obligations, CVE deep-links, and the Compliance NOTICE toolbar
  (M-20/M-21/M-22). Relative-time displays now always carry an absolute-time title.

### Security
- Revoke the entire refresh-token family on reuse detection (C-1).
- Redact embedded `git_url` credentials on the read API and in audit logs (C-2).
- Enforce the project boundary for project-scoped API keys (M-2) and scope
  `GET /v1/audit` reads to the caller's team for team admins (M-3).
- Codified five testing-hardening rules and vendored the verification team's
  deterministic specs as a nightly regression gate.

## [0.10.0] — 2026-05-31

First public release of TrustedOSS Portal.

### Scope

A self-hosted, Apache-2.0 SCA portal covering vulnerability tracking,
license compliance, SBOM generation, and CI/CD integration in one UI.

### Highlights

#### Scanning
- **Source scans** — `cdxgen` generates a CycloneDX SBOM across 30+ language
  ecosystems; Trivy correlates components against its unified vulnerability DB
  (NVD + OSV + GitHub Advisory + EPSS + KEV).
- **Container scans** — Trivy on OS packages of an image reference.
- **Vulnerability re-detection** — weekly Trivy DB refresh + a Celery beat
  re-matches existing SBOMs against the refreshed feed, with notification
  channels firing on new criticals.
- **Air-gapped support** — `TRIVY_DB_REPOSITORY` can point at a private OCI
  mirror of the Trivy DB.
- **Scan retention** — results are keyed by project ref so each ref keeps its
  latest scan + findings (superseded scans retired automatically, a beat
  reclaims orphans, and manual `DELETE` is available) — no unbounded growth.

#### Compliance
- **License classification** — allowed / conditional / forbidden tiers,
  scored against a fixed catalog.
- **Obligations** — auto-generated `NOTICE` files (text / markdown / HTML).
- **Component approval workflow** — Pending → Under Review → Approved / Rejected.
- **VEX** — export and consumption (OpenVEX + CycloneDX VEX), 7-state triage.
- **SBOM export** — CycloneDX (JSON/XML) and SPDX (JSON/Tag-Value), byte-stable,
  with per-component license and version fields populated.
- **Forbidden-license waivers** — time-boxed waivers from the Compliance tab,
  capped by `LICENSE_WAIVE_MAX_DAYS` so a waiver cannot outlive its review.

#### CI/CD
- **GitHub Actions composite action** (`actions/scan/`) — trigger a scan and
  gate the build on Critical CVEs or forbidden licenses (`exit 1`).
- **GitHub & GitLab webhooks** — auto-trigger scans on push / PR events with
  inline PR/MR comments.
- **REST API + API Keys** — for Jenkins and other CI systems without a native
  integration; a Jenkinsfile example is shipped.
- **EPSS prioritization** — column, sort, filter, and a policy-gate threshold
  (`GATE_EPSS_THRESHOLD`).
- **API key expiry presets** — pick a TTL when minting a key from the
  Integrations form; keys carry an explicit expiry.
- **Self-scan hardened via dogfooding** — running our own scan-action against
  this repo surfaced and fixed an API-key scope rejection on trigger/poll
  (`401`) and a disjunctive-`OR` license misclassification.

#### Operations
- **Multi-tenant teams + RBAC** — `super_admin` / `team_admin` / `developer`.
- **Append-only audit log** — every write surfaced with diff + actor; SQL-level
  immutability via a `plpgsql` trigger.
- **Notifications** — email (SMTP), Slack, Microsoft Teams.
- **Admin UI** — user/team management, Trivy DB monitoring + weekly refresh,
  scan queue, disk dashboard, audit-log search/filter/CSV export.
- **Backups** — daily auto-backup via Celery beat + manual backup/restore from
  the Admin UI.
- **Self-hosted demo mode** — `DEMO_READ_ONLY=true` makes the deploy read-only.

#### Experience
- **EN + KO i18n** — every UI string and every documentation page is shipped
  in both languages from the first public release.
- **Modern enterprise design system** — light theme, WCAG AA contrast,
  compact 40 px tables, drawer + page navigation dual surfaces.
- **Filter URL persistence** — every filter facet (severity, license category,
  search, status, page) lives in the URL so reload / share / back-button
  restores the exact view.
- **Global ⌘K palette** — keyboard-first navigation across projects, vulns,
  components, and admin surfaces.
- **Portfolio Dashboard** — KPI cards + severity / license distribution +
  recent scans / activity, on `/`.
- **Collapsible sidebar + responsive shell** — the sidebar toggles to a 64 px
  icon rail (persisted) and collapses to a hamburger drawer below `lg`.

#### Distribution
- **Docker Compose** (dev + prod with Traefik + Let's Encrypt).
- **Helm chart** (`charts/trustedoss`) — bundled-or-external PostgreSQL &
  Redis, Ingress with cert-manager TLS, migration Job.
- **Hosted OpenAPI reference** at `/reference/api` on the docs site.
- **`/health/ready`** — schema-gated readiness probe; `503` until the Alembic
  schema is at HEAD.
- **Chart image tags pinned to the release** — `image.tag` defaults track
  `appVersion` (`0.10.0`) so a default `helm install` pulls matching images.

#### Quality
- **Documentation UAT harness** — the user/admin/CI guides are exercised
  end-to-end ("does it work as written?") with 38 auto-executed assertions
  across 23 enrolled docs, run nightly.
- **CI gates re-enabled** — SAST (Semgrep / Bandit), the Playwright e2e matrix,
  and supply-chain self-scan run on every change or nightly, with `main`
  branch protection enforcing the required checks.
