---
id: quickstart
title: Quickstart
description: Bring BomLens Portal up on your laptop with the dev Docker Compose stack, a seeded demo dataset, and your first real scan.
sidebar_label: Quickstart
slug: /quickstart
---

# Quickstart

Run BomLens Portal on your laptop. This page gives you a
populated dashboard you can click through — and, in
[step 5](#first-real-scan), your first scan of a real repository. The first
start builds the images on your machine, so it takes longer than later starts,
which reuse them. For a
production deployment, see
[Install with Docker Compose](./installation/docker-compose.md) or the
[Helm chart](./installation/helm.md).

## Prerequisites

- Docker + `docker-compose` (V1, hyphenated) — V2 plugin also works.
- 4 vCPU / 8 GB RAM free, 20 GB free disk. The first start builds the worker
  image (about 7.5 GB), the backend image (1.3 GB) and the frontend image (1 GB),
  and the build cache takes disk too. Allow extra time on a slow connection or a
  small machine.

## 1. Start the stack

Clone the repository and create your env file:

<!-- docs-uat: id=qs-bootstrap kind=shell ctx=host tier=gate waiver=ci-uses-checkout-tree -->
```bash
git clone https://github.com/bomlens/bomlens-portal.git
cd bomlens-portal
git checkout v0.31.0
cp .env.example .env
```

The `git checkout` selects the released version. Leave it out to build the main branch, which can be ahead of the release.

Apply the migrations first, so the backend reports healthy as soon as it
starts and the health-gated `celery-worker` does not block `up`. The command
also builds the backend image on the first run, and it is safe to run again:

<!-- docs-uat: id=qs-migrate kind=shell ctx=host expect=exit:0 retry=20x3s tier=gate -->
```bash
docker-compose -f docker-compose.dev.yml run --rm backend alembic upgrade head
```

Then bring the full stack up:

<!-- docs-uat: id=qs-up kind=shell ctx=host expect=exit:0 tier=gate -->
```bash
docker-compose -f docker-compose.dev.yml up -d
```

<!-- docs-uat: id=qs-health kind=api ctx=host url=/health/ready expect=status:200 retry=40x6s tier=gate -->
The schema is already applied, so once the images are built `postgres`, `redis`, `backend`,
`celery-worker`, and `frontend` report healthy within about 30 seconds
(`docker-compose -f docker-compose.dev.yml ps`). The first `up` also builds the
worker and frontend images, which is the slow part.

## 2. Seed the demo dataset

<!-- docs-uat: id=qs-seed kind=shell ctx=host expect=exit:0 fixture=seed_demo tier=gate -->
```bash
docker-compose -f docker-compose.dev.yml exec backend \
  python -m scripts.seed_demo --demo-only
```

This creates one organization, three teams, six users, five projects, plus
a realistic mix of CVEs, license findings, and obligations — about
10 seconds. (`--demo-only` skips the internal verification fixtures the
nightly spec harness seeds by default, so the project list matches this
guide exactly.)

## 3. Sign in

<!-- docs-uat: id=qs-login kind=ui harness=login(admin@demo.trustedoss.dev,DemoTest2026!) tier=gate -->
Open **http://localhost:5173** and sign in:

| Account | Email | Password |
|---|---|---|
| Super admin | `admin@demo.trustedoss.dev` | `DemoTest2026!` |
| Super admin | `explore@demo.trustedoss.dev` | `DemoTest2026!` |
| Developer | `dev@demo.trustedoss.dev` | `DemoTest2026!` |

The seed also creates one admin per team — `frontend-admin@`, `backend-admin@`,
`security-admin@`, named after the three seeded teams. `explore@` is a super
admin that also holds an admin seat on the Frontend team, and it is the one the
login page offers, because a team name in an address reads like a choice of
screen when it is really a choice of whose data you see.

The demo password is the seed's default, not a value in `.env.example`, and it is
intentionally weak - never reuse it on a host that anyone else can reach.

## 4. Look around

<!-- docs-uat: id=qs-dashboard kind=ui harness=expectMounted tier=gate -->
- **Dashboard** (`/`): what needs attention, risk over time, severity and license distributions, and recent scans.
<!-- docs-uat: id=qs-projects kind=ui harness=expectVisibleProjectCount(5) tier=gate -->
- **Projects → the Frontend team's project** — the richest dataset; click the
  **Vulnerabilities** tab to see the 7-state VEX triage flow.
- **Compliance** tab: one row per license with its category (allowed,
  conditional, forbidden). The license distribution chart is on the
  **Overview** tab.
- **Reports** tab - download CycloneDX or SPDX.

![Project list with the vulnerability counts by severity and the last scan of each project; sample data, not the seeded projects](/img/screenshots/user-projects-list.png)

## 5. Scan your first real project {#first-real-scan}

The seeded data shows what a triaged portfolio looks like; the real test is
your own code. Still on the demo stack:

<!-- docs-uat: id=qs-first-real-scan kind=manual tier=manual -->
1. Click **Projects** in the sidebar, then **Register project** (top-right).
2. Enter a **Name** and a public **Git URL** — any repository with a lockfile
   works - then click **Create project**.
3. Click **Scan** (on the project row in the list, or in the project detail
   header), keep the **Source** scan type, and click **Start scan**.
4. A drawer streams the pipeline stages live (fetch → prep → cdxgen → sign →
   scancode → approvals → trivy → finalize). A small repository takes a few minutes; you can
   close the tab — the scan keeps running on the worker.
5. When the scan succeeds, the **Components** tab lists what was found and the
   **Vulnerabilities** tab shows the open findings — switch it to the
   **By upgrade** view for the exact version bumps that would clear them.

The development stack skips the scancode stage (`SCANCODE_MAX_FILES` is `0`
there), so no licenses are detected from your own source files.

:::note First boot downloads the vulnerability DB
On a fresh stack the worker downloads the Trivy vulnerability database in the
background (1–3 minutes with internet egress). A scan started before the
download has finished does not end with zero vulnerabilities: depending on the
engine it fails or waits for the download, as described in
[When the database is missing or too old](./admin-guide/vulnerability-data.md#db-missing).
Check that the download has finished with
`docker-compose -f docker-compose.dev.yml logs celery-worker | grep trivy_db_download_complete`,
then scan again.
:::

A private repository needs a credential first — see
[Private repositories](./user-guide/projects.md#private-repositories). The full
scan reference (container scans, SBOM upload, cancelling, troubleshooting) is
[Scans](./user-guide/scans.md).

## 6. See the first gate result {#first-gate-result}

The build gate is what CI asks: does this project pass its rules? You can ask
it from your laptop, with an API key:

<!-- docs-uat: id=qs-first-gate kind=manual tier=manual -->
1. Open **Integrations** in the sidebar, find **API keys** and click **Create API key**.
   Pick the scope **project** and your project, then click **Create key**. Copy the key; it is shown once.
2. Put the key in a shell variable: `export TRUSTEDOSS_API_KEY='...'`, with the key between the quotes.
3. Copy the project id from the address bar (`/projects/<project-id>`), put it in the address below and ask for the result:

<!-- docs-uat: id=qs-first-gate-command kind=shell ctx=host tier=manual waiver=needs-the-api-key-from-the-running-stack -->
```bash
printf 'header = "Authorization: Bearer %s"\n' "${TRUSTEDOSS_API_KEY}" |
  curl -q -K - -sS http://localhost:8000/v1/projects/<project-id>/gate-result
```

The answer carries the overall `gate` (`pass` or `fail`) and the result of each
gate. Open the project's **Vulnerabilities** and **Compliance** tabs to see the
findings that blocked it. A CI job asks the same question and fails the build
on `fail`; that needs a portal the CI runner can reach, so [install on a
server](./installation/docker-compose.md) first. See [API keys](./admin-guide/api-keys.md).

## What next

- Wire it into CI → [GitHub Actions](./ci-integration/github-actions.md), [GitLab CI](./ci-integration/gitlab-ci.md), or [Jenkins](./ci-integration/jenkins.md).
- Operate it for a team → [Users & teams](./admin-guide/users-and-teams.md), [Backup & restore](./admin-guide/backup-and-restore.md).
- Move to production → [Install with Docker Compose](./installation/docker-compose.md).

## Stop the stack

<!-- docs-uat: id=qs-down kind=shell ctx=host expect=exit:0 tier=gate -->
```bash
docker-compose -f docker-compose.dev.yml down
```

Add `-v` to also drop the database volume.
