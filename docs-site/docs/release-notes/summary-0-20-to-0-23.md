---
id: summary-0-20-to-0-23
title: Releases 0.20 to 0.23 in one page
description: What an operator on an installation from the 0.20 to 0.23 range needs to know. These releases have no page of their own, except 0.21.0 and 0.22.0.
sidebar_label: Summary of 0.20 to 0.23
---

# Releases 0.20 to 0.23 in one page

Most releases between 0.20.0 and 0.23.1 have no page of their own. The list below holds what changes how an installation behaves or what you must do. The complete list of every change is in [`CHANGELOG.md`](https://github.com/bomlens/bomlens-portal/blob/main/CHANGELOG.md); [0.21.0](./v0.21.0.md) and [0.22.0](./v0.22.0.md) have their own pages. For the table of versions and dates, see the [release notes overview](./index.md).

Images for these releases are published as `trustedoss/trusca-*` packages, which is the name before [the rename](../installation/rename.md).

## 0.20.1: known-malicious packages fail the build

A build that passed on 0.20.0 can fail on 0.20.1 when it carries a package named by an OSV `MAL-` advisory. Severity is not weighed, because the published package is the attack and there is no version to upgrade to. A licence policy can carry `malicious_exceptions` with a reason and a required expiry of at most 30 days (`MALICIOUS_WAIVE_MAX_DAYS`). `GATE_MALICIOUS_ENABLED=false` keeps the verdicts visible without blocking. A weekly re-check on Sundays at 02:40 UTC alerts the teams whose latest scan carries a package that was flagged after it shipped.

## 0.22.5: `vuln_data_available` removed from the project overview API

`GET /v1/projects/{id}/overview` no longer returns `vuln_data_available`. The field had been `null` on every response since the vulnerability engine was replaced. A client that reads it must stop; nothing replaces it.

## 0.22.7: a credential in the source bundle (GHSA-x674-8v8q-rvcx)

The preserved source tarball and the source-tree API exposed the git remote credential embedded in `.git/config`. It is fixed in 0.22.7. If you ran an earlier version with a repository token in the URL, replace that token. The same release adds teams as an unlimited-depth group hierarchy and the offline install bundle.

Before 0.22.7, a Compose installation kept its daily and UI backups inside the containers, and an upgrade deleted them. Copy them to the host before you upgrade from an earlier version.

## 0.23.0: BomLens engine preview and a new gate axis

`SCAN_ENGINE=bomlens` and `SCAN_CONTAINER_ENGINE=bomlens` run the pinned BomLens images instead of the in-process pipeline; the default stayed unchanged in this release (the Compose and Helm default changes in [0.24.0](./v0.24.0.md)). An opt-in gate axis fails builds on incomplete scans. Components found only under test, example or benchmark directories are no longer counted as shipped dependencies (`SCAN_SCOPE_FILTER_NON_DEPLOYABLE_ENABLED=false` turns it off).

## 0.23.1: two advisories

- GHSA-qvqp-qm3x-cwr3: super-admin and project-scoped API key checks are enforced on every route. A project-scoped key could reach a sibling project.
- GHSA-m4pg-7vpm-5j33: signing out now clears what the previous user loaded, so the next user in the same browser tab does not see it.

An installation older than 0.23.1 should move to a current version; see [Upgrade](../installation/upgrade.md) for the required intermediate versions.
