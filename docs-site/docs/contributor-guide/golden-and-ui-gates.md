---
id: golden-and-ui-gates
title: Golden and design gates
description: The nightly regression nets, the golden gate with its pinned advisory database, and the design gates for colour and pixels.
sidebar_label: Golden and design gates
---

# Golden and design gates

This page describes the checks that run beside the unit and integration tests: the nightly regression nets, the golden gate that scans real fixtures, and the design gates. The tests themselves are described in the [Testing guide](./testing-guide.md).

## Two regression nets, on purpose {#two-regression-nets-on-purpose}

`tests/verify-specs/` vendors the verification team's deterministic spec
modules (see its `PROVENANCE.md`) and runs them nightly
(`verify-specs-nightly.yml`) against a freshly seeded stack. That nightly is
our internal regression net - it does **not** replace the verification team's
independent Tier-3 re-verification, whose value is precisely that the oracle
is not ours.

## The golden gate and its pinned advisory database {#golden-trivy-db}

`golden-nightly.yml` scans the fixtures in `apps/backend/tests/e2e/golden/`
with the real tools and diffs the result against committed baselines,
including every vulnerability finding (`id|component@version|severity`) and
the gate verdict. The daily run scans with the BomLens engine, the one a
Compose installation runs (baselines in `baselines-bomlens/`). A weekly run
scans with the in-process engine that air-gapped installations keep
(`baselines/`). A dispatch picks one with `-f engine=bomlens` (the default) or
`-f engine=inprocess`. Those findings come from the Trivy database, which gains
advisories every day, so the nightly does not read the live one.
`apps/backend/tests/e2e/golden/trivy-db.lock.json` records the sha256 of a
database tarball kept in this repository's GitHub Actions cache (key
`golden-trivy-db-<sha256>`, never published elsewhere). Each shard restores it
by that exact key, checks the sha256, unpacks it into the worker's cache
volume before the worker starts, and runs
the worker with `TRIVY_DB_BOOTSTRAP_ON_START=false`, the same pre-populated
cache mode an offline installation uses. A newly published advisory against a
fixture pin therefore cannot fail the gate (issue #549), while a matcher that
stops reporting a component still does.

Only the golden workflow does this. The product's own database download and
weekly refresh are unchanged, and a shadow run (`shadow=true`) keeps the live
database because the BomLens engine rejects an old one. For the same reason a
BomLens gate run sets `UpdatedAt` in the seeded copy's `metadata.json` to the
time of the run; the database file itself stays the pinned one.

To move to a newer database, for example to cover a matcher change that
needs recent advisories:

```bash
gh workflow run golden-nightly.yml --ref main -f refresh_trivy_db=true
```

The `trivy-db snapshot` job downloads the current upstream database, saves it
in the Actions cache under its sha256, and every shard regenerates the
selected engine's baselines against it. For the other engine, commit the new
lock on a branch and dispatch `update_baselines=true` with that `engine` on it.
Download the `golden-trivy-db-lock` and
`golden-baselines-*` artifacts and commit them in one pull request. Review the
baseline diff as you would any other: new findings should be new advisories,
not lost ones. Never commit a new lock without the baselines recorded against
it, or the nightly fails the next morning.

Dispatch on `main`. A cache entry is visible to runs on the branch that saved
it and on branches based on it, so an entry saved from a feature branch is
invisible to the nightly.

There is no fallback to the live database. GitHub evicts an entry nobody has
restored for 7 days, and it also evicts the least recently used entries
whenever the repository's caches pass their size limit, so the entry can be
gone a day after the nightly last read it. The `trivy-db snapshot` job
therefore checks the locked key on every gate run and, when it is missing,
reseeds it: it downloads the upstream digest recorded in the lock, fails if
the bytes no longer match the sha256, and saves them under the locked key,
with no change to the baselines. A shard still fails, naming the key, if the
entry is not there when it restores. A manual reseed is the same dispatch on
`main` with `-f reseed_trivy_db=true`. If upstream no longer serves that
digest, the snapshot job fails; run a refresh instead.

When a lock reaches `main` from a refresh dispatched on another branch, the
cache entry for its key does not exist yet. Reseed it once with the dispatch
below; it also runs the gate, so a green run means the entry is in place.

```bash
gh workflow run golden-nightly.yml --ref main -f reseed_trivy_db=true
```

At the end of every shard, the gate compares the database the worker
actually used with the one it seeded (the lock's `db_updated_at`, or the
restamped value in a BomLens run) and fails if they differ.
This check catches a worker that downloaded a database of its own.

## Design gates - colour and pixels {#design-gates}

Two rules that used to live only in review comments are now enforced.

**Design tokens.** `npm run token:lint` fails on a raw hex or a Tailwind
palette class (`bg-amber-50`, `text-emerald-700`) anywhere under
`apps/frontend/src/`. Use a token: the semantic set in `apps/frontend/design-tokens/`, `risk-*` (defined in `apps/frontend/src/index.css`) for
finding severity, or `status-*` for entity and operation state - see the
[design system reference](./design-system.md).

Pre-existing debt is frozen per file in `scripts/token-lint-baseline.json`
and the gate is a ratchet: new bypasses fail, files that grow fail, and
files that shrink also fail, asking for the lowered baseline to be
committed. That last direction is the point - a budget you paid down but
did not record is a budget someone else can spend.

A raw colour class you can see in `apps/frontend/src` is not evidence that
raw colour classes are allowed: it may be a baseline entry. Check the
baseline before following a neighbour. See
[A neighbour that passes is not permission](./testing-guide.md#neighbour-passing).

```bash
npm run token:lint          # check
npm run token:lint:update   # after paying debt down, commit the result
```

**Visual baselines.** `ui-gates.yml` runs on every PR touching the
frontend and blocks on pixel drift. Which screens it guards is decided in
`tests/visual/coverage-manifest.ts`, where every screen the router mounts is
either represented (with a baseline) or exempt (with a reason);
`visualCoverage.test.ts` fails if a screen is missing from that register.
The set is intentionally one-per-layout-template rather than one-per-route -
each baseline is a maintenance liability, and a wall of flaky diffs teaches
reviewers to skim past red.

After an intentional UI change, refresh the baselines from CI rather than
locally - macOS font hinting diverges from the linux runner by 5–20 % on
text-heavy frames:

```bash
gh workflow run ui-gates.yml --ref <branch> -f update_baselines=true
# then download the `visual-baselines` artifact and commit the PNGs
```

There is deliberately no skip label. Anything volatile enough to need one
(relative timestamps, the dev-server devtools launcher) is masked or hidden
in the spec instead.

**Accessibility.** The same workflow runs axe-core (WCAG 2.1 A/AA) over the
same screens. `color-contrast` is the reason it needs a real browser: axe
cannot evaluate it in jsdom, which is why the older `badgeContrast.test.tsx`
computes ratios by hand for one component.

It is a ratchet like the token lint, not a demand for zero - the app had
never been scanned, and a gate that cannot be satisfied is one that gets
switched off. Violations are frozen per screen and rule in
`tests/a11y/a11y-baseline.json`, and the numbers only go down. Every run
publishes what it observed (counts plus the offending selectors) as the
`a11y-observed` artifact, so a failure tells you where to look instead of
leaving you to re-derive it.

Refresh it the same way as the visual baselines - the `update_baselines`
dispatch covers both, since pixels and rule counts drift for the same
reasons.

Both gates walk one screen register (`tests/_harness/screenIds.ts`), so
they cannot disagree about what is covered.
