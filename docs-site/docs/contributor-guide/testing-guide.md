---
id: testing-guide
title: Testing guide
description: pytest layout, the Playwright PortalPage harness, adversarial-input parametrize, and the 80% coverage merge gate.
sidebar_label: Testing guide
---

# Testing guide

Tests are first-class. The PR merge gate is **≥ 80 % line coverage on changed code**; the Playwright E2E suite does not run on pull requests (see [Coverage gate](#coverage-gate) below). This page walks the layout, the harness pattern, and the adversarial-input rules that catch the bugs static analysis cannot.

:::note Audience
All contributors. Apply on every PR that touches `apps/backend/` or `apps/frontend/`.
:::

## Backend - pytest {#backend--pytest}

Tests live in `apps/backend/tests/` and split into three tiers:

```
apps/backend/tests/
├── unit/             # pure-function tests, no DB, no network
├── integration/      # FastAPI TestClient + a real PostgreSQL you start yourself
└── e2e/              # golden/: scans real fixtures with the real tools; not the Playwright suite
```

The shared fixtures live in `apps/backend/tests/conftest.py`; a few directories add their own. It also holds the cross-tier helpers (factories, time freezing).

### Run a focused set {#run-a-focused-set}

```bash
cd apps/backend

# Whole suite
pytest -q

# Single tier
pytest -q tests/unit

# By keyword
pytest -q -k "api_key and revoke"

# Single test, with prints
pytest -s tests/integration/test_api_keys_api.py -k revoke
```

### Working in a git worktree {#working-in-a-git-worktree}

Three things surprise people here.

Repository tooling under `tools/` resolves the repository root differently
depending on the tool. `tools/em-dash/lint.mjs` asks git, so it follows where
you run it. `tools/ko-style/lint.mjs` derives the root from its own location,
so calling the main checkout's copy by absolute path checks the main tree even
from inside a worktree and even when you pass it worktree paths. Run the
worktree's own copy. To confirm a lint is reading your files, put a violation
in one of them and check it is caught at the right line, then remove it: a
file count only differs when your branch adds a file.

The other surprise is `git diff --name-only origin/main`, which is how most
people check a rebase for stray files. It answers "what differs", and that
mixes your change with everything `main` gained since you branched, so a file
somebody else merged reads as one you deleted. Compare against the merge base,
or rebase first and then look. When an unfamiliar name does appear,
`git log HEAD..origin/main` says whether `main` moved or you did. Getting this
wrong is not only confusing: unfamiliar names on every check teach you to skim
the list, and the real accident is in that list.

If you need a placeholder migration so `alembic upgrade head` resolves while
the revision before yours is still on someone else's branch, put `_local_stub`
in its filename and add that exact path to `.git/info/exclude`. Not a glob.
That file lives in the common git directory and applies to every worktree, so
`0081_*.py` would hide a colleague's real `0081_finding_assignment.py` from
their `git status` and let them open a PR without its migration. Delete the
stub the moment the real revision lands on `main`, before you rebase: two
files declaring the same `revision` string stop alembic outright. Delete its
line from `.git/info/exclude` at the same time. A stale line there is not
harmless: it is shared, it names a path nobody can see any more, and the next
person has to work out what it was protecting.

### A database a placeholder touched is spent {#a-database-a-placeholder-touched-is-spent}

Applying a placeholder migration stamps its revision as done without running
any of its DDL. When the real revision later lands, alembic sees the id in
`alembic_version` and skips it, and no amount of `alembic upgrade head`
recovers: the database reports the newest revision while missing the columns
that revision added. Nothing looks wrong until one test fails on a missing
column, which reads exactly like a defect in the code you are holding. That
happened here, and the wrong hunt had already started before the schema was
compared against the recorded revision.

So keep one throwaway database for work that needs a placeholder and drop it
afterwards. The stamping cannot be avoided, since resolving the chain is the
whole point of the stub; reuse can.

### Check for absence with a query you have seen return something {#check-for-absence-with-a-query-you-have-seen-return-something}

A query that finds nothing and a query that asks the wrong question give the
same answer. Confirming the poisoning above, a check queried
`findings.assignee_user_id`; the table is `vulnerability_findings`, so every
database answered zero. The databases really were poisoned, so the conclusion
survived and there was nothing to notice, which is what makes this one hard
to catch: the answer was right and the reasoning was empty.

Point the same query at something you know exists first. Without that
positive control, a zero means nothing at all.
### Say in the assertion what it is protecting {#say-in-the-assertion-what-it-is-protecting}

A red test means one of two things: you broke something the test was put there
to hold, or the test describes a world that no longer exists. They look
identical, and only one of them is fixed by making the test pass. Wrapping it
in whatever it now needs is always the shorter path, so the ambiguity resolves
toward erasing the guard.

The way out is that the assertion says what it is for. A body-content test
went red across twenty-one cases with "No QueryClient set"; the obvious move
was to wrap it in a provider. Its own docstring said the body is deliberately
surface-agnostic and that a hard dependency on the drawer would surface here
first. That sentence turned a mechanical fix into a design change: the editor
became a slot the surface fills.

Write the reason where the failure will be read, not in a commit message.

### A screen that is half right is harder than one that is all wrong {#a-screen-that-is-half-right-is-harder-than-one-that-is-all-wrong}

Nothing fails, no error appears, and part of the interface updates correctly.
A wrong cache-invalidation key does this: the mutation succeeds, the drawer
refreshes from its own write, and only the table stays stale. Attention goes
to the half that looks wrong, which is the table, while the cause sits in the
half that looks right.

When only part of a view is stale, suspect what connects them before
suspecting the stale part. The correct half is not evidence that its path is
sound; often it is correct for a reason that bypasses the broken step
entirely.

### A neighbour that passes is not permission {#neighbour-passing}

Writing something the way the file next door writes it, and then finding that
your version fails a check its version passes, is a normal afternoon here. The
instinct is to conclude that you got the detail wrong. Sometimes you did.
Often the neighbour passes for a reason that does not extend to you, and there
are at least three:

- **It is a recorded exception.** `token:lint` and its siblings fail only on
  newly added violations and carry a budget of existing ones, so the
  `text-slate-600` in every health panel is debt somebody wrote down, not the
  convention. A new panel written the same way fails while its neighbours
  pass.
- **It was justified in that spot and is not in yours.** A `nosemgrep` exists
  in three places in this repository, and one directory holds twenty-three
  cases of the same shape written without it. Adding a fourth suppression
  there would have taught the next reader that the rule is optional.
- **The check cannot see it.** An i18n key in a neighbouring component passed
  extraction while an identical-looking one failed, because the neighbour's
  key is a template literal: the static analyser cannot read it and files it
  as dynamic. Its position was never validated at all.

The three look identical from outside, which is the point of listing them: a
reader who knows only about baselines will check the baseline, find nothing,
and conclude the neighbour is the convention. Establish which one you are
looking at before copying.

A fourth case is not about the neighbour passing at all. What you take from it
can be right and wrong at once, and taking it as one piece hides the seam. The
assignment carry-forward tests needed two fixtures from the file next door, a
session and a database gate; importing a fixture that a test also names as a
parameter is a redefinition, so both were written locally instead. The session
fixture had no shared version and the gate did, and copying them together
reproduced the private gate that ER66 exists to remove. Nothing pointed at the
gate, because it arrived attached to something that was fine. When you bring
over more than one thing, ask of each separately whether it belongs to you.

<span id="running-locally-give-each-run-its-own-postgres-and-its-own-redis"></span>

### Running locally: give each run its own Postgres and its own Redis {#running-locally}

The suite talks to a real Postgres and a real Redis, and neither is isolated
for you. Two runs pointed at the same database or the same Redis index will
interfere, and the two interfere very differently.

Sharing a **database** announces itself: alembic refuses, or a test reads a
row it did not write. That is why "a database per branch" became the habit
here. Give the run its own:

```bash
createdb bomlens_portal_mybranch          # or docker exec ... psql -c 'CREATE DATABASE ...'
export DATABASE_URL=postgresql+asyncpg://trustedoss:trustedoss@localhost:5432/bomlens_portal_mybranch
```

Sharing a **Redis index** is silent, which is why no habit grew around it.
Celery's broker lives there, so a worker started by the other run will happily
consume a message this one published. The task never arrives, the test waits
out its timeout, and the failure looks exactly like a defect in the code you
are holding. Give the run an index nobody else is on:

```bash
export REDIS_URL=redis://localhost:6379/7   # any index that is empty
```

`conftest.py` checks this at session start and stops the run if the index
already holds keys, printing the count and a sample. It does not clear
anything: on a shared index that would break whoever else is mid-run. If the
keys are your own leftovers, clear them; if they are not, move.

CI needs none of this. Each job gets its own Postgres and Redis container, so
the fixed URLs in the workflow are already private to that job.

### When the database is missing, the venue decides {#db-required}

Tests that need a schema call `tests._db_required`, which separates two
situations that used to be treated alike.

**No database** is an environment fact. On a laptop with no Postgres running,
or pointed at a database that does not exist, those tests skip - that is what
makes the suite runnable without setting anything up. `BOMLENS_PORTAL_TESTS_REQUIRE_DB`
governs this one: CI sets it, because there a database is promised and its
absence is a fault.

**A database that answers but will not migrate** is a fault, and it is the same
fault on CI and on your laptop. That fails everywhere, flag or no flag.
Skipping it locally would mean whoever broke a migration hears about it from CI
instead of from the run they just did.

Which of the two you are in is decided by opening a connection, not by reading
the migration's error text: driver wording changes between versions and is not
something to match on.

The reason is worth knowing, because the old behaviour looked harmless. Every
module skipped when `alembic upgrade head` failed, so a pull request that broke
a migration made all the tests that needed the schema skip, and the job that
exists to catch a broken migration exited 0. Measured on a probe branch with a
deliberately broken head migration: the integration leg skipped 1824 tests and
the unit leg 989, and what turned either leg red was a handful of modules that
had no gate at all - not the gates working.

Two details of the helper follow from the same measurement:

- **The migration runs once per process and the outcome is remembered, failure
  included.** Each module used to run its own, so when one broke, the first
  module reported the real error and every later one reported
  `relation "..." already exists` from re-running a chain that had stopped
  partway. Retrying cannot succeed, and it replaces the true diagnosis with a
  false one.
- **A module that uses the database must gate on it.** One that opens a session
  and migrates nothing passes only while some earlier module happens to have
  built the schema, and fails on its own. `test_database_gates_are_shared.py`
  fails if any module does this, and fails if a new module writes its own copy
  of the gate instead of calling the helper.

To see what CI sees, set the flag:

```bash
BOMLENS_PORTAL_TESTS_REQUIRE_DB=1 pytest tests/integration
```

### Coverage {#coverage}

```bash
pytest --cov=. --cov-report=term-missing --cov-report=xml
```

Aim for ≥ 80 % line coverage on **changed lines**. CI runs the two suites as separate jobs (`test (backend-unit)`, `test (backend-integration)`), and `coverage-gate (backend)` combines their data and judges both numbers: the whole tree against `fail_under = 80`, and the lines your branch changed against the same 80 % via `diff-cover`. Either one under threshold fails the job.

### Shards and the per-test timeout {#shards-and-the-per-test-timeout}

CI splits `tests/unit` and `tests/integration` into shards, each a separate job with its own PostgreSQL and Redis. `pytest --shard K/N` runs whole files only, weighted by `tests/unit/shard_durations.json` and `tests/integration/shard_durations.json`. The jobs named `test (backend-unit)` and `test (backend-integration)` collect their shards' results: each passes only when every shard passed and the shards between them ran every collected file exactly once. Two things follow for anyone writing a backend test:

- A file must not depend on rows, keys or files that another file leaves behind, because the two may run in different shards. Order inside one file is unchanged.
- A shard failure reproduces locally with the same flag, for example `pytest --shard 2/8 tests/integration` or `pytest --shard 1/4 tests/unit`.

To refresh the weights, download the `backend-unit-durations` and `backend-integration-durations` artifacts from a recent run and copy them over `tests/unit/shard_durations.json` and `tests/integration/shard_durations.json`. Stale weights only make the shards less even. A unit file missing from the weights gets the median weight of the files that are listed.

### Frontend-only pull requests {#frontend-only-pull-requests}

When every file a pull request changes is under `apps/frontend/`, CI skips the jobs that only read the backend: the backend legs of `lint` and `typecheck` (the leg starts and passes without running its steps), the integration shards, `postgres-init L1 role contract`, `image-scan (worker)` and `coverage-gate (backend)`. A skipped job counts as passing for branch protection, and `test (backend-integration)` passes with a notice saying the shards were skipped on purpose. The backend unit shards still run, because unit tests read files under `apps/frontend` (the catalog mirrors, the locale files and the license scan of `apps/frontend/src`). A change to `docs-site/` or to anything outside `apps/frontend/` runs every job, and so do pushes to `main`, the nightly schedule and a manual dispatch.

If you add a backend test that reads `apps/frontend`, put it under `tests/unit`. A test under `tests/integration` does not run on a frontend-only pull request, so a frontend change that breaks it would merge.

CI also runs every backend test under a per-test timeout (`--timeout`, pytest-timeout, thread method). A test that runs past it ends the run and prints every thread's stack; the main thread's stack is headed `MainThread running <test id>`, which names the test even when the hang is in a fixture.

### Layout rule of thumb {#layout-rule-of-thumb}

- **Unit:** the function under test takes no database, no HTTP, no Celery. Mock at the boundary.
- **Integration:** the route is exercised end-to-end via FastAPI TestClient, against a real PostgreSQL that is already running (see [Running locally](#running-locally)). **No mocking of SQLAlchemy.**
- **E2E (backend):** `tests/e2e/golden/` scans fixture projects with the real tools and compares the result with committed baselines (see [The golden gate](./golden-and-ui-gates.md#golden-trivy-db)). Playwright is the primary browser E2E.

## Frontend - Playwright with the `PortalPage` harness {#frontend--playwright-with-the-portalpage-harness}

`apps/frontend/tests/_harness/PortalPage.ts` defines a domain-language Page Object. **Test code never calls `page.click(...)` directly.**

### Why the harness {#why-the-harness}

Tests phrased in domain verbs survive UI churn. The same scenario reads:

```ts
// ❌ brittle - breaks when the markup changes
await page.goto("/projects");
await page.click("a:has-text('Projects')");
await page.waitForSelector("table");

// ✅ stable — speaks the product's language
await portal.gotoProjects();
```

### Add a verb to the harness {#add-a-verb-to-the-harness}

When you add a new screen or a new flow, **add a verb to `PortalPage` first**, then write the scenario:

```ts
// apps/frontend/tests/_harness/PortalPage.ts
async gotoProjects(): Promise<void> {
  await this.page.goto(`${this.baseUrl}/projects`);
  await this.expectProjectListVisible();
}
```

The harness has grown to well over a hundred verbs, split between `PortalPage.ts` and the per-screen harness classes next to it. Read the verbs of the screen you are testing before you add one; a contributor reading them should be able to retell the product's user journey.

### Run {#run}

```bash
cd apps/frontend
npm run test:e2e          # all scenarios
npm run test:e2e -- --grep "api keys"   # filtered
npm run test:e2e -- --headed   # visible browser, useful when debugging
```

The dev stack must be up (`docker-compose -f docker-compose.dev.yml up -d`) before E2E runs.

## Adversarial input - parametrize is mandatory {#adversarial-input--parametrize-is-mandatory}

Any code that parses **untrusted input** must be exercised against a parametrized matrix of adversarial cases. The portal has been bitten by this before — chore PR #7's recursive `normalize_spdx_id` was 88 % covered and still admitted a DoS via separator-only tokens.

### Surfaces in scope {#surfaces-in-scope}

- Registry metadata parsers (`packages/`, `npm`, `pypi`, `cargo`, `go.mod`).
- Webhook URL / payload parsers (GitHub, GitLab, Slack, Teams).
- SPDX / CycloneDX expression normalisers.
- OAuth `state` and `code` parsers.
- Anywhere user content is interpolated into a regex, a path, or a shell.

### The matrix {#the-matrix}

For each surface, parametrize over **at minimum** these adversarial inputs:

| Class | Examples |
|---|---|
| Separator-only tokens | `"AND"`, `"OR"`, `"WITH"`, `"OR OR OR"`, `" "` |
| Scheme abuse | `"javascript:alert(1)"`, `"file:///etc/passwd"`, `"data:text/html,..."` |
| Oversized | 1 MiB string, 65 535 nested parens, 10 000-char URL |
| Control bytes | CRLF (`"\r\n"`), null byte (`"\x00"`), BOM (`"﻿"`) |
| Unicode tricks | RTL override (`"‮"`), homoglyph (`"аpple"` Cyrillic), zero-width (`"​"`) |
| Empty / whitespace | `""`, `"   "`, `"\t\n"` |

Use `pytest.mark.parametrize` and label each case so failure messages are diagnostic:

```python
@pytest.mark.parametrize(
    "raw,expected",
    [
        pytest.param("MIT", "MIT", id="happy-path"),
        pytest.param("MIT OR Apache-2.0", "MIT", id="or-takes-the-first"),
        pytest.param("MIT AND Apache-2.0", None, id="and-is-refused"),
        pytest.param("AND", None, id="separator-only-token"),
        pytest.param("javascript:alert(1)", None, id="scheme-abuse"),
    ],
)
def test_normalize_spdx_id(raw: str, expected: str | None) -> None:
    assert normalize_spdx_id(raw) == expected
```

Adversarial parametrize is not a substitute for fuzzing — it complements it. We rely on parametrize for regression-pinning the cases we already know about.

## Sections that moved {#moved-sections}

Sections of this page moved to other pages. A link that still uses an old anchor of this page lands here. Use the new place:

- [Hardening rules - what the 2026-06 validation campaign taught us](./test-hardening-rules.md)<span id="hardening-rules--what-the-2026-06-validation-campaign-taught-us"></span><span id="1-security-assertions-are-permission--state-matrices"></span><span id="2-duplicated-vocabularies-require-a-contract-test"></span><span id="3-persistence-boundary-tests-use-recorded-real-tool-output"></span><span id="4-the-docs-are-an-oracle"></span><span id="5-lifecycle-sequences-are-a-test-category"></span><span id="6-code-that-writes-owns-a-test-that-runs-it"></span><span id="7-break-what-a-new-assertion-guards-and-watch-it-fail"></span><span id="8-when-a-mutation-survives-for-no-clear-reason-check-it-landed-then-look-for-a-second-layer"></span>
- [Which modules read the SCA verdict](./verdict-access-contract.md#judgment-read-sites)<span id="judgment-read-sites"></span><span id="which-modules-read-the-sca-verdict"></span><span id="finding-episode-write-sites"></span><span id="one-function-writes-the-finding-history"></span>
- [Two regression nets, on purpose](./golden-and-ui-gates.md#two-regression-nets-on-purpose)<span id="two-regression-nets-on-purpose"></span><span id="golden-trivy-db"></span><span id="the-golden-gate-and-its-pinned-advisory-database"></span>
- [Design gates - colour and pixels](./golden-and-ui-gates.md#design-gates)<span id="design-gates"></span><span id="design-gates--colour-and-pixels"></span><span id="design-gates---colour-and-pixels"></span>

## Coverage gate, concretely {#coverage-gate}

The merge gate is enforced in `.github/workflows/ci.yml`:

- **Unit + integration combined:** ≥ 80 % line coverage overall, and ≥ 80 % on the **lines the pull request changed**. The two suites run as separate jobs; `coverage-gate (backend)` combines them before judging, because neither leg's number means anything alone.
- **E2E (Playwright):** NOT part of the pull-request gate. The suite runs on the nightly schedule and on a manual `workflow_dispatch`, so opening a PR does not exercise it. Core scenarios live in `apps/frontend/tests/e2e/` and are added with the relevant feature; if your change touches a user-visible flow, run them yourself or ask a maintainer to dispatch the workflow. To run the Playwright suite without the rest of CI, dispatch `gh workflow run e2e.yml --ref <branch>`; `gh workflow run ci.yml` runs it together with every other job.
- **Design tokens:** `token:lint` ratchet, described in [Golden and design gates](./golden-and-ui-gates.md#design-gates).
- **Visual + accessibility:** `ui-gates.yml`, described in [Golden and design gates](./golden-and-ui-gates.md#design-gates).

The combined `coverage.xml` is attached to the run as the `backend-coverage` artifact, and the `coverage-gate` log lists the missing lines. Reproduce a diff-coverage failure locally with `diff-cover coverage.xml --compare-branch=origin/main` from `apps/backend`.

## See also {#see-also}

- [Getting started](./getting-started.md) — bring up the dev stack first.
- [Coding standards](./coding-standards.md) — the rules tests verify.
- [Test hardening rules](./test-hardening-rules.md) - the rules new tests follow
- [Verdict and history access rules](./verdict-access-contract.md) - the modules that read the SCA verdict
- [Golden and design gates](./golden-and-ui-gates.md) - the nightly nets and the design gates
