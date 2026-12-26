---
id: test-hardening-rules
title: Test hardening rules
description: The eight rules that tests must follow, with the defect classes that proved each one.
sidebar_label: Test hardening rules
---

# Test hardening rules {#hardening-rules--what-the-2026-06-validation-campaign-taught-us}

This page lists the rules that new tests follow, one section per rule. How to run the tests and the harness are described in the [Testing guide](./testing-guide.md).

An external verification team executed 1,360 guide-derived cases against the
live portal and surfaced 70 unique defects that our unit / functional / e2e
suites - all green - had missed. The post-mortem traced them to a handful of
structural blind spots; each rule below closes one and names the defect class
that proved it. These rules are binding for new PRs (they mirror CLAUDE.md §2).
Rules 6 to 8 came later, from the 2026-09 adoption-readiness review.

## 1. Security assertions are permission × state matrices {#1-security-assertions-are-permission--state-matrices}

We had an "other team → 404" test and a "terminal → 409" test - but never
their cross product, and a real leak lived exactly at that intersection (a
non-member probing another team's *finished* scan got a 409 that confirmed it
existed). The permission denial (404 existence-hide / 403) must always fire
before any state-derived 409. New 409 surfaces add a case to
`apps/backend/tests/integration/test_existence_hide_state_matrix.py`.

The rule has a second half at the route level. `tests/contracts/permission-matrix.json`
declares the gate every route carries, and
`apps/backend/tests/unit/test_permission_baseline.py` asserts it in both
directions: a route with no row fails (a surface shipped without anyone
classifying it), and a row with no route fails (the matrix went stale and
stopped being an oracle). Adding a route means adding its row. Changing a gate
means changing the fixture, which is what puts the change in front of a
reviewer instead of leaving it spread across the API modules. Assert both
allow and deny for each role: a denial-only test stays green when a gate is
widened, and an unknown role is denied everywhere, so a missing role reads as
"secure" while the product is broken.

## 2. Duplicated vocabularies require a contract test {#2-duplicated-vocabularies-require-a-contract-test}

When the same closed vocabulary lives in two places - a DB enum and a
dispatcher catalog, an emitter and an advertised list, a backend enum and a
frontend mirror constant - per-module tests stay green while the pair drifts
(the notification-kind drift sat dormant until the approval trigger was
wired). Import both sides and assert set equality:
`apps/backend/tests/unit/test_catalog_contracts.py` is the pattern.

## 3. Persistence-boundary tests use recorded real tool output {#3-persistence-boundary-tests-use-recorded-real-tool-output}

Hand-built minimal fixtures are too clean. A real container image carries
several CVEs per package as the *norm*, and the container-scan persist bug
lived exactly in that density - our one-CVE-per-package fixtures could never
reach it. Record real tool output (`tests/fixtures/trivy/`) and derive
expected counts from the fixture so re-recording never breaks assertions.

## 4. The docs are an oracle {#4-the-docs-are-an-oracle}

34 of the 70 findings were guide–implementation mismatches - invisible to
code-derived tests by construction, because the code is self-consistently
wrong. Every documented promise (a status code, a CLI command, a config key)
gets a docs-uat assertion or a guard test as part of the feature's DoD.

Config keys have that guard already:
`apps/backend/tests/unit/test_config_key_contract.py` holds the keys the code
reads, `.env.example`, and the reference page to one list. A new key needs an
entry in the template or the page, and a key that stops being read has to lose
its entry, so an operator is never offered a setting that does nothing. Two
shapes are invisible to the check and are declared in that file instead: a key
assembled at runtime, and a key forwarded to a child process rather than read.

## 5. Lifecycle sequences are a test category {#5-lifecycle-sequences-are-a-test-category}

Single-operation tests passed while revoke → re-register was a permanent 409
(the unique constraint counted revoked rows). Create → revoke → re-create,
archive → restore → use: test the sequence, not just each verb.

## 6. Code that writes owns a test that runs it {#6-code-that-writes-owns-a-test-that-runs-it}

Two maintenance tasks reported success while writing nothing. They mutated
rows in memory, put the mutated count in their summary, and never called
`session.commit()`, so `sync_session_scope` closed and dropped the work (the
helper does not auto-commit, and its docstring says so). Neither task had a
test that executed it, and a test that only imports a task, or asserts on a
helper the task calls, cannot see this.

This rule first said "background task", and the narrower wording let the same
defect through again somewhere else. The user-anonymisation service flushed
and never committed, and `get_db` does not commit either, so all four of its
routes answered with a populated object and persisted nothing: opening a
request returned 201 with a real id for a row that was gone a moment later,
the two-person approval flow was inert end to end, the operator command
always refused for want of an approved request, and the admin panel built to
show overdue erasures reported "nothing outstanding" permanently. Every test
it had called the service functions directly and committed the session
itself, so every one of them passed.

The defect does not live in tasks. It lives in a write that is never
committed, and a route, a service, a script or a task can all host one. Any
code that writes gets at least one test that drives it the way production
does and then asks again, in a separate read, whether the write survived.

## 7. Break what a new assertion guards, and watch it fail {#7-break-what-a-new-assertion-guards-and-watch-it-fail}

A passing test does not tell you what it holds. Five assertions in the
adoption-readiness review held nothing: a limit check that passed because the
same number appeared in the docs with a different meaning; a call check that
passed on the name appearing in a comment; a blocking check that passed
because deleting the block still failed the scan for a different reason; a
naming check that passed with the email still inside the name; an
invalidation check that only ever read the last token a loop captured. Watch
for containment checks, for assertions that ask whether something failed but
not why, and for a value captured in a loop. Write the assertion, then break
the thing it guards and confirm the test goes red.

`tools/mutate/mutate.py` is one safe way to do that, and is not required. It
edits one file and refuses when the anchor is missing, when it is ambiguous,
or when the replacement leaves the file unchanged, exiting non-zero so a `&&`
chain stops before the tests run. The last refusal is the one worth having: an
anchor can match while the edit changes nothing, and the green run that follows
reads as evidence the assertion is weak. `--restore` puts the file back from a
backup rather than through `git checkout`, which would also discard
uncommitted work in that file.

That restore checks the file first rather than overwriting it outright. If a
real fix lands in the same file while a mutation is still live, an outright
overwrite would erase that fix along with the mutation, with nothing to say
so. `--restore` compares the file's current hash to a hash it took right
after the mutation: unchanged, it restores from the backup as before; changed,
it looks for the mutated text and reverses only that one substitution,
leaving whatever else changed during the window in place. If the mutated text
is gone or now appears more than once, which occurrence to reverse is not
stated, so it refuses and points at the backup for a manual diff, rather than
guess.

The ways an assertion stops being able to fail repeat, and six have shown up
often enough to name:

- **The manipulation never reached the target**, so nothing changed and the
  test passed on an unchanged system. See rule 8.
- **The code that writes and the code that reads are the same**, so any
  implementation agrees with itself.
- **A tool found nothing**, and the result alone cannot say whether there was
  nothing to find or whether the tool was not looking there. A repository lint
  run from the wrong tree reports zero findings for a file it never opened.
  *The pattern only finds the notation you imagined.* `gh` and
  `EXPLAIN` return JSON, and a name like `lint (backend)` or a plan node
  nested under `SubPlan` does not match a pattern built without expecting
  parentheses or nesting, so parentheses, brackets and dots inside a value
  mean something else to a regex than they do to you. And counting things in
  source has the same problem: `grep` found three of the five five-element
  tuples in a test file, the two it missed written in shapes the pattern did
  not anticipate, one of them inside a second helper. A pattern finds the
  notation you imagined; a parse finds what is there. Parse the structure or
  compare exact strings; this repository already asserts over ASTs in several
  places, so it is not a new tool to reach for.

  *A parse can be read as text again.* A census searched `ast.dump()` output
  for `"alembic"` in double quotes and reported zero, since dump writes
  apostrophes. Read the nodes.

  *What you erase in order to compare is what counts as the same.* That
  decision, not the comparison after it, produces the answer. Erasing string
  literals to compare fixtures merged eight unrelated ones, the strings being
  the payload; erasing decorators would have merged different lifetimes.
  *A wider definition needs a fresh sample.* Counting a second way of
  reaching the database swept in eighty-three modules that never open a
  connection, so re-read what a census catches after every change to what it
  counts. That one was wrong six times, five of them right after it grew.

  *A specific wrong answer is more dangerous than an empty one.* Nobody trusts a
  tool that returns nothing, but "13 of 17 checks never ran" carries a count
  and a list, and the detail is what makes it credible: it looks like
  arithmetic, and it is arithmetic on a broken premise. Counting is the common
  way to arrive at one, because a count discards the relationships it counted
  over: rendering a chart with a certificate mounted produced four mount
  paths, which was the expected number, while one of the four had no volume
  behind it and would have been refused by Kubernetes. When a new check
  produces a plausible answer, feed it one input you know it should match and
  confirm it does. If the answer is a number, check what the number is
  attached to.

  *The counterpart: a tool that says what it does not do.* `tools/static-checks`
  names the CI steps it deliberately omits and why, because a local runner that
  silently skips a check and reports success is worse than one admitting the
  gap. Its contract test against the workflow is what caught a later change
  adding a CI step without registering it - not review.

  *Testing the checker has its own version of this.* The input you plant has to
  be something the checker declares it catches, or "it did not fire" means
  both "the checker is not running" and "that was never a violation". A
  clumsy Korean sentence planted to prove a style lint was reading a new file
  went uncaught because no rule in its catalogue covered that shape; a real
  rule from the catalogue was caught immediately.
- **A rule was induced from a single example**, so that example's accidents are
  inside it. An exemption list with one entry asserted that exempt modules have
  no database gate, true of that one by coincidence; the next three keep their
  gates deliberately and it failed for all three. A second instance is what
  separates the essential from the incidental, in a rule as much as in data.
- **A fixture never populated the field**, so a guard over that field is blind
  and reports success for every input.
- **Isolation removed a condition rather than removing noise.** Running one
  file alone, using a minimal fixture, mocking a dependency and testing a
  function directly all change the conditions instead of clearing them. A
  celery registration check failed when its file ran alone and passed in the
  full suite, and the single-file failure was read as the clean result; the
  imports performed by other test modules were part of what the assertion
  depended on. Before drawing a conclusion from an isolated run, name what
  the isolation took away.

  The direction reverses too, and the reversal is easy to miss because
  accumulated state is usually discussed as what breaks a run. It can equally
  be what makes one pass. A reset test failed on a freshly migrated database
  and passed on one earlier runs had filled, because deleting the demo super
  admin trips a "last active super admin cannot be removed" trigger unless
  another exists - and the used database held 155 of them, left by unrelated
  modules. Nothing declared that dependency; the suite had simply always
  supplied it. Passing against accumulated state is not evidence of
  correctness, so run both ways, and treat either side passing alone as the
  question rather than the answer.
- **A comparison was read past what it can answer.** Running the same test on
  your branch and on `main` says whether your change caused the result and
  nothing about what did: whatever both sides share, the invocation included,
  is invisible to it. The same celery check failed identically on both
  branches, which established "not mine" and was then read as "not the way I
  ran it" as well. Any A/B has this limit, whether the pair is two branches,
  two environments or two configurations.

## 8. When a mutation survives for no clear reason, check it landed, then look for a second layer {#8-when-a-mutation-survives-for-no-clear-reason-check-it-landed-then-look-for-a-second-layer}

First confirm the mutation actually took effect. A mutation that never
applied hands you a green run as evidence, and the conclusion you draw from
it is the opposite of the truth. Two cases in the adoption-readiness review:
an added compose block that became a duplicate key the parser resolved to
the other one, and an UPDATE that changed nothing because the target row
already held the value being written. Both read as "the guard does not
catch this" when the guard was fine.

The mutation is subject to everything on the list above, including the string
matching it is often testing. Checking that a documentation contract noticed a
variable disappearing from a page, the "removal" renamed `GIT_SSL_CAPATH` to
`GIT_SSL_CAPATH_REMOVED_FROM_DOCS`, which still contains the original as a
substring, so the containment check passed and read as a weak contract. Assert
the state the mutation was supposed to produce, not that the text changed:
here, that the old name is absent.

Did it land is worth asking before a bulk change too. Declare how many files an
edit must touch and stop with nothing written on a mismatch, because a pattern
matching nothing reports "nothing to do", which reads as "not applicable". Over
193 modules that stopped three runs, all three the operator's arithmetic rather
than the tool - twice `wc -l` on a list with no trailing newline, which counts
newlines and is short by one - and never the transformation, which says which
input was weaker. Count independently of the tool, or the two always agree and
nothing is checked, and hold the same bar whatever the size: one file edited by
hand is not safer than a hundred edited by a transformation already run against
the whole tree.

A declared number can also disagree with you. A prediction that a batch would
shrink by one came back unchanged, the model of which list the file belonged to
being wrong; unwritten, the correct result would have read as confirmation. And
two identical failures mean the thing being changed is not the variable: three
repairs to a docstring each moved the insertion point and each failed the same
way, because the inserted fragment carried a stray terminator.

Two layers that can produce the same outcome hide each other: delete either
and the result is unchanged, so neither is verified. The reverse also
happens, where an outer check keeps the inner one unreachable, so what looks
like two defences is one and relaxing the outer silently removes the inner.
Three cases in the adoption-readiness review: a checksum verification the
manifest pre-check kept unreachable; a sign-in throttle where the router's
early rejection and the counter's guard covered for each other; an audit
trigger the GRANT layer had kept from ever being exercised. Assert separately
that each layer is reached and that it works alone.
