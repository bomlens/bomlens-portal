---
id: verdict-access-contract
title: Verdict and history access rules
description: Which modules may read the SCA verdict, and the one function that writes the finding history.
sidebar_label: Verdict and history access
---

# Verdict and history access rules

This page records two contracts that tests enforce: which modules read the SCA verdict, and which function writes the finding history. They apply the hardening rules described in [Test hardening rules](./test-hardening-rules.md).

## Which modules read the SCA verdict {#judgment-read-sites}

The SCA verdict (`status`, the `analysis_*` columns, `vex_origin`,
`analyst_user_id`, `analyzed_at`), the assignment and deadline (`assignee_user_id`,
`due_on`, `ticket_url`, `ticket_key`), the last ticket check (`ticket_status`,
`ticket_resolved`, `ticket_checked_at`, `ticket_check_error`) and
`first_detected_at` lived on the per-scan `vulnerability_findings` rows and
moved to `security_findings` during stage 2b; migration 0117 (0.31.0) dropped
them from the scan rows. `analysis_response` is not among them: it is Trivy's
own entry for the match and stays on the scan.
`apps/backend/services/sca_verdict.py` reads and writes them: one SQL view
over the identity rows, with a required read mode (`scan_pinned` or
`current`), and one write entry point.

Since 0.31.0 the list below is empty, and the test fails on any read or
write of one of those columns on `VulnerabilityFinding`: an attribute, a
constructor keyword (`VulnerabilityFinding(status=...)`), a `.values()`
keyword on a statement of the class, an attribute store on a row, or SQL
naming the table and the column. A second test asserts that the model has
none of them, which catches what the scan cannot resolve.

`apps/backend/tests/unit/judgment_read_sites.json` lists every backend module
that reads those columns, with a one-line reason, three flags (whether the
module will read `security_findings` after the move, whether it is on the PR
gate path, whether it reads `security_findings.active_exception_id`), the 2b
unit that moves it, and the read modes it will use. The accessor itself is on
the list.
`tests/unit/test_judgment_read_sites.py` keeps the list exact. It parses each
module with `ast` and reports a read only when the owner resolves to
`VulnerabilityFinding` (class attribute, `__table__.c` or a name bound to the
table, an instance whose type it can follow, `filter_by`, or SQL in `text()`
that names the table), so `Scan.status` and `SecurityFinding.status` are not
hits. A read in an unlisted module fails with the module, line and column. A
listed module with no read left fails as stale. The `active_exception_id` flag
is checked against the code, because the PR gate starting to read it changes
the threat model; the PR gate path modules are held to not reading it after
they leave the list, too. The accessor's `SITE_READ_MODES` table must equal the
read modes on the list, plus, for each module that has moved (it reads
through the view and has left the list), the modes of its view calls. A PR
gate path module must read `scan_pinned`.

The read scan also follows `__table__.c["column"]`, `getattr` with a literal
column name, and SQL given to `literal_column()` or `exec_driver_sql()`.

The same file lists, under `status_write_sites`, every module that writes
`security_findings.status` or `verdict_status`. On a package finding the two
are a person's verdict and the lifecycle, so a writer that sets one without
the other fails the test until it is listed with a reason or goes through the
accessor. The write scan counts `update()` and `insert()` under any imported
name, the table's own `update()` and `insert()`, bulk mappings, new rows,
`setattr` and attribute stores on rows, keyword arguments and dict keys (a
string, `F.status`, `table.c.status`, or a comprehension key resolved through
a module-level map; an unresolved one counts as `?`), and SQL with `ONLY`, a
schema or an alias.

Calls of the accessor's `verdict_view` and `verdict_select` are checked as
well. The read mode must be a literal or a `VERDICT_READ_*` name, the module
must be in `SITE_READ_MODES` with that mode, and a module on the PR gate path
reads `scan_pinned` only. The PR gate path list lives in the test, so a module
that stops reading the snapshot directly stays held to it.

Known limits: a column name computed at run time (`getattr(VF, name)`, SQL
built from variables), a row reached through an unannotated name, and a write
made by a helper in another module are not seen.

When the test fails on your change, read the verdict through
`services/sca_verdict.py` instead; the scan row has no such column. A module
that calls the view keeps its row in `SITE_READ_MODES`, which the test holds
to the module's view calls. The guarded column set must equal migration
0117's `DROPPED_COLUMNS`.

## One function writes the finding history {#finding-episode-write-sites}

Every write of `security_findings.status` or `resolved_at` reports the change
to `services/finding_episodes.record_episodes`, in the same transaction and in
the same function as the write. The three writers today are the scan
judgment (`write_finding_transitions` in `services/security_finding_ingest.py`,
which the upload and portal judgments share), a person's change in
`services/security_finding_write_service.py` and the package verdict write in
`services/sca_verdict.py`. A caller passes, per finding, whether it was open
before the write (the open set of `services/security_finding_sla.is_open`),
whether a scan or a person moved it, and the time; `record_episodes` reads the
finding after the write and decides itself whether an episode opens, closes,
is reversed or nothing happens. It returns before any statement while
`FINDING_HISTORY_ENABLED` is off.

`tests/unit/test_finding_episode_write_sites.py` holds this with `ast`: a
function that writes either column (the same write scan as
[the verdict list](#judgment-read-sites)) must call `record_episodes`, directly
or through `run_sync`, in its own body, where every write reaches it: in the
block of the write or a block around it. A call only in another branch
(`if`/`else`, `try`/`except`) or only in a nested function or lambda does not
count. The test cannot see which findings the call reports: a call given a
filtered event list, for example a comprehension with an `if` that drops some
of the rows written, passes, and so does a `return` between the write and the
call. The integration tests in `tests/integration/test_finding_episodes*.py`
hold each writer to the rows it writes. The
exemptions are listed in the test with a reason each (a statement builder
whose only caller records, a write that cannot change the open state), and an
exemption with no write left fails as stale. The statement builder's exemption is
checked on its callers with the same rule, and a call to it inside a lambda
counts for the function around the lambda, so a second caller such as
`(lambda: session.execute(_transition_statement(...)))()` fails the test. When the test fails on your
change, call `record_episodes` in the writing function with the state you read
before the write; do not add an exemption for a write that can open or close a
finding.
