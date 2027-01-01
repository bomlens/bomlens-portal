# Provenance of the source match fixtures

Output of the published BomLens image for a source scan with
`IDENTIFY_VENDORED=true` and `BOMLENS_KEEP_MATCHES=true`, captured on 2026-12-30
on linux/amd64 through `bomlens-runner` 1.19.2 (contract 1.7.0).

| | |
|---|---|
| Image | `ghcr.io/sktelecom/bomlens:1.19.2@sha256:c1ff5cf6928be54c32e512602107432fa9a6014b791085c53ab12cb803b4d12d` |
| Trivy database | the one of the recapture input bundle, with `BOMLENS_TRIVY_DB_MAX_AGE_DAYS=365` |

**The match answers are made up.** No match service was asked. The engine and
`capture/fake_match_server.py` ran on a Docker network with no way out, and the
server gave the answers in `capture/answers.json`. The scanned C files were
generated for this and are copies of nothing, so a name such as `openssl` in the
results says nothing about that library. Everything after the answer is what the
engine makes of it, unedited.

| Case | Scanned | The service |
|---|---|---|
| `matched` | two files for each library, one for `single`, and an npm lock file with `lodash` 4.17.21 | port 8080, `answers.json` |
| `no-match` | `src/single/only.c` and a file no answer names. One matching file is too few for a component, so it is only an item to review | port 8080 |
| `refused` | as `no-match` | a port nothing listens on |
| `gone` | as `no-match` | port 8081, HTTP 410 |
| `unreadable` | as `matched` | port 8082, JSON of the wrong shape |
| `not-json` | as `matched` | port 8083, a web page with status 200 |
| `error-object` | as `matched` | port 8084, status 200 and `{"error": "..."}` |
| `status-object` | as `matched` | port 8085, status 200 and `{"status": "failed", "message": "..."}` |
| `empty-object`, `null`, `empty-list` | as `matched` | ports 8086 to 8088, status 200 and `{}`, `null` and `[]` |
| `error-list` | as `matched` | port 8089, status 200 and `{"errors": [{...}]}` |
| `merge-failed` | as `matched` | port 8080. Stage 2 also got `MERGE_ROOT_TYPE=none`, which the merge script refuses |
| `no-source` | as `no-match` | port 8080, not asked. Stage 2 also got `SOURCE_ROOT=/no-such-folder` |
| `same-purl` | two files each of `onename` and `othername` | port 8080, `answers.json`, two names with one package URL |
| `same-name` | two files the service calls `Lodash`, and the lock file of `matched` | port 8080, `answers.json` |
| `joined-name` | two files each of `joined` and `joinedtwo` | port 8080, `answers.json`, one licence name that lists two licences |
| `contest` | two files of `alpha`, one file both `alpha` and `beta` claim, and two both `gamma` and `delta` claim | port 8080, `answers.json` |
| `contest-copies` | one content in two folders, which `alpha` and `beta` claim | port 8080, `answers.json` |
| `contest-uneven` | one content in two folders. `alpha` and `beta` claim one, `alpha` and `gamma` the other | port 8080, `answers.json` |
| `large-file` | two files of `big`, one of them 16,038,695 bytes | port 8080, `answers.json` |
| `unread-file` | two files of `ghost` | port 8080, `answers.json`. It also names `src/ghost/gone.c`, which nobody sent |

The runner does not pass the two settings of `merge-failed` and `no-source`; they were added to
its `docker create` command.

In `not-json` the engine reports `no-match`. The client dropped the answer, left
it in `bad_json-*.txt`, and went on.

In `error-object` and `status-object` the client fails and the engine reports
`unavailable`. In `empty-object`, `null` and `empty-list` it reports `no-match`,
and the only trace is that `vendored.raw` holds `{}`: in `no-match` it has a list
for each file. In `error-list` it reports `no-match` too, and `vendored.raw` holds
that answer.

In `same-purl` the SBOM has `onename` only; `othername` and its licence are in the
match's own SBOM. In `same-name` neither SBOM has the match: the engine drops a
library that has the name of a declared package. Only `vendored.raw` names it.
In `joined-name` the SBOM has one licence for each name, as many as the match's
own SBOM, which has the names as the service gave them.

Only the files the adapter reads are kept, so a manifest also lists outputs that
are not here. In some cases stage 1 could not look licences up without a network,
so `generate` is degraded.

The last five cases were captured on 2026-12-31 in the same way. The contests of
`contest-copies` have one key, and so have those of `contest-uneven`: the engine
makes it of the content alone. In `large-file` the key of the large file is the
SHA-256 of its first 16,000,000 bytes. In `unread-file` that of the file nobody
sent is `:all`.

`capture/state/` has what the engine's `state` review action says about the queue
of a case, for the numbers it gives the items. `capture/match-decisions-1.json`
and `capture/match-review-1.json` are the schemas of the engine's source at
1.19.2, unedited.

`../bomlens-match-review/<case>-<decisions>/` has what the engine's `carry` and
`apply` review actions make of the kept files of a case, captured on 2026-12-31
with the same image, without a network. Those with `add`, `version` or `origin` in
their names were captured on 2027-01-02 in the same way. `decisions.json` is the document the
portal gave them. The names after the case say what was decided, for example
`contest-files` for both files of the contest. Nothing in the answers is edited.
In `matched-none` no decision applies, so there is no reviewed SBOM.
