# Provenance of the golden fixtures

The baselines under `../baselines/` were first recorded from a corpus
repository that no longer exists. `node` and `python-pip` were kept in this
directory; the other thirteen were rebuilt on 2026-09-19 from the component
lists those baselines recorded.

## What is authored and what is captured

Manifests (`package.json`, `pom.xml`, `build.gradle*`, `go.mod`, `Cargo.toml`,
`Gemfile`, `pyproject.toml`) and the source stubs are written for this
repository and carry no third-party text. Every lockfile is the unedited output
of the tool named below, run once against those manifests. No lockfile is
written by hand, and no dependency source or `node_modules` is stored.

| fixture | manifest pins | lock | produced with |
|---|---|---|---|
| `go` | `github.com/google/uuid v1.5.0` | `go.sum` | go 1.25.5, `go mod tidy` |
| `go-multiplatform` | `github.com/google/uuid v1.5.0`, `golang.org/x/sys v0.0.0-20220315194320-039c03cc5b86` | `go.sum` | go 1.27.3, `go mod tidy` |
| `maven` | guava 32.1.3-jre, commons-lang3 3.12.0 | none (Maven has none) | - |
| `gradle`, `gradle-kts` | guava 32.1.3-jre | none | - |
| `node-yarn` | lodash 4.17.21 | `yarn.lock` (Yarn 4 format) | yarn 4.13.0, `install --mode=update-lockfile` |
| `multi-component` | express 4.18.2, commons-lang3 3.12.0 | `package-lock.json` | npm 10.8.2, `install --package-lock-only` |
| `python-poetry` | requests 2.31.0 and its four dependencies | none, on purpose | - |
| `ruby` | sinatra 3.1.0 | `Gemfile.lock` | bundler 1.17.2 on ruby 2.6.10, `bundle lock` |
| `rust` | serde 1 with `derive` | `Cargo.lock` | cargo 1.96.1, `cargo generate-lockfile` |
| `scancode-mixed-policy` | lodash 4.17.21 | `package-lock.json` | npm 10.8.2 |

`python-poetry` has no lockfile: it tests reading a Poetry manifest alone. The
packages `requests` pulls in are pinned in the manifest, because the BomLens
engine resolves them and took the newest releases while they were unpinned.

`python-pip` pins all five packages, transitive ones included. It pinned only
`requests` before, and two other packages moved between runs.

## The Go multi-platform fixture

`go-multiplatform` (added 2026-12-19) imports `golang.org/x/sys/windows` only
from a file with `//go:build windows`, so `golang.org/x/sys` is compiled into
the windows build and into no other (`GOOS=linux go list -deps .` does not
list it). The engine from 1.15.14 on reports such a module with scope
`excluded`. The `x/sys` pin is from March 2022, before the fix for
CVE-2022-29526, so the findings would also show whether such a module counts.

Both baselines were recorded in CI on 2026-12-19 with `update_baselines=true`
(golden-nightly runs 50433021233 for the BomLens engine at bomlens-runner
1.15.7 and 50433024065 for the in-process engine). Both engines list
`github.com/google/uuid` only and leave `golang.org/x/sys` out, so an engine
that lists it with scope `excluded` changes the component list and fails the
gate. The same runs re-recorded `go`, `rust` and `ruby` byte for byte.

The container baselines in `../baselines-bomlens/containers/` were recorded by
the same BomLens run, against the pinned Trivy database, from the images in
`../container_images.json` on linux/amd64.

## License text in the scancode fixtures

- `scancode-license-files/LICENSE-APACHE` and `LICENSE-MIT` are the SPDX texts
  from `spdx/license-list-data` tag v3.29.0, unedited.
- The other notices are the standard header boilerplate each license asks for
  (Apache-2.0, MIT, BSD-3-Clause, GPL-3.0, MPL-2.0). `scancode-spdx-tags` uses
  only `SPDX-License-Identifier` lines.

## Where the new baselines differ from the old ones

Same input, later resolution: `rust` (serde 1.0.229, syn 3.0.6), `multi-component`
(two transitive patch versions), `ruby` (bundler 1.17.2 resolves
mustermann 3.0.4 and adds `ruby2_keywords`, so 6 components instead of 5, and
license lookups from the registry now return BSD-2-Clause and MIT).

Product changes since the old recording, not investigated:
`source_tree_root_entries` is one higher for `maven`, `gradle`, `gradle-kts`
and `python-poetry`, and two higher for `multi-component`.

In 0.31.2 the count went down by one for the same five fixtures. The build
tools now run in worker-build, and only the SBOM and the lockfiles come back, so
the source tree no longer lists the other files the scan itself wrote. Nothing
else in these baselines changed.

With BomLens 1.19.2 the count in `baselines-bomlens/python-poetry.json` went from
2 to 3. The cdxgen 13.9.0 Python image has `poetry`, which the 13.8.0 image did
not, so cdxgen locks this project and leaves its `poetry.lock` in the source
folder. The components, licenses, findings and dependency edges are the same.

The four `scancode-*` baselines and `multi-component` were regenerated after
the worker image's scancode was repaired (issue 487). The four `scancode-*`
baselines are identical to the old recording, so those fixtures produce the same
detections. `multi-component` gained its old detected license
`MIT AND ISC AND BSD-3-Clause`.

Two of the scancode fixtures needed a second pass to match the old recording:
the notice wording has to be standard FSF text for scancode to name
`GPL-3.0-only`, and a README that mentions `SPDX-License-Identifier` is itself
read as an unknown SPDX tag.
