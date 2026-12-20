# `bomlens_scope_excluded` (BomLens 1.15.16)

Captured 2026-12-19 UTC. Stage 1 ran the `1.15.16` release's `build-prep.sh`
(SHA-256 `3d843262...`, the one its `MODE=PLAN` names) in
`ghcr.io/cdxgen/cdxgen-debian-golang124:13.8.0`; stage 2 ran
`ghcr.io/sktelecom/bomlens:1.15.16` (digest
`sha256:f92ee1c753d0b12e1d3c1cfe0d086706a460732a3f687537b0cc53af3b68464d`)
with `GENERATE_SECURITY=true` and a Trivy database of 2026-12-18 mounted
read-only. The files are unedited; only the ones the adapter reads are kept, so
the manifest lists outputs that are not here.

The project is `source/` here: the golden `go-multiplatform`
fixture plus `tool/main.go` and `internal/winsvc/run_windows.go`, a command
that imports a windows-only package. That makes cdxgen's `go list -deps` fail
on linux, so it reads `go.mod`, and BomLens marks `golang.org/x/sys`
`scope: excluded` (`windows/amd64`). Trivy reports two CVEs against it.
Modules came from a `GOPROXY` folder filled by `go mod download`, with
`GOSUMDB=off`. The `generate` step is degraded (the licence registry lookup
was off).

Kept outside `fixtures/bomlens`: the captures there are checked against the
image digests `core/config.py` pins, and this one is from a newer image.
