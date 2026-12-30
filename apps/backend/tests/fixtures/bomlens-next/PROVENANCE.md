# Provenance of the BomLens 1.15.16 fixtures

Unedited output of published BomLens images, kept to compare the adapter's
result across releases. `../bomlens` holds the captures of the pinned release.

| Case | Image | Scanned |
|---|---|---|
| `image-go-binary` | `ghcr.io/sktelecom/bomlens:1.15.16@sha256:f92ee1c753d0b12e1d3c1cfe0d086706a460732a3f687537b0cc53af3b68464d` | `traefik/whoami:v1.10.1@sha256:6956a30c7d33f61bb7fdf1c14dcb3192fca4093cd5b91b5f9b38862862072fe9` |
| `image-go-binary-1.15.7` | `ghcr.io/sktelecom/bomlens:1.15.7@sha256:f5fd2d0ec129b9b8d0d02b777f1efc0db035d499f6fbcf63de8b40cfb73b8290` | the same image |
| `image-registry-alpine-1.15.7` | BomLens 1.15.7, see `../bomlens/PROVENANCE.md` | `alpine:3.19.0`, the capture `../bomlens/image-registry-alpine` held before the 1.15.16 bump |
| `source-npmrc-refused` | `ghcr.io/sktelecom/bomlens:1.19.2@sha256:c1ff5cf6928be54c32e512602107432fa9a6014b791085c53ab12cb803b4d12d` | `py/requirements.txt` (`requests==2.31.0`), `web/package.json` (pnpm, `express` 4.18.2, no lock file) and `web/.npmrc` (`strict-ssl=false`) |

The `image-go-binary` cases ran through `bomlens-runner` 1.15.7 (contract
1.4.0 in both releases) with the Trivy database of the recapture input bundle
and an extra CA bundle for the capturing network. Only the files the adapter
reads are kept, so the manifest also lists outputs that are not here. The
`go-vulndb` step is degraded in the 1.15.7 case.

`source-npmrc-refused` ran on 2026-12-30 on linux/amd64 through `bomlens-runner`
1.19.2 (contract 1.7.0) with the same Trivy database and
`BOMLENS_TRIVY_DB_MAX_AGE_DAYS=365`. cdxgen 13.9.0 refused the pnpm install, so
stage 1 exited 1 and the SBOM comes from the manifest-only fallback: `express`
is not in it.
