# Provenance of the BomLens 1.15.16 fixtures

Unedited output of published BomLens images, captured on 2026-12-19 on
linux/arm64. They exist to test the adapter against the SBOM shape of BomLens
1.15.13+ while the pinned release is still 1.15.7, so they sit apart from
`../bomlens`, which holds the captures of the pinned release.

| Case | Image | Scanned |
|---|---|---|
| `image-go-binary` | `ghcr.io/sktelecom/bomlens:1.15.16@sha256:f92ee1c753d0b12e1d3c1cfe0d086706a460732a3f687537b0cc53af3b68464d` | `traefik/whoami:v1.10.1@sha256:6956a30c7d33f61bb7fdf1c14dcb3192fca4093cd5b91b5f9b38862862072fe9` |
| `image-go-binary-1.15.7` | `ghcr.io/sktelecom/bomlens:1.15.7@sha256:f5fd2d0ec129b9b8d0d02b777f1efc0db035d499f6fbcf63de8b40cfb73b8290` | the same image |
| `image-registry-alpine` | the 1.15.16 image above | `alpine:3.19.0`, copied from the engine bump pull request (`scripts/bomlens/recapture-fixtures.py`) |

The `image-go-binary` cases ran through `bomlens-runner` 1.15.7 (contract
1.4.0 in both releases) with the Trivy database of the recapture input bundle
and an extra CA bundle for the capturing network. Only the files the adapter
reads are kept, so the manifest also lists outputs that are not here. The
`go-vulndb` step is degraded in the 1.15.7 case.
