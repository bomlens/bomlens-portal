# VEX fixtures

Real tool output, recorded on 2026-12-16 for the VEX import tests (unit
2b-08b, testing guide hardening rule 3). The files are unmodified.

| File | Tool and how it was made |
|---|---|
| `vexctl-0.3.0_npm-lockfile.openvex.json` | vexctl 0.3.0 (`go install github.com/openvex/vexctl@v0.3.0`), `vexctl create` then `vexctl add -i` per statement, `SOURCE_DATE_EPOCH=2026-12-16T09:00:00Z`, author `Product Security <psirt@example.com>` |
| `vexctl-0.3.0_rocky-9.openvex.json` | vexctl 0.3.0, the same way, author `Platform Team` |
| `trivy-0.76.1_npm-lockfile.cdx.json` | Trivy 0.76.1, `trivy fs --scanners vuln --format cyclonedx` on a directory holding a `package.json` that pins `lodash@4.17.15`, `minimist@1.2.0` and `axios@0.21.0` and its `package-lock.json` (`npm install --package-lock-only`) |

The statements name the packages of the recorded Trivy reports in
`tests/fixtures/trivy/`:

- The npm document covers `npm-lockfile-source-report.json`: one statement per
  OpenVEX status on axios, lodash and minimist, one on a Rocky 9 rpm (a package
  another project of the tests holds), one whose purl differs from the stored
  one by a qualifier only, and one with a malformed purl
  (`pkg:npm/%2F..%2Flodash@@4.17.15`).
- The Rocky document covers `rocky-9-image-report.json`: `openssl` under the
  purl the container scan stores (qualifiers dropped), `openssl-libs` under
  the purl Trivy reports (qualifiers and `epoch=1` kept), and one statement
  with two products (`glibc`, `glibc-common`).

What the documents show about real producers:

- vexctl writes `products[].@id`; a document that names the image as the
  product and the packages as `subcomponents` matches nothing here, because
  the import reads products only.
- Trivy's CycloneDX output carries `vulnerabilities[].affects[].ref` as the
  package purl and no `analysis`, so every entry is skipped as
  `malformed_statement`. From CycloneDX 1.5 `metadata.tools` is an object with
  `components`, which is where the import reads the author.
