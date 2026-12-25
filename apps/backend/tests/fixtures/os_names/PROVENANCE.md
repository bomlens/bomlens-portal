# Distribution names as a real generator writes them

`*.cdx.json`: Syft 1.57.2, CycloneDX JSON, read from the registry
(`syft registry:<image>@<digest>`), 2026-12-25. Trimmed to the operating system
component, a few rpm packages and their dependency entries; what remains is as
Syft wrote it.

| File | Image | Digest |
| --- | --- | --- |
| `almalinux.cdx.json` | `docker.io/library/almalinux:9-minimal` | `sha256:4af44be4e5e2a369bec919a213a7c372207f5532f33fff29634ea272ec85b46e` |
| `amazonlinux.cdx.json` | `docker.io/library/amazonlinux:2023` | `sha256:420626b3a88df1e5f87b9edb925aabe5ba35d1637b7ada340221f84895b61586` |
| `oraclelinux.cdx.json` | `docker.io/library/oraclelinux:9-slim` | `sha256:cd70d39b739c7603c8486165e2d36662973b2c4ae9afb00cff81d768009b5f1a` |
| `ubi.cdx.json` | `registry.access.redhat.com/ubi9/ubi-minimal:9.4` | `sha256:c0e70387664f30cd9cf2795b547e4a9a51002c44a4a86aa9335ab030134bf392` |
| `sles.cdx.json` | `registry.suse.com/bci/bci-base:15.5` | `sha256:b1df9c4c96fea213cf91cd12a1ec9f62427d6418b0c5dccb99a5be6b0fd59479` |
| `mariner.cdx.json` | `mcr.microsoft.com/cbl-mariner/base/core:2.0` | `sha256:c833841d2dcfd3081d2ee807050d19368854f70d9b6faef027463e2c6f45ee41` |
| `ubi10.cdx.json` | `registry.access.redhat.com/ubi10/ubi-minimal:10.0` | `sha256:ab0348d8ef0435d8c069792602b7943a97affab6ef5789d8bd9cc492f7756782` |

`*.trivy-report.json`: Trivy 0.72.0 (`trivy sbom`) on the copy the portal
prepares from the matching document, trimmed to two vulnerabilities for each
package. On the document as Syft wrote it, the same run reports none.

`ubi10.cdx.json` has no report: Trivy 0.72.0 fails on a `redhat` 10 system
with an rpm package ("unable to find CPE indices"), so the portal leaves the
rpm packages of it out.
