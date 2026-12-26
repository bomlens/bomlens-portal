# SPDX as real tools write it, for distributions Trivy reads differently

The images and digests are those of `../os_names/PROVENANCE.md`.

`*.syft.spdx.json`, `*.syft.spdx`: Syft 1.57.2, SPDX 2.3 JSON and Tag-Value
(`syft registry:<image>@<digest>`), 2026-12-26. Syft writes no operating system
package; the distribution is only in the PURLs. Trimmed to the image package,
the rpm packages of the matching CycloneDX fixture, one file and the
relationships between what is left. The image package's `pkg:oci` PURL is
removed: it takes no part in matching.

`ubi10.trivy.spdx.json`, `ubi10.trivy.spdx`: Trivy 0.72.0 (`trivy image
--image-src remote --scanners license --format spdx-json` / `spdx`) on
`ubi10`, 2026-12-26. Trimmed to the image and operating system packages and
three rpm packages. It states `redhat` 10.0. The JSON carries `ContentSet`
annotations, and Trivy 0.72.0 scans it as written; the Tag-Value has none, and
Trivy fails on it ("unable to find CPE indices"). The portal leaves the rpm
packages out of both.

`*.trivy-report.json`: Trivy 0.72.0 (`trivy sbom`) on the copy the portal
prepares from the matching Syft JSON, trimmed to two vulnerabilities for each
package. On the document as Syft wrote it, the run reports no distro package.
