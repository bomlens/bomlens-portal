#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Sign with the worker image's own cosign and verify as VERIFY.md says.

The unit tests replace cosign, so they cannot see that a new cosign version
needs the network again or changed an option. Run in the worker image:

    docker run --rm -i --network none --entrypoint python \
      -e PYTHONPATH=/app trustedoss/backend-worker:dev - \
      < scripts/ci/cosign_offline_signing.py

``--network none`` is what keeps a regression from publishing anything: an entry
in the public Rekor log cannot be deleted. The script refuses to run without it.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

SETTING = "COSIGN_KEY_REKOR_UPLOAD_ENABLED"


def check(ok: bool, what: str) -> None:
    print(("ok    " if ok else "FAIL  ") + what, flush=True)
    if not ok:
        sys.exit(1)


def commands(readme: str) -> list[str]:
    """The cosign commands of a VERIFY.md, continuation lines joined."""
    code = [line.strip() for line in readme.splitlines() if line.startswith("    ")]
    joined = "\n".join(code).replace("\\\n", " ")
    return [line for line in joined.splitlines() if line.startswith("cosign ")]


def main() -> None:
    interfaces = sorted(os.listdir("/sys/class/net"))
    if interfaces != ["lo"]:
        sys.exit(f"run this with --network none, found {interfaces}")

    from integrations import cosign
    from services import sbom_signature

    work = Path(tempfile.mkdtemp())
    os.environ.update(COSIGN_PASSWORD="", COSIGN_KEY_PATH=str(work / "cosign.key"))
    os.environ.update(COSIGN_KEYLESS="false", TRUSTEDOSS_SCAN_BACKEND="real")
    os.environ.pop("COSIGN_KEY_PASSWORD_ENCRYPTED", None)
    os.environ.pop(SETTING, None)
    subprocess.run(["cosign", "generate-key-pair"], cwd=work, check=True)  # noqa: S603, S607

    sbom = work / "sbom-demo.cdx.json"
    sbom.write_text('{"bomFormat": "CycloneDX", "specVersion": "1.6"}')
    out = work / "out"

    def run(command: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S602 - the text of VERIFY.md, file patterns included
            command, shell=True, cwd=work, capture_output=True, text=True
        )

    def sign() -> cosign.SignResult:
        return cosign.sign_blob(blob_path=sbom, output_dir=out, backend="real")

    signed = sign()
    check(signed.signed and not signed.public_log, "the default signs without a network")
    attested = cosign.attest_blob(
        blob_path=sbom,
        predicate={"buildDefinition": {}, "runDetails": {}},
        predicate_type="https://slsa.dev/provenance/v1",
        output_dir=out,
        backend="real",
    )
    check(attested.attested, "the default attests without a network")
    assert signed.signature_path is not None and attested.attestation_path is not None
    signed.signature_path.rename(work / "sbom-demo.cdx.json.sig")
    attested.attestation_path.rename(work / "sbom-demo.intoto.jsonl")

    readme = sbom_signature._verification_readme(
        project=SimpleNamespace(name="demo"),  # type: ignore[arg-type]
        scan=SimpleNamespace(  # type: ignore[arg-type]
            id=uuid.uuid4(),
            created_at=datetime.now(UTC),
            ref=None,
            scan_metadata={sbom_signature.PUBLIC_LOG_KEY: signed.public_log},
        ),
        keyless=False,
        has_public_key=True,
        has_attestation=True,
    )
    verify = commands(readme)
    check(len(verify) == 2, "VERIFY.md has a command for the signature and the attestation")
    for command in verify:
        done = run(command)
        check(done.returncode == 0 and "Verified OK" in done.stderr, command)
    sbom.write_text(sbom.read_text() + " ")
    for command in verify:
        done = run(command)
        check(done.returncode != 0, f"refused for a changed SBOM: {command.split()[1]}")

    # With the log on, cosign has to reach it, so signing fails here.
    os.environ[SETTING] = "true"
    check(not sign().signed, "with the upload on, no log means no signature")


main()
