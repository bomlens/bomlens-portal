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

That signing works without a network does not show that cosign never tried one,
so a proxy inside the container counts what it is asked for. The run with the
upload on shows that the proxy does see such a request.
"""

from __future__ import annotations

import os
import shlex
import socketserver
import subprocess
import sys
import tempfile
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

SETTING = "COSIGN_KEY_REKOR_UPLOAD_ENABLED"


class Proxy(socketserver.StreamRequestHandler):
    """Records who cosign asks for and connects it to nobody."""

    asked: list[str] = []

    def handle(self) -> None:
        self.asked.append(self.rfile.readline().decode(errors="replace").strip())
        self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")


def check(ok: bool, what: str) -> None:
    print(("ok    " if ok else "FAIL  ") + what, flush=True)
    if not ok:
        sys.exit(1)


def commands(readme: str) -> list[str]:
    """The cosign commands of a VERIFY.md, continuation lines joined."""
    code = [line.strip() for line in readme.splitlines() if line.startswith("    ")]
    joined = "\n".join(code).replace("\\\n", " ")
    return [line for line in joined.splitlines() if line.startswith("cosign ")]


def arguments(command: str, folder: Path) -> list[str]:
    """What a shell in *folder* would run for *command*, file patterns expanded.

    Only patterns are handled. Anything else a shell would act on is refused, so
    the check never runs something other than what the reader would.
    """
    unhandled = set(command) & set("|&;<>()$`'\"\\~#{}[]?")
    check(not unhandled, f"VERIFY.md uses only file patterns {sorted(unhandled)}")
    result = []
    for word in shlex.split(command):
        found = sorted(path.name for path in folder.glob(word)) if "*" in word else []
        result += found or [word]
    return result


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
    # A variable for keyless signing must not get in the way of the key.
    os.environ["COSIGN_OIDC_ISSUER"] = "https://issuer.invalid"
    proxy = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Proxy)
    proxy.daemon_threads = True
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    address = f"http://127.0.0.1:{proxy.server_address[1]}"
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        os.environ[name] = address
    for name in ("NO_PROXY", "no_proxy"):
        os.environ.pop(name, None)
    subprocess.run(["cosign", "generate-key-pair"], cwd=work, check=True)  # noqa: S603, S607

    sbom = work / "sbom-demo.cdx.json"
    sbom.write_text('{"bomFormat": "CycloneDX", "specVersion": "1.6"}')
    out = work / "out"

    def run(command: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603
            arguments(command, work), cwd=work, capture_output=True, text=True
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
    check(not Proxy.asked, f"neither asked for a server: {Proxy.asked}")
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
    check(
        any("rekor.sigstore.dev" in line for line in Proxy.asked),
        f"and the proxy saw cosign ask for the log: {Proxy.asked[:1]}",
    )


main()
