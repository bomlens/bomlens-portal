# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
What ``preserve_signing_files`` refuses to copy.

The scanned project's build can write to the scan workspace, so each file kind
is tried as a link, as something other than a file and as a private key.
"""

from __future__ import annotations

import hashlib
import os
import uuid
from pathlib import Path

import pytest
from celery.exceptions import SoftTimeLimitExceeded
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import services.signature_preservation_service as mod
from services.sbom_signature import KIND_PUBLIC_KEY, KIND_SBOM

KINDS = sorted(set(mod.SIGNING_FILE_NAMES) - {KIND_PUBLIC_KEY})
SECRET = b"only the worker may read this"


class Scan:
    """One scan workspace with a file of every kind."""

    def __init__(self, root: Path) -> None:
        self.project_id = uuid.uuid4()
        self.scan_id = uuid.uuid4()
        self.workspace = root / str(self.scan_id)
        self.files: dict[str, Path] = {}
        for kind in KINDS:
            path = self.workspace / "cosign" / kind
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(f"content of {kind}".encode())
            self.files[kind] = path
        self.digest = self._sbom_digest()

    def _sbom_digest(self) -> str:
        return hashlib.sha256(self.files[KIND_SBOM].read_bytes()).hexdigest()

    def preserve(self, *, digest: str | None = None) -> dict[str, Path]:
        return mod.preserve_signing_files(
            project_id=self.project_id,
            scan_id=self.scan_id,
            files=self.files,
            sbom_sha256=digest or self.digest,
            public_key=b"PUB",
        )

    def kept(self) -> list[Path]:
        root = mod.signatures_root()
        return [p for p in root.rglob("*") if p.is_file()] if root.exists() else []


@pytest.fixture
def scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Scan:
    root = tmp_path / "workspace"
    root.mkdir()
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(root))
    return Scan(root)


def test_every_file_is_copied(scan: Scan) -> None:
    kept = scan.preserve()
    assert {k: p.read_bytes() for k, p in kept.items()} == {
        **{kind: f"content of {kind}".encode() for kind in KINDS},
        KIND_PUBLIC_KEY: b"PUB",
    }


@pytest.mark.parametrize("kind", KINDS)
def test_a_linked_file_is_refused(scan: Scan, tmp_path: Path, kind: str) -> None:
    secret = tmp_path / "secret"
    # The same bytes as before for the SBOM, so only the link can be the reason.
    secret.write_bytes(scan.files[kind].read_bytes())
    scan.files[kind].unlink()
    scan.files[kind].symlink_to(secret)
    with pytest.raises(OSError):
        scan.preserve()
    assert scan.kept() == []


@pytest.mark.parametrize("kind", KINDS)
def test_a_file_behind_a_linked_directory_is_refused(
    scan: Scan, tmp_path: Path, kind: str
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / kind).write_bytes(scan.files[kind].read_bytes())
    (scan.workspace / "linked").symlink_to(outside)
    scan.files[kind] = scan.workspace / "linked" / kind
    with pytest.raises(OSError):
        scan.preserve()
    assert scan.kept() == []


def test_a_linked_workspace_is_refused(scan: Scan, tmp_path: Path) -> None:
    moved = tmp_path / "moved"
    scan.workspace.rename(moved)
    scan.workspace.symlink_to(moved)
    with pytest.raises(OSError):
        scan.preserve()


@pytest.mark.parametrize("kind", KINDS)
def test_another_scans_file_is_refused(scan: Scan, kind: str) -> None:
    other = Scan(scan.workspace.parent)
    for path in (
        other.files[kind],
        scan.workspace / ".." / str(other.scan_id) / "cosign" / kind,
    ):
        scan.files[kind] = path
        with pytest.raises(mod.SignaturePreservationError, match="outside"):
            scan.preserve()
    assert scan.kept() == []


@pytest.mark.parametrize("kind", KINDS)
def test_something_other_than_a_file_is_refused(scan: Scan, kind: str) -> None:
    scan.files[kind].unlink()
    os.mkfifo(scan.files[kind])
    with pytest.raises(mod.SignaturePreservationError, match="regular file"):
        scan.preserve()
    assert scan.kept() == []


def _with_a_private_key() -> bytes:
    pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return b"x" * 5000 + b"\n" + pem


@pytest.mark.parametrize("kind", [kind for kind in KINDS if kind != KIND_SBOM])
def test_a_private_key_is_refused(scan: Scan, kind: str) -> None:
    scan.files[kind].write_bytes(_with_a_private_key())
    with pytest.raises(mod.SignaturePreservationError, match="private key"):
        scan.preserve()
    assert scan.kept() == []


def test_an_sbom_that_quotes_an_example_key_is_kept(scan: Scan) -> None:
    scan.files[KIND_SBOM].write_bytes(_with_a_private_key())
    assert scan.preserve(digest=scan._sbom_digest())
    with pytest.raises(mod.SignaturePreservationError, match="signed"):
        scan.preserve(digest="0" * 64)


def test_a_file_that_reports_no_size_is_measured_by_reading() -> None:
    base = Path("/proc") / str(os.getpid())
    path = base / "cmdline"
    assert path.stat().st_size == 0
    with pytest.raises(mod.SignaturePreservationError, match="limit"):
        mod._read_scan_file(path, base=base, limit=1)


def test_the_limit_counts_the_whole_set(scan: Scan, monkeypatch: pytest.MonkeyPatch) -> None:
    total = sum(len(p.read_bytes()) for p in scan.files.values()) + len(b"PUB")
    monkeypatch.setattr(mod, "sbom_download_max_bytes", lambda: total - 1)
    with pytest.raises(mod.SignaturePreservationError, match="limit"):
        scan.preserve()
    monkeypatch.setattr(mod, "sbom_download_max_bytes", lambda: total)
    assert scan.preserve()


def test_the_checked_bytes_are_the_copied_bytes(
    scan: Scan, monkeypatch: pytest.MonkeyPatch
) -> None:
    read = mod._read_scan_file

    def read_then_change(path: Path, *, base: Path, limit: int) -> bytes:
        content = read(path, base=base, limit=limit)
        path.write_bytes(b"changed after the read")
        return content

    monkeypatch.setattr(mod, "_read_scan_file", read_then_change)
    kept = scan.preserve()
    assert kept[KIND_SBOM].read_bytes() == f"content of {KIND_SBOM}".encode()


# SystemExit: the worker is told to stop. It is not an ``Exception``.
@pytest.mark.parametrize("reason", [SoftTimeLimitExceeded, SystemExit])
def test_an_interrupted_copy_leaves_nothing(
    scan: Scan, monkeypatch: pytest.MonkeyPatch, reason: type[BaseException]
) -> None:
    def interrupted(**_kwargs: object) -> None:
        raise reason

    monkeypatch.setattr(mod, "discard_signing_files", interrupted)
    with pytest.raises(reason):
        scan.preserve()
    assert list((mod.signatures_root() / str(scan.project_id)).iterdir()) == []


@pytest.mark.parametrize("level", ["root", "project"])
def test_a_linked_destination_is_refused(scan: Scan, tmp_path: Path, level: str) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    link = mod.signatures_root()
    if level == "project":
        link.mkdir()
        link = link / str(scan.project_id)
    link.symlink_to(outside)
    with pytest.raises(mod.SignaturePreservationError, match="link"):
        scan.preserve()
    assert list(outside.iterdir()) == []


def test_discarding_a_link_leaves_its_target(scan: Scan, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "file").write_bytes(SECRET)
    dest = mod.signature_dir(scan.project_id, scan.scan_id)
    dest.parent.mkdir(parents=True)
    dest.symlink_to(outside)
    scan.preserve()
    assert not dest.is_symlink()
    assert (outside / "file").read_bytes() == SECRET
