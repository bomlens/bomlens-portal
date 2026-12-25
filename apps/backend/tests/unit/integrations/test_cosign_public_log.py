"""
Key-based signing and the public Rekor log (``COSIGN_KEY_REKOR_UPLOAD_ENABLED``).

An entry in that log can never be deleted, so what matters is the command that
is run and that no failure leads to one that uploads. ``subprocess.run`` is
replaced throughout: nothing here can reach the log. The real binary is
exercised without a network by ``scripts/ci/cosign_offline_signing.py``.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from structlog.testing import capture_logs

from integrations import cosign

SETTING = "COSIGN_KEY_REKOR_UPLOAD_ENABLED"
ENVELOPE = {
    "payload": "e30=",
    "payloadType": "application/vnd.in-toto+json",
    "signatures": [{"sig": "QVRURVNU"}],
}
#: Shape of cosign 3.1.4's bundle for a key without a log entry.
BUNDLES: dict[str, dict[str, Any]] = {
    "sign-blob": {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"publicKey": {"hint": "aGludA=="}},
        "messageSignature": {
            "messageDigest": {"algorithm": "SHA2_256", "digest": "ZGlnZXN0"},
            "signature": "U0lHTkFUVVJF",
        },
    },
    "attest-blob": {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"publicKey": {"hint": "aGludA=="}},
        "dsseEnvelope": ENVELOPE,
    },
}
#: Any of these makes cosign use, or fall back to, the public log.
UPLOADING = {"--yes", "--use-signing-config=false", "--new-bundle-format=false"}


class Cosign:
    """Stands in for the binary and keeps every command it was given."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.kwargs: list[dict[str, Any]] = []
        self.signing_config: dict[str, Any] | None = None
        self.returncode = 0
        self.writes_on_failure = False
        self.stderr = b""
        self.bundle: Callable[[str], bytes | None] = lambda command: json.dumps(
            BUNDLES[command]
        ).encode()

    def run(self, cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        self.calls.append(list(cmd))
        self.kwargs.append(kwargs)
        if "--signing-config" in cmd:
            path = Path(cmd[cmd.index("--signing-config") + 1])
            self.signing_config = json.loads(path.read_text())
        if self.returncode == 0 or self.writes_on_failure:
            for flag in ("--output-signature", "--output-certificate"):
                if flag in cmd:
                    Path(cmd[cmd.index(flag) + 1]).write_text("legacy")
            if "--bundle" in cmd:
                content = self.bundle(cmd[1])
                if content is not None:
                    Path(cmd[cmd.index("--bundle") + 1]).write_bytes(content)
        return subprocess.CompletedProcess(cmd, self.returncode, b"", self.stderr)


@pytest.fixture
def binary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Cosign:
    key = tmp_path / "cosign.key"
    key.write_text("key")
    monkeypatch.setenv("TRUSTEDOSS_SCAN_BACKEND", "real")
    monkeypatch.setenv("COSIGN_KEY_PATH", str(key))
    monkeypatch.delenv("COSIGN_KEY_PASSWORD_ENCRYPTED", raising=False)
    monkeypatch.delenv(SETTING, raising=False)
    monkeypatch.setattr("integrations.cosign.shutil.which", lambda _name: "/usr/local/bin/cosign")
    fake = Cosign()
    monkeypatch.setattr("integrations.cosign.subprocess.run", fake.run)
    return fake


def _run(command: str, tmp_path: Path, *, keyless: bool = False) -> tuple[bool, str | None, Path]:
    """Sign or attest; returns ``(succeeded, skip_reason, output file)``."""
    blob = tmp_path / "sbom.cdx.json"
    blob.write_bytes(b"{}")
    out = tmp_path / "out"
    if command == "sign-blob":
        signed = cosign.sign_blob(blob_path=blob, output_dir=out, keyless=keyless)
        return signed.signed, signed.skip_reason, out / "sbom.cdx.json.sig"
    attested = cosign.attest_blob(
        blob_path=blob,
        predicate={"buildDefinition": {}},
        predicate_type="https://slsa.dev/provenance/v1",
        output_dir=out,
        keyless=keyless,
    )
    return attested.attested, attested.skip_reason, out / "sbom.intoto.jsonl"


both = pytest.mark.parametrize("command", ["sign-blob", "attest-blob"])


@both
@pytest.mark.parametrize("value", [None, "", "false", "OFF", "0"])
def test_a_key_does_not_upload_by_default(
    binary: Cosign, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, value: str | None
) -> None:
    if value is not None:
        monkeypatch.setenv(SETTING, value)

    ok, reason, output = _run(command, tmp_path)

    assert (ok, reason) == (True, None)
    [cmd] = binary.calls
    assert cmd[1] == command
    assert not UPLOADING & set(cmd)
    # Every service cosign may use is listed in this file: none.
    assert binary.signing_config == {
        "mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json",
        "rekorTlogConfig": {},
        "tsaConfig": {},
    }
    # Nobody can answer cosign's question whether to publish.
    assert binary.kwargs[0]["stdin"] is subprocess.DEVNULL
    if command == "sign-blob":
        assert output.read_text() == "U0lHTkFUVVJF"
    else:
        assert json.loads(output.read_text()) == ENVELOPE


@both
def test_the_key_password_is_only_in_the_environment(
    binary: Cosign, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    monkeypatch.setattr(cosign, "_resolve_key_password", lambda: "s3cret-passphrase")
    assert _run(command, tmp_path)[0]
    assert binary.kwargs[0]["env"]["COSIGN_PASSWORD"] == "s3cret-passphrase"
    assert "s3cret-passphrase" not in " ".join(binary.calls[0])


@both
def test_variables_for_keyless_signing_do_not_reach_key_signing(
    binary: Cosign, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    """cosign refuses the config next to a service URL, from a variable too."""
    from integrations._subprocess_env import _COSIGN_EXTRA_ALLOWLIST

    assert "COSIGN_OIDC_ISSUER" in _COSIGN_EXTRA_ALLOWLIST
    for name in _COSIGN_EXTRA_ALLOWLIST:
        monkeypatch.setenv(name, "https://issuer.invalid")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid")

    assert _run(command, tmp_path)[0]
    env = binary.kwargs[0]["env"]
    assert {n for n in env if n.startswith(("COSIGN_", "SIGSTORE_"))} == {"COSIGN_PASSWORD"}
    assert env["HTTPS_PROXY"] == "http://proxy.invalid"

    # Keyless signing still gets them.
    assert _run(command, tmp_path, keyless=True)[0]
    assert set(binary.kwargs[1]["env"]) >= _COSIGN_EXTRA_ALLOWLIST


@both
def test_the_config_and_bundle_are_not_in_the_scan_workspace(
    binary: Cosign, tmp_path: Path, command: str
) -> None:
    _run(command, tmp_path)
    cmd = binary.calls[0]
    for flag in ("--signing-config", "--bundle"):
        path = Path(cmd[cmd.index(flag) + 1])
        assert not path.is_relative_to(tmp_path)
        assert not path.exists()  # removed again


@both
@pytest.mark.parametrize("value", ["true", "1", "Yes", "on"])
def test_the_setting_turns_the_upload_on(
    binary: Cosign, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, value: str
) -> None:
    monkeypatch.setenv(SETTING, value)
    ok, _, output = _run(command, tmp_path)
    assert ok and output.read_text() == "legacy"
    [cmd] = binary.calls
    assert UPLOADING <= set(cmd)
    assert "--key" in cmd
    assert "--signing-config" not in cmd


@both
@pytest.mark.parametrize("value", [None, "false", "nonsense"])
def test_keyless_always_uses_the_log(
    binary: Cosign, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, value: str | None
) -> None:
    """Its certificate lives ten minutes; only the log shows that it was valid."""
    if value is not None:
        monkeypatch.setenv(SETTING, value)
    ok, _, _ = _run(command, tmp_path, keyless=True)
    assert ok
    [cmd] = binary.calls
    assert UPLOADING <= set(cmd)
    assert "--signing-config" not in cmd and "--key" not in cmd


@both
@pytest.mark.parametrize("value", ["nonsense", "ture", "2"])
def test_an_unreadable_setting_signs_nothing(
    binary: Cosign, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, value: str
) -> None:
    monkeypatch.setenv(SETTING, value)
    ok, reason, output = _run(command, tmp_path)
    assert (ok, reason) == (False, "rekor_upload_setting_invalid")
    assert binary.calls == []
    assert not output.exists()


@both
def test_a_rejected_option_is_a_failure_and_not_retried(
    binary: Cosign, tmp_path: Path, command: str
) -> None:
    binary.returncode = 1
    binary.stderr = b"Error: unknown flag: --signing-config"
    with capture_logs() as logs:
        ok, reason, output = _run(command, tmp_path)
    assert [e["log_level"] for e in logs if e.get("reason") == reason] == ["warning"]
    assert (ok, reason) == (False, "cosign_nonzero_exit")
    assert len(binary.calls) == 1
    assert not output.exists()


@both
def test_a_bundle_left_by_a_failed_run_is_not_used(
    binary: Cosign, tmp_path: Path, command: str
) -> None:
    binary.returncode = 1
    binary.writes_on_failure = True
    ok, reason, output = _run(command, tmp_path)
    assert (ok, reason) == (False, "cosign_nonzero_exit")
    assert not output.exists()


@both
def test_an_entry_in_the_log_is_not_reported_as_unlogged(
    binary: Cosign, tmp_path: Path, command: str
) -> None:
    bundle = json.loads(json.dumps(BUNDLES[command]))
    bundle["verificationMaterial"]["tlogEntries"] = [{"logIndex": "1"}]
    binary.bundle = lambda _command: json.dumps(bundle).encode()
    with capture_logs() as logs:
        ok, reason, output = _run(command, tmp_path)
    assert (ok, reason) == (False, "unexpected_public_log_entry")
    assert not output.exists()
    assert [e["log_level"] for e in logs if e.get("reason") == reason] == ["error"]


@both
@pytest.mark.parametrize(
    "content",
    [
        None,
        b"",
        b"not json",
        b"[]",
        b"{}",
        b'{"verificationMaterial": {}}',
        b'{"verificationMaterial": {}, "messageSignature": {}, "dsseEnvelope": {}}',
        b'{"verificationMaterial": {}, "messageSignature": "x", "dsseEnvelope": "x"}',
    ],
)
def test_a_bundle_without_a_signature_is_a_failure(
    binary: Cosign, tmp_path: Path, command: str, content: bytes | None
) -> None:
    binary.bundle = lambda _command: content
    ok, reason, output = _run(command, tmp_path)
    assert (ok, reason) == (False, "cosign_nonzero_exit")
    assert not output.exists()


@both
def test_no_room_for_the_temporary_files_is_a_failure(
    binary: Cosign, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    def full(**_kwargs: Any) -> None:
        raise OSError("No space left on device")

    monkeypatch.setattr("integrations.cosign.tempfile.TemporaryDirectory", full)
    ok, reason, _ = _run(command, tmp_path)
    assert (ok, reason) == (False, "signing_files_not_usable")
    assert binary.calls == []


@both
def test_a_timeout_is_a_failure(
    binary: Cosign, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    def hang(cmd: list[str], **_kwargs: Any) -> None:
        raise subprocess.TimeoutExpired(cmd, 1)

    monkeypatch.setattr("integrations.cosign.subprocess.run", hang)
    ok, reason, _ = _run(command, tmp_path)
    assert (ok, reason) == (False, "cosign_timeout")


@pytest.mark.parametrize("backend", ["real", "mock"])
@pytest.mark.parametrize(
    ("setting", "keyless", "expected"),
    [("false", False, False), ("true", False, True), ("false", True, True)],
)
def test_the_result_says_whether_the_log_was_used(
    binary: Cosign,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    backend: str,
    setting: str,
    keyless: bool,
    expected: bool,
) -> None:
    monkeypatch.setenv("TRUSTEDOSS_SCAN_BACKEND", backend)
    monkeypatch.setenv(SETTING, setting)
    blob = tmp_path / "sbom.cdx.json"
    blob.write_bytes(b"{}")
    result = cosign.sign_blob(blob_path=blob, output_dir=tmp_path / "out", keyless=keyless)
    assert result.signed
    assert result.public_log is expected


def test_verify_blob_does_not_ask_the_log(binary: Cosign, tmp_path: Path) -> None:
    for name in ("blob", "sig", "pub"):
        (tmp_path / name).write_text("x")
    assert cosign.verify_blob(
        blob_path=tmp_path / "blob", signature_path=tmp_path / "sig", key_path=tmp_path / "pub"
    )
    assert "--insecure-ignore-tlog=true" in binary.calls[0]
