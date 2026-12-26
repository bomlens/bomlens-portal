# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""#400 (offline install bundle half): scripts/bundle-offline.sh and
scripts/install.sh --offline.

Follows this repo's "source-text static verification" pattern (see
test_helm_notes_connection_budget.py / test_helm_rwx_storage_warning.py) for
the parts that would otherwise need a real `docker save` / `docker load` /
`trivy --download-db-only` - several GB of image + vulnerability-DB traffic
that has no place in a unit-test run.

Security review (post-implementation) moved the checksum-verify and
tar-extraction steps to run BEFORE "Pre-flight checks" (the docker-compose /
docker presence check) specifically so they stay testable through a real
`bash` subprocess without needing Docker installed in this job: a handful of
tests below build a tiny fake bundle (a plain file, or a small real tar) and
run `install.sh --offline` against it, asserting it fails during checksum
verification or extraction - well before it would ever reach a `docker`
call.

The images come from docker-compose.yml itself, so an image added there is in
the next bundle. The tests at the end run the script against a stand-in
``docker`` and compare what it saves with what compose would look for.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[4]
BUNDLE_SH = REPO_ROOT / "scripts" / "bundle-offline.sh"
INSTALL_SH = REPO_ROOT / "scripts" / "install.sh"


def _bundle_source() -> str:
    return BUNDLE_SH.read_text()


def _install_source() -> str:
    return INSTALL_SH.read_text()


# ---------------------------------------------------------------------------
# Real subprocess: --help and the --offline missing-value case. Both exit
# during CLI flag parsing, before either script's first external tool call.
# ---------------------------------------------------------------------------


def test_install_sh_help_documents_offline() -> None:
    result = subprocess.run(
        ["bash", str(INSTALL_SH), "--help"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    assert "--offline" in result.stdout
    assert "bundle-offline.sh" in result.stdout


def test_bundle_offline_sh_help_runs_without_docker_or_trivy() -> None:
    result = subprocess.run(
        ["bash", str(BUNDLE_SH), "--help"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    assert "--tag" in result.stdout
    assert "--registry" in result.stdout
    assert "--output" in result.stdout


def test_install_sh_offline_flag_requires_a_bundle_path() -> None:
    """`--offline` with no following argument must fail argument parsing,
    not fall through and treat the NEXT flag (or nothing) as the bundle
    path."""
    result = subprocess.run(
        ["bash", str(INSTALL_SH), "--offline"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 2
    assert "--offline" in result.stderr


def test_install_sh_offline_requires_a_checksum_sidecar(tmp_path: Path) -> None:
    """#400-S1 (security review): a bundle with no <bundle>.sha256 next to it
    must be rejected before extraction, not silently trusted."""
    bundle = tmp_path / "bundle.tar"
    bundle.write_text("not a real tar - checksum check must reject before tar even runs")
    result = subprocess.run(
        ["bash", str(INSTALL_SH), "--offline", str(bundle)],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 1
    assert "checksum" in result.stderr.lower()


def test_install_sh_offline_rejects_a_wrong_checksum(tmp_path: Path) -> None:
    """#400-S1: a checksum sidecar that does not match the bundle's actual
    content must fail closed - this is the corrupted/tampered-bundle case
    the finding described."""
    bundle = tmp_path / "bundle.tar"
    bundle.write_text("legitimate-looking bundle content")
    (tmp_path / "bundle.tar.sha256").write_text(
        "0" * 64 + "  bundle.tar\n"  # a checksum that cannot match anything
    )
    result = subprocess.run(
        ["bash", str(INSTALL_SH), "--offline", str(bundle)],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 1
    assert "checksum mismatch" in result.stderr.lower()


def _sha256_hex(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def test_install_sh_offline_accepts_a_correct_checksum_and_proceeds_past_it(
    tmp_path: Path,
) -> None:
    """The positive case for the two tests above: a correct checksum must NOT
    be rejected - if it were, the offline path would be unusable even with a
    genuine, untampered bundle. This bundle is not a valid tar, so the
    process still fails, but it must fail at EXTRACTION, not at the checksum
    step - proving the checksum step itself passed."""
    bundle = tmp_path / "bundle.tar"
    content = b"not a real tar, but the checksum for it below is correct"
    bundle.write_bytes(content)
    (tmp_path / "bundle.tar.sha256").write_text(f"{_sha256_hex(content)}  bundle.tar\n")
    result = subprocess.run(
        ["bash", str(INSTALL_SH), "--offline", str(bundle)],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert "checksum verified" in result.stdout
    assert "checksum mismatch" not in result.stderr.lower()
    assert result.returncode != 0  # fails later, at tar extraction - expected


CONTAINMENT_LIB = REPO_ROOT / "scripts" / "lib" / "tar_containment_check.sh"


def _run_containment_check(bundle: Path) -> subprocess.CompletedProcess[str]:
    script = f'source "{CONTAINMENT_LIB}"; verify_bundle_members_are_contained "$1"'
    return subprocess.run(
        ["bash", "-c", script, "_", str(bundle)],
        capture_output=True,
        text=True,
        timeout=10,
    )


def test_containment_check_rejects_a_dotdot_member(tmp_path: Path) -> None:
    """#400-S3 (security review): this is the case a POST-extraction check
    cannot catch - a member named e.g. ../../../etc/cron.d/x, if written by
    an unprotected tar, lands OUTSIDE the extraction directory, so walking
    the extraction directory afterward would never see it there to catch it
    (tried exactly that approach first; verified by removing the check that
    it does not actually work, since `find $dir` cannot enumerate paths
    outside $dir). This checks the tar's MEMBER LIST instead, before
    extraction ever happens - `tar -tf` lists a member's raw name with no
    filesystem write and no sanitization, confirmed against this machine's
    own tar."""
    import tarfile

    bundle = tmp_path / "evil.tar"
    with tarfile.open(bundle, "w") as tf:
        info = tarfile.TarInfo(name="../../../bomlens-portal-offline-traversal-canary")
        info.size = 0
        tf.addfile(info)

    result = _run_containment_check(bundle)
    assert result.returncode == 1
    assert ".." in result.stderr


def test_containment_check_rejects_an_absolute_member() -> None:
    import tarfile
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        bundle = Path(td) / "evil.tar"
        with tarfile.open(bundle, "w") as tf:
            info = tarfile.TarInfo(name="/etc/bomlens-portal-offline-traversal-canary")
            info.size = 0
            tf.addfile(info)

        result = _run_containment_check(bundle)
        assert result.returncode == 1
        assert "absolute" in result.stderr


def test_containment_check_accepts_a_normal_bundles_members() -> None:
    """The positive case - a bundle shaped like a real one built by
    bundle-offline.sh must not be rejected."""
    import tarfile
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        bundle = Path(td) / "good.tar"
        with tarfile.open(bundle, "w") as tf:
            for name in ("images/images.tar", "MANIFEST.txt", "charts/trustedoss/Chart.yaml"):
                info = tarfile.TarInfo(name=name)
                info.size = 0
                tf.addfile(info)

        result = _run_containment_check(bundle)
        assert result.returncode == 0, result.stderr


def test_install_sh_offline_rejects_a_path_traversal_member(tmp_path: Path) -> None:
    """End-to-end version of test_containment_check_rejects_a_dotdot_member,
    through install.sh --offline itself rather than the helper directly -
    confirms the two are actually wired together, and that the install
    aborts before ever calling `tar -xf` (before any file could be written
    at all, from either the traversal member or anything after it in the
    tar)."""
    import tarfile

    bundle = tmp_path / "bundle.tar"
    with tarfile.open(bundle, "w") as tf:
        info = tarfile.TarInfo(name="../../../bomlens-portal-offline-traversal-canary")
        info.size = 0
        tf.addfile(info)
    checksum = _sha256_hex(bundle.read_bytes())
    (tmp_path / "bundle.tar.sha256").write_text(f"{checksum}  bundle.tar\n")

    result = subprocess.run(
        ["bash", str(INSTALL_SH), "--offline", str(bundle)],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0
    # Confirms the process got PAST the checksum step (this bundle's checksum
    # is correct) and failed at the member-path check, not before it.
    assert "checksum verified" in result.stdout
    assert "extracting" not in result.stdout, "must reject before ever calling tar -xf"
    canary = Path("/") / "bomlens-portal-offline-traversal-canary"
    assert not canary.exists(), "tar member escaped to the filesystem root"


def test_install_sh_rejects_unknown_flags_after_adding_offline() -> None:
    """Guards against a parsing rewrite that silently swallows unknown
    arguments instead of rejecting them (the loop was converted from a
    simple `for arg in "$@"` to a `while` + `shift` loop to support
    --offline's value argument -- an easy place to lose the fallback
    `*)` branch)."""
    result = subprocess.run(
        ["bash", str(INSTALL_SH), "--not-a-real-flag"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 2
    assert "unknown argument" in result.stderr


# ---------------------------------------------------------------------------
# Static source checks - everything that would otherwise need a real
# docker/trivy run.
# ---------------------------------------------------------------------------


def test_both_scripts_use_strict_mode() -> None:
    for path, source in ((BUNDLE_SH, _bundle_source()), (INSTALL_SH, _install_source())):
        assert "set -euo pipefail" in source, f"{path} is missing 'set -euo pipefail'"


def test_bundle_has_no_latest_tag() -> None:
    """CLAUDE.md core rule #9 -- every image pin carries an explicit
    version, never `:latest`."""
    source = _bundle_source()
    assert ":latest" not in source


def test_bundle_downloads_trivy_db_and_java_db() -> None:
    source = _bundle_source()
    assert "--download-db-only" in source
    assert "--download-java-db-only" in source


def test_bundle_packs_the_helm_chart_and_compose_files() -> None:
    source = _bundle_source()
    assert "charts/trustedoss" in source
    assert "docker-compose.yml" in source
    assert "docker-compose.dev.yml" in source
    assert ".env.example" in source


def test_bundle_output_is_written_atomically() -> None:
    """A failure partway through must not leave a truncated tar at the
    final path -- the bundle is written to a `.partial` sibling and moved
    into place only after packing succeeds, and the cleanup trap removes any
    leftover `.partial` file."""
    source = _bundle_source()
    assert "PARTIAL_OUTPUT" in source
    assert 'mv "$PARTIAL_OUTPUT" "$OUTPUT"' in source
    assert "trap cleanup EXIT" in source


def test_bundle_writes_a_checksum_sidecar_after_the_final_mv() -> None:
    """#400-S1: the checksum must cover the FINAL bytes at $OUTPUT, so it has
    to be computed after the atomic mv, not before (hashing the .partial
    file would be checksumming bytes that might still change)."""
    source = _bundle_source()
    mv_index = source.index('mv "$PARTIAL_OUTPUT" "$OUTPUT"')
    checksum_index = source.index('sha256_of "$OUTPUT"')
    assert checksum_index > mv_index, (
        "the checksum is computed before the atomic mv - it could hash "
        "bytes that are not the bundle's final content"
    )
    assert '"${OUTPUT}.sha256"' in source


def test_install_sh_offline_flag_is_parsed_and_stored() -> None:
    source = _install_source()
    assert "--offline)" in source
    assert "--offline=*)" in source
    assert "OFFLINE_BUNDLE=" in source


def test_install_sh_offline_case_consumes_both_the_flag_and_its_value() -> None:
    """The ``--offline)`` case must ``shift 2`` (flag + value), not ``shift 1``
    -- a ``shift 1`` bug would leave the bundle path in ``$1`` on the next
    loop iteration, where it falls through to the ``*)`` unknown-argument
    branch and the install aborts with a confusing "unknown argument: <path>"
    instead of using it. Scoped to the exact case block via regex, not a bare
    ``"shift 2" in source`` check, so a `shift 2` elsewhere in the file could
    not make this pass. (Mutation-tested: a ``shift 1`` substitution here
    made this test fail while the rest of the suite stayed green.)"""
    import re

    source = _install_source()
    match = re.search(r"--offline\)\n(?:.*\n)*?\s*;;", source)
    assert match, "could not find the --offline) case block in install.sh"
    assert "shift 2" in match.group(0)


def test_install_sh_offline_skips_pull_and_docker_loads_instead() -> None:
    source = _install_source()
    assert "docker load -i" in source
    # The unconditional `$DC -f docker-compose.yml pull` this replaced must
    # now be reachable only on the non-offline branch.
    assert 'if [[ -n "$OFFLINE_BUNDLE" ]]; then' in source
    assert "skipping '$DC pull'" in source


def test_install_sh_offline_seeds_the_trivy_cache_volume() -> None:
    """The trivy-cache seed must run against the worker-scan SERVICE (via
    `docker-compose run`), not a hand-computed `<project>_trivy-cache`
    volume name -- see vulnerability-data.md's "Volume name" tip for why the
    latter breaks under a non-default COMPOSE_PROJECT_NAME."""
    source = _install_source()
    assert "run --rm --no-deps" in source
    assert "worker-scan" in source
    assert "/var/lib/trivy" in source


def test_install_sh_offline_disables_the_online_bootstrap_after_seeding() -> None:
    """Once the bundle has seeded the cache, the worker's own network
    download must be turned off (TRIVY_DB_BOOTSTRAP_ON_START=false) so an
    air-gapped host does not repeatedly retry an unreachable ghcr.io."""
    source = _install_source()
    assert "TRIVY_DB_BOOTSTRAP_ON_START" in source
    assert '"false"' in source


def test_install_sh_offline_extraction_scratch_dir_is_cleaned_up() -> None:
    source = _install_source()
    assert "mktemp -d" in source
    assert 'rm -rf "$OFFLINE_EXTRACT_DIR"' in source


def test_install_sh_offline_verifies_every_manifest_image_after_load() -> None:
    """#400-S2: `docker load` succeeding is not enough - install.sh must
    confirm each image the bundle's own MANIFEST.txt lists is actually
    present afterward, or a truncated/mismatched-tag bundle would load
    "fine" and Compose would silently fall back to a network pull later."""
    source = _install_source()
    assert "docker image inspect" in source
    assert "MANIFEST.txt" in source


# ---------------------------------------------------------------------------
# The whole bundle-offline.sh against a stand-in docker, and what install.sh
# makes of its manifest.
# ---------------------------------------------------------------------------

_FAKE_DOCKER = """#!{python}
import json, sys
args = sys.argv[1:]
with open({calls!r}, "a") as fh:
    fh.write(json.dumps(args) + "\\n")
if args[:2] == ["image", "inspect"]:
    sys.exit(1)
if args[:2] == ["save", "-o"]:
    open(args[2], "w").close()
"""


def _bundle(root: Path, compose: str) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    (root / "scripts").mkdir()
    shutil.copy(BUNDLE_SH, root / "scripts")
    shutil.copytree(REPO_ROOT / "charts" / "trustedoss", root / "charts" / "trustedoss")
    (root / "docker-compose.yml").write_text(compose)
    for name in ("docker-compose.dev.yml", ".env.example"):
        shutil.copy(REPO_ROOT / name, root / name)
    bin_dir = root / "bin"
    bin_dir.mkdir()
    calls = root / "calls"
    calls.touch()
    (bin_dir / "docker").write_text(_FAKE_DOCKER.format(python=sys.executable, calls=str(calls)))
    (bin_dir / "docker").chmod(0o755)
    out = root / "bundle.tar"
    result = subprocess.run(
        ["bash", str(root / "scripts" / "bundle-offline.sh"), "--tag", "9.9.9", "-o", str(out)],
        env={"PATH": f"{bin_dir}:/usr/bin:/bin", "TMPDIR": str(root)},
        capture_output=True,
        text=True,
        timeout=60,
    )
    return result, out, calls


def _manifest(bundle: Path) -> str:
    with tarfile.open(bundle) as tar:
        member = tar.extractfile("./MANIFEST.txt")
        assert member is not None
        return member.read().decode()


def _compose_images(env: dict[str, str]) -> set[str]:
    """Every image docker-compose.yml names, with its variables filled in."""
    services = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text())["services"]
    return {
        re.sub(r"\$\{(\w+):-([^}]*)\}", lambda m: env.get(m[1]) or m[2], service["image"])
        for service in services.values()
    }


def test_the_bundle_holds_exactly_the_images_compose_looks_for(tmp_path: Path) -> None:
    result, out, calls = _bundle(tmp_path, (REPO_ROOT / "docker-compose.yml").read_text())
    assert result.returncode == 0, result.stdout + result.stderr
    manifest = _manifest(out)
    # What install.sh --offline puts into .env.
    env = dict(re.findall(r"^(IMAGE_REGISTRY|IMAGE_TAG|\w+_IMAGE)=(.*)$", manifest, re.M))
    wanted = _compose_images(env)
    saved = next(
        json.loads(line)[3:]
        for line in calls.read_text().splitlines()
        if json.loads(line)[0] == "save"
    )
    assert set(saved) == wanted
    assert set(re.findall(r"^  - (.*)$", manifest, re.M)) == wanted
    # `docker load` restores tags, not digests, on Docker's classic image store.
    assert [image for image in saved if "@" in image] == []


def test_an_image_pinned_by_digest_is_pulled_by_its_digest(tmp_path: Path) -> None:
    result, _, calls = _bundle(tmp_path, (REPO_ROOT / "docker-compose.yml").read_text())
    assert result.returncode == 0, result.stdout + result.stderr
    argv = [json.loads(line) for line in calls.read_text().splitlines()]
    pinned = [image for image in _compose_images({}) if "@sha256:" in image]
    assert pinned, "no image is pinned by digest any more; this test guards nothing"
    for image in pinned:
        assert ["pull", image] in argv
        assert ["tag", image, image.split("@")[0]] in argv


@pytest.mark.parametrize(
    "image",
    ["example.com/a:1@sha256:" + "0" * 64, "example.com/a:${SOME_TAG}"],
    ids=["digest-that-env-cannot-replace", "unknown-variable"],
)
def test_an_image_the_offline_host_could_not_find_stops_the_bundle(
    tmp_path: Path, image: str
) -> None:
    compose = (REPO_ROOT / "docker-compose.yml").read_text()
    compose = compose.replace("    image: traefik:", f"    image: {image}\n    x-was: ", 1)
    result, out, _ = _bundle(tmp_path, compose)
    assert result.returncode != 0
    assert image in result.stderr
    assert not out.exists()


def _pin(manifest: str, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    source = _install_source()
    start = source.index("# >>> offline image pins")
    block = source[start : source.index("# <<< offline image pins", start)]
    (tmp_path / "MANIFEST.txt").write_text(manifest)
    (tmp_path / ".env").write_text("IMAGE_TAG=old\nPROXY_IMAGE=old\nKEEP=1\n")
    return subprocess.run(
        ["bash", "-c", 'set -euo pipefail; fail() { echo "$1" >&2; exit 1; }\n' + block],
        cwd=tmp_path,
        env={"PATH": os.environ["PATH"], "OFFLINE_EXTRACT_DIR": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_install_points_env_at_the_bundled_images(tmp_path: Path) -> None:
    """Otherwise compose resolves another tag than the one just loaded and
    pulls it, which an offline host cannot."""
    result = _pin(
        "IMAGE_REGISTRY=r.example/x\nIMAGE_TAG=9.9.9\nPROXY_IMAGE=r.example/p:1\n", tmp_path
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_path / ".env").read_text().splitlines() == [
        "IMAGE_TAG=9.9.9",
        "PROXY_IMAGE=r.example/p:1",
        "KEEP=1",
        "IMAGE_REGISTRY=r.example/x",
    ]


def test_install_refuses_a_manifest_value_that_is_no_image(tmp_path: Path) -> None:
    result = _pin("IMAGE_REGISTRY=r\nIMAGE_TAG=1\nPROXY_IMAGE=$(id)\n", tmp_path)
    assert result.returncode != 0
    assert "PROXY_IMAGE=old" in (tmp_path / ".env").read_text()


@pytest.mark.parametrize("held", [["r.example/a:1", "proxy:1"], ["r.example/a:1"]])
def test_an_image_the_bundle_lacks_is_named_before_the_start(
    tmp_path: Path, held: list[str]
) -> None:
    """A bundle built by an earlier release's script has no proxy image."""
    source = _install_source()
    start = source.index("# >>> offline image check")
    block = source[start : source.index("# <<< offline image check", start)]
    config = "services:\n  a:\n    image: r.example/a:1\n  p:\n    image: proxy:1\n"
    (tmp_path / "config").write_text(config)
    (tmp_path / "held").write_text("\n".join(held) + "\n")
    stand_ins = (
        "set -euo pipefail; DC=compose; COMPOSE_ARGS=(-f x)\n"
        'fail() { echo "$1" >&2; exit 1; }\n'
        "compose() { cat config; }\n"
        'docker() { grep -qxF "$3" held; }\n'
    )
    result = subprocess.run(
        ["bash", "-c", stand_ins + block],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if len(held) == 2:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode != 0
        assert "names: proxy:1. The stack was not started." in result.stderr
