# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""scripts/bomlens/bump-engine.py: version choice, pin rewriting, refusals, report.

No network: the PyPI answer is a recorded one
(``fixtures/bomlens-bump/pypi.json``) and the two wheels are tiny fakes built
here. The upstream checkout is a throwaway git repository.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import bomlens_runner as package
import pytest

BACKEND = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND.parents[1]
SCRIPT = REPO_ROOT / "scripts" / "bomlens" / "bump-engine.py"
RECORDED = BACKEND / "tests" / "fixtures" / "bomlens-bump" / "pypi.json"

spec = importlib.util.spec_from_file_location("bump_engine", SCRIPT)
assert spec is not None and spec.loader is not None
bump = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = bump
spec.loader.exec_module(bump)


def _recorded() -> dict[str, Any]:
    index: dict[str, Any] = json.loads(RECORDED.read_text(encoding="utf-8"))
    return index


def _image(repository: str, tag: str, seed: str) -> str:
    return f"{repository}:{tag}@sha256:{hashlib.sha256(seed.encode()).hexdigest()}"


def _wheel(
    version: str,
    *,
    seed: str | None = None,
    engine: str | None = None,
    deep: str | None = None,
    extra_option: str = "",
    extra_volume: str = "",
) -> bytes:
    seed = seed or version
    tag = version.split(".post")[0]
    if engine is None:
        engine = _image("ghcr.io/sktelecom/bomlens", tag, f"engine-{seed}")
    if deep is None:
        deep = _image("ghcr.io/sktelecom/bomlens-deep-license", tag, f"deep-{seed}")
    cve = _image("ghcr.io/sktelecom/bomlens-deep-cve", tag, f"cve-{seed}")
    option = f' "{extra_option}"' if extra_option else ""
    modules = {
        "_release": f'VERSION = "{version}"\nENGINE_IMAGE = "{engine}"\n'
        f'DEEP_LICENSE_IMAGE = "{deep}"\nDEEP_CVE_IMAGE = "{cve}"\n',
        "plan": "import re\nSUPPORTED_MAJOR = 1\n"
        'MOUNT_ROLES = ("source", "output")\nSETTINGS_ROLES = ("maven-settings",)\n'
        'STAGE_ROLES = {1: frozenset(("source",) + SETTINGS_ROLES), 2: frozenset(("output",))}\n'
        '_BUILD_PREP = ("BOMLENS_PREP_TIMEOUT",)\nPROXY_ENV_NAMES = ("HTTP_PROXY",)\n'
        'STAGE_ENV_ALLOWED = {1: frozenset(("HOME",)), 2: frozenset(("MODE",))}\n'
        "STAGE_PASSTHROUGH_ALLOWED = {1: frozenset(_BUILD_PREP + PROXY_ENV_NAMES), "
        '2: frozenset(("HOST_UID",) + _BUILD_PREP)}\n'
        'REGISTRY_ENV_NAMES = frozenset(("PIP_INDEX_URL",))\n'
        '_NAME_RE = re.compile("x")\n',
        "policy": f'SCAN_OPTION_NAMES = frozenset(("GENERATE_NOTICE",{option}))\n'
        'IMAGE_SCAN_NAMES = SCAN_OPTION_NAMES | frozenset(("HTTP_PROXY",))\n'
        'RUNNER_OWNED = frozenset(("MODE",))\nSECRET_NAMES = frozenset(("NVD_API_KEY",))\n',
        "backend": 'VOLUME_WORKSPACE = "workspace"\n'
        + (f'VOLUME_EXTRA = "{extra_volume}"\n' if extra_volume else ""),
        "manifest": "SUPPORTED_MAJOR = 1\n",
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, body in modules.items():
            archive.writestr(f"bomlens_runner/{name}.py", body)
    return buffer.getvalue()


def _index(wheels: dict[str, bytes], monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """A PyPI answer whose hashes match ``wheels``, with the network stubbed."""
    index = {
        "releases": {
            version: [
                {
                    "filename": f"bomlens_runner-{version}-py3-none-any.whl",
                    "url": f"https://files.example/{version}",
                    "yanked": False,
                    "digests": {"sha256": hashlib.sha256(data).hexdigest()},
                }
            ]
            for version, data in wheels.items()
        }
    }
    monkeypatch.setattr(bump, "fetch_index", lambda: index)
    monkeypatch.setattr(bump, "fetch_bytes", lambda url: wheels[url.rsplit("/", 1)[1]])
    return index


# --------------------------------------------------------------------------
# Version selection
# --------------------------------------------------------------------------


def test_latest_is_by_version_order_not_by_text_order() -> None:
    index = _recorded()
    assert bump.select_version(index, None) == "1.15.8"
    index["releases"]["1.15.10"] = index["releases"]["1.15.8"]
    assert bump.select_version(index, None) == "1.15.10"


@pytest.mark.parametrize("newer", ["1.16.0rc1", "1.16.0.dev1"])
def test_a_prerelease_is_never_chosen(newer: str) -> None:
    index = _recorded()
    index["releases"][newer] = index["releases"]["1.15.8"]
    assert bump.select_version(index, None) == "1.15.8"
    with pytest.raises(bump.BumpError):
        bump.select_version(index, newer)


def test_a_yanked_release_is_never_chosen() -> None:
    index = _recorded()
    for entry in index["releases"]["1.15.8"]:
        entry["yanked"] = True
    assert bump.select_version(index, None) == "1.15.7"
    with pytest.raises(bump.BumpError):
        bump.select_version(index, "1.15.8")


def test_a_wheel_that_does_not_match_its_listed_hash_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    index = _index({"1.0.0": _wheel("1.0.0")}, monkeypatch)
    monkeypatch.setattr(bump, "fetch_bytes", lambda url: b"other bytes")
    with pytest.raises(bump.BumpError, match="hash"):
        bump.download_wheel(index, "1.0.0")


def test_a_republish_with_the_same_images_is_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    wheels = {"1.0.0": _wheel("1.0.0"), "1.0.0.post1": _wheel("1.0.0.post1", seed="1.0.0")}
    index = _index(wheels, monkeypatch)
    bump.check_republish(index, "1.0.0.post1", bump.read_wheel(wheels["1.0.0.post1"]))


def test_a_republish_with_other_images_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    wheels = {"1.0.0": _wheel("1.0.0"), "1.0.0.post1": _wheel("1.0.0.post1", seed="rebuilt")}
    index = _index(wheels, monkeypatch)
    with pytest.raises(bump.BumpError, match="differ"):
        bump.check_republish(index, "1.0.0.post1", bump.read_wheel(wheels["1.0.0.post1"]))


# --------------------------------------------------------------------------
# Reading the wheel
# --------------------------------------------------------------------------


def test_reading_the_source_gives_what_release_images_gives() -> None:
    """The script reads the wheel without running it. This ties that reading to
    the installed package's ``release_images()``."""
    root = Path(package.__file__).parent
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for path in root.glob("*.py"):
            archive.write(path, f"bomlens_runner/{path.name}")
    wheel = bump.read_wheel(buffer.getvalue())
    shipped = package.release_images()
    assert wheel.images.engine == f"{shipped.engine.ref}@{shipped.engine.digest}"
    assert shipped.deep_license is not None
    assert wheel.images.deep_license == str(shipped.deep_license)
    # Every list the report compares is found in a real package.
    assert [label for label, names in wheel.lists.items() if names is None] == []
    assert None not in wheel.majors.values()


@pytest.mark.parametrize(
    "bad",
    [
        {"engine": ""},
        {"deep": ""},
        {"engine": _image("docker.io/sktelecom/bomlens", "1", "a")},
        {"deep": _image("ghcr.io/other/bomlens-deep-license", "1", "a")},
        {"engine": "ghcr.io/sktelecom/bomlens:1.0.0"},
    ],
    ids=["no-engine", "no-deep", "other-registry", "other-owner", "no-digest"],
)
def test_images_outside_the_two_repositories_are_refused(bad: dict[str, str]) -> None:
    with pytest.raises(bump.BumpError):
        bump.check_images(bump.read_wheel(_wheel("1.0.0", **bad)).images)


# --------------------------------------------------------------------------
# Rewriting the pins
# --------------------------------------------------------------------------


def test_the_real_pin_files_are_rewritten_and_nothing_else() -> None:
    requirements = (BACKEND / "requirements.txt").read_text(encoding="utf-8")
    config = (BACKEND / "core" / "config.py").read_text(encoding="utf-8")
    images = bump.read_wheel(_wheel("9.9.9")).images

    new_requirements = bump.rewrite_requirements(requirements, "9.9.9")
    new_config = bump.rewrite_config(config, images)

    assert bump.current_version(new_requirements) == "9.9.9"
    pinned = bump.current_images(new_config)
    assert pinned["BOMLENS_IMAGE_DEFAULT"] == images.engine
    assert pinned["BOMLENS_DEEP_LICENSE_IMAGE_DEFAULT"] == images.deep_license
    for before, after, lines in ((requirements, new_requirements, 1), (config, new_config, 4)):
        changed = [
            a for a, b in zip(before.splitlines(), after.splitlines(), strict=True) if a != b
        ]
        assert len(changed) == lines


def test_a_config_written_another_way_is_refused() -> None:
    with pytest.raises(bump.BumpError):
        bump.rewrite_config(
            'BOMLENS_IMAGE_DEFAULT: str = "x"\n', bump.read_wheel(_wheel("1.0.0")).images
        )


def _project(tmp_path: Path) -> Path:
    backend = tmp_path / "apps" / "backend"
    (backend / "core").mkdir(parents=True)
    shutil.copy(BACKEND / "core" / "config.py", backend / "core" / "config.py")
    (backend / "requirements.txt").write_text("bomlens-runner==1.0.0\n")
    (backend / "requirements-dev.txt").write_text("-r requirements.txt\n")
    for lock, _ in bump.LOCKS:
        (backend / lock).write_text("bomlens-runner==1.0.0 \\\n")
    return backend


def _snapshot(backend: Path) -> dict[str, bytes]:
    return {str(p): p.read_bytes() for p in sorted(backend.rglob("*")) if p.is_file()}


def _fake_compiler(monkeypatch: pytest.MonkeyPatch, *, fail_on: str = "") -> list[tuple[str, str]]:
    calls: list[tuple[str, str]] = []

    def compile_lock(backend: Path, lock: str, source: str) -> None:
        calls.append((lock, source))
        if lock == fail_on:
            raise subprocess.CalledProcessError(1, "pip-compile")
        version = bump.current_version((backend / "requirements.txt").read_text())
        (backend / lock).write_text(f"bomlens-runner=={version} \\\n")

    monkeypatch.setattr(bump, "compile_lock", compile_lock)
    monkeypatch.setattr(bump.shutil, "which", lambda name: f"/usr/bin/{name}")
    return calls


def _main(tmp_path: Path, *extra: str) -> int:
    report = tmp_path / "report.md"
    code: int = bump.main(["--root", str(tmp_path), "--report", str(report), *extra])
    return code


def test_a_bump_rewrites_the_pins_and_regenerates_both_locks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = _project(tmp_path)
    _index({"1.0.0": _wheel("1.0.0"), "1.1.0": _wheel("1.1.0")}, monkeypatch)
    calls = _fake_compiler(monkeypatch)

    assert _main(tmp_path) == 0

    assert calls == list(bump.LOCKS)
    assert (backend / "requirements.txt").read_text() == "bomlens-runner==1.1.0\n"
    config = (backend / "core" / "config.py").read_text()
    new = bump.read_wheel(_wheel("1.1.0")).images
    assert bump.current_images(config)["BOMLENS_IMAGE_DEFAULT"] == new.engine
    assert (tmp_path / "report.md").read_text().startswith("# BomLens engine 1.0.0 -> 1.1.0")


def test_a_dry_run_writes_no_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    backend = _project(tmp_path)
    _index({"1.0.0": _wheel("1.0.0"), "1.1.0": _wheel("1.1.0")}, monkeypatch)
    calls = _fake_compiler(monkeypatch)
    before = _snapshot(backend)

    assert _main(tmp_path, "--dry-run") == 0

    assert calls == [] and _snapshot(backend) == before
    assert "bomlens-runner==1.0.0 -> 1.1.0" in capsys.readouterr().out


def test_a_failed_lock_regeneration_leaves_every_file_as_it_was(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = _project(tmp_path)
    _index({"1.0.0": _wheel("1.0.0"), "1.1.0": _wheel("1.1.0")}, monkeypatch)
    _fake_compiler(monkeypatch, fail_on="requirements-dev.lock")
    before = _snapshot(backend)

    assert _main(tmp_path) == 1
    assert _snapshot(backend) == before


def test_a_refused_republish_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = _project(tmp_path)
    wheels = {
        "1.0.0": _wheel("1.0.0"),
        "1.1.0": _wheel("1.1.0"),
        "1.1.0.post1": _wheel("1.1.0.post1", seed="rebuilt"),
    }
    _index(wheels, monkeypatch)
    _fake_compiler(monkeypatch)
    before = _snapshot(backend)

    assert _main(tmp_path) == 1
    assert _snapshot(backend) == before


# --------------------------------------------------------------------------
# The report
# --------------------------------------------------------------------------


def _upstream(tmp_path: Path) -> Path:
    repo = tmp_path / "upstream"
    (repo / "schemas").mkdir(parents=True)
    (repo / "docker" / "lib").mkdir(parents=True)

    def git(*args: str) -> None:
        subprocess.run(
            ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
            check=True,
            capture_output=True,
        )

    git("init", "-q")
    releases = (
        ("1.0.0", "1.4.0", "{}", "## [v1.0.0]\n\n- old entry\n"),
        (
            "1.1.0",
            "1.5.0",
            '{"new": 1}',
            "## [Unreleased]\n\n- not yet\n\n## [v1.1.0]\n\n### Added\n\n"
            "- new entry \u2014 see #12 and @someone\n\n## [v1.0.0]\n\n- old entry\n",
        ),
    )
    for version, contract, schema, changelog in releases:
        (repo / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
        (repo / "schemas" / "a.json").write_text(schema)
        (repo / "docker" / "lib" / "engine-result.sh").write_text(
            f'ENGINE_CONTRACT_VERSION="{contract}"\n'
        )
        git("add", "-A")
        git("commit", "-q", "-m", version)
        git("tag", f"v{version}")
    return repo


def _report(upstream: Path | None) -> str:
    old = bump.read_wheel(_wheel("1.0.0"))
    new = bump.read_wheel(_wheel("1.1.0", extra_option="NEW_OPTION", extra_volume="grype-db"))
    text: str = bump.build_report(old, new, "1.0.0", "1.1.0", upstream)
    return text


def test_the_report_has_the_changelog_range_schemas_lists_and_contract(tmp_path: Path) -> None:
    report = _report(_upstream(tmp_path))

    assert "new entry" in report
    assert "old entry" not in report and "not yet" not in report
    assert "schemas/a.json" in report
    assert "- `SCAN_OPTION_NAMES`: + `NEW_OPTION`" in report
    assert "+ `grype-db`" in report
    assert "contract version: 1.4.0 -> 1.5.0 (**changed**)" in report
    assert "not checked" not in report
    # Upstream references are quoted so a pull request here does not link them.
    assert "see `#12` and `@someone`" in report
    assert "\u2014" not in report


@pytest.mark.parametrize("given", [False, True], ids=["not-given", "missing-folder"])
def test_without_an_upstream_checkout_each_part_says_not_checked(
    tmp_path: Path, given: bool
) -> None:
    report = _report(tmp_path / "nowhere" if given else None)

    parts = ("contract version: not checked", "schemas/: not checked", "CHANGELOG: not checked")
    for part in parts:
        assert part in report
    # The wheels alone still give the policy lists.
    assert "+ `NEW_OPTION`" in report


def test_a_checkout_without_the_target_tag_says_not_checked(tmp_path: Path) -> None:
    repo = _upstream(tmp_path)
    subprocess.run(["git", "-C", str(repo), "tag", "-d", "v1.1.0"], check=True, capture_output=True)
    report = _report(repo)
    assert "CHANGELOG: not checked (git show failed" in report
    assert "schemas/: not checked (git diff failed" in report


def test_a_list_missing_from_a_wheel_says_not_checked() -> None:
    old = bump.read_wheel(_wheel("1.0.0"))
    new = bump.read_wheel(_wheel("1.1.0"))
    new.lists["REGISTRY_ENV_NAMES"] = None
    report = bump.build_report(old, new, "1.0.0", "1.1.0", None)
    assert "- `REGISTRY_ENV_NAMES`: not checked (not found in the 1.1.0 wheel)" in report
