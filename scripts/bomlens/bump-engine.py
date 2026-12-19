#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Move every hand-set BomLens engine pin to one ``bomlens-runner`` release.

The pins are ``apps/backend/requirements.txt``, the two lockfiles (regenerated
with the pip-compile command CI checks) and the two image defaults in
``apps/backend/core/config.py``. The image digests come from the new wheel, never
from a registry or a local image. The script also writes a markdown report of
what a reviewer has to judge. See ``scripts/bomlens/README.md``.

The wheels are read, not run: the values are taken from the source with ``ast``.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from packaging.version import InvalidVersion, Version

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKAGE = "bomlens-runner"
PYPI_URL = f"https://pypi.org/pypi/{PACKAGE}/json"
ENGINE_REPOSITORY = "ghcr.io/sktelecom/bomlens"
DEEP_LICENSE_REPOSITORY = "ghcr.io/sktelecom/bomlens-deep-license"
LOCKS = (
    ("requirements.lock", "requirements.txt"),
    ("requirements-dev.lock", "requirements-dev.txt"),
)


class BumpError(Exception):
    """A refusal: nothing is changed."""


# --------------------------------------------------------------------------
# Network
# --------------------------------------------------------------------------


def fetch_bytes(url: str) -> bytes:
    if not url.startswith("https://"):
        raise BumpError(f"refusing to fetch a non-https URL: {url}")
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 - https only
        data: bytes = response.read()
    return data


def fetch_index() -> dict[str, Any]:
    index: dict[str, Any] = json.loads(fetch_bytes(PYPI_URL))
    return index


# --------------------------------------------------------------------------
# Version selection
# --------------------------------------------------------------------------


def _wheel_file(files: list[dict[str, Any]]) -> dict[str, Any] | None:
    for entry in files:
        if entry["filename"].endswith(".whl"):
            return entry
    return None


def stable_releases(index: Mapping[str, Any]) -> dict[Version, str]:
    """Final releases with a wheel that is not yanked, by Python version order."""
    found: dict[Version, str] = {}
    for key, files in index["releases"].items():
        try:
            version = Version(key)
        except InvalidVersion:
            continue
        wheel = _wheel_file(files)
        if wheel is None or wheel.get("yanked") or version.is_prerelease:
            continue
        found[version] = key
    return found


def select_version(index: Mapping[str, Any], requested: str | None) -> str:
    releases = stable_releases(index)
    if requested is None:
        if not releases:
            raise BumpError("PyPI lists no stable release that is not yanked")
        return releases[max(releases)]
    try:
        wanted = Version(requested)
    except InvalidVersion:
        raise BumpError(f"not a version: {requested!r}") from None
    if wanted not in releases:
        raise BumpError(f"{requested} is not a stable, not yanked release on PyPI")
    return releases[wanted]


def download_wheel(index: Mapping[str, Any], version: str) -> bytes:
    """The wheel of ``version``, checked against the hash PyPI lists for it.

    A yanked file is still readable: the version being left may be one.
    """
    wheel = _wheel_file(index["releases"].get(version, []))
    if wheel is None:
        raise BumpError(f"PyPI has no wheel for {version}")
    data = fetch_bytes(wheel["url"])
    if hashlib.sha256(data).hexdigest() != wheel["digests"]["sha256"]:
        raise BumpError(f"the wheel of {version} does not match the hash PyPI lists")
    return data


# --------------------------------------------------------------------------
# Reading a wheel
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Images:
    """What the package's ``release_images()`` parses, as ``ref@digest``."""

    engine: str
    deep_license: str
    deep_cve: str


@dataclass(frozen=True)
class Wheel:
    version: str
    images: Images
    lists: dict[str, frozenset[str] | None]
    majors: dict[str, str | None]


def _evaluate(node: ast.expr, names: Mapping[str, Any]) -> Any:
    """The constant expressions the runner's lists are written as."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return names[node.id]
    if isinstance(node, ast.Tuple | ast.List | ast.Set):
        items: list[Any] = []
        for element in node.elts:
            if isinstance(element, ast.Starred):
                items.extend(_evaluate(element.value, names))
            else:
                items.append(_evaluate(element, names))
        return tuple(items)
    if isinstance(node, ast.Dict):
        return {
            _evaluate(key, names): _evaluate(value, names)
            for key, value in zip(node.keys, node.values, strict=True)
            if key is not None
        }
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.BitOr):
        left, right = _evaluate(node.left, names), _evaluate(node.right, names)
        if isinstance(node.op, ast.Add):
            return left + right
        return frozenset(left) | frozenset(right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and not node.keywords:
        if node.func.id in ("frozenset", "set", "tuple") and len(node.args) <= 1:
            return frozenset(_evaluate(node.args[0], names)) if node.args else frozenset()
    raise ValueError("not a constant expression")


def _constants(source: str, names: dict[str, Any]) -> None:
    """Add every module-level constant of ``source`` that can be read to ``names``."""
    for statement in ast.parse(source).body:
        if not isinstance(statement, ast.Assign):
            continue
        target = statement.targets[0]
        if not isinstance(target, ast.Name):
            continue
        try:
            names[target.id] = _evaluate(statement.value, names)
        except (ValueError, KeyError, TypeError):
            names.pop(target.id, None)


#: Report label, then the constant and, for a per-stage table, the stage.
POLICY_LISTS: tuple[tuple[str, str, int | None], ...] = (
    ("SCAN_OPTION_NAMES", "SCAN_OPTION_NAMES", None),
    ("IMAGE_SCAN_NAMES", "IMAGE_SCAN_NAMES", None),
    ("REGISTRY_ENV_NAMES", "REGISTRY_ENV_NAMES", None),
    ("_BUILD_PREP", "_BUILD_PREP", None),
    ("STAGE_ENV_ALLOWED[1]", "STAGE_ENV_ALLOWED", 1),
    ("STAGE_ENV_ALLOWED[2]", "STAGE_ENV_ALLOWED", 2),
    ("STAGE_PASSTHROUGH_ALLOWED[1]", "STAGE_PASSTHROUGH_ALLOWED", 1),
    ("STAGE_PASSTHROUGH_ALLOWED[2]", "STAGE_PASSTHROUGH_ALLOWED", 2),
    ("RUNNER_OWNED", "RUNNER_OWNED", None),
    ("SECRET_NAMES", "SECRET_NAMES", None),
    ("MOUNT_ROLES", "MOUNT_ROLES", None),
    ("STAGE_ROLES[1]", "STAGE_ROLES", 1),
    ("STAGE_ROLES[2]", "STAGE_ROLES", 2),
)


def read_wheel(data: bytes) -> Wheel:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:

        def source(module: str) -> str:
            try:
                return archive.read(f"bomlens_runner/{module}.py").decode("utf-8")
            except KeyError:
                raise BumpError(f"the wheel has no bomlens_runner/{module}.py") from None

        release: dict[str, Any] = {}
        _constants(source("_release"), release)
        # plan before policy: policy imports names from it.
        plan: dict[str, Any] = {}
        _constants(source("plan"), plan)
        backend: dict[str, Any] = {}
        _constants(source("backend"), backend)
        policy = dict(plan)
        _constants(source("policy"), policy)
        manifest: dict[str, Any] = {}
        _constants(source("manifest"), manifest)

    lists: dict[str, frozenset[str] | None] = {}
    for label, name, stage in POLICY_LISTS:
        value = policy.get(name)
        if stage is not None and value is not None:
            value = value.get(stage)
        lists[label] = None if value is None else frozenset(value)
    volumes = frozenset(v for k, v in backend.items() if k.startswith("VOLUME_"))
    lists["volumes (VOLUME_*)"] = volumes or None

    def major(names: Mapping[str, Any]) -> str | None:
        value = names.get("SUPPORTED_MAJOR")
        return None if value is None else str(value)

    images = Images(
        engine=release.get("ENGINE_IMAGE", ""),
        deep_license=release.get("DEEP_LICENSE_IMAGE", ""),
        deep_cve=release.get("DEEP_CVE_IMAGE", ""),
    )
    return Wheel(
        version=release.get("VERSION", ""),
        images=images,
        lists=lists,
        majors={"result manifest": major(manifest), "execution plan": major(plan)},
    )


def split_image(value: str, repository: str, label: str) -> tuple[str, str]:
    """``(repository:tag, sha256:...)``, refusing anything outside ``repository``."""
    if not value:
        raise BumpError(f"the wheel names no {label} image")
    pattern = rf"({re.escape(repository)}:[A-Za-z0-9_][A-Za-z0-9_.-]*)@(sha256:[0-9a-f]{{64}})"
    match = re.fullmatch(pattern, value)
    if match is None:
        raise BumpError(f"the {label} image is not a pinned {repository} reference: {value}")
    return match.group(1), match.group(2)


def check_images(images: Images) -> None:
    split_image(images.engine, ENGINE_REPOSITORY, "engine")
    split_image(images.deep_license, DEEP_LICENSE_REPOSITORY, "deep-license")


def check_republish(index: Mapping[str, Any], version: str, wheel: Wheel) -> None:
    """``X.Y.Z.postN`` republishes the runner; its images must be those of X.Y.Z."""
    parsed = Version(version)
    if parsed.post is None:
        return
    base = parsed.base_version
    original = read_wheel(download_wheel(index, base)).images

    def digests(images: Images) -> list[str]:
        values = (images.engine, images.deep_license, images.deep_cve)
        return [value.rpartition("@")[2] for value in values]

    if digests(original) != digests(wheel.images):
        raise BumpError(f"{version} is a runner republish but its images differ from {base}")


# --------------------------------------------------------------------------
# Rewriting the pins
# --------------------------------------------------------------------------


_REQUIREMENT_RE = re.compile(rf"^{PACKAGE}==(\S+)$", re.MULTILINE)


def _image_block(name: str) -> re.Pattern[str]:
    return re.compile(
        rf'^({name}: str = \(\n    )"([^"\n]*)"\n(    )"(@sha256:[^"\n]*)"(\n\))',
        re.MULTILINE,
    )


def current_version(requirements: str) -> str:
    matches = _REQUIREMENT_RE.findall(requirements)
    if len(matches) != 1:
        raise BumpError(f"expected one {PACKAGE}== line in requirements.txt")
    return str(matches[0])


def rewrite_requirements(text: str, version: str) -> str:
    current_version(text)
    return _REQUIREMENT_RE.sub(f"{PACKAGE}=={version}", text)


def current_images(config: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for name in ("BOMLENS_IMAGE_DEFAULT", "BOMLENS_DEEP_LICENSE_IMAGE_DEFAULT"):
        matches = list(_image_block(name).finditer(config))
        if len(matches) != 1:
            raise BumpError(f"{name} is not written the way this script rewrites it")
        values[name] = matches[0].group(2) + matches[0].group(4)
    return values


def rewrite_config(text: str, images: Images) -> str:
    current_images(text)
    for name, value in (
        ("BOMLENS_IMAGE_DEFAULT", images.engine),
        ("BOMLENS_DEEP_LICENSE_IMAGE_DEFAULT", images.deep_license),
    ):
        ref, _, digest = value.partition("@")
        text = _image_block(name).sub(rf'\g<1>"{ref}"\n\g<3>"@{digest}"\g<5>', text)
    return text


def compile_lock(backend: Path, lock: str, source: str) -> None:
    """The command ``.github/workflows/ci.yml`` checks the lockfiles with."""
    subprocess.run(  # noqa: S603 - fixed command
        ["pip-compile", "--generate-hashes", f"--output-file={lock}", source],  # noqa: S607
        cwd=backend,
        check=True,
        stdout=subprocess.DEVNULL,
    )


def apply_pins(backend: Path, changes: Mapping[Path, str], version: str) -> None:
    """Write the new pins and regenerate the lockfiles, or leave all four as they were."""
    if shutil.which("pip-compile") is None:
        raise BumpError("pip-compile is not on PATH (pip install pip-tools, Python 3.12)")
    touched = [*changes, *(backend / lock for lock, _ in LOCKS)]
    originals = {path: path.read_bytes() for path in touched}
    try:
        for path, text in changes.items():
            path.write_text(text, encoding="utf-8")
        for lock, source in LOCKS:
            compile_lock(backend, lock, source)
            if f"{PACKAGE}=={version} \\" not in (backend / lock).read_text(encoding="utf-8"):
                raise BumpError(f"{lock} does not pin {PACKAGE}=={version} after pip-compile")
    except BaseException:
        for path, content in originals.items():
            path.write_bytes(content)
        raise


# --------------------------------------------------------------------------
# The judgement report
# --------------------------------------------------------------------------


class NotChecked(Exception):
    """A part of the report that could not be looked at, and why."""


def _git(upstream: Path | None, *args: str) -> str:
    if upstream is None:
        raise NotChecked("no --upstream checkout was given")
    if not upstream.is_dir():
        raise NotChecked("the --upstream checkout does not exist")
    result = subprocess.run(  # noqa: S603 - arguments are tags built from versions
        ["git", "-C", str(upstream), *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        lines = result.stderr.strip().splitlines()
        reason = lines[0] if lines else f"exit {result.returncode}"
        raise NotChecked(f"git {args[0]} failed: {reason}")
    return result.stdout


def _tag(version: str) -> str:
    """The upstream tag: a runner republish has none of its own."""
    return f"v{Version(version).base_version}"


def quote_upstream(text: str) -> str:
    """Upstream text made safe to paste into a pull request here.

    Issue numbers, user names and links would notify or cross-link upstream, so
    they go into code spans. Em dashes become hyphens (repository style).
    """
    text = text.replace("\u2014", "-")
    text = re.sub(r"\[([^\]\n]*)\]\((https?://[^)\s]+)\)", r"\1 (`\2`)", text)
    parts = re.split(r"(`[^`\n]*`)", text)
    reference = re.compile(
        r"(https?://[^\s)>\]]+|(?<![\w/])[\w.-]+/[\w.-]+#\d+|(?<!\w)#\d+|(?<![\w.])@[A-Za-z][\w/-]*)"
    )
    for position in range(0, len(parts), 2):
        parts[position] = reference.sub(r"`\1`", parts[position])
    return "".join(parts)


def changelog_between(changelog: str, current: str, target: str) -> str:
    low, high = Version(Version(current).base_version), Version(Version(target).base_version)
    wanted: list[str] = []
    found_target = False
    keep = False
    for line in changelog.splitlines():
        if line.startswith("## "):
            match = re.match(r"## \[v?([^\]]+)\]", line)
            try:
                version = Version(match.group(1)) if match else None
            except InvalidVersion:
                version = None
            keep = version is not None and low < version <= high
            found_target = found_target or version == high
        if keep:
            # One level down, under the report's own "##" heading.
            wanted.append("#" + line if line.startswith("##") else line)
    if not found_target:
        raise NotChecked(f"CHANGELOG.md at v{high} has no section for {high}")
    return "\n".join(wanted).strip()


def contract_version(upstream: Path | None, version: str) -> str:
    script = _git(upstream, "show", f"{_tag(version)}:docker/lib/engine-result.sh")
    match = re.search(r'^ENGINE_CONTRACT_VERSION="([^"]+)"$', script, re.MULTILINE)
    if match is None:
        raise NotChecked(f"no ENGINE_CONTRACT_VERSION at {_tag(version)}")
    return match.group(1)


def _change(old: str, new: str) -> str:
    return f"{new} (unchanged)" if old == new else f"{old} -> {new} (**changed**)"


def build_report(old: Wheel, new: Wheel, current: str, target: str, upstream: Path | None) -> str:
    lines = [f"# BomLens engine {current} -> {target}: what to judge", ""]
    if Version(target) < Version(current):
        lines += ["This is a **downgrade**.", ""]

    lines += ["## Images", ""]
    for label, before, after in (
        ("engine", old.images.engine, new.images.engine),
        ("deep-license", old.images.deep_license, new.images.deep_license),
    ):
        lines.append(f"- {label}: `{before}` -> `{after}`")

    lines += ["", "## Engine contract", ""]
    try:
        before = contract_version(upstream, current)
        after = contract_version(upstream, target)
        lines.append(f"- contract version: {_change(before, after)}")
    except NotChecked as reason:
        lines.append(f"- contract version: not checked ({reason})")
    for name, after_major in new.majors.items():
        before_major = old.majors.get(name)
        if before_major is None or after_major is None:
            lines.append(f"- runner's supported major, {name}: not checked (not found in a wheel)")
        else:
            change = _change(before_major, after_major)
            lines.append(f"- runner's supported major, {name}: {change}")

    lines += ["", "## Runner policy lists", ""]
    unchanged: list[str] = []
    for label, after_list in new.lists.items():
        before_list = old.lists.get(label)
        if before_list is None or after_list is None:
            side = current if before_list is None else target
            lines.append(f"- `{label}`: not checked (not found in the {side} wheel)")
        elif before_list == after_list:
            unchanged.append(label)
        else:
            added = [f"+ `{name}`" for name in sorted(after_list - before_list)]
            removed = [f"- removed `{name}`" for name in sorted(before_list - after_list)]
            lines.append(f"- `{label}`: {', '.join(added + removed)}")
    if unchanged:
        lines.append(f"- unchanged: {', '.join(f'`{label}`' for label in unchanged)}")

    lines += ["", "## schemas/ diff", ""]
    try:
        first, last = _tag(current), _tag(target)
        stat = _git(
            upstream, "diff", "--stat", "--no-ext-diff", first, last, "--", "schemas/"
        ).rstrip()
        unchanged_note = f"No change in `schemas/` ({first} to {last})."
        lines += ["```", stat, "```"] if stat else [unchanged_note]
    except NotChecked as reason:
        lines.append(f"schemas/: not checked ({reason})")

    lines += ["", "## Upstream CHANGELOG", ""]
    try:
        changelog = _git(upstream, "show", f"{_tag(target)}:CHANGELOG.md")
        section = changelog_between(changelog, current, target)
        lines.append(quote_upstream(section) if section else "No release between the two versions.")
    except NotChecked as reason:
        lines.append(f"CHANGELOG: not checked ({reason})")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------


def run(args: argparse.Namespace) -> None:
    backend = Path(args.root) / "apps" / "backend"
    requirements_path = backend / "requirements.txt"
    config_path = backend / "core" / "config.py"
    requirements = requirements_path.read_text(encoding="utf-8")
    config = config_path.read_text(encoding="utf-8")
    current = current_version(requirements)

    index = fetch_index()
    target = select_version(index, args.version)
    new = read_wheel(download_wheel(index, target))
    if Version(new.version or "0") != Version(target):
        raise BumpError(f"the wheel of {target} says it is version {new.version!r}")
    check_images(new.images)
    check_republish(index, target, new)

    pinned = current_images(config)
    changes: dict[Path, str] = {}
    described: list[str] = []
    if target != current:
        described.append(f"apps/backend/requirements.txt: {PACKAGE}=={current} -> {target}")
        changes[requirements_path] = rewrite_requirements(requirements, target)
    updated = rewrite_config(config, new.images)
    if updated != config:
        for name, after in zip(pinned, (new.images.engine, new.images.deep_license), strict=True):
            header = f"apps/backend/core/config.py {name}:"
            described.append(f"{header}\n    {pinned[name]}\n    -> {after}")
        changes[config_path] = updated

    if not changes:
        print(f"Already pinned to {target}; nothing to change.")
    elif args.dry_run:
        print("Dry run, nothing written. Would change:")
        for item in described:
            print(f"  {item}")
        for lock, source in LOCKS:
            command = f"pip-compile --generate-hashes --output-file={lock} {source}"
            print(f"  apps/backend/{lock}: {command}")
    else:
        apply_pins(backend, changes, target)
        for item in described:
            print(f"changed {item}")
        for lock, _ in LOCKS:
            print(f"regenerated apps/backend/{lock}")

    old = read_wheel(download_wheel(index, current))
    upstream = Path(args.upstream) if args.upstream else None
    report = build_report(old, new, current, target, upstream)
    if args.report:
        Path(args.report).write_text(report, encoding="utf-8")
        print(f"report written to {args.report}")
    else:
        print()
        print(report, end="")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Move the BomLens engine pins to one release.")
    parser.add_argument("--version", help="bomlens-runner version (default: newest stable)")
    parser.add_argument("--dry-run", action="store_true", help="print what would change")
    parser.add_argument("--upstream", help="a BomLens checkout with the release tags")
    parser.add_argument("--report", help="write the report here instead of stdout")
    parser.add_argument("--root", default=str(REPO_ROOT), help="repository root to edit")
    try:
        run(parser.parse_args(argv))
    except (BumpError, OSError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
