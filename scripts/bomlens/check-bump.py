#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The checks engine-bump.yml's publish job makes before it pushes a bump.

publish runs only for a schedule or a dispatch on the default branch, so this
file is the default branch's own code. The patch it checks was made by the
engine in another job and is not trusted.

``patch``: with the bump applied to the index (``git apply --cached``) on the
base commit, the staged change may only modify files the base already has, as
plain files that keep their mode. The four pin files must equal what this
script rebuilds from the base and PyPI (the requirement line, the image
digests read from the wheel, and the runner's lockfile block with the hashes
PyPI lists), byte for byte. The other changes must be existing files of the
BomLens fixture folders, as UTF-8 text (JSON where named so).

``owner``: the commit on the bump branch must be one this workflow could have
made: one parent, the bot's author and committer address, and only changes
the ``patch`` check allows. Anything else is a person's work, and publish
leaves the branch alone.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
import sys
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

BOT_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com"
PIN_FILES = (
    "apps/backend/requirements.txt",
    "apps/backend/requirements.lock",
    "apps/backend/requirements-dev.lock",
    "apps/backend/core/config.py",
)
LOCK_FILES = PIN_FILES[1:3]
FIXTURE_FOLDERS = (
    "apps/backend/tests/fixtures/bomlens/",
    "apps/backend/tests/fixtures/bomlens-plan/",
)
PACKAGE = "bomlens-runner"
PLAIN = "100644"


class CheckError(Exception):
    pass


@dataclass(frozen=True)
class Change:
    old_mode: str
    new_mode: str
    status: str
    path: str


def parse_raw(raw: bytes) -> list[Change]:
    """``git diff --raw --no-renames -z`` output."""
    fields = raw.split(b"\0")
    changes: list[Change] = []
    i = 0
    while i < len(fields) and fields[i]:
        meta = fields[i].decode("utf-8")
        if not meta.startswith(":") or i + 1 >= len(fields):
            raise CheckError(f"unexpected git diff --raw record: {meta!r}")
        old_mode, new_mode, _old, _new, status = meta[1:].split(" ")
        changes.append(Change(old_mode, new_mode, status, fields[i + 1].decode("utf-8")))
        i += 2
    return changes


def is_fixture(path: str) -> bool:
    if not path.startswith(FIXTURE_FOLDERS):
        return False
    parts = path.split("/")
    return all(p and not p.startswith(".") for p in parts)


def check_changes(changes: Iterable[Change], base_modes: Mapping[str, str]) -> list[str]:
    """Only existing plain files of the pins and the fixture folders, modified."""
    problems: list[str] = []
    seen = False
    for change in changes:
        seen = True
        where = change.path
        if change.status != "M":
            problems.append(f"{where}: {change.status} (only changes to existing files)")
        elif base_modes.get(where) != PLAIN or change.old_mode != PLAIN:
            problems.append(f"{where}: not a plain file on the base")
        elif change.new_mode != PLAIN:
            problems.append(f"{where}: mode {change.old_mode} -> {change.new_mode}")
        elif where not in PIN_FILES and not is_fixture(where):
            problems.append(f"{where}: outside the pins and the BomLens fixtures")
    if not seen:
        problems.append("the bump changes nothing")
    return problems


def check_fixture(path: str, data: bytes) -> list[str]:
    if b"\0" in data:
        return [f"{path}: holds a NUL byte"]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return [f"{path}: not UTF-8 text"]
    if path.endswith(".json"):
        try:
            json.loads(text)
        except ValueError as exc:
            return [f"{path}: not JSON ({exc})"]
    return []


def runner_hashes(index: Mapping[str, object], version: str) -> list[str]:
    releases = index["releases"]
    assert isinstance(releases, Mapping)
    files = releases.get(version) or []
    hashes = sorted({f["digests"]["sha256"] for f in files})
    if not hashes:
        raise CheckError(f"PyPI lists no file for {PACKAGE} {version}")
    return hashes


def rewrite_lock(text: str, version: str, hashes: list[str]) -> str:
    """The lockfile with the runner's pin and hash lines replaced.

    The block's comment lines (``# via``) stay as the base has them, and every
    other line is kept, so a comparison of the whole file catches any other
    change.
    """
    lines = text.splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if line.startswith(f"{PACKAGE}==")]
    if len(starts) != 1:
        raise CheckError(f"the base lockfile pins {PACKAGE} {len(starts)} times")
    start = end = starts[0]
    if not lines[start].rstrip("\n").endswith(" \\"):
        raise CheckError(f"the base lockfile's {PACKAGE} line has no hashes")
    end += 1
    while end < len(lines) and lines[end].startswith("    --hash=sha256:"):
        last = not lines[end].rstrip("\n").endswith(" \\")
        end += 1
        if last:
            break
    block = [f"{PACKAGE}=={version} \\\n"]
    block += [f"    --hash=sha256:{h} \\\n" for h in hashes[:-1]]
    block.append(f"    --hash=sha256:{hashes[-1]}\n")
    return "".join(lines[:start] + block + lines[end:])


def expected_pins(
    base: Callable[[str], str], bump: ModuleType, index: Mapping[str, object], version: str
) -> dict[str, str]:
    wheel = bump.read_wheel(bump.download_wheel(index, version))
    bump.check_images(wheel.images)
    hashes = runner_hashes(index, version)
    expected = {
        "apps/backend/requirements.txt": bump.rewrite_requirements(
            base("apps/backend/requirements.txt"), version
        ),
        "apps/backend/core/config.py": bump.rewrite_config(
            base("apps/backend/core/config.py"), wheel.images
        ),
    }
    for lock in LOCK_FILES:
        expected[lock] = rewrite_lock(base(lock), version, hashes)
    return expected


def check_tree(
    changes: list[Change],
    base_modes: Mapping[str, str],
    blob: Callable[[str], bytes],
    pins: Mapping[str, str],
) -> list[str]:
    problems = check_changes(changes, base_modes)
    if problems:
        return problems
    changed = {c.path for c in changes}
    # Every pin file, changed or not: a release that keeps an image digest
    # leaves config.py as it was, and that is right when the rebuild agrees.
    for path, text in pins.items():
        if blob(path) != text.encode("utf-8"):
            problems.append(f"{path}: differs from the pins rebuilt from PyPI")
    for path in sorted(changed - set(pins)):
        problems += check_fixture(path, blob(path))
    return problems


# --------------------------------------------------------------------------
# git
# --------------------------------------------------------------------------


def git(*args: str) -> bytes:
    done = subprocess.run(["git", *args], capture_output=True, check=False)  # noqa: S603, S607
    if done.returncode != 0:
        raise CheckError(f"git {' '.join(args)}: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


def tree_modes(commit: str) -> dict[str, str]:
    modes: dict[str, str] = {}
    for record in git("ls-tree", "-r", "-z", commit).split(b"\0"):
        if record:
            meta, _, path = record.partition(b"\t")
            modes[path.decode("utf-8")] = meta.decode().split(" ")[0]
    return modes


def load_bump() -> ModuleType:
    path = Path(__file__).with_name("bump-engine.py")
    spec = importlib.util.spec_from_file_location("bump_engine", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["bump_engine"] = module
    spec.loader.exec_module(module)
    return module


def check_patch(target: str, index: Mapping[str, object] | None = None) -> list[str]:
    """The staged index against HEAD (the base commit)."""
    bump = load_bump()
    changes = parse_raw(git("diff", "--cached", "--raw", "--no-renames", "-z", "HEAD"))
    pins = expected_pins(
        lambda p: git("show", f"HEAD:{p}").decode("utf-8"),
        bump,
        index if index is not None else bump.fetch_index(),
        target,
    )
    return check_tree(changes, tree_modes("HEAD"), lambda p: git("show", f":{p}"), pins)


def check_owner(tip: str) -> list[str]:
    """The tip of the bump branch, fetched with its parent."""
    problems: list[str] = []
    fields = git("show", "-s", "--format=%P%x00%ae%x00%ce", tip).decode().strip().split("\0")
    parents, author, committer = fields[0].split(), fields[1], fields[2]
    if len(parents) != 1:
        return [f"{tip} has {len(parents)} parents"]
    if author != BOT_EMAIL or committer != BOT_EMAIL:
        problems.append(f"{tip} was written by {author} (committed by {committer})")
    changes = parse_raw(git("diff", "--raw", "--no-renames", "-z", parents[0], tip))
    problems += check_changes(changes, tree_modes(parents[0]))
    return problems


# --------------------------------------------------------------------------
# The PR body
# --------------------------------------------------------------------------


def fenced(text: str) -> str:
    """``text`` as a plain text block no line of it can close or format."""
    # Runs longer than 15 are shortened first, so the fence stays short
    # and the body within GitHub's size limit.
    text = re.sub(r"`{16,}|~{16,}", lambda m: m.group(0)[0] * 15, text)
    longest = max((len(m) for m in re.findall(r"`+|~+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text.rstrip()}\n{fence}"


def pr_body(
    *,
    target: str,
    head: str,
    run_url: str,
    hold_label: str,
    summary: str,
    report: str,
    limit: int = 60000,
) -> str:
    """The bump PR's body. Only the first lines are this workflow's own
    words; the engine job's summary and report follow as plain text."""
    if not re.fullmatch(r"[0-9A-Za-z.]+", target) or not re.fullmatch(r"[0-9a-f]{40}", head):
        raise CheckError("unexpected target or head")
    if not re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+/actions/runs/[0-9]+", run_url):
        raise CheckError("unexpected run URL")
    head_lines = [
        f"<!-- engine-bump head={head} -->",
        f"Automated bump of the BomLens engine to bomlens-runner {target} "
        f"(commit {head}, [engine-bump run]({run_url})).",
        "",
        "Pull request CI does not start by itself on a commit pushed by GitHub Actions: a "
        'maintainer clicks "Approve and run" on the checks (or closes and reopens this PR). '
        "golden-nightly runs with the BomLens engine on this branch and posts its outcome "
        f"table below. Add the label `{hold_label}` before pushing commits of your own here; "
        "the workflow leaves a branch with a commit it did not make alone.",
        "",
        "The recapture summary and the judgement report below were written by the job that "
        "ran the engine, and are shown as plain text.",
        "",
    ]
    budget = max(0, (limit - len("\n".join(head_lines)) - 200) // 2)
    parts = [fenced(summary[:budget]), "", fenced(report[:budget]), ""]
    return "\n".join(head_lines + parts)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    patch = sub.add_parser("patch", help="check the staged bump against HEAD")
    patch.add_argument("--target", required=True)
    owner = sub.add_parser("owner", help="check that the bump branch tip is the bot's")
    owner.add_argument("--tip", required=True)
    body = sub.add_parser("body", help="write the bump PR's body")
    for flag in (
        "--target",
        "--head",
        "--run-url",
        "--hold-label",
        "--summary",
        "--report",
        "--out",
    ):
        body.add_argument(flag, required=True)
    body.add_argument("--fenced-out", help="also write the body as one plain text block")
    args = parser.parse_args(argv)
    if args.command == "body":
        Path(args.out).write_text(
            pr_body(
                target=args.target,
                head=args.head,
                run_url=args.run_url,
                hold_label=args.hold_label,
                summary=Path(args.summary).read_text(encoding="utf-8", errors="replace"),
                report=Path(args.report).read_text(encoding="utf-8", errors="replace"),
            )
        )
        if args.fenced_out:
            Path(args.fenced_out).write_text(fenced(Path(args.out).read_text()) + "\n")
        return 0
    try:
        problems = check_patch(args.target) if args.command == "patch" else check_owner(args.tip)
    except Exception as exc:  # any failure refuses the push
        problems = [f"{type(exc).__name__}: {exc}"]
    for line in problems:
        print(f"refused: {line}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
