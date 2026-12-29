# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The source archive sent to worker-build.

Regular files, folders, and links that stay inside the source. Version control
folders are left out: a checkout's configuration can name a login, and the build
steps read the working tree. A file with several names is sent once per name, so
the archive holds no hard links.
"""

from __future__ import annotations

import hashlib
import os
import stat
import tarfile
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, nullcontext
from pathlib import Path
from typing import IO, Any, Final

LEFT_OUT: Final = frozenset({".git", ".hg", ".svn", ".bzr"})

MAX_SOURCE_BYTES: Final = 20 * 1024 * 1024 * 1024
MAX_SOURCE_ENTRIES: Final = 2_000_000

#: Zip archives, which many build tools write, hold times from 1980 to 2107.
#: A day later than the first of them, for a time zone behind UTC.
_FIRST_TIME: Final = 315_619_200  # 1980-01-02
_LAST_TIME: Final = 4_102_444_800  # 2100-01-01


class ArchiveRefused(Exception):
    """The archive is outside the limits, or holds an entry it must not."""


class _Hashing:
    """A write-only file that hashes what passes through."""

    def __init__(self, out: IO[bytes]) -> None:
        self._out = out
        self.digest = hashlib.sha256()
        self.size = 0

    def write(self, data: bytes) -> int:
        self.digest.update(data)
        self.size += len(data)
        if self.size > MAX_SOURCE_BYTES:
            raise ArchiveRefused("the source is larger than worker-build accepts")
        return self._out.write(data)


def _walk(root: Path) -> Iterator[Path]:
    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(name for name in dirs if name not in LEFT_OUT)
        for name in (*dirs, *sorted(files)):
            if name not in LEFT_OUT:
                yield Path(folder) / name


def _link_stays_inside(root: Path, path: Path) -> bool:
    target = os.readlink(path)
    if os.path.isabs(target):
        return False
    inside = os.path.realpath(root)
    resolved = os.path.realpath(path)
    return resolved == inside or resolved.startswith(inside + os.sep)


def _time(changed: float) -> int:
    """A file's own time, in whole seconds, that every build tool can store."""
    return max(_FIRST_TIME, min(int(changed), _LAST_TIME))


def pack_source(root: Path, target: Path) -> tuple[str, int]:
    """Write ``root`` to ``target``; return its SHA-256 and size."""
    entries = 0
    with target.open("wb") as raw:
        out = _Hashing(raw)
        with tarfile.open(fileobj=out, mode="w|", format=tarfile.PAX_FORMAT) as tar:  # type: ignore[call-overload]
            for path in _walk(root):
                name = path.relative_to(root).as_posix()
                info = tarfile.TarInfo(name)
                found = path.lstat()
                mode = found.st_mode
                info.mode = stat.S_IMODE(mode) & 0o755
                info.mtime = _time(found.st_mtime)
                if stat.S_ISLNK(mode):
                    if not _link_stays_inside(root, path):
                        continue
                    info.type, info.linkname = tarfile.SYMTYPE, os.readlink(path)
                    tar.addfile(info)
                elif stat.S_ISDIR(mode):
                    info.type = tarfile.DIRTYPE
                    tar.addfile(info)
                elif stat.S_ISREG(mode):
                    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(fd, "rb") as source:
                        info.size = os.fstat(source.fileno()).st_size
                        tar.addfile(info, source)
                else:
                    continue
                entries += 1
                if entries > MAX_SOURCE_ENTRIES:
                    raise ArchiveRefused("the source has more files than worker-build accepts")
        raw.flush()
    return out.digest.hexdigest(), out.size


def unpack_source(
    source: Any,
    target: Path,
    around_entry: Callable[[], AbstractContextManager[None]] = nullcontext,
) -> None:
    """Unpack an archive :func:`pack_source` wrote. Runs in worker-build.
    Each entry is written inside ``around_entry``."""
    entries = 0
    with tarfile.open(fileobj=source, mode="r|") as tar:
        for member in tar:
            entries += 1
            if entries > MAX_SOURCE_ENTRIES:
                raise ArchiveRefused("the source has more files than worker-build accepts")
            if not (member.isreg() or member.isdir() or member.issym()):
                raise ArchiveRefused("the source holds an entry that is not a file")
            try:
                with around_entry():
                    tar.extract(member, target, filter="data")
            except tarfile.FilterError:
                # A link the filter will not make; the build does without it.
                if not member.issym():
                    raise


def open_beneath(root: Path, path: Path) -> int | None:
    """Open a regular file below ``root`` without following a link in any part."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    parts = path.relative_to(root).parts
    folder = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in parts[:-1]:
            deeper = os.open(part, flags | os.O_DIRECTORY, dir_fd=folder)
            os.close(folder)
            folder = deeper
        found = os.open(parts[-1], flags, dir_fd=folder)
    except OSError:
        return None
    finally:
        os.close(folder)
    if not stat.S_ISREG(os.fstat(found).st_mode):
        os.close(found)
        return None
    return found


def read_beneath(root: Path, path: Path, limit: int) -> bytes | None:
    found = open_beneath(root, path)
    if found is None:
        return None
    with os.fdopen(found, "rb") as source:
        data = source.read(limit + 1)
    return data if len(data) <= limit else None


def put_file(source: Path, target: Path) -> None:
    """Move ``source`` over ``target``. Never through a link, and never over
    something that is not a file."""
    try:
        if not stat.S_ISREG(target.lstat().st_mode):
            return
    except FileNotFoundError:
        pass
    os.replace(source, target)
