# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Maven and Gradle settings files the engine's stage 1 reads.

A Maven repository that needs a login takes it from a settings file, not from
a variable. The operator mounts the files into the engine worker under
:data:`ENGINE_REGISTRY_DIR`, with the fixed names in :data:`FILE_ROLES`. A file
that is there is used, one that is not changes nothing. The in-process
pipeline's folder (``/etc/bomlens-portal/registry``) is never read: a file an
operator left there years ago must not reach every scanned project by an
upgrade.

Which scans get them is not decided here (:mod:`services.engine_login`).

The runner mounts only what is on the workspace volume, so each such scan
gets its own copy beside, not inside, its source tree (the preserved source is
an archive of that tree), and :func:`remove` takes it away once no engine
container needs it.

Whatever is in these files is readable by the scanned project's code: stage 1
runs its build. What this module keeps is the rest: no content, no path and no
operating system error text reaches a log, an error or the scan's metadata,
only the file and role names.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Final

import structlog

from integrations.bomlens.engine_util import BomLensEngineError

log = structlog.get_logger("integrations.bomlens.registry_files")

#: Where the operator's files are mounted, on the engine worker alone. Not a
#: setting: a path from the environment would be a way to read any file.
ENGINE_REGISTRY_DIR: Final = "/etc/bomlens-portal/engine-registry"

#: File name to the runner's mount role.
FILE_ROLES: Final[Mapping[str, str]] = {
    "settings.xml": "maven-settings",
    "settings-security.xml": "maven-settings-security",
    "gradle.properties": "gradle-properties",
}

#: The folder in a scan's workspace that holds its copies. While it is there,
#: something of them may be: it goes last (:func:`remove`), and it is what the
#: reaper looks for.
COPY_DIR_NAME: Final = ".registry"

FILE_MAX_BYTES: Final = 1024 * 1024
_DIR_MODE: Final = 0o700
_FILE_MODE: Final = 0o440
#: A Secret volume is replaced as a whole when the Secret changes, so a file
#: resolved just before that is gone when it is opened.
_READ_ATTEMPTS: Final = 3


def _refused(name: str, rule: str) -> BomLensEngineError:
    return BomLensEngineError(
        f"{name} in the engine worker's {ENGINE_REGISTRY_DIR} is not usable: {rule}"
    )


def present_files() -> list[str]:
    """The names in :data:`FILE_ROLES` that are mounted, readable or not."""
    return [name for name in FILE_ROLES if os.path.lexists(os.path.join(ENGINE_REGISTRY_DIR, name))]


def present_roles() -> list[str]:
    """The mount roles of :func:`present_files`."""
    return [FILE_ROLES[name] for name in present_files()]


def _read_once(name: str) -> bytes:
    root = os.path.realpath(ENGINE_REGISTRY_DIR)
    # A key of a Secret volume is a link to ..data/<key>, so a link is fine as
    # long as it stays in the folder.
    path = os.path.realpath(os.path.join(root, name))
    if os.path.commonpath([root, path]) != root:
        raise _refused(name, "it is a link to a file outside that folder")
    # Checked and read through one descriptor: the name is not looked up again.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise _refused(name, "it is not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(FILE_MAX_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > FILE_MAX_BYTES:
        raise _refused(name, f"it is larger than {FILE_MAX_BYTES} bytes")
    return data


def _read(name: str) -> bytes:
    for attempt in range(1, _READ_ATTEMPTS + 1):
        try:
            return _read_once(name)
        except FileNotFoundError:
            if attempt == _READ_ATTEMPTS:
                raise _refused(name, "it is a link to a file that does not exist") from None
        except OSError:
            raise _refused(name, "the engine worker cannot read it") from None
    raise AssertionError("unreachable")


def _write(path: Path, data: bytes, gid: int) -> None:
    fd = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, _FILE_MODE
    )
    with os.fdopen(fd, "wb") as fh:
        if os.fstat(fd).st_gid != gid:
            try:
                os.fchown(fd, -1, gid)
            except PermissionError:
                raise BomLensEngineError(
                    "the registry files could not be given to the group of the engine Pods: "
                    "worker.engine.jobs.fsGroup must be a group the engine worker is in"
                ) from None
        # The umask may have taken the group's bit away.
        os.fchmod(fd, _FILE_MODE)
        fh.write(data)


def copy_for_scan(scan_dir: Path, gid: int) -> dict[str, Path]:
    """Copy the mounted files into ``scan_dir``; the runner's ``caller_mounts``.

    ``gid`` is the group the engine's containers read the workspace with.
    Raises :class:`BomLensEngineError`, before any container starts, for a file
    that is there and cannot be used: left out quietly, the build would resolve
    without it and the scan would succeed with a wrong SBOM. The caller calls
    :func:`remove` whatever happens here.
    """
    contents = {name: _read(name) for name in present_files()}
    if not contents:
        return {}
    folder = scan_dir / COPY_DIR_NAME
    if not remove(scan_dir):
        raise BomLensEngineError("an earlier copy of the registry files could not be removed")
    mounts: dict[str, Path] = {}
    try:
        folder.mkdir(mode=_DIR_MODE)
        # A folder in a set-group-ID one takes that bit over.
        folder.chmod(_DIR_MODE)
        for name, data in contents.items():
            _write(folder / name, data, gid)
            mounts[FILE_ROLES[name]] = folder / name
    except OSError:
        raise BomLensEngineError(
            "the registry files could not be copied into the scan's workspace"
        ) from None
    log.info("bomlens_registry_files_copied", roles=sorted(mounts))
    return mounts


def _container_tmp(scan_dir: Path) -> list[Path]:
    """The folders the scan's containers had as ``/tmp``. Raises ``OSError``
    when they cannot be listed: none found would read as none left."""
    try:
        with os.scandir(scan_dir / "bomlens") as entries:
            return [Path(e.path) for e in entries if e.name.startswith("tmp-")]
    except FileNotFoundError:
        return []


def _open_folders(path: Path) -> None:
    """Give the owner every right on the folder ``path`` and those in it.

    Links are left alone. A folder that is not the worker's stays as it is.
    """
    folders = [path]
    while folders:
        folder = folders.pop()
        with contextlib.suppress(OSError):
            folder.chmod(stat.S_IMODE(folder.lstat().st_mode) | stat.S_IRWXU)
        with contextlib.suppress(OSError), os.scandir(folder) as entries:
            folders += [Path(e.path) for e in entries if e.is_dir(follow_symlinks=False)]


def remove_tree(path: Path) -> bool:
    """Remove ``path``, a link itself and not what it names; whether it is gone.

    A folder can refuse its own owner: Go makes its module cache read-only, so
    nothing in it can be deleted before that is changed.
    """
    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
    else:
        shutil.rmtree(path, ignore_errors=True)
        if os.path.lexists(path):
            _open_folders(path)
            shutil.rmtree(path, ignore_errors=True)
    return not os.path.lexists(path)


def remove(scan_dir: Path) -> bool:
    """Remove the scan's copies; whether nothing of them is left. Logs it if not.

    Only when no engine container of the scan runs or will run: the runner's
    restore run mounts the same files as the stage 1 it follows.

    On Docker the containers' ``/tmp`` is a folder in the workspace too, and
    the engine copies ``gradle.properties`` into the Gradle home there. It takes
    its copy away itself unless it is killed, so those folders go as well. A
    killed container's files belong to root and the worker cannot remove them.
    The copies' own folder then stays, empty, so the reaper finds the scan
    again and can have the files handed over first
    (``tasks.bomlens_engine_reaper.reclaim_registry_copies``).
    """
    folder = scan_dir / COPY_DIR_NAME
    if not os.path.lexists(folder):
        return True
    copies = scratch = False
    try:
        if folder.is_symlink():
            copies = True
        else:
            before = folder.lstat()
            copies = all([remove_tree(p) for p in list(folder.iterdir())])
            # The reaper keeps the time of its last attempt there.
            os.utime(folder, ns=(before.st_atime_ns, before.st_mtime_ns))
    except OSError:
        pass
    try:
        scratch = all([remove_tree(p) for p in _container_tmp(scan_dir)])
    except OSError:
        pass
    try:
        if scratch:
            if remove_tree(folder):
                return True
            copies = False
    except OSError:
        copies = False
    log.warning(
        "bomlens_registry_files_left_behind",
        scan_dir=scan_dir.name,
        copies=not copies,
        container_tmp=not scratch,
    )
    return False


__all__ = [
    "COPY_DIR_NAME",
    "ENGINE_REGISTRY_DIR",
    "FILE_MAX_BYTES",
    "FILE_ROLES",
    "copy_for_scan",
    "present_files",
    "present_roles",
    "remove",
    "remove_tree",
]
