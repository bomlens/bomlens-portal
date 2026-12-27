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
from typing import Any, Final
from xml.parsers import expat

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


def _folder_refused(rule: str) -> BomLensEngineError:
    return BomLensEngineError(f"the engine worker's {ENGINE_REGISTRY_DIR} is not usable: {rule}")


def _folder_is_there() -> bool:
    """Whether the folder is mounted. Raises when that is not a plain yes or no."""
    try:
        mode = os.stat(ENGINE_REGISTRY_DIR).st_mode
    except FileNotFoundError:
        if os.path.islink(ENGINE_REGISTRY_DIR):
            raise _folder_refused("it is a link to a folder that does not exist") from None
        return False
    except OSError:
        raise _folder_refused("the engine worker cannot look at it") from None
    if not stat.S_ISDIR(mode):
        raise _folder_refused("it is not a folder")
    return True


def present_files() -> list[str]:
    """The names in :data:`FILE_ROLES` that are mounted, readable or not.

    Only "does not exist" counts as absent. Raises :class:`BomLensEngineError`
    when the folder cannot be searched: a file may be there, and a scan without
    it would resolve from the wrong place.
    """
    if not _folder_is_there():
        return []
    names = []
    for name in FILE_ROLES:
        try:
            os.lstat(os.path.join(ENGINE_REGISTRY_DIR, name))
        except FileNotFoundError:
            continue
        except OSError:
            raise _folder_refused("the engine worker cannot look for files in it") from None
        names.append(name)
    return names


def unknown_files() -> list[str]:
    """Other names in the folder, which nothing reads: a misspelled one is as
    good as absent. Not the links a Secret volume keeps (``..data``), nor the
    placeholder the repository has in compose's default folder."""
    try:
        names = os.listdir(ENGINE_REGISTRY_DIR)
    except OSError:
        return []
    return sorted(
        n for n in names if n not in FILE_ROLES and not n.startswith("..") and n != ".gitkeep"
    )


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


#: Elements that hold other elements and no text. Maven quotes text it finds
#: there, which can be a value whose own tag was forgotten.
_CONTAINERS: Final[Mapping[str, frozenset[str]]] = {
    "settings.xml": frozenset(
        "settings servers server mirrors mirror proxies proxy profiles profile activation os "
        "property file properties repositories repository pluginRepositories pluginRepository "
        "releases snapshots activeProfiles pluginGroups".split()
    ),
    "settings-security.xml": frozenset(
        "settingsSecurity configurations configuration properties property".split()
    ),
}
_ROOTS: Final[Mapping[str, str]] = {
    "settings.xml": "settings",
    "settings-security.xml": "settingsSecurity",
}
#: Every element ``settings-security.xml`` has. Maven quotes what stands before
#: one it does not know, which is the master password.
_SECURITY_ELEMENTS: Final = _CONTAINERS["settings-security.xml"] | {
    "master",
    "relocation",
    "name",
    "value",
}
#: Elements whose value is a secret.
_SECRETS: Final = frozenset(("password", "passphrase", "privateKey", "master"))
#: Free-form in ``settings.xml``: any XML, which Maven keeps without a check.
_FREE_FORM: Final = "configuration"
#: Elements that hold a login; Maven quotes an attribute it does not know there.
_LOGIN_ELEMENTS: Final = frozenset(("server", "proxy", "settingsSecurity"))
#: What Maven takes once in each element, and answers a second one with an
#: error. An element that holds a list is not here, nor a name Maven does not
#: know: it skips those with a warning.
_ONCE: Final[Mapping[str, Mapping[str, frozenset[str]]]] = {
    "settings.xml": {
        parent: frozenset(names.split())
        for parent, names in {
            "settings": "localRepository interactiveMode usePluginRegistry offline proxies "
            "servers mirrors profiles activeProfiles pluginGroups",
            "server": "id username password privateKey passphrase filePermissions "
            "directoryPermissions configuration",
            "mirror": "id name url mirrorOf layout mirrorOfLayouts blocked",
            "proxy": "id active protocol username password port host nonProxyHosts",
            "profile": "id activation properties repositories pluginRepositories",
            "activation": "activeByDefault jdk os property file",
            "os": "name family arch version",
            "property": "name value",
            "file": "missing exists",
            "repository": "id name url layout releases snapshots",
            "pluginRepository": "id name url layout releases snapshots",
            "releases": "enabled updatePolicy checksumPolicy",
            "snapshots": "enabled updatePolicy checksumPolicy",
        }.items()
    },
    "settings-security.xml": {
        "settingsSecurity": frozenset(("master", "relocation", "configurations")),
        "configuration": frozenset(("name", "properties")),
        "property": frozenset(("name", "value")),
    },
}
#: Far deeper than any settings file. The checks look at every open element, so
#: without a limit a file of nothing but opening tags takes half a minute.
_DEPTH_MAX: Final = 64
_ENCODING_RULE: Final = "its XML encoding is not supported; save it as UTF-8"


class _SettingsCheck:
    """Refuse an XML settings file that Maven would quote in an error.

    Maven answers a file it cannot read with the text around the error, and a
    password is often what broke it (a bare ``&`` or ``<``). That output is the
    scan log. The same happens for well-formed XML with text or an element
    where Maven expects none. So both are refused here, naming the file, the
    line and the rule; never the parser's message, which quotes names.
    """

    def __init__(self, name: str) -> None:
        self._name = name
        # Per open element: its name, whether it has text, whether it has a child.
        self._open: list[tuple[str, bool, bool]] = []
        # Per open element: the names in it so far that Maven takes once.
        self._seen: list[set[str]] = []
        self._parser = parser = expat.ParserCreate()
        parser.XmlDeclHandler = self._declaration
        parser.StartDoctypeDeclHandler = self._doctype
        parser.ProcessingInstructionHandler = self._instruction
        parser.StartElementHandler = self._start
        parser.EndElementHandler = self._end
        parser.CharacterDataHandler = self._text

    def run(self, data: bytes) -> None:
        if b"\0" in data[:4]:
            # UTF-16, with or without a mark. Maven reads one of the two files
            # as UTF-8 whatever it says.
            raise _refused(self._name, _ENCODING_RULE)
        try:
            self._parser.Parse(data, True)
        except expat.ExpatError as exc:
            raise _refused(self._name, f"line {exc.lineno} is not well-formed XML") from None
        except (LookupError, ValueError):
            raise _refused(self._name, _ENCODING_RULE) from None

    def _refuse(self, rule: str) -> BomLensEngineError:
        return _refused(self._name, f"line {self._parser.CurrentLineNumber} {rule}")

    def _declaration(self, version: str, encoding: str | None, _standalone: int) -> None:
        if version != "1.0":
            raise self._refuse("declares an XML version other than 1.0, which Maven does not read")
        if self._name == "settings-security.xml" and (encoding or "utf-8").lower() != "utf-8":
            raise _refused(self._name, _ENCODING_RULE)

    def _doctype(self, *_: Any) -> None:
        # Before any entity is declared or read.
        raise self._refuse("has a DOCTYPE, which is not allowed")

    def _instruction(self, *_: Any) -> None:
        # Maven ends one at the first ">" and quotes it.
        raise self._refuse("has a processing instruction, which is not allowed")

    def _free_form(self) -> bool:
        return self._name == "settings.xml" and any(n == _FREE_FORM for n, _, _ in self._open)

    def _start(self, tag: str, attributes: dict[str, str]) -> None:
        if len(self._open) >= _DEPTH_MAX:
            raise self._refuse(f"has elements more than {_DEPTH_MAX} deep")
        if not self._open and tag != _ROOTS[self._name]:
            raise self._refuse(f"does not start with <{_ROOTS[self._name]}>")
        if not self._free_form():
            if self._open:
                parent, text, _ = self._open[-1]
                if text or parent in _SECRETS:
                    raise self._refuse("has an element inside a value")
                self._open[-1] = (parent, text, True)
                if tag in _ONCE[self._name].get(parent, ()):
                    if tag in self._seen[-1]:
                        raise self._refuse("has an element that is already there")
                    self._seen[-1].add(tag)
            login = tag in _LOGIN_ELEMENTS or any(n in _LOGIN_ELEMENTS for n, _, _ in self._open)
            if login and any(not a.startswith("xml") and ":" not in a for a in attributes):
                raise self._refuse("has an attribute where a login has none")
        if self._name == "settings-security.xml" and tag not in _SECURITY_ELEMENTS:
            raise self._refuse("has an element this file does not have")
        self._open.append((tag, False, False))
        self._seen.append(set())

    def _text(self, data: str) -> None:
        # XML's own whitespace: Maven takes a no-break space for text.
        if not data.strip(" \t\r\n") or self._free_form():
            return
        tag, _, child = self._open[-1]
        # The names in a profile's <properties> are the operator's own.
        own_name = (
            self._name == "settings.xml"
            and len(self._open) > 1
            and self._open[-2][0] == "properties"
        )
        if child or (tag in _CONTAINERS[self._name] and not own_name):
            raise self._refuse("has text outside a value")
        self._open[-1] = (tag, True, child)

    def _end(self, _tag: str) -> None:
        self._open.pop()
        self._seen.pop()


def _usable(name: str) -> bytes:
    data = _read(name)
    if name in _ROOTS:
        _SettingsCheck(name).run(data)
    return data


def problems() -> list[str]:
    """Why a mounted file would fail every source scan, without its content."""
    found = []
    for name in present_files():
        try:
            _usable(name)
        except BomLensEngineError as exc:
            found.append(str(exc))
    return found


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
    contents = {name: _usable(name) for name in present_files()}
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
    the engine makes a Gradle home there whose ``gradle.properties`` links to the
    mounted copy, beside whatever the build itself wrote. A killed container
    leaves it, so those folders go as well. Its files belong to root and the
    worker cannot remove them.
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
    "problems",
    "unknown_files",
    "remove",
    "remove_tree",
]
