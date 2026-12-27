# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Maven and Gradle settings files handed to the engine's stage 1
(``integrations/bomlens/registry_files.py`` and its use in ``engine.py``).

The passwords are made for each run. Nothing here is a real credential.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import time
import traceback
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import structlog
from bomlens_runner import (
    BomLensError,
    ContainerOutcome,
    ContainerStillRunning,
    ScanCancelled,
)
from bomlens_runner.docker import DockerBackend
from bomlens_runner.plan import CALLER_ROLES

from integrations.bomlens import engine, registry_files
from integrations.bomlens.engine_util import BomLensEngineError
from integrations.bomlens.registry_files import COPY_DIR_NAME, FILE_MAX_BYTES, FILE_ROLES
from tasks import engine_registry_boot
from tests._bomlens_engine import RootsFolder

PASSWORD = uuid.uuid4().hex


@pytest.fixture
def mounted(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    folder = tmp_path / "engine-registry"
    folder.mkdir()
    monkeypatch.setattr(registry_files, "ENGINE_REGISTRY_DIR", str(folder))
    return folder


@pytest.fixture
def scan_dir(tmp_path: Path) -> Path:
    folder = tmp_path / "workspace" / str(uuid.uuid4())
    (folder / "source").mkdir(parents=True)
    return folder


@pytest.fixture(autouse=True)
def _engine_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in list(os.environ):
        if name.startswith("SCAN_BOMLENS_") or name.lower().endswith("_proxy"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("SCAN_ENGINE_BACKEND", "docker")
    monkeypatch.setenv("SCAN_DOCKER_VOLUME_STRATEGY", "named")
    monkeypatch.setenv("SCAN_WORKSPACE_VOLUME", "trustedoss_workspace")
    monkeypatch.setenv("SCAN_WORKSPACE_MOUNT", str(tmp_path / "workspace"))
    monkeypatch.setenv("SCAN_TRIVY_CACHE_VOLUME", "trustedoss_trivy")


def _settings(body: str) -> str:
    return (
        "<settings>\n  <servers>\n    <server>\n      <id>private</id>\n"
        f"      {body}\n    </server>\n  </servers>\n</settings>\n"
    )


CONTENT = {
    "settings.xml": _settings(f"<password>{PASSWORD}</password>"),
    "settings-security.xml": f"<settingsSecurity><master>{PASSWORD}</master></settingsSecurity>",
    "gradle.properties": f"repoPassword={PASSWORD}\n",
}


def _fill(folder: Path, *names: str) -> None:
    for name in names or tuple(FILE_ROLES):
        (folder / name).write_text(CONTENT[name])


def _refusal(scan_dir: Path) -> str:
    with pytest.raises(BomLensEngineError) as caught:
        registry_files.copy_for_scan(scan_dir, os.getgid())
    assert not (scan_dir / COPY_DIR_NAME).exists()
    return str(caught.value)


# --------------------------------------------------------------------------
# The folder and the names
# --------------------------------------------------------------------------


def test_the_folder_is_not_the_in_process_pipelines() -> None:
    from integrations import _subprocess_env as in_process

    ours = registry_files.ENGINE_REGISTRY_DIR
    assert ours == "/etc/bomlens-portal/engine-registry"
    assert ours not in (in_process.REGISTRY_CONFIG_DIR, in_process.LEGACY_REGISTRY_CONFIG_DIR)


def test_the_pinned_runner_takes_every_role() -> None:
    assert set(FILE_ROLES.values()) <= set(CALLER_ROLES)


def test_only_the_three_names_are_looked_at(mounted: Path, scan_dir: Path) -> None:
    for name in (".npmrc", "pip.conf", ".netrc", "init.gradle", "Settings.xml"):
        (mounted / name).write_text(PASSWORD)
    assert registry_files.present_roles() == []
    assert registry_files.copy_for_scan(scan_dir, os.getgid()) == {}
    assert not (scan_dir / COPY_DIR_NAME).exists()


def test_a_folder_that_is_not_mounted_changes_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, scan_dir: Path
) -> None:
    monkeypatch.setattr(registry_files, "ENGINE_REGISTRY_DIR", str(tmp_path / "absent"))
    assert registry_files.present_roles() == []
    assert registry_files.copy_for_scan(scan_dir, os.getgid()) == {}


# --------------------------------------------------------------------------
# The copy
# --------------------------------------------------------------------------


@pytest.mark.parametrize("umask", [0o022, 0o077, 0o000])
def test_the_copies_are_beside_the_source_and_closed_to_others(
    mounted: Path, scan_dir: Path, umask: int
) -> None:
    _fill(mounted)
    before = os.umask(umask)
    try:
        mounts = registry_files.copy_for_scan(scan_dir, os.getgid())
    finally:
        os.umask(before)
    assert mounts == {role: scan_dir / COPY_DIR_NAME / name for name, role in FILE_ROLES.items()}
    assert stat.S_IMODE((scan_dir / COPY_DIR_NAME).stat().st_mode) == 0o700
    for name, role in FILE_ROLES.items():
        assert stat.S_IMODE(mounts[role].stat().st_mode) == 0o440
        assert mounts[role].stat().st_gid == os.getgid()
        assert mounts[role].read_text() == CONTENT[name]
    assert list((scan_dir / "source").iterdir()) == []


def test_a_copy_is_never_readable_by_others_not_even_while_it_is_written(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill(mounted, "settings.xml")
    modes: list[int] = []
    real = os.fchmod

    def spy(fd: int, mode: int) -> None:
        modes.append(stat.S_IMODE(os.fstat(fd).st_mode))
        real(fd, mode)

    monkeypatch.setattr(os, "fchmod", spy)
    before = os.umask(0)
    try:
        registry_files.copy_for_scan(scan_dir, os.getgid())
    finally:
        os.umask(before)
    assert modes == [0o440]


def test_the_copy_goes_to_the_group_of_the_engine_pods(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill(mounted, "settings.xml")
    asked: list[tuple[int, int]] = []
    monkeypatch.setattr(os, "fchown", lambda _fd, u, g: asked.append((u, g)))
    registry_files.copy_for_scan(scan_dir, os.getgid() + 12345)
    assert asked == [(-1, os.getgid() + 12345)]


def test_a_group_the_worker_is_not_in_fails_the_scan_and_says_which_setting(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill(mounted, "settings.xml")

    def refused(*_a: Any) -> None:
        raise PermissionError("no")

    monkeypatch.setattr(os, "fchown", refused)
    with pytest.raises(BomLensEngineError, match="worker.engine.jobs.fsGroup"):
        registry_files.copy_for_scan(scan_dir, os.getgid() + 12345)


def test_a_copy_an_earlier_run_left_is_replaced_and_a_link_is_not_followed(
    mounted: Path, scan_dir: Path, tmp_path: Path
) -> None:
    _fill(mounted, "settings.xml")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "keep").write_text("x")
    (scan_dir / COPY_DIR_NAME).symlink_to(elsewhere)
    registry_files.copy_for_scan(scan_dir, os.getgid())
    assert not (scan_dir / COPY_DIR_NAME).is_symlink()
    assert sorted(p.name for p in elsewhere.iterdir()) == ["keep"]

    (scan_dir / COPY_DIR_NAME / "stale").write_text("x")
    registry_files.copy_for_scan(scan_dir, os.getgid())
    assert [p.name for p in (scan_dir / COPY_DIR_NAME).iterdir()] == ["settings.xml"]


# --------------------------------------------------------------------------
# What is refused
# --------------------------------------------------------------------------


def test_the_links_of_a_secret_volume_are_followed_inside_the_folder(
    mounted: Path, scan_dir: Path
) -> None:
    (mounted / "..2026_12_24").mkdir()
    _fill(mounted / "..2026_12_24", "settings.xml")
    (mounted / "..data").symlink_to("..2026_12_24")
    (mounted / "settings.xml").symlink_to("..data/settings.xml")
    mounts = registry_files.copy_for_scan(scan_dir, os.getgid())
    assert PASSWORD in mounts["maven-settings"].read_text()
    assert not mounts["maven-settings"].is_symlink()


@pytest.mark.parametrize("sibling", ["elsewhere", "engine-registry-other"])
def test_a_link_that_leaves_the_folder_is_refused(
    mounted: Path, scan_dir: Path, tmp_path: Path, sibling: str
) -> None:
    (tmp_path / sibling).mkdir()
    _fill(tmp_path / sibling, "settings.xml")
    (mounted / "settings.xml").symlink_to(tmp_path / sibling / "settings.xml")
    message = _refusal(scan_dir)
    assert "a link to a file outside" in message
    assert sibling not in message.replace(registry_files.ENGINE_REGISTRY_DIR, "")


def test_a_name_that_becomes_a_link_after_it_was_resolved_is_not_followed(
    mounted: Path, scan_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The path is resolved, then opened: a link put there between the two."""
    _fill(tmp_path, "settings.xml")
    (mounted / "settings.xml").symlink_to(tmp_path / "settings.xml")
    monkeypatch.setattr(os.path, "realpath", lambda p: str(p))
    assert "cannot read it" in _refusal(scan_dir)


def test_a_dangling_link_is_refused_not_taken_for_an_absent_file(
    mounted: Path, scan_dir: Path
) -> None:
    (mounted / "gradle.properties").symlink_to("..data/gradle.properties")
    assert "does not exist" in _refusal(scan_dir)


def test_a_secret_replaced_while_it_is_read_is_read_again(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill(mounted, "settings.xml")
    real, calls = os.open, []

    def flaky(path: Any, flags: int, *rest: Any, **kw: Any) -> int:
        if str(path).startswith(str(mounted)):
            calls.append(path)
            if len(calls) == 1:
                raise FileNotFoundError(path)
        return real(path, flags, *rest, **kw)

    monkeypatch.setattr(os, "open", flaky)
    assert "maven-settings" in registry_files.copy_for_scan(scan_dir, os.getgid())
    assert len(calls) == 2


@pytest.mark.parametrize("kind", ["directory", "fifo"])
def test_anything_but_a_regular_file_is_refused(mounted: Path, scan_dir: Path, kind: str) -> None:
    # A bind mount of a file the host does not have makes a directory.
    (os.mkdir if kind == "directory" else os.mkfifo)(mounted / "settings.xml")
    assert "not a regular file" in _refusal(scan_dir)


def test_the_size_limit_is_exact(mounted: Path, scan_dir: Path) -> None:
    settings = CONTENT["settings.xml"].encode()
    (mounted / "settings.xml").write_bytes(settings.ljust(FILE_MAX_BYTES))
    registry_files.copy_for_scan(scan_dir, os.getgid())
    registry_files.remove(scan_dir)
    (mounted / "settings.xml").write_bytes(settings.ljust(FILE_MAX_BYTES + 1))
    assert "larger than" in _refusal(scan_dir)


def test_a_file_the_worker_cannot_read_is_refused(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill(mounted, "settings.xml")
    real = os.open

    def denied(path: Any, flags: int, *rest: Any, **kw: Any) -> int:
        if str(path).startswith(str(mounted)):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, flags, *rest, **kw)

    monkeypatch.setattr(os, "open", denied)
    assert "cannot read it" in _refusal(scan_dir)


def test_one_unusable_file_stops_the_others_too(mounted: Path, scan_dir: Path) -> None:
    _fill(mounted, "settings.xml")
    (mounted / "gradle.properties").mkdir()
    message = _refusal(scan_dir)
    assert message.startswith("gradle.properties") and PASSWORD not in message


# --------------------------------------------------------------------------
# What Maven would quote
# --------------------------------------------------------------------------

#: A password element, or what stands in its place, and the rule that refuses
#: it. ``{pw}`` is the password; the element is on line 6 of the file.
_BROKEN = {
    "ampersand": ("<password>ab&{pw}</password>", "not well-formed"),
    "ampersand-last": ("<password>{pw}&</password>", "not well-formed"),
    "less-than": ("<password>ab<{pw}</password>", "not well-formed"),
    "unknown-entity": ("<password>ab&{pw};</password>", "not well-formed"),
    "closing-tag-in-value": ("<password>ab</{pw}</password>", "not well-formed"),
    "closing-tag-typo": ("<password>{pw}</pasword>", "not well-formed"),
    "tag-not-closed": ("<password {pw}</password>", "not well-formed"),
    "control-character": ("<password>{pw}\x01</password>", "not well-formed"),
    # Well-formed, and Maven still quotes the value.
    "element-in-value": ("<password>{pw}<b/></password>", "an element inside a value"),
    "element-as-value": ("<password><x{pw}/></password>", "an element inside a value"),
    "no-tag": ("<username>scan</username>{pw}", "text outside a value"),
    "text-after": ("<password>a</password>{pw}", "text outside a value"),
    "attribute": ('<password value="{pw}"/>', "an attribute where"),
    "instruction": ("<password><?p {pw}>?></password>", "a processing instruction"),
}


@pytest.mark.parametrize("name", ["settings.xml", "settings-security.xml"])
@pytest.mark.parametrize("case", sorted(_BROKEN))
def test_a_settings_file_maven_would_quote_is_refused(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch, case: str, name: str
) -> None:
    body, rule = _BROKEN[case]
    text = _settings("<port>1</port>\n      " + body.replace("{pw}", PASSWORD))
    line = 6
    if name == "settings-security.xml":
        body = body.replace("password>", "master>").replace("<password", "<master")
        body = body.replace("<username>scan</username>", "<master>a</master>")
        text = f"<settingsSecurity>\n  {body.replace('{pw}', PASSWORD)}\n</settingsSecurity>\n"
        line = 2
    (mounted / name).write_text(text)

    def never(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("a container would have started")

    monkeypatch.setattr(engine, "run_source_scan", never)
    with (
        structlog.testing.capture_logs() as logs,
        pytest.raises(BomLensEngineError) as caught,
    ):
        _run(scan_dir)
    message = str(caught.value)
    assert message.startswith(name) and rule in message
    assert f"line {line} " in message or f"line {line + 1} " in message, message
    assert PASSWORD not in message and "pasword" not in message
    assert PASSWORD not in repr(logs)
    assert PASSWORD not in "".join(traceback.format_exception(caught.value))
    assert not (scan_dir / COPY_DIR_NAME).exists()


@pytest.mark.parametrize(
    ("name", "data", "rule"),
    [
        ("settings.xml", b"", "not well-formed"),
        (
            "settings.xml",
            _settings(f"<username>{PASSWORD}<b/></username>").encode(),
            "an element inside a value",
        ),
        (
            "settings.xml",
            _settings(f"<username><b/>{PASSWORD}</username>").encode(),
            "text outside",
        ),
        ("settings.xml", PASSWORD.encode(), "not well-formed"),
        ("settings.xml", f"<setings>{PASSWORD}</setings>".encode(), "start with <settings>"),
        ("settings.xml", f"<settings>{PASSWORD}</settings>".encode(), "text outside"),
        (
            "settings-security.xml",
            f"<settingsSecurity><master>{PASSWORD}</master><b/></settingsSecurity>".encode(),
            "does not have",
        ),
        (
            "settings.xml",
            f'<?xml version="1.0" encoding="x-{PASSWORD}"?><settings/>'.encode(),
            "encoding is not supported",
        ),
        (
            "settings.xml",
            f'<!DOCTYPE settings [<!ENTITY e "{PASSWORD}">]><settings/>'.encode(),
            "DOCTYPE",
        ),
        (
            "settings-security.xml",
            b'<!DOCTYPE x SYSTEM "file:///etc/hostname"><settingsSecurity/>',
            "DOCTYPE",
        ),
        # What Maven's own reader answers with an error (3.10.0, checked).
        (
            "settings.xml",
            _settings(f"<password>a</password><password>{PASSWORD}</password>").encode(),
            "line 5 has an element that is already there",
        ),
        ("settings.xml", b"<settings><servers/><servers/></settings>", "already there"),
        (
            "settings-security.xml",
            f"<settingsSecurity><master>a</master><master>{PASSWORD}</master>"
            "</settingsSecurity>".encode(),
            "already there",
        ),
        ("settings.xml", b'<?xml version="1.1"?><settings/>', "XML version other than 1.0"),
        (
            "settings-security.xml",
            f'<?xml version="1.0" encoding="ISO-8859-1"?><settingsSecurity><master>{PASSWORD}'
            "</master></settingsSecurity>".encode(),
            "save it as UTF-8",
        ),
        ("settings.xml", CONTENT["settings.xml"].encode("utf-16"), "save it as UTF-8"),
        ("settings.xml", CONTENT["settings.xml"].encode("utf-16-be"), "save it as UTF-8"),
        (
            "settings-security.xml",
            b"\xfe\xff" + CONTENT["settings-security.xml"].encode("utf-16-be"),
            "save it as UTF-8",
        ),
        (
            "settings.xml",
            f'<?xml version="1.0" encoding="EUC-KR"?><settings>{PASSWORD}</settings>'.encode(),
            "save it as UTF-8",
        ),
    ],
)
def test_other_files_that_are_not_maven_settings_are_refused(
    mounted: Path, scan_dir: Path, name: str, data: bytes, rule: str
) -> None:
    (mounted / name).write_bytes(data)
    message = _refusal(scan_dir)
    assert message.startswith(name) and rule in message
    assert PASSWORD not in message


@pytest.mark.parametrize(
    "text",
    [
        _settings("<password>a&amp;b&lt;c&#65;</password>"),
        _settings("<password><![CDATA[a&b<c]]></password>"),
        _settings("<!-- the reader --><password>a<!-- b -->c</password>"),
        _settings("<password>{COQLCE6DU6GtcS5P=}</password>"),
        # Free-form: Maven keeps it as it is.
        _settings('<configuration>t<httpHeaders a="1"><p>x</p></httpHeaders></configuration>'),
        # A property may have the name of an element that holds others.
        "<settings><profiles><profile><properties><file>/x</file><server>y</server>"
        "</properties></profile></profiles></settings>",
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        'xsi:schemaLocation="http://maven.apache.org/SETTINGS/1.2.0 '
        'https://maven.apache.org/xsd/settings-1.2.0.xsd">'
        "<mirrors><mirror><id>m</id><url>https://repo.example/m2</url>"
        "<mirrorOf>central</mirrorOf></mirror>"
        "<mirror><id>n</id><url>https://repo.example/other</url>"
        "<mirrorOf>*,!central</mirrorOf></mirror></mirrors>"
        "<activeProfiles><activeProfile>p</activeProfile></activeProfiles></settings>",
        "\ufeff<settings/>",
        # Repeated where Maven takes a list, or any XML, or does not look.
        "<settings><servers><server><id>a</id><configuration><p/><p/></configuration></server>"
        "<server><id>b</id></server></servers><x><id/><id/></x><profiles><profile><properties>"
        "<name>1</name><name>2</name></properties></profile><profile/></profiles></settings>",
        '<?xml version="1.0" encoding="utf-8" standalone="yes"?><settings/>',
    ],
    ids="entities cdata comments encrypted configuration properties full bom lists decl".split(),
)
def test_a_settings_file_maven_reads_is_copied_as_it_is(
    mounted: Path, scan_dir: Path, text: str
) -> None:
    (mounted / "settings.xml").write_text(text, encoding="utf-8")
    copy = registry_files.copy_for_scan(scan_dir, os.getgid())["maven-settings"]
    assert copy.read_text(encoding="utf-8") == text


def test_the_depth_limit_is_exact_and_keeps_the_check_short(mounted: Path, scan_dir: Path) -> None:
    def nested(depth: int) -> str:
        # Four elements are open around the first <a>.
        inner = depth - 4
        return "<settings><servers><server><configuration>" + (
            "<a>" * inner + "</a>" * inner + "</configuration></server></servers></settings>"
        )

    (mounted / "settings.xml").write_text(nested(64))
    assert registry_files.copy_for_scan(scan_dir, os.getgid())
    registry_files.remove(scan_dir)
    (mounted / "settings.xml").write_text(nested(65))
    assert "more than 64 deep" in _refusal(scan_dir)
    (mounted / "settings.xml").write_text("<settings>" + "<a>" * 300_000)
    started = time.perf_counter()
    assert "more than 64 deep" in _refusal(scan_dir)
    assert time.perf_counter() - started < 2


# --------------------------------------------------------------------------
# A folder that cannot be searched is not an empty one
# --------------------------------------------------------------------------


def _boot_logs() -> list[Any]:
    with structlog.testing.capture_logs() as logs:
        engine_registry_boot._on_worker_ready()
    return logs


@pytest.mark.skipif(os.geteuid() == 0, reason="root can search everything")
@pytest.mark.parametrize("mode", [0o000, 0o400, 0o600])
def test_a_folder_the_worker_cannot_search_is_refused(
    mounted: Path, scan_dir: Path, mode: int
) -> None:
    _fill(mounted, "settings.xml")
    mounted.chmod(mode)
    try:
        assert "cannot look for files in it" in _refusal(scan_dir)
        [warned] = _boot_logs()
    finally:
        mounted.chmod(0o700)
    assert warned["event"] == "bomlens_registry_folder_unusable"
    assert warned["log_level"] == "warning"


@pytest.mark.parametrize(
    ("kind", "rule"),
    [
        ("file", "not a folder"),
        ("below-a-file", "cannot look at it"),
        ("dangling", "a link to a folder that does not exist"),
    ],
)
def test_a_mount_point_that_is_not_a_folder_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, scan_dir: Path, kind: str, rule: str
) -> None:
    place = tmp_path / "mount"
    if kind == "dangling":
        place.symlink_to(tmp_path / "gone")
    else:
        place.write_text(PASSWORD)
    if kind == "below-a-file":
        place = place / "engine-registry"
    monkeypatch.setattr(registry_files, "ENGINE_REGISTRY_DIR", str(place))
    assert rule in _refusal(scan_dir)
    [warned] = _boot_logs()
    assert warned["event"] == "bomlens_registry_folder_unusable"
    assert PASSWORD not in repr(warned)


def test_names_nothing_reads_are_named_at_start(mounted: Path) -> None:
    _fill(mounted, "gradle.properties")
    for name in ("setting.xml", "gradle.properties.txt", ".gitkeep", "..data"):
        (mounted / name).write_text(PASSWORD)
    unknown, in_use = _boot_logs()
    assert unknown["event"] == "bomlens_registry_files_unknown"
    assert unknown["log_level"] == "warning"
    assert unknown["files"] == ["gradle.properties.txt", "setting.xml"]
    assert in_use["roles"] == ["gradle-properties"]
    assert PASSWORD not in repr([unknown, in_use])


# --------------------------------------------------------------------------
# Removal
# --------------------------------------------------------------------------


def test_removal_takes_the_containers_tmp_only_when_there_were_copies(scan_dir: Path) -> None:
    scratch = scan_dir / "bomlens" / "tmp-1-stage1" / "sbomhome" / ".gradle"
    scratch.mkdir(parents=True)
    (scratch / "gradle.properties").write_text(PASSWORD)
    (scan_dir / "bomlens" / "out").mkdir()
    assert registry_files.remove(scan_dir) is True
    assert scratch.is_dir()

    (scan_dir / COPY_DIR_NAME).mkdir()
    assert registry_files.remove(scan_dir) is True
    assert not (scan_dir / COPY_DIR_NAME).exists()
    assert [p.name for p in (scan_dir / "bomlens").iterdir()] == ["out"]


def test_what_cannot_be_removed_is_logged_without_its_content(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill(mounted, "settings.xml")
    registry_files.copy_for_scan(scan_dir, os.getgid())
    monkeypatch.setattr(shutil, "rmtree", lambda *_a, **_k: None)
    with structlog.testing.capture_logs() as logs:
        assert registry_files.remove(scan_dir) is False
    assert [(e["event"], e["log_level"], e["copies"]) for e in logs] == [
        ("bomlens_registry_files_left_behind", "warning", True)
    ]
    assert PASSWORD not in repr(logs)


def _killed_stage1(monkeypatch: pytest.MonkeyPatch, scan_dir: Path) -> RootsFolder:
    """What a killed stage 1 leaves: a login in a folder the worker cannot empty."""
    home = scan_dir / "bomlens" / "tmp-2-stage1" / "sbomhome" / ".gradle"
    home.mkdir(parents=True)
    (home / "gradle.properties").write_text(PASSWORD)
    return RootsFolder(monkeypatch, home)


not_as_root = pytest.mark.skipif(os.geteuid() == 0, reason="root can remove everything")


@not_as_root
def test_a_container_file_that_stays_leaves_the_mark_the_reaper_looks_for(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill(mounted)
    registry_files.copy_for_scan(scan_dir, os.getgid())
    os.utime(scan_dir / COPY_DIR_NAME, (1000, 1000))
    home = _killed_stage1(monkeypatch, scan_dir)
    with structlog.testing.capture_logs() as logs:
        assert registry_files.remove(scan_dir) is False
    # The worker's own copies are gone at once, their folder is the mark.
    assert list((scan_dir / COPY_DIR_NAME).iterdir()) == []
    assert [(e["event"], e["copies"], e["container_tmp"]) for e in logs] == [
        ("bomlens_registry_files_left_behind", False, True)
    ]
    # Still so the next time, and done once the files can be removed.
    assert registry_files.remove(scan_dir) is False
    # The reaper's own: when it last had the files handed over.
    assert (scan_dir / COPY_DIR_NAME).stat().st_mtime == 1000
    home.hand_over()
    assert registry_files.remove(scan_dir) is True
    assert not (scan_dir / COPY_DIR_NAME).exists() and not home.folder.exists()


def _go_module_cache(scan_dir: Path) -> Path:
    """A Go module cache as Go leaves it: every folder read-only, its owner's too."""
    module = scan_dir / "bomlens" / "tmp-2-stage1" / "sbomhome" / "go/pkg/mod/rsc.io/quote@v1.5.2"
    (module / "buggy").mkdir(parents=True)
    for folder in (module / "buggy", module):
        (folder / "go.mod").write_text("module x")
        (folder / "go.mod").chmod(0o444)
        folder.chmod(0o555)
    return module


@not_as_root
def test_folders_their_owner_cannot_write_to_are_removed_with_the_copies(
    mounted: Path, scan_dir: Path
) -> None:
    _fill(mounted)
    registry_files.copy_for_scan(scan_dir, os.getgid())
    _go_module_cache(scan_dir)
    with structlog.testing.capture_logs() as logs:
        assert registry_files.remove(scan_dir) is True
    assert logs == []
    assert list((scan_dir / "bomlens").iterdir()) == []


@not_as_root
@pytest.mark.parametrize("mode", [0o555, 0o333, 0o000])
def test_a_link_in_such_a_folder_is_removed_and_what_it_names_is_left(
    tmp_path: Path, mode: int
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "file").write_text("x")
    outside.chmod(0o500)
    folder = tmp_path / "left" / "inner"
    folder.mkdir(parents=True)
    (folder / "link").symlink_to(outside)
    folder.chmod(mode)
    assert registry_files.remove_tree(tmp_path / "left") is True
    assert not (tmp_path / "left").exists()
    assert stat.S_IMODE(outside.stat().st_mode) == 0o500 and (outside / "file").is_file()


@not_as_root
def test_container_folders_that_cannot_be_listed_do_not_read_as_none(
    scan_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (scan_dir / COPY_DIR_NAME).mkdir()
    _killed_stage1(monkeypatch, scan_dir)
    (scan_dir / "bomlens").chmod(0o000)
    try:
        assert registry_files.remove(scan_dir) is False
    finally:
        (scan_dir / "bomlens").chmod(0o755)
    assert (scan_dir / COPY_DIR_NAME).is_dir()


@not_as_root
def test_a_new_run_is_refused_while_an_earlier_login_is_left(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill(mounted)
    (scan_dir / COPY_DIR_NAME).mkdir()
    _killed_stage1(monkeypatch, scan_dir)
    with pytest.raises(BomLensEngineError, match="earlier copy"):
        registry_files.copy_for_scan(scan_dir, os.getgid())
    assert list((scan_dir / COPY_DIR_NAME).iterdir()) == []


# --------------------------------------------------------------------------
# The engine
# --------------------------------------------------------------------------


def _result() -> Any:
    return SimpleNamespace(
        output_dir=Path("/x/out"),
        manifest=SimpleNamespace(run_status="succeeded"),
        plan_status="ok",
        plan_reason=None,
        detected_ecosystem="java",
        source_restored=None,
    )


def _run(scan_dir: Path, **overrides: Any) -> engine.EngineRun:
    args: dict[str, Any] = {
        "scan_uuid": uuid.uuid4(),
        "scan_dir": scan_dir,
        "source": scan_dir / "source",
        "project": "p",
        "version": "1",
        "fetch_license": False,
        "deep_license": False,
        "include_non_shipped": False,
        "withhold_login": lambda: None,
    }
    return engine.run_source(**{**args, **overrides})


def test_a_source_scan_hands_the_copies_to_the_runner_and_removes_them(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill(mounted)
    seen: dict[str, str] = {}

    def run(policy: Any, backend: Any, **_k: Any) -> Any:  # noqa: ARG001
        seen.update({role: path.read_text() for role, path in policy.caller_mounts.items()})
        return _result()

    monkeypatch.setattr(engine, "run_source_scan", run)
    with structlog.testing.capture_logs() as logs:
        done = _run(scan_dir)
    assert seen == {role: CONTENT[name] for name, role in FILE_ROLES.items()}
    assert not (scan_dir / COPY_DIR_NAME).exists()
    assert done.metadata["registry_files"] == sorted(FILE_ROLES.values())
    assert PASSWORD not in repr(done.metadata) + repr(logs)


@pytest.mark.parametrize("end", ["error", "cancel", "unexpected"])
def test_the_copies_go_however_the_run_ends(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch, end: str
) -> None:
    _fill(mounted)
    errors: dict[str, BaseException] = {
        "error": BomLensError("stage 1 failed"),
        "cancel": ScanCancelled("cancelled"),
        "unexpected": SystemExit(1),
    }

    def run(policy: Any, backend: Any, **_k: Any) -> Any:  # noqa: ARG001
        assert all(p.is_file() for p in policy.caller_mounts.values())
        assert len(policy.caller_mounts) == len(FILE_ROLES)
        raise errors[end]

    monkeypatch.setattr(engine, "run_source_scan", run)
    seen: list[Any] = []
    with pytest.raises(BaseException):  # noqa: B017, PT011 - which one is not the point
        _run(scan_dir, on_finish=seen.append)
    assert not (scan_dir / COPY_DIR_NAME).exists()


def test_a_container_that_would_not_stop_keeps_its_copies(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It still has them mounted; the reaper removes them after it."""
    _fill(mounted)

    def run(*_a: Any, **_k: Any) -> Any:
        raise ContainerStillRunning("still running")

    monkeypatch.setattr(engine, "run_source_scan", run)
    with structlog.testing.capture_logs() as logs, pytest.raises(BomLensEngineError):
        _run(scan_dir)
    assert sorted(p.name for p in (scan_dir / COPY_DIR_NAME).iterdir()) == sorted(FILE_ROLES)
    assert "bomlens_registry_files_kept_for_container" in [e["event"] for e in logs]


def test_a_file_that_cannot_be_used_fails_the_scan_before_a_container(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill(mounted, "settings.xml")
    (mounted / "gradle.properties").mkdir()

    def never(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("a container would have started")

    monkeypatch.setattr(engine, "run_source_scan", never)
    with pytest.raises(BomLensEngineError, match="gradle.properties .* not a regular file"):
        _run(scan_dir)
    assert not (scan_dir / COPY_DIR_NAME).exists()


def test_without_files_the_policy_and_the_metadata_say_so(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policies: list[Any] = []

    def run(policy: Any, backend: Any, **_k: Any) -> Any:  # noqa: ARG001
        policies.append(policy)
        return _result()

    monkeypatch.setattr(engine, "run_source_scan", run)
    assert _run(scan_dir).metadata["registry_files"] == []
    assert dict(policies[0].caller_mounts) == {}


def test_a_scan_that_must_not_have_the_files_runs_without_them(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Neither the runner nor the workspace sees them. An unusable file does
    not fail a scan that does not read it."""
    _fill(mounted, "settings.xml")
    (mounted / "gradle.properties").mkdir()
    policies: list[Any] = []

    def run(policy: Any, backend: Any, **_k: Any) -> Any:  # noqa: ARG001
        policies.append(policy)
        assert not (scan_dir / COPY_DIR_NAME).exists()
        return _result()

    monkeypatch.setattr(engine, "run_source_scan", run)
    done = _run(scan_dir, withhold_login=lambda: "change_request")
    assert dict(policies[0].caller_mounts) == {}
    assert done.metadata["registry_files"] == []
    assert done.metadata["registry_files_withheld"] == "change_request"


@pytest.mark.parametrize("files", [True, False])
def test_the_decision_is_asked_right_before_the_copy_and_only_for_files(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch, files: bool
) -> None:
    if files:
        _fill(mounted)
    calls: list[str] = []
    copy = registry_files.copy_for_scan
    backend_for = engine._recording_backend

    def _note(name: str, call: Any) -> Any:
        def _called(*args: Any, **kwargs: Any) -> Any:
            calls.append(name)
            return call(*args, **kwargs)

        return _called

    monkeypatch.setattr(engine, "_recording_backend", _note("backend", backend_for))
    monkeypatch.setattr(registry_files, "copy_for_scan", _note("copy", copy))
    monkeypatch.setattr(engine, "run_source_scan", _note("run", lambda *_a, **_k: _result()))
    done = _run(scan_dir, withhold_login=_note("decide", lambda: None))
    assert calls == (["backend", "decide", "copy", "run"] if files else ["backend", "run"])
    assert done.metadata["registry_files_withheld"] is None


def test_a_decision_that_cannot_be_made_runs_nothing(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill(mounted)

    def never(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("a container would have started")

    def unknown() -> str | None:
        raise RuntimeError("the database is away")

    monkeypatch.setattr(engine, "run_source_scan", never)
    with pytest.raises(RuntimeError, match="database is away"):
        _run(scan_dir, withhold_login=unknown)
    assert not (scan_dir / COPY_DIR_NAME).exists()


def test_an_image_scan_gets_no_file(
    mounted: Path, scan_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill(mounted)
    policies: list[Any] = []

    def image(policy: Any, backend: Any, **_k: Any) -> Any:  # noqa: ARG001
        policies.append(policy)
        assert not (scan_dir / COPY_DIR_NAME).exists()
        return _result()

    monkeypatch.setattr(engine, "run_image_scan", image)
    done = engine.run_image(
        scan_uuid=uuid.uuid4(),
        scan_dir=scan_dir,
        target="alpine:3.20@sha256:" + "a" * 64,
        project="p",
        version="1",
    )
    assert dict(policies[0].caller_mounts) == {}
    assert "registry_files" not in done.metadata


def test_the_group_is_the_pods_on_kubernetes_and_the_workers_on_docker() -> None:
    from bomlens_runner.docker import DockerOptions
    from bomlens_runner.kubernetes import KubernetesOptions

    pods = object.__new__(KubernetesOptions)
    object.__setattr__(pods, "fs_group", 4321)
    assert engine._engine_gid(pods) == 4321
    object.__setattr__(pods, "fs_group", None)
    assert engine._engine_gid(pods) == os.getgid()
    assert engine._engine_gid(object.__new__(DockerOptions)) == os.getgid()


# --------------------------------------------------------------------------
# The warning at start
# --------------------------------------------------------------------------


def test_the_worker_says_once_which_files_it_has_and_not_what_is_in_them(mounted: Path) -> None:
    with structlog.testing.capture_logs() as logs:
        engine_registry_boot._on_worker_ready()
    assert logs == []
    _fill(mounted, "settings.xml", "gradle.properties")
    with structlog.testing.capture_logs() as logs:
        engine_registry_boot._on_worker_ready()
    assert [(e["event"], e["log_level"], e["roles"]) for e in logs] == [
        ("bomlens_registry_files_in_use", "warning", ["maven-settings", "gradle-properties"])
    ]
    assert PASSWORD not in repr(logs)


def test_the_worker_says_at_start_that_a_file_cannot_be_used(mounted: Path) -> None:
    _fill(mounted, "settings-security.xml", "gradle.properties")
    (mounted / "settings.xml").write_text(_settings(f"<password>{PASSWORD}&</password>"))
    logs = _boot_logs()
    assert [(e["event"], e["log_level"]) for e in logs] == [
        ("bomlens_registry_file_unusable", "warning"),
        ("bomlens_registry_files_in_use", "warning"),
    ]
    assert logs[0]["detail"].startswith("settings.xml ")
    assert "line 5 is not well-formed XML" in logs[0]["detail"]
    assert PASSWORD not in repr(logs)


def test_the_compose_check_looks_for_the_words_the_product_uses(
    mounted: Path, scan_dir: Path
) -> None:
    """The check runs only in golden-nightly, so a changed rule would break it unseen."""
    script = Path(__file__).resolve().parents[6] / "tests/e2e/engine-registry/check_compose.py"
    (mounted / "settings.xml").write_text("<settings><a>&</a></settings>")
    words = "line 1 is not well-formed XML"
    assert words in _refusal(scan_dir)
    assert f'"{words}" in text' in script.read_text(encoding="utf-8")


def test_the_boot_hook_is_connected_by_the_celery_app_itself() -> None:
    """In a fresh process: importing the module in a test would connect it."""
    code = (
        "from tasks.celery_app import celery_app\n"
        "celery_app.loader.import_default_modules()\n"
        "from celery.signals import worker_ready\n"
        "names = [getattr(r[1]() if callable(r[1]) else r[1], '__module__', '') "
        "for r in worker_ready.receivers]\n"
        "assert 'tasks.engine_registry_boot' in names, names\n"
    )
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code],
        cwd=Path(__file__).resolve().parents[4],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]


# --------------------------------------------------------------------------
# Handing a killed container's files to the worker
# --------------------------------------------------------------------------


class _Platform:
    reset_ownership = True

    def __init__(self, exit_code: int | None = 0, error: Exception | None = None) -> None:
        self.specs: list[Any] = []
        self._exit_code, self._error = exit_code, error

    def run(self, spec: Any, _on_line: Any, _cancelled: Any) -> Any:
        self.specs.append(spec)
        if self._error is not None:
            raise self._error
        return ContainerOutcome(started=True, exit_code=self._exit_code)


def test_the_container_that_hands_files_over_gets_one_folder_and_no_network(
    scan_dir: Path,
) -> None:
    (scan_dir / "bomlens").mkdir()
    platform, scan_id = _Platform(), uuid.UUID(scan_dir.name).hex
    assert engine.take_ownership(scan_dir, scan_id, platform) is True
    (spec,) = platform.specs
    assert (spec.entrypoint, spec.args[0]) == (("sh",), "-c")
    assert [(m.volume, m.subpath, m.target) for m in spec.mounts] == [
        ("workspace", f"{scan_dir.name}/bomlens", "/w/engine")
    ]
    assert spec.network == "none" and spec.read_only_root and spec.env == {}
    # The reaper and a second reclaim tell by these whose container it is.
    assert spec.labels["app.kubernetes.io/part-of"] == "bomlens-engine"
    assert scan_id in spec.labels.values()
    # The real backend takes it as it is.
    argv, _ = DockerBackend(engine.build_policy(deep_license=False, include_non_shipped=False)[1])\
        .create_argv(spec)
    assert argv[argv.index("--network") + 1] == "none"


def test_what_is_handed_over_can_be_written_by_its_owner_and_no_link_is_followed(
    scan_dir: Path, tmp_path: Path
) -> None:
    module = _go_module_cache(scan_dir)
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o500)
    (scan_dir / "bomlens" / "link").symlink_to(outside)
    platform = _Platform()
    assert engine.take_ownership(scan_dir, "a", platform) is True
    script = platform.specs[0].args[1]
    owner = f"{os.getuid()}:{os.getgid()}"
    assert f"chown -R -h {owner} /w/engine" in script
    # Run here, where the files are the test's own already.
    here = script.replace("/w/engine", str(scan_dir / "bomlens"))
    subprocess.run(["sh", "-c", here], check=True)
    assert {stat.S_IMODE(p.stat().st_mode) & 0o700 for p in (module, module / "buggy")} == {0o700}
    assert stat.S_IMODE(outside.stat().st_mode) == 0o500


def test_two_containers_for_one_scan_do_not_share_a_name(scan_dir: Path) -> None:
    # A start that fails removes the container that has the name.
    (scan_dir / "bomlens").mkdir()
    platform = _Platform()
    for _ in range(2):
        engine.take_ownership(scan_dir, "a", platform)
    assert len({spec.name for spec in platform.specs}) == 2


def test_a_failed_hand_over_says_so(scan_dir: Path) -> None:
    (scan_dir / "bomlens").mkdir()
    assert engine.take_ownership(scan_dir, "a", _Platform(exit_code=1)) is False
    assert engine.take_ownership(scan_dir, "a", _Platform(exit_code=None)) is False
    with pytest.raises(BomLensEngineError, match="still running"):
        stuck = _Platform(error=ContainerStillRunning("still running"))
        engine.take_ownership(scan_dir, "a", stuck)


def test_no_container_is_started_where_there_is_nothing_to_hand_over(
    scan_dir: Path, tmp_path: Path
) -> None:
    platform = _Platform()
    assert engine.take_ownership(scan_dir, "a", platform) is False
    (tmp_path / "elsewhere").mkdir()
    (scan_dir / "bomlens").symlink_to(tmp_path / "elsewhere")
    assert engine.take_ownership(scan_dir, "a", platform) is False
    (scan_dir / "bomlens").unlink()
    (scan_dir / "bomlens").mkdir()
    platform.reset_ownership = False
    assert engine.take_ownership(scan_dir, "a", platform) is False
    assert platform.specs == []


def test_a_folder_outside_the_workspace_is_refused(tmp_path: Path) -> None:
    (tmp_path / "other" / "bomlens").mkdir(parents=True)
    platform = _Platform()
    with pytest.raises(BomLensEngineError, match="workspace"):
        engine.take_ownership(tmp_path / "other", "a", platform)
    assert platform.specs == []
