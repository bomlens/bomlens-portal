# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the compose and the Kubernetes registry checks share: the scanned
projects, the settings files, and the search for a password.

Standard library only; both the runner and the engine worker's pod import it.
"""

from __future__ import annotations

import base64
import gzip
import io
import tarfile
import urllib.parse
import zipfile
import zlib
from collections.abc import Iterator
from pathlib import Path

GROUP, VERSION = "com.example.corp", "1.0.0"
DIRECT, TRANSITIVE = "corp-lib", "corp-base"
#: The repository's name in the projects, the settings and gradle.properties.
REPOSITORY = "corp"

_JAVA = "package dev.example;\n\npublic class App {}\n"


def maven_project(folder: Path, url: str) -> None:
    """A project whose one dependency is in the repository that asks for a login."""
    _write(folder / "src/main/java/dev/example/App.java", _JAVA)
    _write(
        folder / "pom.xml",
        f"""<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>dev.example</groupId>
  <artifactId>registry-maven</artifactId>
  <version>1.0.0</version>
  <repositories>
    <repository><id>{REPOSITORY}</id><url>{url}</url></repository>
  </repositories>
  <dependencies>
    <dependency>
      <groupId>{GROUP}</groupId>
      <artifactId>{DIRECT}</artifactId>
      <version>{VERSION}</version>
    </dependency>
  </dependencies>
</project>
""",
    )


def gradle_project(folder: Path, url: str) -> None:
    _write(folder / "src/main/java/dev/example/App.java", _JAVA)
    _write(folder / "settings.gradle", "rootProject.name = 'registry-gradle'\n")
    _write(
        folder / "build.gradle",
        f"""plugins {{
    id 'java'
}}

repositories {{
    maven {{
        name = '{REPOSITORY}'
        url = '{url}'
        allowInsecureProtocol = true
        credentials(PasswordCredentials)
    }}
}}

dependencies {{
    implementation '{GROUP}:{DIRECT}:{VERSION}'
}}
""",
    )


PROJECTS = {"maven": maven_project, "gradle": gradle_project}


def settings_files(folder: Path, url: str, user: str, password: str | None) -> None:
    """``settings.xml`` and ``gradle.properties``; without a password, the same
    files with the login left out, so that it is all that differs.

    The mirror names the one repository: Maven refuses a plain http address
    unless a mirror sends it there, and everything else stays on Central.
    """
    server = (
        f"<servers><server><id>{REPOSITORY}</id><username>{user}</username>"
        f"<password>{password}</password></server></servers>"
        if password
        else ""
    )
    _write(
        folder / "settings.xml",
        f"<settings><mirrors><mirror><id>{REPOSITORY}</id><mirrorOf>{REPOSITORY}</mirrorOf>"
        f"<url>{url}</url></mirror></mirrors>{server}</settings>\n",
    )
    login = f"{REPOSITORY}Username={user}\n{REPOSITORY}Password={password}\n" if password else ""
    _write(folder / "gradle.properties", f"org.gradle.daemon=false\n{login}")


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def internal_components(document: dict) -> set[str]:
    """Names of the internal libraries a CycloneDX document lists.

    By PURL: the portal's export writes no ``group``.
    """
    prefix = f"pkg:maven/{GROUP}/"
    purls = [c.get("purl") or "" for c in document.get("components") or []]
    return {p[len(prefix) :].split("@")[0].split("?")[0] for p in purls if p.startswith(prefix)}


# -- the search --------------------------------------------------------------


def forms(user: str, password: str) -> dict[str, bytes]:
    """The password as it could be written down, by the form's name.

    Base64 depends on where in the encoded text the password starts, so there is
    one form for each of the three positions, without the characters its
    neighbours decide. Encoded text is often printed in lines, with a line end
    or a log's time stamp in the middle of the password. One of its halves is
    then still whole, so each is a form too.
    """
    secret = password.encode()
    found = {"plain": secret, "url": urllib.parse.quote(password, safe="").encode()}
    for shift in range(3):
        encoded = base64.b64encode(b"\0" * shift + secret)
        start = -(-shift * 8 // 6)
        end = (shift + len(secret)) * 8 // 6
        found[f"base64+{shift}"] = encoded[start:end]
        found[f"base64url+{shift}"] = (
            encoded[start:end].replace(b"+", b"-").replace(b"/", b"_")
        )
    found["login"] = base64.b64encode(f"{user}:{password}".encode()).rstrip(b"=")[:-1]
    # A bytea column in a database dump.
    found["hex"] = secret.hex().encode()
    # A half of something shorter would match by chance.
    for form, text in list(found.items()):
        if form not in ("plain", "url") and len(text) >= 32:
            found[f"{form}, first half"] = text[: len(text) // 2]
            found[f"{form}, last half"] = text[-(len(text) // 2) :]
    return found


def find(data: bytes, needles: dict[str, bytes], where: str = "", depth: int = 4) -> Iterator[str]:
    """``place (form)`` for every form in ``data``, also inside archives."""
    for form, needle in needles.items():
        if needle in data:
            yield f"{where} ({form})"
    if depth == 0:
        return
    for name, inner in _members(data):
        yield from find(inner, needles, f"{where}!{name}", depth - 1)


def _members(data: bytes) -> Iterator[tuple[str, bytes]]:
    try:
        if data[:2] == b"\x1f\x8b":
            yield "gunzip", gzip.decompress(data)
        elif data[:4] == b"PK\x03\x04":
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for info in archive.infolist():
                    if not info.is_dir():
                        yield info.filename, archive.read(info)
        elif data[257:262] == b"ustar":
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                for member in archive:
                    content = archive.extractfile(member) if member.isfile() else None
                    if content is not None:
                        yield member.name, content.read()
    except (OSError, EOFError, zlib.error, zipfile.BadZipFile, tarfile.TarError, RuntimeError):
        # Not the archive its first bytes say; its bytes were searched as they are.
        return
