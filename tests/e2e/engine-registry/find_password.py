# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Search files for the run's password in every form of ``registry_case.forms``.

``find_password.py <text every file set must hold> <file>...``; the login comes
from ``REGISTRY_USER`` and ``REGISTRY_PASSWORD``. Exit code 1 when it is found, or
when the text that shows the capture worked is not.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import registry_case as case


def main() -> int:
    needles = case.forms(os.environ["REGISTRY_USER"], os.environ["REGISTRY_PASSWORD"])
    files = {name: Path(name).read_bytes() for name in sys.argv[2:]}
    if not any(sys.argv[1].encode() in data for data in files.values()):
        print(f"::error::the capture holds no {sys.argv[1]!r}; it shows nothing")
        return 1
    hits = [hit for name, data in files.items() for hit in case.find(data, needles, name)]
    for hit in hits:
        print("::error::password found in", hit)
    print(f"{len(files)} file(s), {sum(map(len, files.values()))} bytes, {len(hits)} hit(s)")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
