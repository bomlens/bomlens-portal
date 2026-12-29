# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Whether this pod connects to each address: ``check_reach.py yes|no <host:port>...``

The ``inprocess-kind`` job of ``engine-kind.yml`` runs it in worker-scan, which
must reach the datastores, and in worker-build, which must not. A name that does
not resolve is a failure either way: it would look like a blocked address.
"""

from __future__ import annotations

import socket
import sys


def main(expected: str, targets: list[str]) -> int:
    failed = False
    for target in targets:
        host, _, port = target.rpartition(":")
        address = socket.gethostbyname(host)
        try:
            socket.create_connection((address, int(port)), timeout=8).close()
            reached = "yes"
        except OSError:
            reached = "no"
        failed = failed or reached != expected
        print(f"{'ok  ' if reached == expected else 'FAIL'} {target} reached: {reached}")
    return int(failed or not targets)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2:]))
