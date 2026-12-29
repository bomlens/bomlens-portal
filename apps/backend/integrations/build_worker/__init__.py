# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Build preparation, cdxgen and govulncheck in a container of their own.

Those tools run code that belongs to the scanned project. ``worker-build`` is
the container they run in: it is given one scan's source and nothing else (no
settings of the portal, no database, broker or Docker access), and it is
emptied after every job.

* :mod:`.protocol` - what the two sides say to each other, and its limits
* :mod:`.archive` - the source going out
* :mod:`.client` - the scan worker's side
* :mod:`.server` - process 1 of ``worker-build``
* :mod:`.job` - the child process that starts the tools
"""
