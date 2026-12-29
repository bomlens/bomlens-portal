# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Print the value of ``WORKER_BUILD_PUBLIC_KEY`` for this ``SECRET_KEY``.

    docker-compose exec -T worker-scan python -m integrations.build_worker.public_key

It is a public key: worker-build checks requests with it and can sign none.
"""

from __future__ import annotations

from core.config import secret_key
from integrations.build_worker import protocol

if __name__ == "__main__":
    print(protocol.public_key_text(protocol.signing_key(secret_key())))
