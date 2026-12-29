# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""PostgreSQL's five-character code of an error, for a log line.

The message of a database error can carry a host, a role or a row. The code
says which error it was and cannot carry anything else, as long as its form is
checked.
"""

from __future__ import annotations

import re
from typing import Final

_FORM: Final = re.compile(r"[0-9A-Z]{5}")


def sqlstate_of(exc: BaseException) -> str | None:
    """The code of ``exc``, or of the driver's error that SQLAlchemy wrapped."""
    for error in (exc, getattr(exc, "orig", None)):
        code = getattr(error, "sqlstate", None)
        if isinstance(code, str) and _FORM.fullmatch(code):
            return code
    return None
