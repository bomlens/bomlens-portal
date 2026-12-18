"""``refresh_pair`` with an empty id list issues nothing (stage 3, unit 3-01).

An empty list must never widen to the whole pair: the guard runs before any
statement is built, so a session that refuses every call is never touched.
"""

from __future__ import annotations

import uuid
from datetime import date
from unittest.mock import MagicMock

from services.security_finding_sla import refresh_pair


def test_an_empty_id_list_touches_no_row() -> None:
    session = MagicMock()
    session.execute.side_effect = AssertionError("refresh_pair ran a statement")

    changes = refresh_pair(
        session,
        uuid.uuid4(),
        "sca",
        today=date(2026, 12, 18),
        finding_ids=[],
    )

    assert changes == []
    assert session.mock_calls == []
