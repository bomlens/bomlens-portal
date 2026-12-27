# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Read a database URL from the environment.

SQLAlchemy and the drivers quote a URL they cannot use, or pieces of it. So it
is checked here first, and the error names the variable and nothing else.
"""

from __future__ import annotations

import os
import re
from typing import Any

from sqlalchemy.engine import URL, make_url

_SCHEMES = frozenset({"postgresql", "postgresql+asyncpg", "postgresql+psycopg2"})

#: Options of libpq and asyncpg whose value may hold an "@": a name, a path or
#: a password.
_OPTIONS_WITH_TEXT = frozenset(
    {
        "application_name",
        "dbname",
        "database",
        "fallback_application_name",
        "host",
        "krbsrvname",
        "options",
        "passfile",
        "password",
        "service",
        "sslcert",
        "sslcrl",
        "sslcrldir",
        "sslkey",
        "sslpassword",
        "sslrootcert",
        "user",
    }
)


class DatabaseUrlError(ValueError):
    """The variable holds no usable URL. The text never contains its value."""

    def __init__(self, name: str) -> None:
        super().__init__(
            f"{name} is not a valid PostgreSQL URL "
            "(postgresql+asyncpg://user:password@host:port/database). "
            "Percent-encode the special characters in its password."
        )


def _unquoted(value: str) -> str:
    """``value`` without blanks and one pair of quotes around it, which a line
    copied out of ``.env`` still has and docker-compose drops."""
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1].strip()
    return value


def _written_options(url: str) -> str:
    """The text after the "?" that starts the options, split as SQLAlchemy does:
    a user name ends at the first ":" or "/", a password at the first "@"."""
    rest = url.partition("://")[2]
    user = re.split("[:/]", rest, maxsplit=1)[0]
    if rest[len(user) :].startswith(":") and "@" in rest[len(user) :]:
        rest = rest[len(user) :].partition("@")[2]
    elif "@" in user:
        rest = rest[user.rindex("@") + 1 :]
    return rest.partition("?")[2]


def _misread(written: str, url: URL) -> bool:
    """Whether an "@" the password should have encoded ended it early, so that
    its rest was read as the host, the database or an option. A user name, a
    database and an option can hold an "@" of their own."""
    if "@" in (url.host or "") or "/" in (url.database or "").partition("@")[2]:
        return True
    options = url.normalized_query
    # Text without a "=" is no option and is dropped.
    if "@" in _written_options(written) and not any(
        "@" in text for key, values in options.items() for text in (key, *values)
    ):
        return True
    return any(
        "@" in key or (key not in _OPTIONS_WITH_TEXT and any("@" in v for v in values))
        for key, values in options.items()
    )


def connect_arguments(url: str) -> dict[str, Any] | None:
    """What SQLAlchemy hands psycopg2 for ``url``, or None if it cannot be used.

    psycopg2 whatever the URL names, as the migration, the worker and the
    commands of a backup connect through libpq. It takes more forms than
    asyncpg, such as several hosts of which some have no port.
    """
    try:
        parsed = make_url(url)
        if parsed.drivername not in _SCHEMES or _misread(url, parsed):
            return None
        parsed = parsed.set(drivername="postgresql")
        return dict(parsed.get_dialect()().create_connect_args(parsed)[1])
    except Exception:  # noqa: BLE001 - its text quotes the URL
        return None


def database_url_from(name: str) -> str:
    """The URL in the variable ``name``, or ``""`` when it is not set."""
    url = _unquoted(os.getenv(name, ""))
    # Raised here and not in the ``except`` above, so that no error holding the
    # URL is chained to this one.
    if url and connect_arguments(url) is None:
        raise DatabaseUrlError(name)
    return url


__all__ = ["DatabaseUrlError", "connect_arguments", "database_url_from"]
