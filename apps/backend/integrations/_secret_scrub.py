# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Shared credential-shaped secret scrubber for subprocess output.

Originally added to ``tasks/_progress.py`` (P2 #8c follow-up, security review
MEDIUM on the scan-log-verbosity widening) to keep private-registry and
bearer-token credentials out of the live/durable ``scan.log`` stream. It moved
here, a leaf module under ``integrations/`` alongside ``_subprocess_env.py``
and ``_line_streamer.py``, because ``integrations/cdxgen.py`` needs the same
redaction on its ``CdxgenFailed`` exception message: cdxgen's stderr is not
line-streamed the way `publish_log` output is, so a private-registry
credential embedded in a failed pip/npm/Maven resolution (e.g. a
``PIP_CONFIG_FILE``-pointed ``index-url = https://user:pass@host/simple``)
survives into ``CdxgenFailed`` and, from there, into ``scan.error_message``,
an API-exposed field any team member can read (security review HIGH,
private-registry-auth-mount PR).

``tasks/`` is allowed to import ``integrations/`` (the pipeline orchestrates
leaf adapters); the reverse is a layering violation, so the scrubber lives in
the leaf package and ``tasks._progress`` re-exports it for its existing
publish-path call site and test suite.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

import structlog

log = structlog.get_logger("integrations._secret_scrub")

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------
#
# Conservative on purpose: we would rather false-positive a few innocuous
# tokens than miss a credential. Every pattern is line-bounded (``\S+`` /
# no ``re.MULTILINE``) so a pathological single-line input cannot make a
# pattern's match span runaway across the whole payload.

#: Key words whose value is a credential. Unanchored on purpose, so
#: ``AWS_SECRET_ACCESS_KEY`` matches via ``secret`` and ``GITHUB_TOKEN`` via
#: ``token``; over-redaction is the accepted cost.
_CREDENTIAL_KEYS = r"(?:password|passwd|passphrase|secret|credential|access[_-]?key|token)\w*"

#: Between a key and its value: ``=`` or ``:`` with optional spaces, and an
#: optional closing quote on the key, so ``KEY=v``, ``KEY: v`` and the JSON
#: ``"KEY": "v"`` all match. The quote may be escaped, as in JSON quoted
#: inside a string (``{\\"KEY\\":\\"v\\"}``).
_ASSIGN = r"(?:\\?[\"'])?\s*[:=]\s*"


def _key_patterns(key: str) -> tuple[tuple[re.Pattern[str], str], ...]:
    """Patterns that redact the value assigned to ``key``.

    A quoted value is redacted up to its closing quote, which is kept, so a
    JSON or DSL line keeps its shape (``"password": "***"``). A quoted value
    may also follow the key after plain whitespace, as in a Gradle
    ``credentials { password "..." }`` block; an unquoted value only after
    ``=`` or ``:``, because ``password reset failed`` is prose, not an
    assignment. An unquoted value runs to the next whitespace, as before.
    """
    return (
        # An escaped quoted value (JSON inside a string): up to the escaped
        # closing quote, which is kept.
        (
            re.compile(rf"(?i)({key}{_ASSIGN})(\\[\"'])[^\"'\n\\]*\2"),
            r"\1\2***\2",
        ),
        (
            re.compile(rf"(?i)({key}(?:{_ASSIGN}|\s+))([\"'])[^\"'\n]*\2"),
            r"\1\2***\2",
        ),
        # Not over a quote, nor over an escaped value the first pattern hid.
        (re.compile(rf"(?i)({key}{_ASSIGN})(?![\"']|\\[\"']\*\*\*\\[\"'])\S+"), r"\1***"),
    )


#: Maven could not parse a ``settings.xml``. Its message quotes the file: the
#: text before the error, and names it took from that text (``entity named
#: 'x'``, ``end tag name </x>``, ``duplicated attributes x and y``). A typo in
#: the tag or a stray ``&`` or ``<`` puts any part of a value in any of them, so
#: the message is hidden whole, whatever it says. The file and the line and
#: column stay. Everything after the header on the line counts as message.
_SETTINGS_ERROR = re.compile(r"(Non-parseable (?:settings|toolchains))([^\r\n]*)")
_SETTINGS_ERROR_FILE = re.compile(r" /[^:\r\n]*: ")
_SETTINGS_ERROR_PLACE = re.compile(r"  @ /[^:\r\n]*, line \d+, column \d+\s*$")
#: The end of the same line for a ``toolchains.xml``, which names no file there.
_TOOLCHAINS_ERROR_PLACE = re.compile(r"  @ line \d{1,9}, column \d{1,9}\s*$")


def _hide_settings_error(match: re.Match[str]) -> str:
    message = match.group(2)
    if not message.strip(" :"):
        return match.group(0)
    file = _SETTINGS_ERROR_FILE.match(message)
    start = file.group(0) if file else ": "
    # The place repeats the file, so a value that looks like one is not kept.
    place = f"  @ {start.strip(' :')}, line "
    at = message.rfind(place) if file else -1
    end = message[at:] if at >= 0 and _SETTINGS_ERROR_PLACE.fullmatch(message[at:]) else ""
    if match.group(1).endswith("toolchains") and file:
        place_only = _TOOLCHAINS_ERROR_PLACE.search(message)
        end = place_only.group(0) if place_only else ""
    return f"{match.group(1)}{start}***{end}"


#: The same parsers' errors where no header says which file it was: a stack
#: trace, and what Maven prints under ``-X`` for a ``settings-security.xml`` it
#: cannot read. The message is hidden, the exception names stay. A broken POM
#: loses nothing: Maven prints its message on the ``Non-parseable POM`` line,
#: which is left alone.
_PARSER_EXCEPTION = re.compile(
    r"\b((?:XmlPullParser|XmlReader|XMLStream|Wstx\w{1,40})Exception:"
    r"(?:[ \t]+[\w.$]{1,200}(?:Exception|Error):)*)[ \t]+[^\s][^\r\n]*"
)
#: The JDK's parser writes to standard error by itself. A POM is named there.
_JDK_PARSER_ERROR = re.compile(
    r"(\[Fatal Error\] (?![^\s:]{0,400}(?:pom\.xml|\.pom):)[^\s:]{0,400}:\d+:\d+: )[^\r\n]+"
)
#: Text where Maven expects a tag, such as a password whose own tag was
#: forgotten. It is a warning, with no header but a POM's.
_XML_STRAY_TEXT = re.compile(
    r"(?<!: )(\bexpected START_TAG or END_TAG not TEXT \(position: TEXT seen )"
    r"[^\r\n]*?(?= @\d+:\d+\)|[\r\n]|$)"
)

#: The excerpt in a warning about an element or attribute Maven does not know:
#: whatever stands before it, such as a comment with an old value.
_XML_UNKNOWN_NAME = re.compile(
    r"(?<!: )(\bUn(?:recognised tag: '|known attribute ')[^\r\n]{0,400}?"
    r"\(position: [A-Z_]{1,40} seen )[^\r\n]*?(?= @\d+:\d+\)|[\r\n]|$)"
)

#: The rules below are for the same text without that header.
#:
#: Where a value inside an XML element ends when the text is not well-formed:
#: at the element's own closing tag, at the ``... @<line>:<column>`` that ends
#: the excerpt in an XML parser's error, or at the end of the line.
_XML_POSITION = r"\.\.\. @\d+:\d+"

#: ``<password>``, ``<passwd>``, ``<passphrase>`` and ``<privateKey>``, as in a
#: Maven ``settings.xml``. The value may hold a ``<`` and need not be closed. A tag
#: followed by a space is a placeholder in a sentence (``login <password> to
#: continue``) unless something ends the value further on. The look-ahead is
#: bounded so a line of many such tags stays cheap.
_XML_ELEMENT = re.compile(
    r"(?i)(<(?:[\w.\-]+:)?(password|passwd|passphrase|privateKey)(?:\s[^<>\r\n]*)?(?<!/)>)"
    rf"(?=\S|[^\r\n]{{0,400}}?(?:</(?:[\w.\-]+:)?\2\s*>|{_XML_POSITION}))"
    rf"[^\r\n]*?(?=</(?:[\w.\-]+:)?\2\s*>|{_XML_POSITION}|[\r\n]|$)"
)

#: The excerpt in an XML parser's error is cut to its last 65 characters, so
#: with a long value it starts inside the value and the tag is gone
#: (``seen ...ab3D&<... @6:103``). One that does not start at a tag is hidden
#: whole; the position stays.
_XML_CUT_EXCERPT = re.compile(rf"(\bseen \.\.\.)(?!<)[^\r\n]{{1,400}}?(?={_XML_POSITION})")

#: A value with ``</`` in it is read as a closing tag, and the parser names it:
#: ``end tag name </cd9> must match start tag name <password>``.
_XML_MISREAD_TAG = re.compile(
    r"(?i)(\bend tag name </)[^\s>]{1,400}"
    r"(?=> must match start tag name <(?:[\w.\-]+:)?(?:password|passwd|passphrase|privateKey)>)"
)

#: The value in an attribute: ``<password value="x"/>``, and NuGet's
#: ``<add key="ClearTextPassword" value="x"/>`` with the two in either order.
_XML_VALUE_ATTRIBUTE = re.compile(
    r"(?i)(<(?:[\w.\-]+:)?(?:password|passwd|passphrase|privateKey)\s[^<>\r\n]{0,400}?"
    r"\bvalue\s*=\s*)([\"'])(?:(?!\2)[^\r\n])*\2"
)
_XML_ADD_KEY_VALUE = re.compile(
    r"(?i)(<add\s[^<>\r\n]{0,400}?\bkey\s*=\s*[\"'][^\"'\r\n]{0,200}?password[^\"'\r\n]{0,200}[\"']"
    r"[^<>\r\n]{0,400}?\bvalue\s*=\s*)([\"'])(?:(?!\2)[^\r\n])*\2"
)
_XML_ADD_VALUE_KEY = re.compile(
    r"(?i)(<add\s[^<>\r\n]{0,400}?\bvalue\s*=\s*)([\"'])(?:(?!\2)[^\r\n]){0,2000}\2"
    r"(?=[^<>\r\n]{0,400}?\bkey\s*=\s*[\"'][^\"'\r\n]{0,200}?password)"
)

_SECRET_PATTERNS_URL = re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://)[^/\s@]+@(?!sha\d+:)")

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (_XML_CUT_EXCERPT, r"\1***"),
    (_XML_MISREAD_TAG, r"\1***"),
    (_XML_ELEMENT, r"\1***"),
    (_XML_VALUE_ATTRIBUTE, r"\1\2***\2"),
    (_XML_ADD_KEY_VALUE, r"\1\2***\2"),
    (_XML_ADD_VALUE_KEY, r"\1\2***\2"),
    # HTTP Authorization schemes Bearer would miss. Verbose Trivy / cdxgen
    # registry round-trips (``--debug``, ``CDXGEN_DEBUG_MODE=debug``) emit
    # ``Authorization: Basic <b64(user:pass)>`` and ``Authorization: token
    # <ghp_...>``, neither of which is a Bearer token. We redact the
    # credential value only (keeping the scheme keyword visible for
    # debuggability), so a line carrying a second credential after it still
    # gets matched by the later patterns.
    (re.compile(r"(?i)(Authorization\s*:\s*Basic\s+)\S+"), r"\1***"),
    (re.compile(r"(?i)(Authorization\s*:\s*token\s+)\S+"), r"\1***"),
    # HTTP Bearer tokens anywhere (incl. ``Authorization: Bearer <tok>``),
    # RFC 6750 syntax (token charset).
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-+/=]+"), r"\1***"),
    # Registry / VCS / cloud auth headers Trivy + cdxgen emit in debug mode:
    # ``X-Registry-Auth`` (Docker), ``PRIVATE-TOKEN`` (GitLab), ``X-Amz-Security-Token``
    # (AWS ECR), ``X-Auth-Token`` (generic). Line-bounded ``\S+`` value.
    (
        re.compile(
            r"(?i)((?:x-registry-auth|private-token|x-amz-security-token|x-auth-token)\s*[:=]\s*)\S+"
        ),
        r"\1***",
    ),
    # Set-Cookie / Cookie, session material. Redact to end-of-line so a
    # multi-attribute cookie (``session=abc; Path=/``) is fully covered.
    (re.compile(r"(?i)((?:set-)?cookie\s*:\s*)\S.*$"), r"\1***"),
    # npm-style auth tokens: ``npm_config__authToken=``, ``_authToken:``,
    # ``_auth =``. The trailing ``\S+`` is line-bounded (no re.MULTILINE) so
    # it cannot run away across lines.
    *_key_patterns(r"_auth(?:Token)?"),
    # A Docker config file's ``"auth": "<base64 user:password>"``. Only the
    # exact key in quotes, so ``author`` or ``authors`` is left alone.
    (
        re.compile(r"(?i)([\"']auth[\"']\s*:\s*)([\"'])[^\"'\n]*\2"),
        r"\1\2***\2",
    ),
    # Generic ``password`` / ``secret`` / ``credential`` / ``access[_-]key`` /
    # ``token`` assignments that resolved config / env dumps surface in
    # verbose mode (e.g. ``npm_config__password=``, ``GITHUB_TOKEN=ghp_...``,
    # ``AWS_SECRET_ACCESS_KEY=...``), JSON (``{"password": "..."}``) and build
    # DSLs (``password "..."``). See :data:`_CREDENTIAL_KEYS`.
    *_key_patterns(_CREDENTIAL_KEYS),
    # The same keys as a command option followed by its value, on a command
    # line (``--password x``) or in a printed argument list
    # (``'--password', 'x'``). ``--password=x`` is an assignment, above. A
    # quoted value goes first and up to its closing quote: it can hold spaces.
    (
        re.compile(
            rf"(?i)((?<![\w-])--[\w-]{{0,40}}?(?:{_CREDENTIAL_KEYS}|api-?key)[\w-]{{0,40}}"
            r"(?:[\"'],\s*|\s+))([\"'])(?:(?!\2)[^\n])*\2"
        ),
        r"\1\2***\2",
    ),
    (
        re.compile(
            rf"(?i)((?<![\w-])--[\w-]{{0,40}}?(?:{_CREDENTIAL_KEYS}|api-?key)[\w-]{{0,40}}"
            r"(?:[\"'],)?\s+[\"']?)[^\s\"']+"
        ),
        r"\1***",
    ),
    # URLs with userinfo: ``scheme://user:pass@host`` and the token-only
    # ``scheme://<token>@host`` (a GitHub or GitLab token in a clone URL) ->
    # ``scheme://***@host``. The userinfo charset excludes ``/`` ``\s`` ``@``
    # so pathological inputs like ``://user:pass@@@host`` match the first
    # ``user:pass@`` only (the trailing ``@@host`` becomes opaque path, not a
    # userinfo passthrough). An image digest (``docker://alpine@sha256:...``)
    # is not userinfo and is left alone. This covers a failed ``pip`` /
    # ``npm`` / ``mvn`` resolution against a private-registry URL echoed in
    # stderr.
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://)[^/\s@]+@(?!sha\d+:)"), r"\1***@"),
    # The same userinfo with no scheme, as a proxy is often written
    # (``user:pw@10.0.0.1:3128``): a word that starts a token (after a space,
    # ``=``, a quote or a parenthesis), a colon, and an ``@`` before a host.
    # An image reference with a digest (``alpine:3.19@sha256:...``) is not one.
    (
        re.compile(r"(?:(?<=[\s=\"'(])|^)[^\s/@:=\"'(]+:[^\s/@]+@(?!sha\d+:)(?=[A-Za-z0-9\[])"),
        "***@",
    ),
    # Generic API key headers: ``X-API-Key:``, ``api-key=``, ``api_key:``
    *_key_patterns(r"x-api-key"),
    *_key_patterns(r"api[_-]?key"),
    # Tokens recognisable by their own prefix, with no key next to them:
    # GitHub (classic ``ghp_``/``gho_``/``ghu_``/``ghs_``/``ghr_`` and
    # fine-grained ``github_pat_``), GitLab (``glpat-``), Slack (``xoxb-``,
    # ``xoxp-``, ``xoxa-``, ``xoxs-``), npm (``npm_`` and 36 characters) and
    # AWS access key ids (``AKIA`` and 16 characters), and the portal's own API
    # keys (``tos_<prefix>_<secret>``). The prefix is kept so
    # the kind of credential stays visible; minimum lengths keep ordinary
    # words such as ``npm_config_...`` out.
    (
        re.compile(r"\b(gh[pousr]_|github_pat_|glpat-|xox[bpas]-|tos_)[A-Za-z0-9_\-]{16,}"),
        r"\1***",
    ),
    (re.compile(r"\b(npm_)[A-Za-z0-9]{36}\b"), r"\1***"),
    (re.compile(r"\b(AKIA)[0-9A-Z]{16}\b"), r"\1***"),
)


#: A URL with userinfo, as :data:`_SECRET_PATTERNS` matches it, for the
#: decoded copy of a percent-encoded token.
_DECODED_USERINFO = re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s@]+@(?!sha\d+:)")


def _scrub_encoded_tokens(line: str) -> str:
    """Hide a percent-encoded URL with credentials (``https%3A%2F%2Fu%3Ap%40h``).

    Each whitespace-separated token with a ``%`` in it is decoded; when the
    decoded copy holds a URL with userinfo, the token is replaced by that
    copy with the userinfo hidden. A token that decodes to nothing of the
    kind is left as it was.
    """
    parts = re.split(r"(\s+)", line)
    for index, part in enumerate(parts):
        if "%" not in part:
            continue
        decoded = unquote(part)
        if decoded != part and _DECODED_USERINFO.search(decoded):
            parts[index] = _SECRET_PATTERNS_URL.sub(r"\1***@", decoded)
    return "".join(parts)


def scrub_secrets(line: str) -> str:
    """Best-effort credential redaction on a line of subprocess output.

    Callers that may receive an unbounded / pathological string (a hostile or
    runaway subprocess) MUST truncate before calling this: the patterns are
    line-bounded but not length-bounded, so an oversized input should never
    reach the regex engine untruncated.

    Fails CLOSED + observable: if any pattern raises (a future regression or
    a pathological input that trips the engine), we drop the line to a hard
    sentinel and emit a distinct ``secret_scrub_failed`` event (no line
    content) so a redaction regression is alertable instead of silently
    leaking the un-scrubbed line downstream (security review, low severity).
    """
    try:
        line = _SETTINGS_ERROR.sub(_hide_settings_error, line)
        line = _PARSER_EXCEPTION.sub(r"\1 ***", line)
        line = _JDK_PARSER_ERROR.sub(r"\1***", line)
        line = _XML_STRAY_TEXT.sub(r"\1***", line)
        line = _XML_UNKNOWN_NAME.sub(r"\1***", line)
        for pattern, replacement in _SECRET_PATTERNS:
            line = pattern.sub(replacement, line)
        if "%" in line:
            line = _scrub_encoded_tokens(line)
        return line
    except Exception as exc:  # noqa: BLE001 - fail closed, never leak the raw line
        log.warning("secret_scrub_failed", error=str(exc))
        return "***(redaction failed)***"


#: How much of a tool's error output is read for a message.
_OUTPUT_WINDOW_CHARS = 64 * 1024


def _scrub_lines(text: str) -> str:
    return "\n".join(scrub_secrets(line) for line in text.split("\n"))


def scrubbed_head(text: str, limit: int) -> str:
    """The first ``limit`` characters of a tool's output, redacted.

    Redacted before it is cut: a credential that the cut leaves in half no
    longer has the shape a rule knows.
    """
    return _scrub_lines(text[: _OUTPUT_WINDOW_CHARS + limit])[:limit]


def scrubbed_tail(text: str, limit: int) -> str:
    """The last ``limit`` characters of a tool's output, redacted before the cut."""
    window = text[-(_OUTPUT_WINDOW_CHARS + limit) :]
    if len(window) < len(text):
        # The first line has lost its start.
        window = window.partition("\n")[2]
    return _scrub_lines(window)[-limit:]


__all__ = ["scrub_secrets", "scrubbed_head", "scrubbed_tail"]
