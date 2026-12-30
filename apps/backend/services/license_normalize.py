# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
License-name normalization — Phase E (P2-7 catalog expansion).

Ports BomLens ``docker/lib/spdx-normalize.jq`` to Python and extends it with the
Phase E catalog aliases. Maps a free-text license *name* to a canonical SPDX id
for the well-known aliases scanners emit when a component declares its license by
name rather than by SPDX id — the cdxgen ``{"license": {"name": "..."}}`` shape.

Why this exists
---------------
``tasks/scan_source._extract_spdx_ids`` skips ``name``-only license entries: a
free-text name is not a valid ``licenses.spdx_id`` and persisting it verbatim
would pollute the license filter / distribution card with a dozen spellings of
the same license. But skipping also means a component whose SBOM carries only
``"Apache License, Version 2.0"`` (no ``id``) classifies as *unknown*. This
module recovers the common cases: a recognized alias is mapped to its SPDX id
(which then classifies through ``_LICENSE_CATEGORY_DEFAULTS``); an unrecognized
name returns ``None`` and the caller keeps its skip behaviour — we never guess a
single id for a name we do not confidently recognize. This mirrors the jq's
"return the string unchanged" safety valve: a wrong-but-confident rewrite (e.g.
mapping an unfamiliar name onto a specific SPDX id) is worse than ``unknown``.

Compound expressions (``X OR Y`` / ``X AND Y``) are deliberately NOT collapsed
to one id — the check sits *after* the "or later" copyleft rules so that a real
"or later" grant is not mistaken for a disjunction, exactly as the jq orders it.

Lists
-----
A name can hold several licenses ("GPL-2.0-only, Apache-2.0", "LGPL/MIT").
:func:`read_license_names` returns each of them. Whether all apply or one can
be chosen is not said, so the caller stores them as licenses that all apply.

Safety
------
The input is untrusted scanner output. Normalization lowercases, collapses the
alias-separator class ``[ ,._/-]+`` to a single space, and matches against a
fixed set of precompiled, linear-time patterns (simple ``.*`` between literals —
no nested quantifiers, so no catastrophic backtracking). The scan is bounded to
the first ``_MAX_LEN`` characters.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from functools import lru_cache
from typing import NamedTuple

# Bound the untrusted input before any regex work; real license names are short.
_MAX_LEN = 200

# Alias separator class (mirrors the jq ``gsub("[ ,._/-]+"; " ")``): spaces,
# commas, dots, underscores, slashes and dashes all read as one word gap so
# "Apache-2.0", "Apache_2.0" and "Apache 2.0" canonicalize identically.
_SEP_RE = re.compile(r"[ ,._/-]+")

# Sentinel: a matched pattern that means "this is a compound expression, do not
# guess a single SPDX id" — the caller treats it exactly like no match (skip).
_COMPOUND = object()


def _only(words: str) -> str:
    """Matches at the start of a name with no other words than these and numbers, on
    any of its lines."""
    return rf"(?s)^(?!.*\b(?!(?:v?\d+|{words})\b)\w)"


_LATER = "(?:later|newer|greater|above|higher)"
_GNU_WORDS = (
    rf"gnu|the|general|public|licen[sc]es?|v|ver|version|or|any|{_LATER}|only|at|your|option"
    r"|osi|approved|with|exceptions?|as|published|by|of|free|software|foundation|june|february"
)
# The Lesser or Library GPL, alone or beside licenses that are not forbidden. Beside
# any other word the name goes on to the GPL rules: it can hold a forbidden license. So
# it does with a second GNU license, which can be called "GNU License v2" or "GNU v2".
_LGPL = _only(
    rf"{_GNU_WORDS}|lesser|library|lgpl(?:v?\d)?|static|linking|and|mit|expat|x11|apache|bsd"
    r"|clause|isc|zlib|libpng|mozilla|mpl|eclipse|epl|artistic|domain"
) + (
    r"(?!.*(?:(?<!lesser )(?<!library )general\W+public"
    r"|gnu\W+(?:public|licen|v(?:er|ersion)?\b|v?\d)))"
)
_V2 = r"(?<!\d)2\b"
_V3 = r"(?<!\d)3\b"

# A name that is one license, the GPL with the Classpath exception. Not read in a
# list, which often offers a choice ("CDDL + GPLv2 with classpath exception").
_CLASSPATH = (
    _only(rf"{_GNU_WORDS}|gpl(?:v?\d)?|classpath")
    + r"(?!.* or (?!(?:any )?" + _LATER + r"|\(?at your option))(?=.*classpath exception)"
    + r".*(?:general public|\bgpl).*"
)
_CLASSPATH_RULES: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(_CLASSPATH + pat), f"GPL-{version} WITH Classpath-exception-2.0")
    for pat, version in (
        (_V3 + r"(?=.*classpath).*" + _LATER, "3.0-or-later"),
        (_V3 + r".*classpath", "3.0-only"),
        (_V2 + r"(?=.*classpath).*" + _LATER, "2.0-or-later"),
        (_V2 + r".*classpath", "2.0-only"),
    )
)

# Ordered (pattern, target) rules. Order matters: version-specific and
# "or later" copyleft rules come first, then the compound guard, then the
# permissive / weak-copyleft aliases with their own internal ordering
# (more specific before more general — MIT-0 before MIT, ShareAlike before
# plain Attribution, zlib/libpng before libpng, BSD-4 before BSD-3/2).
_RULES: tuple[tuple[re.Pattern[str], object], ...] = tuple(
    (re.compile(pat), target)
    for pat, target in (
        # --- AGPL (before GPL: "affero general public" contains "general public") ---
        (r"affero general public.*3.*later", "AGPL-3.0-or-later"),
        (r"affero general public.*3", "AGPL-3.0-only"),
        # --- LGPL ---
        (r"(lesser|library) general public.*2 1.*later", "LGPL-2.1-or-later"),
        (r"(lesser|library) general public.*2 1", "LGPL-2.1-only"),
        (r"(lesser|library) general public.*3.*later", "LGPL-3.0-or-later"),
        (r"(lesser|library) general public.*3", "LGPL-3.0-only"),
        # A bare "v2" is another license under each title: the Library GPL was
        # version 2.0, the Lesser GPL began at 2.1. The PyPI classifier "GNU
        # Lesser General Public License v2 or later (LGPLv2+)" says Lesser.
        (_LGPL + r".*library general public.*" + _V2 + ".*" + _LATER, "LGPL-2.0-or-later"),
        (_LGPL + r".*library general public.*" + _V2, "LGPL-2.0-only"),
        (_LGPL + r".*lesser general public.*" + _V2 + ".*" + _LATER, "LGPL-2.1-or-later"),
        (_LGPL + r".*lesser general public.*" + _V2, "LGPL-2.1-only"),
        # --- GPL ---
        (r"general public.*2.*later", "GPL-2.0-or-later"),
        (r"general public.*2 0|general public.*v2", "GPL-2.0-only"),
        (r"general public.*3.*later", "GPL-3.0-or-later"),
        (r"general public.*3", "GPL-3.0-only"),
        # --- Compound guard (after the copyleft "or later" rules) ---
        (r" or | and ", _COMPOUND),
        # --- Apache ---
        (r"apache.*2", "Apache-2.0"),
        (r"apache.*1 1", "Apache-1.1"),
        # --- MIT family (MIT-0 before MIT; X11 handled below, after MIT) ---
        (r"mit 0|mit no attribution", "MIT-0"),
        # "MIT/X11" is the conventional shorthand for the MIT License, so pin it
        # to MIT here before the standalone X11 rule below can claim it.
        (r"mit license|^mit$|expat|mit x11|x11 mit", "MIT"),
        # --- Phase E permissive aliases ---
        (r"boost software", "BSL-1.0"),
        (r"artistic.*2", "Artistic-2.0"),
        (r"open font|\bofl\b", "OFL-1.1"),
        (r"postgresql", "PostgreSQL"),
        (r"universal permissive|\bupl\b", "UPL-1.0"),
        (r"academic free", "AFL-3.0"),
        (r"blue oak", "BlueOak-1.0.0"),
        (r"microsoft public|\bms pl\b", "MS-PL"),
        (r"microsoft reciprocal|\bms rl\b", "MS-RL"),
        (r"php license|\bphp\b.*3", "PHP-3.01"),
        (r"openssl", "OpenSSL"),
        (r"\bcurl\b", "curl"),
        (r"\bntp\b", "NTP"),
        (r"ruby license|^ruby$", "Ruby"),
        (r"\bx11\b", "X11"),
        # --- Creative Commons (most restricted first; pin 4.0) ---
        # The clause between "attribution" and the version is the whole licence:
        # NonCommercial forbids commercial use, NoDerivatives forbids
        # modification. A `.*` there swallows it, which is how "Attribution-
        # NonCommercial 4.0 International" used to resolve to CC-BY-4.0 — a
        # non-commercial licence stored as an allowed one, with the review flag
        # silent because the flag keys on "nc" and the name it reads is the id
        # this function returned.
        (
            r"creative commons attribution noncommercial noderiv.*4|\bcc by nc nd 4\b",
            "CC-BY-NC-ND-4.0",
        ),
        (
            r"creative commons attribution noncommercial share.*4|\bcc by nc sa 4\b",
            "CC-BY-NC-SA-4.0",
        ),
        (r"creative commons attribution noncommercial.*4|\bcc by nc 4\b", "CC-BY-NC-4.0"),
        (r"creative commons attribution noderiv.*4|\bcc by nd 4\b", "CC-BY-ND-4.0"),
        (r"creative commons attribution share.*4|\bcc by sa 4\b", "CC-BY-SA-4.0"),
        # The lookahead is not redundant with the ordering above. Ordering only
        # protects the spellings we thought of; the lookahead makes an
        # unanticipated restricted variant return None — which the caller skips —
        # rather than fall through to the permissive id.
        (
            r"creative commons attribution(?!.*(?:noncommercial|noderiv|\bnc\b|\bnd\b)).*4"
            r"|\bcc by 4\b",
            "CC-BY-4.0",
        ),
        # --- Eclipse ---
        (r"eclipse distribution|^edl ", "BSD-3-Clause"),
        (r"eclipse public.*2", "EPL-2.0"),
        (r"eclipse public.*1", "EPL-1.0"),
        # --- BSD (zlib/libpng first so it wins over libpng; 4 before 3 before 2) ---
        (r"\bzlib\b", "Zlib"),
        (r"libpng", "Libpng"),
        (r"bsd.*4", "BSD-4-Clause"),
        (r"bsd.*3", "BSD-3-Clause"),
        (r"bsd.*2", "BSD-2-Clause"),
    )
)


_LGPL_RE = re.compile(_LGPL)
_LGPL_TITLE_RE = re.compile(r"(?:lesser|library)\W+general\W+public")
_RULES_WITHOUT_LGPL_V2 = tuple(r for r in _RULES if not r[0].pattern.startswith(_LGPL))


def _canon(raw: str) -> str:
    return _SEP_RE.sub(" ", raw[:_MAX_LEN].lower()).strip()


def normalize_license_name(raw: str | None) -> str | None:
    """Return the canonical SPDX id for a recognized free-text alias, else ``None``.

    ``None`` is returned for an empty/None input, a compound expression, or a
    name that matches no known alias — in every case the caller keeps its
    existing skip behaviour rather than persisting an uncertain id.
    """
    if not isinstance(raw, str) or not raw:
        return None
    n = _canon(raw)
    for pattern, spdx_id in _CLASSPATH_RULES:
        if pattern.search(n):
            return spdx_id
    return _by_rules(n, _is_lgpl(raw))


def _is_lgpl(name: str) -> bool:
    """Whether *name* can hold the LGPL version 2 and no forbidden license."""
    return len(name) <= _MAX_LEN and _LGPL_RE.search(_canon(name)) is not None


def _by_rules(n: str, lgpl_v2: bool) -> str | None:
    if not n:
        return None
    for pattern, target in _RULES if lgpl_v2 else _RULES_WITHOUT_LGPL_V2:
        if pattern.search(n):
            return None if target is _COMPOUND else target  # type: ignore[return-value]

    # S5-B — fall through to OSORI's curated alias list for spellings the rules
    # above were not written for ("Apache 2", "The MIT License (MIT)",
    # "Android-Apache-2.0"). Deliberately LAST: `_RULES` is order-dependent and
    # hand-tuned, so a curated lookup belongs after it rather than inside it,
    # where it could shadow a more specific rule.
    #
    # This is a lookup, not a heuristic. An alias two licences both claim is
    # dropped upstream rather than resolved, because a wrong SPDX id silently
    # reclassifies a component's obligations — worse than the `None` this
    # function has always returned for the unknown case.
    return _osori_alias(n)


def license_ids_in_name(raw: str) -> frozenset[str]:
    """Every id that a rule or a known alias reads in the whole of *raw*.

    Another tool with the same kind of rules in another order can have settled on
    any of them.
    """
    n = _canon(raw)
    ids = {target for pattern, target in _RULES if pattern.search(n)}
    if len(_LGPL_TITLE_RE.findall(n)) > 1:
        # The rules here do not read a version 2 beside every other license. With
        # one title only, the engine read that one.
        ids |= {f"LGPL-{v}-{suffix}" for v in ("2.0", "2.1") for suffix in ("only", "or-later")}
    return frozenset(i for i in (*ids, _osori_alias(n)) if isinstance(i, str))


@lru_cache(maxsize=1)
def _osori_canonical_aliases() -> dict[str, str]:
    """OSORI's aliases, re-keyed through :func:`_canon`.

    The snapshot stores them lowercased but otherwise verbatim, so an alias
    written ``"Android-Apache-2.0"`` sits under that exact string — while every
    name arriving here has already been through ``_canon``, which collapses
    ``. _ / -`` and whitespace and would look for ``"android apache 2 0"``.
    Re-keying makes both sides agree instead of matching by luck.

    Collapsing can make two distinct aliases identical. Those are dropped, on
    the same reasoning the snapshot loader drops aliases two licences claim: a
    wrong SPDX id silently reclassifies a component's obligations, which is
    worse than the ``None`` this module has always returned for the unknown
    case.
    """
    from services.license_osori import osori_alias_map

    claims: dict[str, set[str]] = {}
    for alias, spdx_id in osori_alias_map().items():
        key = _canon(alias)
        if key:
            claims.setdefault(key, set()).add(spdx_id)
    return {key: next(iter(owners)) for key, owners in claims.items() if len(owners) == 1}


def _osori_alias(canonical: str) -> str | None:
    """Look *canonical* up in the vendored OSORI alias list.

    Imported lazily so this module — on the hot ingest path — does not pull the
    snapshot into memory for callers whose names all match the rules above.
    """
    return _osori_canonical_aliases().get(canonical)


# --- names that hold several licenses ---------------------------------------

# A list is longer than a name; this bounds it, and the number of its parts.
_MAX_LIST_LEN = 4000
_MAX_PARTS = 80
_MAX_WRAPPED = 5
# A name this long with two such sentences is the text of a license.
_MIN_TEXT_LEN = 400

# One license that is written with a slash.
_JOINED_NAMES = (
    (re.compile(r"\b(?:mit|x11|expat) ?/ ?(?:mit|x11|expat)\b", re.I), "MIT"),
    (re.compile(r"\bzlib ?/ ?libpng\b|\blibpng ?/ ?zlib\b", re.I), "Zlib"),
)

# What follows a separator and still belongs to the name before it: a version
# ("License, Version 2.0"), "or later", an exception, a clause of a CC license.
_SAME_NAME = (
    r"(?!\s*(?:(?:v|ver|version|rev|revision)?[ .]*\d+(?:\.\d+)*(?![\w-])"
    r"|or\b|with\b|per\b|non-?commercial|no-?deriv|share-?alike))"
)
_LIST_SEP_RE = re.compile(rf"(?:[,;\r\n]| [+&] ){_SAME_NAME}", re.I)
_SLASH_RE = re.compile(rf"/{_SAME_NAME}", re.I)

_NOT_LATER = r"or\b(?![\s-]+(?:\(at your option\) )?(?:any )?(?:later|newer|greater|above))"
# One can be chosen from the whole name: "Dual ...", "A, B, or C".
_CHOICE_RE = re.compile(rf"^\W*(?:dual|either|choice)\b|[,;]\s*{_NOT_LATER}", re.I)
# One can be chosen from this part.
_PART_CHOICE_RE = re.compile(rf"\b{_NOT_LATER}|\b(?:dual|either|choice)\b", re.I)
# A sentence of a license text or a notice, not a name.
_TEXT_RE = re.compile(
    r"copyright|permission|redistribut|warrant|\bas[ -]is\b|sublicen|all rights reserved", re.I
)

# A part nobody could read that is a license all the same: it says so, or it has
# the shape of an identifier ("EUPL-1.2").
_LICENSE_WORD_RE = re.compile(
    r"licen[sc]e|gpl|bsd|cddl|mpl|epl|apache|artistic|public|eula|proprietary|commercial"
    r"|commons|^[a-z][\w -]*[ -]v?\d+\.\d+[\w.+-]*$",
    re.I,
)
_POINTER_RE = re.compile(r"^(?:see|refer)\b|://|^www\.", re.I)

# The GNU names. One without a version leaves the choice of any version, so "or
# later" from the oldest one the catalog classifies is within what it grants.
_GNU_RE = re.compile(
    r"^(?:the )?(?:gnu )?"
    r"(?:(agpl|lgpl|gpl)|(affero |lesser |library )?(?:general )?public(?= licen[sc]e))"
    r"(?: licen[sc]e)?"
    r"(?: ?(?:v|version)? ?([123])(?: (\d))?)?"
    r"( only| or later| or (?:\(at your option\) )?any later version| ?\+)?"
    r"(?: licen[sc]e)?$"
)
_GNU_FAMILIES = {"affero ": "agpl", "lesser ": "lgpl", "library ": "lgpl", None: "gpl"}
_GNU_VERSIONS = {
    "gpl": {"2.0", "3.0"},
    "lgpl": {"2.0", "2.1", "3.0"},
    "agpl": {"3.0"},
}
_GNU_WITHOUT_VERSION = {
    "gpl": "GPL-2.0-or-later",
    "lgpl": "LGPL-2.1-or-later",
    "agpl": "AGPL-3.0-or-later",
}
_GNU_SHORT_RE = re.compile(r" ?\((?:gnu )?[al]?gpl ?(?:v?\d(?: \d)?)?\+?\)")
_BSD_RE = re.compile(r"^(?:the )?([23]) clause bsd(?: licen[sc]e)?$")
_MPL_RE = re.compile(r"^(?:the )?mozilla public licen[sc]e (?:v|version )?(1 1|2 0)$")

# "MPL 1.1/GPL 2.0/LGPL 2.1" is how Mozilla's code offered one of the three.
_MOZILLA_TRIPLE = [
    {"MPL-1.1"},
    {"GPL-2.0-only", "GPL-2.0-or-later"},
    {"LGPL-2.1-only", "LGPL-2.1-or-later"},
]

_RANK = {"conditional": 1, "forbidden": 2}
_PAIRS = {"(": ")", "[": "]", "{": "}", '"': '"', "'": "'", "`": "`", "“": "”", "‘": "’"}


class LicenseNames(NamedTuple):
    """The licenses a name holds, all of which apply."""

    #: SPDX ids. The Mozilla choice of three is one ``OR`` expression.
    ids: list[str]
    #: The name lists another license, which nobody could read.
    unread: bool


def _unwrap(text: str) -> str:
    """*text* without the brackets or quotes around all of it, a few deep."""
    text = text.strip()
    for _ in range(_MAX_WRAPPED):
        if len(text) < 2 or _PAIRS.get(text[0]) != text[-1]:
            break
        inner = text[1:-1]
        depth = 0
        for ch in inner if text[0] != text[-1] else "":
            depth += (ch == text[0]) - (ch == text[-1])
            if depth < 0:
                return text
        if text[0] == text[-1] and text[0] in inner:
            return text
        text = inner.strip()
    return text


def _read_part(part: str, categories: Mapping[str, str], lgpl_v2: bool = False) -> str | None:
    """The id of one license of a list. Short names count here, because a part
    nobody reads would leave only the others. ``lgpl_v2`` is :func:`_is_lgpl` of the
    whole list."""
    name = _canon(part)
    gnu = _GNU_RE.match(_GNU_SHORT_RE.sub("", name))
    # "Public License" alone is anybody's; only the GNU one goes without "general".
    if gnu and (gnu[1] or "general" in name or "gnu" in name):
        family = gnu[1] or _GNU_FAMILIES[gnu[2]]
        major, minor, later = gnu.group(3, 4, 5)
        if major is None:
            return _GNU_WITHOUT_VERSION[family]
        version = f"{major}.{minor or 0}"
        if gnu[2] == "lesser " and version == "2.0":
            # There was none (see the rules above).
            version = "2.1"
        if version in _GNU_VERSIONS[family]:
            suffix = "or-later" if later and later != " only" else "only"
            return f"{family.upper()}-{version}-{suffix}"
    bsd = _BSD_RE.match(name)
    if bsd:
        return f"BSD-{bsd[1]}-Clause"
    mpl = _MPL_RE.match(name)
    if mpl:
        return f"MPL-{mpl[1].replace(' ', '.')}"
    bare = re.sub(r" licen[sc]e$", "", name)
    for spdx_id in categories:
        if _canon(spdx_id) in (name, bare):
            return spdx_id
    return _by_rules(name, lgpl_v2)


def _list_parts(text: str, categories: Mapping[str, str], *, slash: bool) -> list[str]:
    for pattern, name in _JOINED_NAMES:
        text = pattern.sub(name, text)
    parts: list[str] = []
    for part in _LIST_SEP_RE.split(text):
        part = _unwrap(part)
        whole = not slash or "://" in part or _PART_CHOICE_RE.search(part)
        pieces = [part] if whole else _SLASH_RE.split(part)
        # A slash is also part of names and paths.
        if len(pieces) > 1 and not any(_read_part(piece, categories) for piece in pieces):
            pieces = [part]
        parts.extend(
            _unwrap(re.sub(r"^\s*and\s+", "", piece, flags=re.I)) for piece in pieces
        )
    return [part for part in parts if part]


def read_license_names(
    raw: str | None, categories: Mapping[str, str], *, slash_is_choice: bool = False
) -> LicenseNames:
    """Every license a free-text name holds.

    One id, or none, for a name of one license: what :func:`normalize_license_name`
    returns. For a list, the id of each part. When a part that names a license
    cannot be read, the others are returned only if one of them is restricted by
    ``categories`` (SPDX id to policy category): an allowed one alone would hide it.
    The result is never less strict than the restricted id the name gives as one.

    ``slash_is_choice`` is for the ecosystem whose manifests define ``A/B`` as
    ``A OR B`` (Cargo): there a slash does not make a list.
    """
    single = normalize_license_name(raw)
    alone = LicenseNames([single] if single else [], False)
    if not isinstance(raw, str):
        return alone
    # Blank runs must not push a license out of what is read.
    text = "\n".join(filter(None, (" ".join(line.split()) for line in raw.splitlines())))
    cut = len(text) > _MAX_LIST_LEN
    text = _unwrap(text[:_MAX_LIST_LEN])
    if _CHOICE_RE.search(text):
        return alone
    parts = _list_parts(text, categories, slash=not slash_is_choice)
    if len(parts) < 2:
        return alone

    def category(spdx_id: str) -> str | None:
        # An exception does not change the tier of its license.
        return categories.get(spdx_id.partition(" WITH ")[0])

    def rank(ids: list[str]) -> int:
        return max((_RANK.get(category(i) or "", 0) for i in ids), default=0)

    lgpl_v2 = _is_lgpl(text)
    ids: list[str] = []
    sentences = 0
    # What lies beyond the bounds was not read either.
    unread = cut or len(parts) > _MAX_PARTS
    for part in parts[:_MAX_PARTS]:
        sentence = _TEXT_RE.search(part)
        if sentence:
            # "GPL-2.0 (Copyright 2020 A)" names its license before the notice.
            sentences += 1
            part = part[: sentence.start()].rstrip("( ")
        spdx_id = _read_part(part, categories, lgpl_v2)
        if spdx_id is None:
            unread |= (
                not sentence
                and bool(_LICENSE_WORD_RE.search(part))
                and not _POINTER_RE.search(part)
            )
        elif spdx_id not in ids:
            ids.append(spdx_id)
    if sentences > 1 and len(text) > _MIN_TEXT_LEN and (rank(alone.ids) or not rank(ids)):
        # The text of one license, whose sentences are no list.
        return alone
    unread |= any(category(spdx_id) is None for spdx_id in ids)
    if rank(alone.ids) > rank(ids):
        return LicenseNames(alone.ids, unread)
    if not ids or (len(ids) == 1 and not unread):
        return alone if alone.ids or not rank(ids) else LicenseNames(ids, False)
    if (
        len(ids) == len(parts) == len(_MOZILLA_TRIPLE)
        and not _LIST_SEP_RE.search(text)
        and all(any(i in one for i in ids) for one in _MOZILLA_TRIPLE)
        and rank(alone.ids) < _RANK["forbidden"]
    ):
        return LicenseNames([" OR ".join(ids)], False)
    return LicenseNames(ids if rank(ids) or not unread else [], unread)


__all__ = ["LicenseNames", "normalize_license_name", "read_license_names"]
