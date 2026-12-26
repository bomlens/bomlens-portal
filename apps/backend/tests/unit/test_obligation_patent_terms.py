# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the obligation catalog says about patents, against the license texts.

Each expected value names the clause it was read from. A value here changes
only when somebody has read the text again.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from services import obligation_catalog
from services.license_translations import obligation_text_ko
from services.obligation_catalog import (
    KIND_PATENT,
    catalog_spdx_ids,
    corrected_patent_row,
    get_license_obligations,
    obligations_for,
)

TEXTS = Path(obligation_catalog.__file__).parent / "license_texts"

#: Licenses with an express patent grant, and where it stands.
GRANTS = {
    "Apache-2.0": "section 3",
    "GPL-3.0-only": "section 11, third paragraph; litigation in section 10",
    "GPL-3.0-or-later": "section 11, third paragraph; litigation in section 10",
    "AGPL-3.0-only": "section 11, third paragraph; litigation in section 10",
    "AGPL-3.0-or-later": "section 11, third paragraph; litigation in section 10",
    "LGPL-3.0-only": "first paragraph takes in GPL-3.0, so its section 11",
    "LGPL-3.0-or-later": "first paragraph takes in GPL-3.0, so its section 11",
    "SSPL-1.0": "section 11, third paragraph; litigation in section 10",
    "Artistic-2.0": "section 13",
    "EPL-1.0": "section 2(b); ends under section 7",
    "EPL-2.0": "section 2(b); ends under section 7",
    "MS-PL": "section 2(B); ends under section 3(B)",
    "MS-RL": "section 2(B); ends under section 3(C)",
    "MPL-2.0": "section 2.1(b); ends under section 5.2",
    "MPL-1.1": "sections 2.1(b) and 2.2(b); ends under section 8.2",
    "CDDL-1.0": "sections 2.1(b) and 2.2(b); ends under section 6.2",
    "CDDL-1.1": "sections 2.1(b) and 2.2(b); ends under section 6.2",
    "AFL-3.0": "section 2; ends under section 10",
    "UPL-1.0": "first paragraph; no clause ends it",
    "BlueOak-1.0.0": "the Patent section; no clause ends it",
}
#: Licenses that speak of patents without granting a license to them.
MENTIONS = {
    "GPL-2.0-only": "preamble, sections 7 and 8",
    "GPL-2.0-or-later": "preamble, sections 7 and 8",
    "LGPL-2.0-only": "preamble, sections 11 and 12",
    "LGPL-2.0-or-later": "preamble, sections 11 and 12",
    "LGPL-2.1-only": "preamble, sections 11 and 12",
    "LGPL-2.1-or-later": "preamble, sections 11 and 12",
    "CC-BY-4.0": "section 2(b)(2): not licensed",
    "CC-BY-SA-4.0": "section 2(b)(2): not licensed",
    "CC-BY-ND-4.0": "section 2(b)(2): not licensed",
    "CC-BY-NC-4.0": "section 2(b)(2): not licensed",
    "CC-BY-NC-SA-4.0": "section 2(b)(2): not licensed",
    "CC-BY-NC-ND-4.0": "section 2(b)(2): not licensed",
    "CC0-1.0": "section 4(a): not waived or licensed",
    "OFL-1.1": "the disclaimer only",
}
#: Licenses whose text does not contain the word.
SILENT = {
    "0BSD", "Apache-1.1", "BSD-2-Clause", "BSD-3-Clause", "BSD-4-Clause", "BSL-1.0",
    "BUSL-1.1", "ISC", "Libpng", "MIT", "MIT-0", "NTP", "OpenSSL", "PHP-3.01",
    "PostgreSQL", "Python-2.0", "Ruby", "Unlicense", "WTFPL", "X11", "Zlib", "curl",
}  # fmt: skip

GPL3 = (
    "Contributors grant an express patent license; do not impose further patent "
    "restrictions on downstream recipients."
)
GENERIC = (
    "The license includes an express patent grant from contributors; asserting a covered "
    "patent against the work can terminate your patent rights."
)


def _patent_text(spdx_id: str) -> str | None:
    return next((text for kind, text, _ in obligations_for(spdx_id) if kind == KIND_PATENT), None)


def test_every_license_of_the_catalog_was_read() -> None:
    assert len(GRANTS) + len(MENTIONS) + len(SILENT) == 56
    assert GRANTS.keys() | MENTIONS.keys() | SILENT == catalog_spdx_ids()


@pytest.mark.parametrize("spdx_id", sorted(GRANTS.keys() | MENTIONS.keys() | SILENT))
def test_the_grant_is_what_the_license_says(spdx_id: str) -> None:
    entry = get_license_obligations(spdx_id)
    assert entry is not None
    assert entry.patent_grant is (spdx_id in GRANTS)
    assert (_patent_text(spdx_id) is not None) is (
        spdx_id in GRANTS or spdx_id.startswith("GPL-2.0")
    )
    (path,) = [p for p in TEXTS.iterdir() if p.stem == spdx_id]
    assert ("patent" in path.read_text(encoding="utf-8").lower()) is (
        spdx_id not in SILENT
    )


@pytest.mark.parametrize(
    ("spdx_id", "says", "leaves_out"),
    [
        ("GPL-2.0-only", ["has no clause that expressly grants", "Section 7"], ["Section 9"]),
        ("GPL-2.0-or-later", ["has no clause that expressly grants", "Section 9"], []),
        ("LGPL-3.0-only", ["incorporates the terms of GPL-3.0", "Section 11"], []),
        ("SSPL-1.0", ["Section 11", "Section 10"], ["terminate"]),
        ("Artistic-2.0", ["Section 13", "The license terminates"], []),
        ("UPL-1.0", ["each licensor", "no clause that ends the grant"], ["terminate"]),
        ("BlueOak-1.0.0", ["no clause that ends the grant"], ["terminate"]),
        ("MPL-2.0", ["section 5.2, all rights granted by section 2.1"], []),
        ("MPL-1.1", ["Section 8.2", "sections 2.1 and 2.2"], []),
        ("CDDL-1.0", ["section 6.2", "60 days"], []),
        ("CDDL-1.1", ["section 6.2", "60 days"], []),
        ("AFL-3.0", ["section 10, the whole license terminates"], ["contributor"]),
    ],
)
def test_the_wording_follows_the_clause(
    spdx_id: str, says: list[str], leaves_out: list[str]
) -> None:
    text = _patent_text(spdx_id)
    assert text is not None and obligation_text_ko(text)
    assert [part for part in says if part not in text] == []
    assert [part for part in leaves_out if part in text] == []


def test_a_grant_is_not_hidden_behind_a_license_without_one() -> None:
    """One patent row is kept per license, and it is the first."""
    apache = _patent_text("Apache-2.0")
    for expression in ("GPL-2.0-only OR Apache-2.0", "Apache-2.0 OR GPL-2.0-only"):
        assert _patent_text(expression) == apache
        link = next(at for kind, _, at in obligations_for(expression) if kind == KIND_PATENT)
        assert link == "https://spdx.org/licenses/Apache-2.0.html"


def _page(spdx_id: str) -> str:
    return f"https://spdx.org/licenses/{spdx_id}.html"


@pytest.mark.parametrize(
    ("spdx_id", "stored", "becomes"),
    [
        ("GPL-2.0-only", GPL3, "GPL-2.0-only"),
        ("GPL-2.0-or-later", GPL3, "GPL-2.0-or-later"),
        *((name, GENERIC, name) for name in (
            "UPL-1.0", "BlueOak-1.0.0", "MPL-2.0", "MPL-1.1", "CDDL-1.0", "CDDL-1.1", "AFL-3.0"
        )),
        ("GPL-2.0-only OR Apache-2.0", GPL3, "Apache-2.0"),
        ("MIT AND MPL-2.0", GENERIC, "MPL-2.0"),
        # These keep their text.
        ("GPL-3.0-only", GPL3, None),
        ("AGPL-3.0-only", GPL3, None),
        ("EPL-2.0", GENERIC, None),
        ("MS-PL", GENERIC, None),
        # Not a text the catalog wrote for this license.
        ("GPL-2.0-only", GENERIC, None),
        ("GPL-2.0-only", GPL3 + " See our policy.", None),
        ("LicenseRef-own", GPL3, None),
        ("MIT", GPL3, None),
        (None, GPL3, None),
    ],
)  # fmt: skip
def test_only_an_earlier_text_of_the_same_license_is_corrected(
    spdx_id: str | None, stored: str, becomes: str | None
) -> None:
    link = _page(str(spdx_id).split(" ")[0] if spdx_id != "MIT AND MPL-2.0" else "MPL-2.0")
    now = corrected_patent_row(spdx_id, text=stored, link=link)
    if becomes is None:
        assert now is None
        return
    assert now == (_patent_text(becomes), _page(becomes))
    # A second pass changes nothing.
    assert corrected_patent_row(spdx_id, text=now[0], link=now[1]) is None
    own = corrected_patent_row(spdx_id, text=stored, link="https://intranet.example/gpl")
    assert own == (now[0], "https://intranet.example/gpl")
