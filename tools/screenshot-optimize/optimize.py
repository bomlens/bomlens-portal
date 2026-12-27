#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Shrink documentation screenshots without changing what their colors mean.

``pngquant`` builds a palette of at most 256 colors weighted by area, so a
color that only a few glyphs use (a severity letter, a badge shape) can be
folded into a neighbor: orange turns red, teal turns green. Every quantized
file is therefore compared with its original, and a file that lost a color is
tried at a higher quality and finally kept lossless.

Usage: ``optimize.py <originals> <output>`` writes the optimized files, and
``optimize.py --check <originals> <output>`` only compares.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

from PIL import Image

#: pngquant settings. Every one is tried and the smallest file that keeps the
#: colors wins; without dithering (``--nofs``) flat UI art compresses better.
CANDIDATES = tuple(
    (size, *dither)
    for size in ("--quality=75-90", "--quality=90-100", "128", "64", "48")
    for dither in ((), ("--nofs",))
)
#: Difference between the highest and lowest channel from which a color reads
#: as a color rather than a gray.
MIN_CHROMA = 60
#: Pixels of one color from which it is something a reader sees.
MIN_PIXELS = 12
#: Largest allowed shift of a channel, on the mean of that color's pixels.
MAX_SHIFT = 16
#: A gray or a tint that fills this much (a panel, a selected row, a badge
#: background) is held closer, or it merges into the page around it.
AREA_PIXELS = 300
MAX_AREA_SHIFT = 4


def _pixels(image: Image.Image) -> Iterator[tuple[int, ...]]:
    return zip(*[iter(image.tobytes())] * 3)


def lost_colors(original: Path, candidate: Path) -> list[str]:
    """The colors of ``original`` that ``candidate`` no longer shows."""
    with Image.open(original) as a, Image.open(candidate) as b:
        before, after = a.convert("RGB"), b.convert("RGB")
    if before.size != after.size:
        return ["size"]
    limits = {}
    for count, color in before.getcolors(before.width * before.height):
        if count >= AREA_PIXELS:
            limits[color] = MAX_AREA_SHIFT
        elif count >= MIN_PIXELS and max(color) - min(color) >= MIN_CHROMA:
            limits[color] = MAX_SHIFT
    sums = {color: [0, 0, 0, 0] for color in limits}
    # The raw bytes of an RGB image, three at a time. ``getdata()`` goes away in
    # Pillow 14 and its replacement is missing from older releases.
    for was, now in zip(_pixels(before), _pixels(after)):
        total = sums.get(was)
        if total is not None:
            total[0] += 1
            total[1] += now[0]
            total[2] += now[1]
            total[3] += now[2]
    return [
        "#%02x%02x%02x" % color
        for color, (n, *channels) in sums.items()
        if any(abs(c / n - v) > limits[color] for c, v in zip(channels, color))
    ]


def optimize(original: Path, output: Path) -> str:
    """Write ``output`` from ``original`` and return how it was reduced."""
    used, best = "lossless", original.stat().st_size
    shutil.copyfile(original, output)
    trial = output.with_suffix(".trial")
    for options in CANDIDATES:
        command = ["pngquant", *options, "--speed", "1", "--force"]
        done = subprocess.run(
            [*command, "--output", str(trial), str(original)], check=False
        )
        # Non-zero: the quality range cannot be met.
        if (
            done.returncode == 0
            and trial.stat().st_size < best
            and not lost_colors(original, trial)
        ):
            used, best = " ".join(options), trial.stat().st_size
            trial.replace(output)
        trial.unlink(missing_ok=True)
    subprocess.run(
        ["optipng", "-quiet", "-o5", "-strip", "all", str(output)], check=True
    )
    return used


def main(argv: list[str]) -> int:
    check_only = argv[:1] == ["--check"]
    originals, outputs = (Path(p) for p in (argv[1:] if check_only else argv))
    failed = 0
    for original in sorted(originals.glob("*.png")):
        output = outputs / original.name
        how = "" if check_only else optimize(original, output)
        lost = lost_colors(original, output)
        failed += bool(lost)
        print(
            f"{original.name}: {how} {original.stat().st_size} -> {output.stat().st_size}"
            + (f" LOST {' '.join(lost[:8])}" if lost else "")
        )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
